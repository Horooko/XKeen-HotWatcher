package main

import (
	"context"
	"fmt"
	hw "local/xkeen-hot-watcher/internal/hotwatcher"
	"local/xkeen-hot-watcher/internal/updater"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var curlReleasePair = regexp.MustCompile(`^curl ([0-9]+\.[0-9]+\.[0-9]+) [^\n]*libcurl/([0-9]+\.[0-9]+\.[0-9]+)`)

func probeInstalledVersion(ctx context.Context, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = entwareStatusEnv()
	cmd.WaitDelay = 200 * time.Millisecond
	output := &cappedOutput{max: 64 * 1024}
	cmd.Stdout, cmd.Stderr = output, output
	err := cmd.Run()
	return output.buf.String(), err
}

func entwareCurlCheck(packages string, opkgErr error, runtime string, curlErr error) statusCheck {
	const group = "Версии и зависимости"
	const title = "curl и libcurl Entware"
	versions := make(map[string]string)
	if opkgErr == nil {
		for _, line := range strings.Split(packages, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && (fields[0] == "curl" || fields[0] == "libcurl") {
				versions[fields[0]] = fields[2]
			}
		}
	}
	if curlErr != nil {
		if strings.Contains(runtime, "undefined symbol") || strings.Contains(runtime, "symbol lookup error") {
			return newStatusCheck("entware-curl", group, title, "issue", fmt.Sprintf(
				"curl не запускается: несовместимая библиотека. Пакеты curl %s и libcurl %s. Согласуйте версии через Entware", versions["curl"], versions["libcurl"]))
		}
		if versions["curl"] != "" {
			return newStatusCheck("entware-curl", group, title, "issue", "Установленный curl не прошёл проверку запуска за 3 секунды")
		}
		return newStatusCheck("entware-curl", group, title, "unknown", "curl Entware не удалось проверить")
	}
	match := curlReleasePair.FindStringSubmatch(runtime)
	if len(match) != 3 {
		return newStatusCheck("entware-curl", group, title, "unknown", "curl ответил, но версии не удалось определить")
	}
	if match[1] != match[2] {
		return newStatusCheck("entware-curl", group, title, "issue", fmt.Sprintf("curl %s загружает libcurl %s. Согласуйте версии пакетов Entware", match[1], match[2]))
	}
	return newStatusCheck("entware-curl", group, title, "ok", "curl и загруженная libcurl: "+match[1])
}

func installedVersionChecks(ctx context.Context) []statusCheck {
	packages, opkgErr := probeInstalledVersion(ctx, "/opt/bin/opkg", "list-installed")
	runtime, curlErr := probeInstalledVersion(ctx, "/opt/bin/curl", "--version")
	curl := entwareCurlCheck(packages, opkgErr, runtime, curlErr)
	recorded, integrity := updater.InstalledIntegrity()
	const group = "Версии и зависимости"
	const title = "Бинарник и состояние обновлятора"
	var boot statusCheck
	switch integrity {
	case "ok":
		if recorded != "" && recorded != hw.Version {
			boot = newStatusCheck("updater-binary", group, title, "issue", fmt.Sprintf("На диске записана версия %s, панель работает на %s. Проверьте завершение обновления и перезапуск Hot Watcher", recorded, hw.Version))
		} else {
			boot = newStatusCheck("updater-binary", group, title, "ok", "SHA-256 установленного бинарника совпадает с записью обновлятора")
		}
	case "mismatch", "unreadable":
		boot = newStatusCheck("updater-binary", group, title, "issue", "SHA-256 установленного файла не совпал или файл не читается. Проверьте происхождение файла и при ручной установке используйте repair-updater.sh")
	case "pending":
		boot = newStatusCheck("updater-binary", group, title, "info", "Есть незавершённая установка программы. Проверьте её состояние в «Обновлениях»")
	case "invalid":
		boot = newStatusCheck("updater-binary", group, title, "issue", "Состояние или журнал обновлятора повреждены либо не читаются")
	default:
		boot = newStatusCheck("updater-binary", group, title, "unknown", "В состоянии обновлятора пока нет сохранённого SHA-256")
	}
	return []statusCheck{curl, boot}
}

func inventoryStatusChecks(inventory hw.KeyInventory, inventoryErr error, status map[string]any, maxRetired int) []statusCheck {
	const group = "Подписка и ключи"
	const title = "Последняя загрузка подписки"
	checks := make([]statusCheck, 0, 4)
	if inventoryErr != nil || inventory.FetchedAt == nil {
		checks = append(checks, newStatusCheck("subscription-inventory", group, title, "unknown", "Снимок загруженной подписки недоступен"))
	} else {
		fetched, unapplied := 0, 0
		for _, key := range inventory.Keys {
			if key.Latest {
				fetched++
				if !key.Applied {
					unapplied++
				}
			}
		}
		state := "ok"
		detail := fmt.Sprintf("Загружено %d, вне рабочего списка %d", fetched, unapplied)
		if unapplied > 0 {
			state = "issue"
			detail += ". Повторите синхронизацию или используйте «Добавить и выбрать»"
		}
		checks = append(checks, newStatusCheck("subscription-inventory", group, title, state, detail))
	}
	if inventory.LastCheckSuccess != nil && !*inventory.LastCheckSuccess {
		checks = append(checks, newStatusCheck("subscription-last-sync", group, "Последняя синхронизация", "issue", "Синхронизация завершилась ошибкой. Проверьте кнопку «Синхронизировать ключи» и раздел «Восстановление»"))
	}
	if inventory.SkippedTLS > 0 {
		checks = append(checks, newStatusCheck("subscription-tls", group, "Ключи VLESS+TLS", "info", fmt.Sprintf("Пропущено строк: %d. Допуск управляется параметром allow_tls_nodes", inventory.SkippedTLS)))
	}
	if retired, ok := status["retired_nodes"].(int); ok && maxRetired > 0 {
		state, remedy := "ok", ""
		if retired*4 >= maxRetired*3 {
			state = "issue"
			remedy = ". Перед следующей синхронизацией запустите «Очистить старые ключи»"
		}
		checks = append(checks, newStatusCheck("retired-pool", group, "Пул отложенного удаления", state, fmt.Sprintf("Занято %d из %d%s", retired, maxRetired, remedy)))
	}
	return checks
}

func subscriptionScheduleCheck(schedule hw.SubscriptionSchedule) statusCheck {
	state, detail := "info", "Расписание пока недоступно"
	switch schedule.State {
	case "scheduled":
		state = "ok"
		detail = fmt.Sprintf("Интервал %d мин. Следующий запуск %s", schedule.IntervalMinutes, schedule.NextAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	case "disabled":
		detail = "Выключена в настройках. Ручная синхронизация доступна"
	case "due":
		detail = "Срок проверки наступил. Hot Watcher ждёт запуска Xray или завершения текущей операции"
	case "paused":
		detail = "Фоновые операции приостановлены в разделе «Система»"
	case "held":
		detail = "Синхронизация приостановлена в разделе «Система»"
	case "recovery":
		state, detail = "issue", "Сначала завершите восстановление подписки"
	case "static":
		detail = "Включён статический ключ"
	case "not_adopted":
		detail = "Сначала подключите Hot Watcher к списку ключей"
	case "unavailable":
		state = "unknown"
	}
	return newStatusCheck("subscription-schedule", "Подписка и ключи", "Автосинхронизация", state, detail)
}
