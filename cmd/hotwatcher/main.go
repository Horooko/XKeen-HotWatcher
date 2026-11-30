package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	hw "local/xkeen-hot-watcher/internal/hotwatcher"
	"local/xkeen-hot-watcher/internal/updater"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func printJSON(v any) { b, _ := json.MarshalIndent(v, "", "  "); fmt.Println(string(b)) }
func usage() {
	fmt.Print(`XKeen Hot Watcher ` + hw.Version + `
Использование: hotwatcher [--config ПУТЬ] КОМАНДА

Основные команды:
  adopt          Первое подключение: сохранить старую конфигурацию и применить ключи
  keys           Сразу показать все ключи последней загрузки и сохранённые ключи
  url-test [ТЕГ] Проверить сайты через любой применённый ключ в основном Xray
  sync           Обновить ключи подписки при работающем VPN
  hard-sync      Остановить XKeen, скачать подписку напрямую, запустить XKeen и применить ключи
  check-key      Проверить активный ключ и при сбое выбрать рабочий
  select ИМЯ    Сразу выбрать и закрепить ключ без сетевой проверки
  pin ИМЯ       Закрепить ключ; отдельный фоновый URL Test может заменить его
  auto          Снять закрепление и выбрать лучший доступный ключ
  emergency     Прочитать один VLESS URI из ввода и аварийно применить его
  status         Показать состояние службы и выбранный ключ
  activity status Показать текущую задачу, PID и время выполнения
  activity stop   Остановить фоновые задачи на безопасной границе
  activity resume Возобновить фоновые задачи
  webui token    Показать постоянный токен входа в Web UI
  update         Проверить и установить доступное обновление программы

Подробности: hotwatcher help advanced
`)
}
func advancedUsage() {
	fmt.Print(`Дополнительные команды Hot Watcher:
  doctor             Проверить настройки и доступность API без изменений
  doctor network     Проверить подписку, ключ, API и DNS по этапам
  plan               Скачать подписку и показать план без применения
  nodes              Показать теги управляемых узлов
  keys --check       Заново измерить доступность применённых ключей
  dns status         Показать DNS-настройку Xray и автоматический выбор
  dns test           Проверить задержку доверенных DNS-серверов
  dns verify         Прочитать DNS-файл и проверить API без второго Xray
  dns auto on|off    Включить автовыбор DNS или восстановить прежнюю настройку
  recovery status    Показать этап прерванного hard-sync и состояние блокировки
  recovery resume    Восстановить XKeen и продолжить прерванное применение
  recovery abort     Восстановить XKeen и отменить прерванное применение
  stop               Перейти на статический ключ и остановить службу подписки
  start              Вернуться к ключам подписки и запустить службу
  hold on|off        Приостановить или возобновить автообновление
  reconcile          Восстановить сохранённые узлы и выбор через API
  gc                 Удалить старые узлы после периода ожидания
  recover|abort      Завершить или откатить прерванное применение
  url set|migrate    Сохранить URL (set читает его из стандартного ввода)
  update КОМАНДА     Дополнительно: check|status [--json]|download|apply|policy patch|minor|enable|pause
  config-example     Показать пример конфигурации без секретов
  version [--json]   Показать версию
  daemon             Запустить службу на переднем плане
  webui token set    Задать новый токен из стандартного ввода
  webui serve        Запустить Web UI отдельно от службы

hard-sync временно прерывает VPN-соединения и перезапускает XKeen.
При ошибке загрузки XKeen запускается обратно, старые ключи сохраняются.
Команды stop/start переключают статический ключ, но не выключают XKeen.
`)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Hot Watcher:", err)
		os.Exit(1)
	}
}
func run() error {
	flags := flag.NewFlagSet("hotwatcher", flag.ContinueOnError)
	path := flags.String("config", "/opt/etc/hotwatcher/config.json", "configuration path")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}
	args := flags.Args()
	if len(args) == 0 {
		usage()
		return nil
	}
	command := args[0]
	if command == "version" {
		if len(args) > 1 && args[1] == "--json" {
			printJSON(updater.BuildInfo())
			return nil
		}
		fmt.Println(hw.Version)
		return nil
	}
	if command == "update" {
		return updater.Command(args[1:])
	}
	if command == "update-preflight" {
		c, err := hw.LoadConfig(*path)
		if err != nil {
			return err
		}
		if _, err = os.Lstat(c.StateDir + "/pending.json"); err == nil {
			return errors.New("subscription transaction pending")
		} else if !os.IsNotExist(err) {
			return err
		}
		_, err = hw.StatusWithProductionXray(c, "/proc")
		return err
	}
	if command == "update-validation" {
		if len(args) != 2 {
			return errors.New("update-validation requires transaction ID")
		}
		c, err := hw.LoadConfig(*path)
		if err != nil {
			return err
		}
		if _, err = hw.StatusWithProductionXray(c, "/proc"); err != nil {
			return err
		}
		return updater.ValidationHeartbeat(args[1])
	}
	if command == "config-example" {
		printJSON(hw.Defaults())
		return nil
	}
	if command == "help" {
		if len(args) == 1 {
			usage()
			return nil
		}
		if len(args) == 2 && args[1] == "advanced" {
			advancedUsage()
			return nil
		}
		return errors.New("использование: hotwatcher help [advanced]")
	}
	c, err := hw.LoadConfig(*path)
	if err != nil {
		return err
	}
	engine := hw.New(c)
	if command == "webui" {
		if len(args) == 2 && args[1] == "token" {
			token, tokenErr := webToken(c)
			if tokenErr == nil {
				fmt.Println(token)
			}
			return tokenErr
		}
		if len(args) == 3 && args[1] == "token" && args[2] == "set" {
			fmt.Fprint(os.Stderr, "Новый токен Web UI (16–128 символов): ")
			value, readErr := bufio.NewReader(io.LimitReader(os.Stdin, 257)).ReadString('\n')
			if (readErr != nil && readErr != io.EOF) || len(value) > 256 {
				return errors.New("не удалось прочитать новый токен")
			}
			if err := setWebToken(c, strings.TrimRight(value, "\r\n")); err != nil {
				return err
			}
			fmt.Println("Токен Web UI изменён; прежние сеансы завершены")
			return nil
		}
		if len(args) == 2 && args[1] == "serve" {
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			return serveWebUI(ctx, c, engine)
		}
		return errors.New("использование: hotwatcher webui token [set]|serve")
	}
	if command == "url-test" {
		if len(args) > 2 {
			return errors.New("использование: hotwatcher url-test [ТЕГ]")
		}
		tag := ""
		if len(args) == 2 {
			tag = args[1]
		}
		return hw.WithLock(c, func() error {
			report, testErr := engine.URLTestKey(tag)
			if len(report.Results) > 0 {
				printJSON(report)
			}
			return testErr
		})
	}
	if command == "dns" {
		return dnsCommand(c, engine, args[1:])
	}
	if command == "hard-sync" {
		if len(args) != 1 {
			return errors.New("hard-sync не принимает аргументы")
		}
		return hardSync(c, engine)
	}
	if command == "recovery" {
		return recoveryCommand(c, engine, args[1:])
	}
	if command == "activity" {
		if len(args) != 2 {
			return errors.New("использование: hotwatcher activity status|stop|resume")
		}
		switch args[1] {
		case "status":
			activity, err := hw.ActivityStatus(c)
			if err == nil {
				printJSON(activity)
			}
			return err
		case "stop":
			if err := hw.StopBackground(c); err != nil {
				return err
			}
			fmt.Println("Остановка фоновых задач запрошена. Уже начатое применение завершится безопасно; XKeen не останавливается.")
			return nil
		case "resume":
			if err := hw.ResumeBackground(c); err != nil {
				return err
			}
			fmt.Println("Фоновые задачи возобновлены.")
			return nil
		default:
			return errors.New("использование: hotwatcher activity status|stop|resume")
		}
	}
	if command == "doctor" && len(args) == 2 && args[1] == "network" {
		return hw.WithLockWaitNamed(c, "doctor network", 30*time.Second, func() error {
			fmt.Println("Проверяю подключение по этапам; сетевые пробы могут занять несколько минут…")
			report := engine.DoctorNetworkWithProgress(func(check hw.NetworkCheck) {
				state := "ОШИБКА"
				if check.OK {
					state = "OK"
				}
				fmt.Printf("[%s] %s: %s\n", state, check.Name, check.Detail)
			})
			printJSON(report)
			if !report.Healthy {
				return errors.New("часть сетевых проверок не прошла; действия указаны в отчёте")
			}
			return nil
		})
	}
	if command == "doctor" && len(args) != 1 {
		return errors.New("использование: hotwatcher doctor [network]")
	}
	if command == "stop" || command == "start" {
		if len(args) != 1 {
			return errors.New("start and stop take no arguments")
		}
		return serviceMode(c, engine, command)
	}
	if command == "daemon" {
		return daemon(c, engine)
	}
	if command == "status" || command == "doctor" || command == "nodes" || command == "keys" {
		var v any
		var er error
		switch command {
		case "status":
			if running := xrayProcessRunning("/proc", c.XrayBinary, c.ConfigDir, c.StateDir); running == nil || !*running {
				v, er = engine.StatusWithoutRuntime()
			} else {
				v, er = engine.Status()
			}
		case "doctor":
			v, er = engine.Doctor()
		case "nodes":
			v, er = engine.Nodes()
		case "keys":
			if len(args) == 1 {
				var inventory hw.KeyInventory
				inventory, er = engine.KeysSnapshot()
				if er == nil {
					printKeyInventory(inventory)
				}
				return er
			}
			if len(args) != 2 || args[1] != "--check" {
				return errors.New("использование: hotwatcher keys [--check]")
			}
			fmt.Println("Проверяю применённые ключи; проверка может занять несколько минут…")
			var keys hw.KeysReport
			er = hw.WithLockWaitNamed(c, "keys check", 30*time.Second, func() error {
				var checkErr error
				keys, checkErr = engine.Keys()
				return checkErr
			})
			if er == nil {
				printKeys(keys)
			}
			return er
		}
		if v != nil {
			printJSON(v)
		}
		return er
	}
	err = hw.WithLock(c, func() error {
		switch command {
		case "url":
			if len(args) != 2 {
				return errors.New("url requires set or migrate")
			}
			switch args[1] {
			case "migrate":
				return c.MigrateSubscriptionURL()
			case "set":
				b, er := io.ReadAll(io.LimitReader(os.Stdin, 8193))
				if er != nil || len(b) > 8192 {
					return errors.New("cannot read subscription URL from standard input")
				}
				return c.SetSubscriptionURL(string(b))
			default:
				return errors.New("url requires set or migrate")
			}
		case "doctor":
			v, er := engine.Doctor()
			printJSON(v)
			return er
		case "plan":
			v, er := engine.Plan()
			if er == nil {
				printJSON(v)
			}
			return er
		case "status":
			v, er := engine.Status()
			if er == nil {
				printJSON(v)
			}
			return er
		case "nodes":
			v, er := engine.Nodes()
			if er == nil {
				printJSON(v)
			}
			return er
		case "adopt":
			return engine.Sync(true)
		case "sync":
			er := engine.Sync(false)
			hw.WriteLastCheck(c, er == nil)
			if er == nil && engine.UnreachableCount > 0 {
				fmt.Printf("Недоступных ключей в подписке: %d. Они сохранены в списке, выбран проверенный ключ.\n", engine.UnreachableCount)
			}
			return er
		case "reconcile":
			return engine.Reconcile()
		case "select":
			if len(args) < 2 {
				return errors.New("select requires a tag or exact name from keys")
			}
			return engine.Select(strings.Join(args[1:], " "))
		case "pin":
			if len(args) < 2 {
				return errors.New("укажите имя или тег ключа из keys")
			}
			return engine.Pin(strings.Join(args[1:], " "))
		case "auto":
			if len(args) != 1 {
				return errors.New("команда auto не принимает аргументы")
			}
			selected, er := engine.Automatic()
			if selected != "" {
				fmt.Println("Выбранный ключ:", selected)
			}
			return er
		case "emergency":
			if len(args) != 1 {
				return errors.New("вставьте VLESS URI через стандартный ввод, без аргументов команды")
			}
			b, er := io.ReadAll(io.LimitReader(os.Stdin, 4097))
			if er != nil || len(b) > 4096 {
				return errors.New("не удалось прочитать аварийный VLESS URI")
			}
			result, er := engine.ImportEmergency(string(b))
			if er == nil {
				printJSON(result)
			}
			return er
		case "check-key":
			if len(args) != 1 {
				return errors.New("check-key takes no arguments")
			}
			selected, er := engine.CheckKey()
			if er == nil {
				fmt.Println("Проверенный выбранный ключ:", selected)
			}
			return er
		case "gc":
			return engine.GC()
		case "recover":
			return engine.Recover()
		case "abort":
			return engine.Abort()
		case "hold":
			if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
				return errors.New("use hold on or hold off")
			}
			return engine.Hold(args[1] == "on")
		default:
			usage()
			return errors.New("unknown command")
		}
	})
	if err != nil {
		hw.SafeLog(c, "command_failed", map[string]any{"command": command, "message": err.Error()})
	} else if command != "doctor" && command != "status" && command != "plan" && command != "nodes" && command != "keys" {
		fmt.Println("OK (production Xray was not restarted)")
	}
	return err
}

func enabledMarker() (bool, error) {
	s, err := os.Lstat("/opt/etc/hotwatcher/enabled")
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !s.Mode().IsRegular() {
		return false, errors.New("unsafe service enabled marker")
	}
	return true, nil
}

func setEnabled(on bool) error {
	if !on {
		err := os.Remove("/opt/etc/hotwatcher/enabled")
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if exists, err := enabledMarker(); err != nil || exists {
		return err
	}
	return os.WriteFile("/opt/etc/hotwatcher/enabled", []byte("enabled\n"), 0600)
}

func initService(action string) error {
	out, err := exec.Command("/opt/etc/init.d/S99hotwatcher", action).CombinedOutput()
	if len(out) > 0 {
		fmt.Print(string(out))
	}
	if err != nil {
		return fmt.Errorf("Hot Watcher service %s failed: %w", action, err)
	}
	return nil
}

func serviceMode(c hw.Config, engine *hw.Engine, action string) error {
	if action == "start" {
		if err := hw.WithLock(c, engine.StartFromStatic); err != nil {
			return err
		}
		if err := setEnabled(true); err != nil {
			return err
		}
		if err := initService("start"); err != nil {
			return err
		}
		time.Sleep(time.Second)
		status, err := exec.Command("/opt/etc/init.d/S99hotwatcher", "status").CombinedOutput()
		if err != nil || !strings.Contains(string(status), "Hot Watcher PID:") {
			return errors.New("subscription route restored, but Hot Watcher service did not remain running")
		}
		fmt.Println("Subscription service active. Xray was not restarted.")
		return nil
	}
	wasEnabled, err := enabledMarker()
	if err != nil {
		return err
	}
	if err = setEnabled(false); err != nil {
		return err
	}
	if err = initService("stop"); err != nil {
		if wasEnabled {
			_ = setEnabled(true)
		}
		return err
	}
	if err = hw.WithLock(c, engine.StopToStatic); err != nil {
		if _, markerErr := os.Lstat(c.StateDir + "/static-mode.json"); os.IsNotExist(markerErr) && wasEnabled {
			_ = setEnabled(true)
			_ = initService("start")
		}
		return err
	}
	fmt.Println("Static fallback active from 04_outbounds.json. Xray was not restarted.")
	return nil
}

func printKeys(v hw.KeysReport) {
	if v.APIWarning != "" {
		fmt.Println("Внимание:", v.APIWarning)
	}
	if len(v.Keys) == 0 {
		fmt.Println("Ключей нет")
		return
	}
	active := v.Keys[0]
	fmt.Printf("Активный ключ: %s [%s] — %s\n", active.Name, active.Tag, pingText(active.PingMS))
	if v.LastCheckAgo == nil {
		fmt.Println("С последней проверки подписки: нет данных")
	} else {
		result := "ошибка"
		if v.LastCheckSuccess != nil && *v.LastCheckSuccess {
			result = "успешно"
		}
		fmt.Printf("С последней проверки подписки: %s (%s)\n", ageText(*v.LastCheckAgo), result)
	}
	if v.SelectedAgo == nil {
		fmt.Println("С последней смены ключа: нет данных")
	} else {
		fmt.Printf("С последней смены ключа: %s\n", ageText(*v.SelectedAgo))
	}
	if len(v.Keys) > 1 {
		fmt.Println("Остальные ключи:")
		for _, key := range v.Keys[1:] {
			fmt.Printf("- %s [%s] — %s\n", key.Name, key.Tag, pingText(key.PingMS))
		}
	}
}

func printKeyInventory(v hw.KeyInventory) {
	fmt.Println("Ключи по сохранённому состоянию (без обращения к Xray API):")
	if v.LastCheckAgo != nil {
		result := "ошибка"
		if v.LastCheckSuccess != nil && *v.LastCheckSuccess {
			result = "успешно"
		}
		fmt.Printf("С последней проверки подписки: %s (%s)\n", ageText(*v.LastCheckAgo), result)
	}
	if v.SelectedAgo != nil {
		fmt.Printf("С последней смены ключа: %s\n", ageText(*v.SelectedAgo))
	}
	if v.FetchedAt != nil {
		fmt.Printf("Последняя загрузка: %s\n", v.FetchedAt.Local().Format("2006-01-02 15:04:05"))
	}
	if v.Note != "" {
		fmt.Println(v.Note)
	}
	for _, key := range v.Keys {
		parts := []string{}
		if key.Selected {
			parts = append(parts, "выбран по сохранённому состоянию")
		}
		if key.Applied {
			parts = append(parts, "применён")
		} else {
			parts = append(parts, "не применён")
		}
		if key.Latest {
			if key.Checked {
				if key.Verified {
					parts = append(parts, "проверен без VPN: "+pingText(key.LatencyMS))
				} else {
					parts = append(parts, "не прошёл проверку без VPN")
				}
			} else {
				parts = append(parts, "из последней подписки")
			}
		} else if v.FetchedAt != nil {
			parts = append(parts, "отсутствует в последней подписке")
		}
		fmt.Printf("- %s [%s] — %s\n", key.Name, key.Tag, strings.Join(parts, ", "))
	}
	fmt.Println("Для новой проверки применённых ключей: hotwatcher keys --check")
}

func pingText(ms *float64) string {
	if ms == nil {
		return "недоступен"
	}
	return fmt.Sprintf("%.1f мс", *ms)
}

func ageText(d time.Duration) string {
	seconds := int64(d / time.Second)
	days, hours, minutes := seconds/86400, (seconds%86400)/3600, (seconds%3600)/60
	if days > 0 {
		return fmt.Sprintf("%d д %d ч %d мин", days, hours, minutes)
	}
	if hours > 0 {
		return fmt.Sprintf("%d ч %d мин", hours, minutes)
	}
	if minutes > 0 {
		return fmt.Sprintf("%d мин %d сек", minutes, seconds%60)
	}
	return fmt.Sprintf("%d сек", seconds)
}
func daemon(c hw.Config, e *hw.Engine) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// All probes use the running core; no auxiliary Xray is started.
	backgroundConfig := c
	background := hw.New(backgroundConfig)
	background.ShouldStop = func() bool {
		if ctx.Err() != nil {
			return true
		}
		paused, err := hw.BackgroundPaused(c)
		if err != nil || paused {
			return true
		}
		running := xrayProcessRunning("/proc", c.XrayBinary, c.ConfigDir, c.StateDir)
		return running == nil || !*running
	}
	unlockDaemon, err := hw.LockDaemon(c.StateDir)
	if err != nil {
		hw.SafeLog(c, "daemon_start_refused", map[string]any{"message": err.Error()})
		return err
	}
	defer unlockDaemon()
	if c.WebUIEnabled {
		go func() {
			if err := serveWebUI(ctx, c, e); err != nil {
				hw.SafeLog(c, "webui_failed", map[string]any{"message": "Web UI could not start"})
			}
		}()
	}
	// Independent cadence: a slow subscription download cannot create overlapping
	// monitor jobs. Common locking skips busy ticks instead of queuing work.
	monitorDone := make(chan struct{})
	defer func() { cancel(); <-monitorDone }()
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				monitor, err := background.URLMonitorStatus()
				if err != nil || !monitor.Enabled || time.Now().Before(monitor.NextAt) {
					continue
				}
				if background.ShouldStop() {
					continue
				}
				if err := hw.WithLockNamed(c, "background URL Test", background.URLMonitorTick); err != nil && !errors.Is(err, hw.ErrBusy) {
					hw.SafeLog(c, "url_monitor_error", map[string]any{"message": err.Error()})
				}
			}
		}
	}()

	hw.SafeLog(c, "daemon_started", map[string]any{"interval_seconds": c.IntervalSeconds})
	next := hw.NextSubscriptionCheck(c)
	nextKeyCheck := time.Now().Add(time.Duration(c.KeyCheckSeconds) * time.Second)
	if id := os.Getenv("HOTWATCHER_UPDATE_ID"); id != "" {
		status := e.Status
		if running := xrayProcessRunning("/proc", c.XrayBinary, c.ConfigDir, c.StateDir); running == nil || !*running {
			status = e.StatusWithoutRuntime
		}
		if _, err := status(); err != nil {
			return err
		}
		if err := updater.DaemonReady(id); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Duration(c.ReconcileSeconds) * time.Second):
		}
	}
	for {
		select {
		case <-ctx.Done():
			hw.SafeLog(c, "daemon_stopped", nil)
			return nil
		default:
		}
		if paused, pauseErr := hw.BackgroundPaused(c); pauseErr != nil || paused {
			if pauseErr != nil {
				hw.SafeLog(c, "background_pause_error", map[string]any{"message": pauseErr.Error()})
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(5 * time.Second):
				continue
			}
		}
		// XKeen uses pidof xray. Do not keep an `xray api` client alive while
		// the actual server is stopped: it can prevent `xkeen -start`.
		if running := xrayProcessRunning("/proc", c.XrayBinary, c.ConfigDir, c.StateDir); running == nil || !*running {
			// Check for a newly started XKeen promptly so its volatile
			// balancer override is restored before clients rely on it.
			timer := time.NewTimer(min(time.Duration(c.ReconcileSeconds)*time.Second, 5*time.Second))
			select {
			case <-ctx.Done():
				timer.Stop()
				hw.SafeLog(c, "daemon_stopped", nil)
				return nil
			case <-timer.C:
				continue
			}
		}
		err := hw.WithLockNamed(c, "background reconcile", background.Reconcile)
		if err == nil {
			var manual bool
			manual, err = background.ManualMode()
			// A manually pinned key is not checked or replaced unattended.
			if err == nil && !manual && time.Now().After(next) {
				err = hw.WithLockNamed(c, "background sync", func() error {
					next = time.Now().Add(time.Duration(c.IntervalSeconds) * time.Second)
					hw.WriteNextSubscriptionCheck(c, next)
					er := background.Sync(false)
					hw.WriteLastCheck(c, er == nil)
					return er
				})
				if err != nil {
					if paused, _ := hw.BackgroundPaused(c); paused {
						next = time.Time{}
					} else {
						// A failed download can still leave a dead selected key.
						if checkErr := hw.WithLockNamed(c, "background check-key", func() error {
							_, er := background.CheckKey()
							return er
						}); checkErr != nil {
							hw.SafeLog(c, "key_check_failed", map[string]any{"message": checkErr.Error()})
						}
					}
				}
			} else if err == nil && !manual && time.Now().After(nextKeyCheck) {
				nextKeyCheck = time.Now().Add(time.Duration(c.KeyCheckSeconds) * time.Second)
				err = hw.WithLockNamed(c, "background check-key", func() error {
					_, er := background.CheckKey()
					return er
				})
			}
		}
		if err != nil {
			hw.SafeLog(c, "daemon_check_failed", map[string]any{"message": err.Error()})
		}
		timer := time.NewTimer(time.Duration(c.ReconcileSeconds) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			hw.SafeLog(c, "daemon_stopped", nil)
			return nil
		case <-timer.C:
		}
	}
}
