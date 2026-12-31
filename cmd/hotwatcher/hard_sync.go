package main

import (
	"context"
	"errors"
	"fmt"
	hw "local/xkeen-hot-watcher/internal/hotwatcher"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

const (
	xkeenCommand        = "/opt/sbin/xkeen"
	xkeenCommandTimeout = 60 * time.Second
)

func xkeen(action string) error {
	info, err := os.Lstat(xkeenCommand)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("не найден исполняемый /opt/sbin/xkeen")
	}
	ctx, cancel := context.WithTimeout(context.Background(), xkeenCommandTimeout)
	defer cancel()
	return runXKeenCommand(ctx, xkeenCommand, action)
}

func runXKeenCommand(ctx context.Context, binary, action string) error {
	cmd := exec.CommandContext(ctx, binary, action)
	// Keep diagnostics on the operator's terminal. Prevent XKeen from
	// detaching on non-interactive calls, so the timeout covers its hooks.
	cmd.Env = append(os.Environ(), "XKEEN_FOREGROUND=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 500 * time.Millisecond
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("xkeen %s: %w", action, ctx.Err())
		}
		return fmt.Errorf("xkeen %s завершился с ошибкой: %w", action, err)
	}
	return nil
}

func waitXrayReady(engine *hw.Engine, timeout time.Duration, serverRunning func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	lastStage := "основной процесс Xray"
	for {
		lastStage = "основной процесс Xray"
		if running, processErr := serverRunning(); processErr == nil && running {
			lastStage = "API списка узлов"
			if _, err := engine.R.List(); err == nil {
				lastStage = "API балансировщика"
				if _, err = engine.R.Balance(); err == nil {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("готовность Xray не подтверждена: недоступен %s", lastStage)
		}
		time.Sleep(time.Second)
	}
}

func hybridLANReady(lan lanInterceptionStatus) bool {
	return lan.TCP.Known && lan.TCP.Present && lan.UDP.Known && lan.UDP.Present
}

// A healthy Xray API does not mean LAN packets reach its transparent inputs.
// Validate the installed XKeen chains after starting Hybrid, without writing
// firewall rules or changing the current key.
func waitHybridLANReady(configDir string, timeout time.Duration) error {
	if xkeenHookSettings(xkeenNetfilterHook)["mode_proxy"] != "Hybrid" {
		return nil
	}
	deadline := time.Now().Add(timeout)
	var last lanInterceptionStatus
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		last = readLANInterception(ctx, configDir)
		cancel()
		if hybridLANReady(last) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("Xray API доступен, но перехват LAN после запуска XKeen не подтверждён (TCP: %s; UDP: %s); проверьте модули Netfilter и хук XKeen", last.TCP.Missing, last.UDP.Missing)
		}
		time.Sleep(time.Second)
	}
}

func fetchWithoutVPN(stop, start func() error, fetch func() ([]byte, error)) (body []byte, err error) {
	// Even a failing stop may have changed routing; restore in every case.
	defer func() {
		if startErr := start(); startErr != nil {
			err = errors.Join(err, fmt.Errorf("после прямой загрузки: %w", startErr))
		}
	}()
	if err = stop(); err != nil {
		return nil, err
	}
	return fetch()
}

func waitXrayStopped(timeout time.Duration, serverRunning func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		running, err := serverRunning()
		if err == nil && !running {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("Xray не остановился после команды xkeen -stop")
		}
		time.Sleep(time.Second)
	}
}

func finishHardSyncProgress(engine *hw.Engine, syncErr error, stage string, mayBeStopped, applyStarted, routeSettled bool) error {
	if syncErr == nil || (stage == "applying" && !mayBeStopped && (!applyStarted || routeSettled)) {
		// Keep the operation error, but no recovery is needed once routing
		// is confirmed and no transaction remains.
		return errors.Join(syncErr, engine.ClearHardSyncProgress())
	}
	return errors.Join(syncErr, engine.RecordHardSync("failed", mayBeStopped, "сбой на этапе "+stage))
}

// Download and parse while XKeen is off. Probe and apply through the ordinary
// transaction after XKeen and LAN interception are available again.
func hardSync(c hw.Config, engine *hw.Engine) (err error) {
	if progress, progressErr := engine.HardSyncProgress(); progressErr != nil {
		return progressErr
	} else if progress != nil {
		return errors.New("предыдущий hard-sync не завершён; проверьте hotwatcher recovery status")
	}
	status, err := hw.StatusWithProductionXray(c, "/proc")
	if err != nil {
		return err
	}
	if status["adopted"] != true {
		return errors.New("сначала выполните hotwatcher adopt")
	}
	if status["static_fallback_mode"] == true {
		return errors.New("сначала выполните hotwatcher start")
	}
	if status["pending_transaction"] == true {
		return errors.New("есть незавершённая операция: выполните recover или abort")
	}
	if status["hold"] == true {
		return errors.New("обновление приостановлено: выполните hotwatcher hold off")
	}
	if status["disk_matches_state"] != true {
		return errors.New("файл ключей изменён вне Hot Watcher")
	}
	if status["api_reachable"] != true {
		if running := xrayProcessRunning("/proc", c.XrayBinary, c.ConfigDir, c.StateDir); running != nil && !*running {
			return errors.New("основной сервер Xray не запущен; hard-sync не начат. xkeen -status может принять служебный процесс xray api за сервер; проверьте процессы Xray и восстановите XKeen")
		}
		return fmt.Errorf("API Xray на %s недоступен; hard-sync не начат. Проверьте основной процесс Xray и его API", c.APIAddress)
	}
	if _, err = c.URL(); err != nil {
		return err
	}
	if info, e := os.Lstat(xkeenCommand); e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return errors.New("не найден исполняемый /opt/sbin/xkeen")
	}

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupt)
	fmt.Println("Подготавливаю ручную синхронизацию; текущая проверка может задержать начало…")
	return hw.WithLockWaitNamed(c, "hard-sync", 3*time.Minute, func() (syncErr error) {
		previous, progressErr := engine.HardSyncProgress()
		if progressErr != nil {
			return progressErr
		}
		if previous != nil {
			return errors.New("предыдущий hard-sync не завершён; проверьте hotwatcher recovery status")
		}
		lockedStatus, statusErr := hw.StatusWithProductionXray(c, "/proc")
		if statusErr != nil {
			return statusErr
		}
		if lockedStatus["pending_transaction"] == true || lockedStatus["static_fallback_mode"] == true || lockedStatus["hold"] == true || lockedStatus["disk_matches_state"] != true {
			return errors.New("состояние изменилось перед hard-sync; проверьте hotwatcher status")
		}
		stage, mayBeStopped := "preparing", false
		if err := engine.RecordHardSync(stage, mayBeStopped, ""); err != nil {
			return err
		}
		setStage := func(next string, stopped bool) error {
			if err := engine.RecordHardSync(next, stopped, ""); err != nil {
				return err
			}
			stage, mayBeStopped = next, stopped
			return nil
		}
		applyStarted, routeSettled := false, false
		defer func() {
			syncErr = finishHardSyncProgress(engine, syncErr, stage, mayBeStopped, applyStarted, routeSettled)
		}()
		var prepared hw.Parsed
		serverRunning := func() (bool, error) {
			return hw.XrayServerRunning("/proc", c.XrayBinary, c.ConfigDir, c.StateDir)
		}
		_, fetchErr := fetchWithoutVPN(func() error {
			if err := setStage("stopping_xkeen", true); err != nil {
				return err
			}
			if stopErr := xkeen("-stop"); stopErr != nil {
				return stopErr
			}
			if err := waitXrayStopped(30*time.Second, serverRunning); err != nil {
				return err
			}
			return setStage("downloading", true)
		}, func() error {
			// Restoring the route takes precedence even if the marker write fails.
			journalErr := setStage("starting_xkeen", true)
			startErr := xkeen("-start")
			fmt.Println("Ожидаю API списка узлов и балансировщика после запуска XKeen…")
			readyErr := waitXrayReady(engine, 60*time.Second, serverRunning)
			if readyErr == nil {
				readyErr = waitHybridLANReady(c.ConfigDir, 12*time.Second)
			}
			if readyErr == nil {
				if startErr != nil {
					fmt.Println("XKeen сообщил об ошибке запуска, но оба API Xray доступны.")
				}
				return errors.Join(journalErr, setStage("applying", false))
			}
			return errors.Join(journalErr, startErr, readyErr)
		}, func() ([]byte, error) {
			fmt.Println("XKeen остановлен. Загружаю подписку напрямую…")
			b, fetchErr := engine.Fetcher(c)
			if fetchErr != nil {
				return nil, fetchErr
			}
			parsed, parseErr := hw.Parse(b, c)
			if parseErr != nil {
				return nil, parseErr
			}
			prepared = parsed
			if cacheErr := engine.SaveFetched(parsed, nil, false); cacheErr != nil {
				return nil, cacheErr
			}
			fmt.Println("Подписка загружена; проверка ключей будет выполнена основным Xray после запуска XKeen.")
			return b, nil
		})
		if fetchErr != nil {
			hw.WriteLastCheck(c, false)
			return fetchErr
		}
		select {
		case <-interrupt:
			return errors.New("hard-sync прерван; VPN уже запущен обратно")
		default:
		}
		applyStarted = true
		syncErr = engine.SyncPrepared(prepared)
		if syncErr == nil {
			syncErr = waitHybridLANReady(c.ConfigDir, 12*time.Second)
		} else if running, err := serverRunning(); err != nil || !running {
			mayBeStopped = true
		} else if engine.CheckHardSyncRecoveryState() == nil {
			routeSettled = waitHybridLANReady(c.ConfigDir, 12*time.Second) == nil
		}
		hw.WriteLastCheck(c, syncErr == nil)
		if syncErr == nil {
			fmt.Println("Подписка применена. XKeen снова запущен.")
		}
		return syncErr
	})
}
