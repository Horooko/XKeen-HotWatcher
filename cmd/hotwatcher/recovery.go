package main

import (
	"errors"
	"fmt"
	hw "local/xkeen-hot-watcher/internal/hotwatcher"
	"time"
)

func recoveryCommand(c hw.Config, engine *hw.Engine, args []string) error {
	if len(args) != 1 {
		return errors.New("использование: hotwatcher recovery status|resume|abort")
	}
	if args[0] == "status" {
		status, err := engine.RecoveryStatus()
		if err == nil {
			printJSON(status)
		}
		return err
	}
	if args[0] != "resume" && args[0] != "abort" {
		return errors.New("использование: hotwatcher recovery status|resume|abort")
	}
	if err := engine.YieldURLMonitor(); err != nil {
		return err
	}
	return hw.WithLockWait(c, 30*time.Second, func() error {
		abort := args[0] == "abort"
		if err := runRecovery(c, engine, abort); err != nil {
			return err
		}
		if abort {
			fmt.Println("Проверка восстановления завершена. При наличии незавершённой транзакции прежние ключи восстановлены.")
		} else {
			fmt.Println("Проверка восстановления завершена. Если подписка не была применена, повторите синхронизацию.")
		}
		return nil
	})
}

// runRecovery is shared by CLI and WebUI. The caller holds the operation lock.
func runRecovery(c hw.Config, engine *hw.Engine, abort bool) error {
	status, err := engine.RecoveryStatus()
	if err != nil {
		return err
	}
	if status.HardSync != nil {
		serverRunning := func() (bool, error) {
			return hw.XrayServerRunning("/proc", c.XrayBinary, c.ConfigDir, c.StateDir)
		}
		running, err := serverRunning()
		if err != nil {
			return errors.New("не удалось проверить основной процесс Xray; восстановление отложено")
		}
		if !running {
			fmt.Println("Запускаю XKeen после прерванной синхронизации…")
			startErr := xkeen("-start")
			if readyErr := waitXrayReady(engine, 60*time.Second, serverRunning); readyErr != nil {
				return errors.Join(startErr, readyErr)
			}
		}
	}
	if status.PendingTransaction {
		if abort {
			err = engine.Abort()
		} else {
			err = engine.Recover()
		}
	} else if status.HardSync != nil {
		err = engine.Reconcile()
	}
	if err != nil || status.HardSync == nil {
		return err
	}
	if err := engine.CheckHardSyncRecoveryState(); err != nil {
		return err
	}
	if err := waitHybridLANReady(c.ConfigDir, 12*time.Second); err != nil {
		return err
	}
	return engine.ClearHardSyncProgress()
}
