package hotwatcher

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// HardSyncProgress contains only operational state. Subscription URLs and
// outbound credentials must never be written to this recovery marker.
type HardSyncProgress struct {
	Schema            int       `json:"schema"`
	Stage             string    `json:"stage"`
	XKeenMayBeStopped bool      `json:"xkeen_may_be_stopped"`
	StartedAt         time.Time `json:"started_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	Failure           string    `json:"failure,omitempty"`
}

var hardSyncStages = map[string]bool{
	"preparing": true, "stopping_xkeen": true, "downloading": true,
	"checking_keys": true, "starting_xkeen": true, "applying": true,
	"failed": true,
}

func (e *Engine) hardSyncProgressPath() string {
	return filepath.Join(e.C.StateDir, "hard-sync-progress.json")
}

func (e *Engine) HardSyncProgress() (*HardSyncProgress, error) {
	var progress HardSyncProgress
	if err := mustJSON(e.hardSyncProgressPath(), &progress); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if progress.Schema != 1 || !hardSyncStages[progress.Stage] || progress.StartedAt.IsZero() || progress.UpdatedAt.IsZero() {
		return nil, errors.New("повреждён журнал hard-sync; автоматическое восстановление остановлено")
	}
	return &progress, nil
}

func (e *Engine) RecordHardSync(stage string, mayBeStopped bool, failure string) error {
	if !hardSyncStages[stage] {
		return errors.New("неизвестный этап hard-sync")
	}
	if err := privateDir(e.C.StateDir); err != nil {
		return err
	}
	previous, err := e.HardSyncProgress()
	if err != nil {
		return err
	}
	now := e.Now().UTC()
	started := now
	if previous != nil {
		started = previous.StartedAt
	}
	progress := HardSyncProgress{Schema: 1, Stage: stage, XKeenMayBeStopped: mayBeStopped, StartedAt: started, UpdatedAt: now, Failure: failure}
	return atomicWrite(e.hardSyncProgressPath(), encode(progress), 0600)
}

func (e *Engine) ClearHardSyncProgress() error {
	return removeSync(e.hardSyncProgressPath())
}

// CheckHardSyncRecoveryState verifies that saved and live routing agree. It must
// run under the operation lock and after the production Xray process is confirmed.
func (e *Engine) CheckHardSyncRecoveryState() error {
	pending, err := e.recoveryTransactionPending()
	if err != nil {
		return err
	}
	if pending {
		return errors.New("сначала завершите или откатите применение ключей")
	}
	saved, err := e.state()
	if err != nil {
		return err
	}
	if saved == nil {
		return errors.New("сохранённое состояние ключей отсутствует")
	}
	if _, err := e.checkDisk(saved); err != nil {
		return err
	}
	tags, err := e.R.List()
	if err != nil {
		return err
	}
	for _, node := range saved.Active {
		if !tags[node.Tag] {
			return errors.New("не все сохранённые ключи загружены в Xray")
		}
	}
	balancer, err := e.R.Balance()
	if err != nil {
		return err
	}
	if balancer.Override != saved.Selected {
		return errors.New("выбранный ключ не совпадает с активным маршрутом Xray")
	}
	return nil
}

func (e *Engine) recoveryTransactionPending() (bool, error) {
	info, err := os.Lstat(e.journalPath())
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("незавершённая транзакция не является обычным файлом")
	}
	return true, nil
}

type RecoverySnapshot struct {
	Lock               LockInfo          `json:"lock"`
	PendingTransaction bool              `json:"pending_transaction"`
	HardSync           *HardSyncProgress `json:"hard_sync,omitempty"`
	SuggestedCommand   string            `json:"suggested_command"`
}

func (e *Engine) RecoveryStatus() (RecoverySnapshot, error) {
	result := RecoverySnapshot{SuggestedCommand: "нет незавершённых операций"}
	var err error
	result.Lock, err = CurrentLock(e.C)
	if err != nil {
		return result, err
	}
	result.PendingTransaction, err = e.recoveryTransactionPending()
	if err != nil {
		return result, err
	}
	result.HardSync, err = e.HardSyncProgress()
	if err != nil {
		return result, err
	}
	switch {
	case result.Lock.Busy && result.Lock.Operation == "hard-sync":
		result.SuggestedCommand = "дождитесь завершения hard-sync"
	case result.PendingTransaction:
		result.SuggestedCommand = "hotwatcher recovery resume или hotwatcher recovery abort"
	case result.HardSync != nil:
		result.SuggestedCommand = "hotwatcher recovery resume"
	}
	return result, nil
}
