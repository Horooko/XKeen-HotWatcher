package hotwatcher

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

var ErrSubscriptionHeld = errors.New("синхронизация приостановлена. Возобновите её в разделе «Система»")

type SubscriptionSyncResult struct {
	FetchedAt     *time.Time `json:"fetched_at,omitempty"`
	FetchedNodes  int        `json:"fetched_nodes"`
	AppliedNodes  int        `json:"applied_nodes"`
	NewNodes      int        `json:"new_nodes"`
	RenamedNodes  int        `json:"renamed_nodes"`
	RemovedNodes  int        `json:"removed_nodes"`
	SkippedTLS    int        `json:"skipped_tls"`
	SkippedOther  int        `json:"skipped_other"`
	DuplicateRows int        `json:"duplicate_rows"`
	absent        map[string]string
}

func (r *SubscriptionSyncResult) recordDownload(previous *State, parsed Parsed, fetchedAt time.Time) {
	r.FetchedAt = &fetchedAt
	r.FetchedNodes, r.SkippedTLS, r.SkippedOther, r.DuplicateRows = len(parsed.Nodes), parsed.SkippedTLS, parsed.Skipped, parsed.DuplicateRows
	names := make(map[string]string, len(previous.Active))
	for _, node := range previous.Active {
		names[node.Tag] = node.Name
	}
	for _, node := range parsed.Nodes {
		name, ok := names[node.Tag]
		if !ok {
			r.NewNodes++
		} else if name != node.Name {
			r.RenamedNodes++
		}
		delete(names, node.Tag)
	}
	r.absent = names
}

// SyncSubscription records the outcome of an actual refresh. Call it under
// the same lock as Sync. A held request leaves the previous check intact.
func (e *Engine) SyncSubscription() (SubscriptionSyncResult, error) {
	var result SubscriptionSyncResult
	err := e.sync(false, nil, &result, true)
	if result.FetchedAt != nil {
		inventory, readErr := e.KeysSnapshot()
		if readErr == nil && inventory.FetchedAt != nil && inventory.FetchedAt.Equal(*result.FetchedAt) {
			for _, key := range inventory.Keys {
				if key.Latest && key.Applied {
					result.AppliedNodes++
				}
				if key.Applied {
					delete(result.absent, key.Tag)
				}
			}
			result.RemovedNodes = len(result.absent)
		} else if err == nil {
			err = errors.New("подписка загружена, но не удалось проверить сохранённый список ключей")
		}
	}
	if !errors.Is(err, ErrSubscriptionHeld) {
		if writeErr := WriteLastCheck(e.C, err == nil); writeErr != nil && err == nil {
			err = errors.New("список подписки обновлён, но не удалось сохранить отметку о синхронизации")
		}
	}
	return result, err
}

const MaxSubscriptionMinutes = int((1<<63 - 1) / int64(time.Minute))

type SubscriptionSchedule struct {
	NextAt          *time.Time `json:"next_at,omitempty"`
	IntervalMinutes int        `json:"interval_minutes"`
	State           string     `json:"state"`
}

type subscriptionTiming struct {
	Next            *time.Time `json:"next,omitempty"`
	IntervalMinutes *int       `json:"interval_minutes,omitempty"`
}

func (e *Engine) subscriptionTimingPath() string {
	return filepath.Join(e.C.StateDir, "next-subscription-check.json")
}

func (e *Engine) subscriptionTiming() (subscriptionTiming, error) {
	var timing subscriptionTiming
	b, err := readPrivateOptional(e.subscriptionTimingPath())
	if err == nil {
		err = json.Unmarshal(b, &timing)
	} else if os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		return subscriptionTiming{}, err
	}
	if timing.IntervalMinutes == nil {
		minutes := (e.C.IntervalSeconds + 59) / 60
		timing.IntervalMinutes = &minutes
	}
	if !ValidSubscriptionInterval(*timing.IntervalMinutes) {
		return subscriptionTiming{}, errors.New("недопустимый интервал автосинхронизации")
	}
	return timing, nil
}

func ValidSubscriptionInterval(minutes int) bool {
	return minutes >= 0 && minutes <= MaxSubscriptionMinutes
}

// SetSubscriptionInterval updates the schedule without restarting Hot Watcher.
// It must be called under the shared lock.
func (e *Engine) SetSubscriptionInterval(minutes int) error {
	if !ValidSubscriptionInterval(minutes) {
		return errors.New("укажите допустимое число минут от 0")
	}
	timing := subscriptionTiming{IntervalMinutes: &minutes}
	if minutes > 0 {
		next := e.Now().UTC().Add(time.Duration(minutes) * time.Minute)
		timing.Next = &next
	}
	return atomicWrite(e.subscriptionTimingPath(), encode(timing), 0600)
}

func (e *Engine) SubscriptionSchedule() SubscriptionSchedule {
	timing, err := e.subscriptionTiming()
	if err != nil {
		return SubscriptionSchedule{State: "unavailable"}
	}
	return e.scheduleFor(timing)
}

func (e *Engine) scheduleFor(timing subscriptionTiming) SubscriptionSchedule {
	schedule := SubscriptionSchedule{NextAt: timing.Next, IntervalMinutes: *timing.IntervalMinutes, State: "scheduled"}
	if schedule.IntervalMinutes == 0 {
		return SubscriptionSchedule{State: "disabled"}
	}
	paused, err := BackgroundPaused(e.C)
	switch {
	case err != nil:
		schedule.State = "unavailable"
	case paused:
		schedule.State = "paused"
	case e.held():
		schedule.State = "held"
	case e.pending():
		schedule.State = "recovery"
	case e.ensureSubscriptionMode() != nil:
		schedule.State = "static"
	default:
		if state, err := e.state(); err != nil {
			schedule.State = "unavailable"
		} else if state == nil {
			schedule.State = "not_adopted"
		} else if timing.Next == nil || !e.Now().Before(*timing.Next) {
			schedule.State = "due"
		}
	}
	return schedule
}

// RunScheduledSubscription attempts a due refresh and leaves a busy or paused
// job due. Manual pinning affects selection only, not subscription downloads.
func (e *Engine) RunScheduledSubscription() error {
	timing, err := e.subscriptionTiming()
	if err != nil {
		return err
	}
	if *timing.IntervalMinutes == 0 || (timing.Next != nil && e.Now().Before(*timing.Next)) ||
		e.scheduleFor(timing).State != "due" || (e.ShouldStop != nil && e.ShouldStop()) {
		return nil
	}
	return WithLockNamed(e.C, "background sync", func() error {
		timing, err := e.subscriptionTiming()
		if err != nil {
			return err
		}
		if e.scheduleFor(timing).State != "due" || (e.ShouldStop != nil && e.ShouldStop()) {
			return nil
		}
		result, syncErr := e.SyncSubscription()
		delay := time.Duration(*timing.IntervalMinutes) * time.Minute
		if syncErr != nil {
			if e.ShouldStop != nil && e.ShouldStop() {
				return syncErr
			}
			delay = min(delay, 5*time.Minute)
		}
		next := e.Now().UTC().Add(delay)
		timing.Next = &next
		if err := atomicWrite(e.subscriptionTimingPath(), encode(timing), 0600); err != nil {
			return errors.Join(syncErr, errors.New("не удалось сохранить время следующей автосинхронизации"))
		}
		if syncErr == nil {
			e.event("subscription_auto_synced", map[string]any{"fetched_nodes": result.FetchedNodes, "applied_nodes": result.AppliedNodes, "new_nodes": result.NewNodes})
		}
		return syncErr
	})
}
