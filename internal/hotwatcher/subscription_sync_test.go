package hotwatcher

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScheduledSubscriptionRefreshesManuallyPinnedKeys(t *testing.T) {
	e, _, raw := setupEngine(t)
	now := e.Now()
	e.Now = func() time.Time { return now }
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	old, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Pin(old.Selected); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSubscriptionInterval(1); err != nil {
		t.Fatal(err)
	}
	*raw = uri(testUUID, "Finland") + "\n" + uri("00000000-0000-4000-8000-000000000002", "Germany")
	now = now.Add(59 * time.Second)
	if err := e.RunScheduledSubscription(); err != nil {
		t.Fatal(err)
	}
	before, err := e.KeysSnapshot()
	if err != nil || len(before.Keys) != 1 {
		t.Fatalf("refreshed too early: %+v %v", before, err)
	}
	now = now.Add(time.Second)
	if err := e.RunScheduledSubscription(); err != nil {
		t.Fatal(err)
	}
	state, err := e.state()
	if err != nil || state.Selected != old.Selected || state.SelectionMode != "manual" || len(state.Active) != 2 {
		t.Fatalf("sync failed to refresh while keeping the pin: %+v %v", state, err)
	}
	schedule := e.SubscriptionSchedule()
	if schedule.State != "scheduled" || schedule.NextAt == nil || !schedule.NextAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("next sync did not use configured interval: %+v", schedule)
	}
}

func TestSubscriptionDisabledStillAllowsManualSyncButHoldReturnsError(t *testing.T) {
	e, _, raw := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSubscriptionInterval(0); err != nil {
		t.Fatal(err)
	}
	*raw = uri(testUUID, "Finland") + "\n" + uri("00000000-0000-4000-8000-000000000002", "Germany")
	if err := e.RunScheduledSubscription(); err != nil {
		t.Fatal(err)
	}
	before, err := e.KeysSnapshot()
	if err != nil || len(before.Keys) != 1 {
		t.Fatalf("disabled subscription was refreshed: %+v %v", before, err)
	}
	report, err := e.SyncSubscription()
	if err != nil || report.FetchedAt == nil || report.NewNodes != 1 || report.RenamedNodes != 1 || report.AppliedNodes != 2 {
		t.Fatalf("unexpected manual sync result: %+v %v", report, err)
	}
	if err := e.Hold(true); err != nil {
		t.Fatal(err)
	}
	check := filepath.Join(e.C.StateDir, "last-check.json")
	if err := os.Remove(check); err != nil {
		t.Fatal(err)
	}
	report, err = e.SyncSubscription()
	if !errors.Is(err, ErrSubscriptionHeld) || report.FetchedAt != nil {
		t.Fatalf("held sync reported a download: %+v %v", report, err)
	}
	if _, err := os.Stat(check); !os.IsNotExist(err) {
		t.Fatalf("held sync wrote a check result: %v", err)
	}
}

func TestSubscriptionRefreshKeepsCurrentAutomaticKeyWhenStillAvailable(t *testing.T) {
	e, runtime, raw := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	before, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	*raw += "\n" + uri("00000000-0000-4000-8000-000000000002", "_First")
	parsed, err := Parse([]byte(*raw), e.C)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range parsed.Nodes {
		if node.Tag != before.Selected {
			// Set priority after the first refresh makes the candidate available.
			if result, err := e.SyncSubscription(); err != nil || result.NewNodes != 1 {
				t.Fatalf("first refresh did not add the candidate: %+v %v", result, err)
			}
			if err := e.SetKeyPriority(node.Tag, 100); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := e.SyncSubscription(); err != nil {
		t.Fatal(err)
	}
	after, err := e.state()
	if err != nil || after.Selected != before.Selected || after.SelectionMode != "" ||
		!after.SelectedAt.Equal(before.SelectedAt) || runtime.override != before.Selected {
		t.Fatalf("subscription refresh changed the current route: %+v %v", after, err)
	}
}
