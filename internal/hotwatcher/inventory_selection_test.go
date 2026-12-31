package hotwatcher

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func fetchedSelectionFixture(t *testing.T) (*Engine, *fakeRuntime, *string, string, string) {
	t.Helper()
	e, runtime, body := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	original := runtime.override
	*body += "\n" + uri("00000000-0000-4000-8000-000000000002", "New key")
	parsed, err := Parse([]byte(*body), e.C)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SaveFetched(parsed, nil, false); err != nil {
		t.Fatal(err)
	}
	for _, key := range parsed.Nodes {
		if key.Tag != original {
			return e, runtime, body, original, key.Tag
		}
	}
	t.Fatal("missing new candidate")
	return nil, nil, nil, "", ""
}

func TestSelectInventoryKeyAppliesLatestCandidateAndRetainsPool(t *testing.T) {
	e, runtime, _, original, candidate := fetchedSelectionFixture(t)
	runtime.urlTests, runtime.probes = nil, nil
	if err := e.SelectInventoryKey(candidate); err != nil {
		t.Fatal(err)
	}
	state, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	if state.Selected != candidate || state.SelectionMode != "manual" || runtime.override != candidate || len(state.Active) != 2 || !runtime.tags[original] {
		t.Fatalf("wrong applied state: selected=%q mode=%q runtime=%q count=%d", state.Selected, state.SelectionMode, runtime.override, len(state.Active))
	}
	if len(runtime.urlTests) != 0 || len(runtime.probes) != 0 {
		t.Fatal("manual selection unexpectedly ran URL Test")
	}
	e.Fetcher = func(Config) ([]byte, error) { return nil, errors.New("subscription unavailable") }
	if err := e.SelectInventoryKey(original); err != nil || runtime.override != original {
		t.Fatalf("already applied key should work without downloading: %v", err)
	}
}

func TestSelectInventoryKeyRefreshesStaleInventoryWithoutChangingRoute(t *testing.T) {
	e, runtime, body, original, candidate := fetchedSelectionFixture(t)
	*body = uri(testUUID, "FI")
	if err := e.SelectInventoryKey(candidate); err == nil || !strings.Contains(err.Error(), "ключа больше нет") {
		t.Fatalf("expected stale tag refusal, got %v", err)
	}
	inventory, err := e.KeysSnapshot()
	if err != nil || len(inventory.Keys) != 1 || runtime.override != original || runtime.tags[candidate] || e.pending() {
		t.Fatalf("stale tag left changes: %+v, %v", inventory, err)
	}
}

func TestSelectInventoryKeyRestoresPreviousRouteWhenSwitchVerificationFails(t *testing.T) {
	e, runtime, _, original, candidate := fetchedSelectionFixture(t)
	oldDisk, err := os.ReadFile(outputFile(e.C))
	if err != nil {
		t.Fatal(err)
	}
	runtime.afterOverride = func(tag string) { runtime.failBalance = tag == candidate }
	if err := e.SelectInventoryKey(candidate); err == nil || !strings.Contains(err.Error(), "прежний выбор восстановлен") {
		t.Fatalf("expected rolled-back selection, got %v", err)
	}
	state, err := e.state()
	if err != nil || state == nil {
		t.Fatalf("previous state was lost: %v", err)
	}
	disk, err := os.ReadFile(outputFile(e.C))
	if err != nil || state.Selected != original || runtime.override != original || !bytes.Equal(oldDisk, disk) || e.pending() {
		t.Fatalf("previous selection was not restored: %q, %q, %v", state.Selected, runtime.override, err)
	}
}

func TestSelectInventoryKeyMakesRoomWithoutEvictingCurrentOrEmergencyKey(t *testing.T) {
	e, runtime, body := setupEngine(t)
	e.C.MaxNodes = 4
	peer := uri("00000000-0000-4000-8000-000000000002", "Peer")
	staleURI := uri("00000000-0000-4000-8000-000000000003", "Stale")
	*body += "\n" + peer + "\n" + staleURI
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	emergency, err := e.ImportEmergency(uri("00000000-0000-4000-8000-000000000004", "Emergency"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Select("FI"); err != nil {
		t.Fatal(err)
	}
	original := runtime.override
	stale, err := Parse([]byte(staleURI), e.C)
	if err != nil {
		t.Fatal(err)
	}
	staleTag := stale.Nodes[0].Tag

	// The old current key has also disappeared, so this exercises retaining it
	// while a different stale key can make room.
	*body = peer + "\n" + uri("00000000-0000-4000-8000-000000000005", "New key")
	candidate := saveSelectionCandidate(t, e, *body)
	if err := e.SelectInventoryKey(candidate); err != nil {
		t.Fatal(err)
	}
	state, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.override != candidate || state.Selected != candidate || len(state.Active) != e.C.MaxNodes {
		t.Fatalf("candidate was not picked at max_nodes: %q, %q, %d", runtime.override, state.Selected, len(state.Active))
	}
	for _, tag := range []string{candidate, original, emergency.Tag} {
		if _, ok := findNode(state.Active, tag); !ok {
			t.Fatalf("key %q was lost from the active pool", tag)
		}
	}
	if len(state.Retired) != 1 || state.Retired[0].Node.Tag != staleTag || !state.Retired[0].After.After(e.Now()) || !runtime.tags[staleTag] {
		t.Fatal("stale key should remain live until its grace period ends")
	}
}

func TestSelectInventoryKeyRefusesToEvictEmergencyAtHardCap(t *testing.T) {
	e, runtime, body := setupEngine(t)
	e.C.MaxNodes = 2
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	emergency, err := e.ImportEmergency(uri("00000000-0000-4000-8000-000000000004", "Emergency"))
	if err != nil {
		t.Fatal(err)
	}
	*body += "\n" + uri("00000000-0000-4000-8000-000000000005", "New key")
	candidate := saveSelectionCandidate(t, e, *body)
	oldFile, err := os.ReadFile(outputFile(e.C))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SelectInventoryKey(candidate); err == nil || !strings.Contains(err.Error(), "max_nodes") {
		t.Fatalf("expected hard-cap error, got %v", err)
	}
	newFile, err := os.ReadFile(outputFile(e.C))
	if err != nil || !bytes.Equal(oldFile, newFile) || runtime.override != emergency.Tag || runtime.tags[candidate] || e.pending() {
		t.Fatalf("hard-cap refusal left changes, err=%v", err)
	}
}

func TestSelectInventoryKeyRetiresStaleCurrentOnlyAfterVerifiedSwitch(t *testing.T) {
	for _, fails := range []bool{false, true} {
		name := "verified switch"
		if fails {
			name = "rollback"
		}
		t.Run(name, func(t *testing.T) {
			e, runtime, body := setupEngine(t)
			e.C.MaxNodes = 1
			if err := e.Sync(true); err != nil {
				t.Fatal(err)
			}
			original := runtime.override
			*body = uri("00000000-0000-4000-8000-000000000005", "New key")
			candidate := saveSelectionCandidate(t, e, *body)
			if fails {
				runtime.afterOverride = func(tag string) { runtime.failBalance = tag == candidate }
			}
			err := e.SelectInventoryKey(candidate)
			if (err != nil) != fails {
				t.Fatalf("unexpected selection result: %v", err)
			}
			state, err := e.state()
			if err != nil {
				t.Fatal(err)
			}
			selected, retired := candidate, 1
			if fails {
				selected, retired = original, 0
			}
			if state.Selected != selected || runtime.override != selected || len(state.Active) != 1 || len(state.Retired) != retired || !runtime.tags[original] || e.pending() {
				t.Fatalf("inconsistent transaction: %q, %q, %d active, %d retired", state.Selected, runtime.override, len(state.Active), len(state.Retired))
			}
		})
	}
}

func saveSelectionCandidate(t *testing.T, e *Engine, body string) string {
	t.Helper()
	parsed, err := Parse([]byte(body), e.C)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SaveFetched(parsed, nil, false); err != nil {
		t.Fatal(err)
	}
	for _, key := range parsed.Nodes {
		if key.Name == "New key" {
			return key.Tag
		}
	}
	t.Fatal("new key not found in subscription")
	return ""
}
