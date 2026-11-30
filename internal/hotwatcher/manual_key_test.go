package hotwatcher

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestManualPinSurvivesSyncAndDisablesFailover(t *testing.T) {
	e, runtime, raw := setupEngine(t)
	*raw = uri(testUUID, "FI") + "\n" + uri("00000000-0000-4000-8000-000000000002", "DE")
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	s, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	pinned, other := "", ""
	for _, node := range s.Active {
		if node.Name == "FI" {
			pinned = node.Tag
		}
		if node.Name == "DE" {
			other = node.Tag
		}
	}
	if pinned == "" || other == "" {
		t.Fatal("fixture keys missing")
	}
	if err := e.Pin(pinned); err != nil {
		t.Fatal(err)
	}
	if manual, err := e.ManualMode(); err != nil || !manual {
		t.Fatalf("manual mode was not visible to background daemon: %v, %v", manual, err)
	}
	runtime.failedTags = map[string]bool{pinned: true}
	if _, err := e.CheckKey(); err == nil || runtime.override != pinned {
		t.Fatalf("manual pin switched after a failed check: override=%s err=%v", runtime.override, err)
	}
	*raw = uri("00000000-0000-4000-8000-000000000002", "DE")
	if err := e.Sync(false); err != nil {
		t.Fatal(err)
	}
	s, err = e.state()
	if err != nil || s.SelectionMode != "manual" || s.Selected != pinned || len(s.Active) != 2 {
		t.Fatalf("sync discarded manual key: %+v %v", s, err)
	}
	selected, err := e.Automatic()
	if err != nil || selected != other {
		t.Fatalf("auto mode did not choose healthy key: %s %v", selected, err)
	}
	s, err = e.state()
	if err != nil || s.SelectionMode != "" || s.Selected != other || runtime.override != other {
		t.Fatalf("auto mode was not applied: %+v %v", s, err)
	}
	if manual, err := e.ManualMode(); err != nil || manual {
		t.Fatalf("automatic mode remained frozen: %v, %v", manual, err)
	}
}

func TestAutomaticClearsManualModeOnlyAfterHealthyCurrentKey(t *testing.T) {
	e, runtime, _ := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	s, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Pin(s.Selected); err != nil {
		t.Fatal(err)
	}
	runtime.failedTags = map[string]bool{s.Selected: true}
	if _, err := e.Automatic(); err == nil {
		t.Fatal("failed checks reported a successful mode change")
	}
	if manual, err := e.ManualMode(); err != nil || !manual {
		t.Fatalf("failed checks released the manual pin: %v, %v", manual, err)
	}
	delete(runtime.failedTags, s.Selected)
	selected, err := e.Automatic()
	if err != nil || selected != s.Selected {
		t.Fatalf("healthy current key did not enable auto: %s, %v", selected, err)
	}
	if manual, err := e.ManualMode(); err != nil || manual || runtime.override != s.Selected {
		t.Fatalf("auto mode changed the current route: %v, %v", manual, err)
	}
}

func TestEmergencyKeyAppliesWithoutExposingURIAndSurvivesSync(t *testing.T) {
	e, runtime, _ := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	secret := uri("00000000-0000-4000-8000-000000000003", "RESCUE")
	parsed, err := Parse([]byte(secret), e.C)
	if err != nil {
		t.Fatal(err)
	}
	emergencyTag := parsed.Nodes[0].Tag
	runtime.urlFailures = map[string]bool{emergencyTag: true}
	result, err := e.ImportEmergency(secret)
	if err != nil || result.Tag != emergencyTag || result.URLTestPassed || result.Warning == "" {
		t.Fatalf("emergency import did not apply explicit override: %+v %v", result, err)
	}
	s, err := e.state()
	if err != nil || s.Selected != emergencyTag || s.SelectionMode != "manual" || runtime.override != emergencyTag {
		t.Fatalf("emergency route is not selected and pinned: %+v %v", s, err)
	}
	node, exists := findNode(s.Active, emergencyTag)
	if !exists || !node.Emergency {
		t.Fatal("emergency marker is missing")
	}
	if err := e.Sync(false); err != nil {
		t.Fatal(err)
	}
	s, err = e.state()
	if err != nil || s.Selected != emergencyTag || len(s.Active) != 2 {
		t.Fatalf("subscription sync removed emergency route: %+v %v", s, err)
	}
	for _, path := range []string{e.statePath(), outputFile(e.C)} {
		b, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(b), "vless://") {
			t.Fatalf("raw emergency URI leaked into %s: %v", path, err)
		}
	}
	if err := e.RemoveEmergency(); err != nil {
		t.Fatal(err)
	}
	if tag, err := e.EmergencyTag(); err != nil || tag != "" {
		t.Fatalf("emergency designation not cleared: %s %v", tag, err)
	}
}

func TestAutomaticPrefersSubscriptionOverEmergencyAndKeepsFallbackOnFailure(t *testing.T) {
	e, runtime, _ := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	secret := uri("00000000-0000-4000-8000-000000000003", "RESCUE")
	result, err := e.ImportEmergency(secret)
	if err != nil {
		t.Fatal(err)
	}
	s, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	regular := ""
	for _, node := range s.Active {
		if !node.Emergency {
			regular = node.Tag
		}
	}
	if regular == "" {
		t.Fatal("subscription key missing")
	}
	runtime.latencies = map[string]time.Duration{result.Tag: time.Millisecond, regular: 40 * time.Millisecond}
	runtime.failedTags = map[string]bool{regular: true}
	if _, err := e.Automatic(); err == nil {
		t.Fatal("automatic selection accepted only the emergency fallback")
	}
	s, err = e.state()
	if err != nil || s.Selected != result.Tag || s.SelectionMode != "manual" || runtime.override != result.Tag {
		t.Fatalf("failed subscription checks changed the fallback: %+v, %v", s, err)
	}
	delete(runtime.failedTags, regular)
	selected, err := e.Automatic()
	if err != nil || selected != regular {
		t.Fatalf("automatic selection ignored working subscription key: %s, %v", selected, err)
	}
	s, err = e.state()
	if err != nil || s.Selected != regular || s.SelectionMode != "" || runtime.override != regular {
		t.Fatalf("automatic selection did not apply subscription key: %+v, %v", s, err)
	}
	if emergency, ok := findNode(s.Active, result.Tag); !ok || !emergency.Emergency {
		t.Fatal("emergency key was not kept as an explicit fallback")
	}
}

func TestDeleteEmergencyKeepsCurrentRouteAndRetiresUnavailableKey(t *testing.T) {
	e, runtime, _ := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	regular := runtime.override
	raw := uri("00000000-0000-4000-8000-000000000003", "RESCUE")
	emergency, err := e.ImportEmergency(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteEmergency(emergency.Tag); err == nil {
		t.Fatal("deleted the selected emergency key")
	}
	if err := e.Select(regular); err != nil {
		t.Fatal(err)
	}
	runtime.urlFailures = map[string]bool{emergency.Tag: true}
	if err := e.DeleteEmergency(regular); err == nil {
		t.Fatal("accepted a different tag")
	}
	before, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteEmergency(emergency.Tag); err != nil {
		t.Fatal(err)
	}
	state, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	if state.Selected != regular || runtime.override != regular || state.SelectionMode != before.SelectionMode || !state.SelectedAt.Equal(before.SelectedAt) {
		t.Fatal("deletion changed the selected route or mode")
	}
	inventory, err := e.KeysSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range inventory.Keys {
		if key.Tag == emergency.Tag {
			t.Fatal("deleted emergency key still appears in inventory")
		}
	}
	file, err := e.checkDisk(state)
	if err != nil || strings.Contains(string(file), emergency.Tag) {
		t.Fatalf("generated file is invalid or still contains the deleted key: %v", err)
	}
	if len(state.Retired) != 1 || state.Retired[0].Node.Tag != emergency.Tag ||
		!state.Retired[0].After.Equal(e.Now().Add(time.Duration(e.C.GraceSeconds)*time.Second)) || !runtime.tags[emergency.Tag] {
		t.Fatal("runtime key did not enter its normal grace period")
	}
	if len(runtime.removes) != 0 || e.pending() {
		t.Fatal("deletion removed a runtime handler immediately or left a journal")
	}
	if _, err := e.ImportEmergency(raw); err != nil {
		t.Fatal(err)
	}
	state, err = e.state()
	if err != nil || len(state.Retired) != 0 {
		t.Fatalf("reimport left the active key scheduled for removal: %v", err)
	}
}

func TestDeleteEmergencyPreservesKeyFromSubscription(t *testing.T) {
	e, runtime, raw := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	emergency, err := e.ImportEmergency(*raw)
	if err != nil {
		t.Fatal(err)
	}
	state, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	before := state.DiskHash
	if err := e.DeleteEmergency(emergency.Tag); err != nil {
		t.Fatal(err)
	}
	state, err = e.state()
	if err != nil {
		t.Fatal(err)
	}
	node, ok := findNode(state.Active, emergency.Tag)
	if !ok || node.Emergency || len(state.Retired) != 0 || state.Selected != emergency.Tag || runtime.override != emergency.Tag || state.DiskHash != before {
		t.Fatal("clearing the emergency designation changed a key from the subscription")
	}
}
