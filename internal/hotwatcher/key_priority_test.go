package hotwatcher

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestKeyPriorityPersistsForUnappliedKeysAndReset(t *testing.T) {
	e, r, raw := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	inventory, err := e.KeysSnapshot()
	if err != nil || len(inventory.Keys) != 1 || inventory.Keys[0].Priority != 0 {
		t.Fatalf("old installations need no priority file: %+v, %v", inventory, err)
	}
	oldTag := inventory.Selected
	*raw += "\n" + uri("00000000-0000-4000-8000-000000000002", "_VL_2026_11_20")
	parsed, err := Parse([]byte(*raw), e.C)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SaveFetched(parsed, nil, false); err != nil {
		t.Fatal(err)
	}
	var tag string
	for _, n := range parsed.Nodes {
		if n.Tag != oldTag {
			tag = n.Tag
		}
	}
	for _, invalid := range []int{-1, 101} {
		if err := e.SetKeyPriority(tag, invalid); err == nil {
			t.Fatalf("invalid priority accepted: %d", invalid)
		}
	}
	if err := e.SetKeyPriority(TagPrefix+"unknown", 50); err == nil {
		t.Fatal("unknown tag accepted")
	}
	fragment, err := os.ReadFile(outputFile(e.C))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SetKeyPriorities(map[string]int{tag: 100, TagPrefix + "unknown": 42}); err == nil {
		t.Fatal("accepted a batch with an unknown key")
	}
	if saved, err := e.keyPriorities(); err != nil || saved[tag] != 0 {
		t.Fatalf("invalid batch made partial changes: %v, %v", saved, err)
	}
	if err := e.SetKeyPriority(tag, 100); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(outputFile(e.C))
	if err != nil || !slices.Equal(fragment, after) || r.override != oldTag || e.pending() {
		t.Fatalf("saving priority changed current Xray: %v", err)
	}
	reopened := New(e.C)
	inventory, err = reopened.KeysSnapshot()
	if err != nil || len(inventory.Keys) != 2 || inventory.Keys[0].Tag != tag || inventory.Keys[0].Priority != 100 || inventory.Keys[0].Applied {
		t.Fatalf("priority not persisted for fetched key: %+v, %v", inventory, err)
	}
	if err := reopened.SetKeyPriority(tag, 0); err != nil {
		t.Fatal(err)
	}
	priorities, err := reopened.keyPriorities()
	if err != nil || len(priorities) != 0 {
		t.Fatalf("reset priority was retained: %v, %v", priorities, err)
	}
}

func TestAutomaticChecksContinuePastThreeFailedCandidates(t *testing.T) {
	e, runtime, raw := setupEngine(t)
	names := []string{"Alpha", "Beta", "Delta", "Gamma", "Omega"}
	var uris []string
	for i, name := range names {
		uris = append(uris, uri(fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1), name))
	}
	*raw = strings.Join(uris, "\n")
	parsed, err := Parse([]byte(*raw), e.C)
	if err != nil {
		t.Fatal(err)
	}
	tags := make(map[string]string, len(names))
	for _, node := range parsed.Nodes {
		tags[node.Name] = node.Tag
	}
	runtime.urlFailures = map[string]bool{tags["Alpha"]: true, tags["Beta"]: true, tags["Delta"]: true}

	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	state, err := e.state()
	if err != nil || state.Selected != tags["Gamma"] || runtime.override != tags["Gamma"] {
		t.Fatalf("first working candidate was not applied: %+v, %v", state, err)
	}
	if want := []string{tags["Alpha"], tags["Beta"], tags["Delta"], tags["Gamma"]}; !slices.Equal(runtime.urlTests, want) {
		t.Fatalf("default priority did not test names in order: %v, want %v", runtime.urlTests, want)
	}

	runtime.urlTests = nil
	runtime.failedTags = map[string]bool{tags["Gamma"]: true}
	got, err := e.CheckKey()
	if err != nil || got != tags["Omega"] || runtime.override != tags["Omega"] {
		t.Fatalf("failover did not reach the fourth replacement: %s, %v", got, err)
	}
	if want := []string{tags["Alpha"], tags["Beta"], tags["Delta"], tags["Omega"]}; !slices.Equal(runtime.urlTests, want) {
		t.Fatalf("failover did not test names in order: %v, want %v", runtime.urlTests, want)
	}
}

func TestAutomaticCancellationKeepsSelectionDuringRankedChecks(t *testing.T) {
	e, runtime, raw := setupEngine(t)
	*raw = uri(testUUID, "_VL_2026_11_19") + "\n" + uri("00000000-0000-4000-8000-000000000002", "_VL_2026_11_20")
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	initial, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	var next string
	for _, node := range initial.Active {
		if node.Tag != initial.Selected {
			next = node.Tag
		}
	}
	if err := e.SetKeyPriority(next, 100); err != nil {
		t.Fatal(err)
	}
	runtime.urlTests = nil
	e.ShouldStop = func() bool { return len(runtime.urlTests) > 0 }
	if err := e.Sync(false); err == nil || !strings.Contains(err.Error(), "операция остановлена") {
		t.Fatalf("expected cancellation with no selection change: %v", err)
	}
	state, err := e.state()
	if err != nil || state.Selected != initial.Selected || runtime.override != initial.Selected || e.pending() {
		t.Fatalf("cancelled check changed current key: %+v, %v", state, err)
	}
	if !slices.Equal(runtime.urlTests, []string{next}) {
		t.Fatalf("cancelled check continued after first candidate: %v", runtime.urlTests)
	}
}

func TestKeyPriorityComparesCompleteCaseInsensitiveNames(t *testing.T) {
	priorities := keyPriorities{"C": 100}
	rows := []Node{
		{Tag: "B", Name: "_vl_2026_11_20"},
		{Tag: "A", Name: "_VL_2026_11_19"},
		{Tag: "C", Name: "VL_2026_10_01"},
		{Tag: "D", Name: "ALREADY"},
	}
	slices.SortFunc(rows, func(a, b Node) int { return priorities.compare(a.Tag, a.Name, b.Tag, b.Name) })
	for i, expected := range []string{"C", "A", "B", "D"} {
		if rows[i].Tag != expected {
			t.Fatalf("order at %d = %s, want %s", i, rows[i].Tag, expected)
		}
	}
}
