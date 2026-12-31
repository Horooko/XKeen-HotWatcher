package hotwatcher

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

type monitorRuntime struct {
	*fakeRuntime
	calls    []struct{ tag, site string }
	groups   [][]string
	failSite func(Node, string) bool
	fail     func(Node, int) bool
	after    func()
}

func (r *monitorRuntime) URLTest(n Node, sites []string) (URLTestReport, error) {
	r.calls = append(r.calls, struct{ tag, site string }{n.Tag, sites[0]})
	r.groups = append(r.groups, append([]string(nil), sites...))
	failed := r.fail != nil && r.fail(n, len(r.calls))
	if r.after != nil {
		r.after()
	}
	report := URLTestReport{Passed: true}
	for _, site := range sites {
		ok := !failed && (r.failSite == nil || !r.failSite(n, site))
		report.Results = append(report.Results, URLTestResult{Site: site, OK: ok, Completed: true})
		report.Passed = report.Passed && ok
	}
	return report, nil
}
func setupMonitor(t *testing.T) (*Engine, *monitorRuntime, *time.Time) {
	t.Helper()
	e, r, raw := setupEngine(t)
	*raw = uri(testUUID, "DEU_4") + "\n" + uri("00000000-0000-4000-8000-000000000002", "FI") + "\n" + uri("00000000-0000-4000-8000-000000000003", "US")
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SaveURLTestSites([]string{"google.com", "github.com", "youtube.com"}); err != nil {
		t.Fatal(err)
	}
	now := e.Now()
	e.Now = func() time.Time { return now }
	mr := &monitorRuntime{fakeRuntime: r}
	e.R = mr
	return e, mr, &now
}
func TestMonitorRandomRoundsPersistAndWaitFifteenSeconds(t *testing.T) {
	e, r, now := setupMonitor(t)
	for round := 0; round < 2; round++ {
		seen := map[string]bool{}
		for i := 0; i < 3; i++ {
			if err := e.URLMonitorTick(); err != nil {
				t.Fatal(err)
			}
			m, err := e.URLMonitorStatus()
			if err != nil {
				t.Fatal(err)
			}
			if m.State != "ok" || seen[m.Site] {
				t.Fatalf("site repeated inside round: %+v", m)
			}
			seen[m.Site] = true
			calls := len(r.calls)
			if err := e.URLMonitorTick(); err != nil || len(r.calls) != calls {
				t.Fatal("second tick ignored interval", err)
			}
			// Restart-like reload of the engine must preserve round and cadence.
			copy := New(e.C)
			copy.R = r
			copy.Now = e.Now
			e = copy
			*now = now.Add(URLMonitorInterval)
		}
		if len(seen) != 3 {
			t.Fatal("incomplete round")
		}
	}
}
func TestMonitorReplacesPinnedKeyOnlyAfterTwoSitesFail(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, _ := e.state()
	if err := e.Pin(s.Selected); err != nil {
		t.Fatal(err)
	}
	r.fail = func(n Node, _ int) bool { return n.Tag == s.Selected }
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	m, _ := e.URLMonitorStatus()
	after, _ := e.state()
	if m.State != "switched" || after.Selected == s.Selected || r.override != after.Selected || after.SelectionMode != "manual" || len(r.calls) != 4 {
		t.Fatalf("monitor did not replace the failed pinned key safely: %+v", m)
	}
}

func TestMonitorFailureOnOneSiteKeepsAutomaticKey(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, _ := e.state()
	r.failSite = func(n Node, site string) bool { return n.Tag == s.Selected && site == r.calls[0].site }
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	m, _ := e.URLMonitorStatus()
	if m.State != "site-failed" || r.override != s.Selected || len(r.calls) != 2 || len(r.groups[1]) != 2 {
		t.Fatalf("single site failure triggered failover: %+v", m)
	}
}

func TestMonitorFailureOnOneSiteKeepsPinnedKey(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, _ := e.state()
	if err := e.Pin(s.Selected); err != nil {
		t.Fatal(err)
	}
	r.failSite = func(n Node, site string) bool { return n.Tag == s.Selected && site == r.calls[0].site }
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	m, _ := e.URLMonitorStatus()
	if m.State != "site-failed" || r.override != s.Selected || len(r.calls) != 2 || len(r.groups[1]) != 2 {
		t.Fatalf("single site failure triggered failover: %+v", m)
	}
}

func TestMonitorUsesKeyPriorityWithoutLeavingAutoMode(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	priorityTag := ""
	for _, node := range s.Active {
		if node.Name == "US" {
			priorityTag = node.Tag
		}
	}
	if err := e.SetKeyPriority(priorityTag, 100); err != nil {
		t.Fatal(err)
	}
	r.fail = func(n Node, _ int) bool { return n.Tag == s.Selected }
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	after, err := e.state()
	if err != nil || after.Selected != priorityTag || after.SelectionMode != "" || r.override != priorityTag {
		t.Fatalf("monitor lost priority or auto mode: %+v, %v", after, err)
	}
	if len(r.groups[2]) != 2 || r.groups[2][0] == r.groups[2][1] || r.calls[2].tag != priorityTag {
		t.Fatalf("first replacement tested was %s, want %s", r.calls[2].tag, priorityTag)
	}
}

func TestMonitorCommonSiteOutageNeverSwitches(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, _ := e.state()
	r.fail = func(Node, int) bool { return true }
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	m, _ := e.URLMonitorStatus()
	if m.State != "unavailable" || r.override != s.Selected || m.CheckedKeys != len(s.Active) || e.pending() {
		t.Fatalf("global outage changed key: %+v", m)
	}
}
func TestMonitorContinuesLongSweepInNextCycle(t *testing.T) {
	e, r, now := setupMonitor(t)
	state, _ := e.state()
	r.fail = func(Node, int) bool { return true }
	r.after = func() { *now = now.Add(5 * time.Second) }
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	first, _ := e.URLMonitorStatus()
	if first.State != "scanning" || first.CheckedKeys != 2 {
		t.Fatalf("expected paused sweep after one candidate: %+v", first)
	}
	*now = first.NextAt
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	last, _ := e.URLMonitorStatus()
	if last.State != "unavailable" || last.Site != first.Site || last.CheckedKeys != 3 || r.override != state.Selected {
		t.Fatalf("did not finish the same sweep: %+v", last)
	}
}

func TestMonitorTransientFailureKeepsCurrentAndSkipsSweep(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, _ := e.state()
	r.fail = func(_ Node, count int) bool { return count == 1 }
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 2 || r.override != s.Selected {
		t.Fatal("transient failure caused a sweep or switch")
	}
}
func TestMonitorDisabledHoldPendingAndAPIFailureDoNotProbe(t *testing.T) {
	for _, mode := range []string{"disabled", "hold", "pending", "api"} {
		t.Run(mode, func(t *testing.T) {
			e, r, _ := setupMonitor(t)
			switch mode {
			case "disabled":
				if err := e.SetURLMonitor(false); err != nil {
					t.Fatal(err)
				}
			case "hold":
				if err := os.WriteFile(filepath.Join(e.C.StateDir, "hold"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "pending":
				if err := os.WriteFile(e.journalPath(), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "api":
				r.failList = true
			}
			_ = e.URLMonitorTick()
			if len(r.calls) != 0 {
				t.Fatal("unready monitor probed")
			}
		})
	}
}
func TestMonitorSiteEditsStartNewRound(t *testing.T) {
	e, r, now := setupMonitor(t)
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SaveURLTestSites([]string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(URLMonitorInterval)
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	if r.calls[len(r.calls)-1].site != "https://example.com/" {
		t.Fatal("stale site survived editing")
	}
}
func TestMonitorYieldsWhenDisabledDuringRequest(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, _ := e.state()
	r.fail = func(Node, int) bool { return true }
	r.after = func() {
		if err := e.SetURLMonitor(false); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.URLMonitorTick(); err == nil {
		t.Fatal("sweep ignored disable")
	}
	if len(r.calls) != 1 || r.override != s.Selected {
		t.Fatal("disabled monitor continued probing")
	}
}
func TestMonitorTriesAnotherCandidateWhenFirstFailsRecheck(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, _ := e.state()
	var peers []string
	ordered, err := e.rankedKeys(s.Active)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range ordered {
		if n.Tag != s.Selected {
			peers = append(peers, n.Tag)
		}
	}
	counts := map[string]int{}
	r.fail = func(n Node, _ int) bool {
		counts[n.Tag]++
		return n.Tag == s.Selected || (n.Tag == peers[0] && counts[n.Tag] > 1)
	}
	if err := e.URLMonitorTick(); err != nil {
		t.Fatal(err)
	}
	m, _ := e.URLMonitorStatus()
	if m.SwitchedTo != peers[1] || r.override != peers[1] {
		t.Fatalf("working second replacement ignored: %+v", m)
	}
}
func TestMonitorYieldsToManualOperation(t *testing.T) {
	e, r, _ := setupMonitor(t)
	s, _ := e.state()
	r.fail = func(Node, int) bool { return true }
	r.after = func() {
		if err := e.YieldURLMonitor(); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.URLMonitorTick(); err == nil {
		t.Fatal("manual priority ignored")
	}
	if len(r.calls) != 1 || r.override != s.Selected {
		t.Fatal("sweep continued after manual request")
	}
}
