package hotwatcher

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type monitorRuntime struct {
	*fakeRuntime
	calls []struct{ tag, site string }
	fail  func(Node, int) bool
	after func()
}

func (r *monitorRuntime) URLTest(n Node, sites []string) (URLTestReport, error) {
	if len(sites) != 1 {
		return URLTestReport{}, errors.New("monitor tested multiple sites")
	}
	r.calls = append(r.calls, struct{ tag, site string }{n.Tag, sites[0]})
	failed := r.fail != nil && r.fail(n, len(r.calls))
	if r.after != nil {
		r.after()
	}
	return URLTestReport{Passed: !failed, Results: []URLTestResult{{Site: sites[0], OK: !failed, Completed: true}}}, nil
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
func TestMonitorConfirmedFailureChecksEveryKeyAndReplacesEvenPinned(t *testing.T) {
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
	if m.State != "switched" || after.Selected == s.Selected || r.override != after.Selected || m.CheckedKeys != len(s.Active) {
		t.Fatalf("no verified failover: %+v", m)
	}
	if len(r.calls) != len(s.Active)+2 {
		t.Fatalf("must confirm failure and replacement: %v", r.calls)
	}
	for _, c := range r.calls {
		if c.site != m.Site {
			t.Fatal("sweep used different URLs")
		}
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
	for _, n := range s.Active {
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
