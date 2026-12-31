package hotwatcher

import (
	"errors"
	"os"
	"testing"
)

type keyURLCheckRuntime struct {
	*fakeRuntime
	unhealthy map[string]bool
	partial   bool
}

func (r *keyURLCheckRuntime) URLTest(node Node, sites []string) (URLTestReport, error) {
	report := URLTestReport{Mode: "main_xray", Passed: !r.unhealthy[node.Tag]}
	for i, site := range sites {
		completed := !r.partial || i == 0
		report.Results = append(report.Results, URLTestResult{Site: site, Completed: completed, OK: completed && report.Passed})
	}
	if r.partial {
		report.Passed = false
		return report, errors.New("test stopped")
	}
	return report, nil
}

func TestKeyURLChecksSurviveSubscriptionRefresh(t *testing.T) {
	e, runtime, raw := setupEngine(t)
	*raw += "\n" + uri("00000000-0000-4000-8000-000000000002", "DE")
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	s, err := e.state()
	if err != nil {
		t.Fatal(err)
	}
	success, failed := s.Active[0].Tag, s.Active[1].Tag
	testRuntime := &keyURLCheckRuntime{fakeRuntime: runtime, unhealthy: map[string]bool{failed: true}}
	e.R = testRuntime
	if _, err := e.URLTestKey(success); err != nil {
		t.Fatal(err)
	}
	if _, err := e.URLTestKey(failed); err == nil {
		t.Fatal("expected completed failed URL Test")
	}
	parsed, err := Parse([]byte(*raw), e.C)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SaveFetched(parsed, nil, false); err != nil {
		t.Fatal(err)
	}
	testRuntime.partial = true
	if _, err := e.URLTestKey(success); err == nil {
		t.Fatal("expected interrupted URL Test")
	}
	inventory, err := e.KeysSnapshot()
	if err != nil || len(inventory.Keys) != 2 {
		t.Fatalf("inventory=%+v err=%v", inventory, err)
	}
	for _, key := range inventory.Keys {
		if key.URLCheck == nil || key.URLCheck.Passed != (key.Tag == success) || key.Checked || key.Verified {
			t.Fatalf("incorrect URL Test evidence: %+v", key)
		}
	}
	if _, err := e.SaveURLTestSites([]string{"https://example.com/"}); err != nil {
		t.Fatal(err)
	}
	inventory, err = e.KeysSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range inventory.Keys {
		if key.URLCheck != nil {
			t.Fatalf("old site set shown as current: %+v", key)
		}
	}
}

func TestKeyURLChecksReadCompleteLegacyReport(t *testing.T) {
	e, runtime, _ := setupEngine(t)
	if err := e.Sync(true); err != nil {
		t.Fatal(err)
	}
	e.R = &keyURLCheckRuntime{fakeRuntime: runtime}
	if _, err := e.URLTestKey(""); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(e.keyURLChecksPath()); err != nil {
		t.Fatal(err)
	}
	inventory, err := e.KeysSnapshot()
	if err != nil || len(inventory.Keys) != 1 {
		t.Fatalf("inventory=%+v err=%v", inventory, err)
	}
	if result := inventory.Keys[0].URLCheck; result == nil || !result.Passed || result.Time.IsZero() {
		t.Fatalf("legacy result missing: %+v", result)
	}
}
