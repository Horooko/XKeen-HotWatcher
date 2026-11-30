package hotwatcher

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOnlyRunningCoreIsSupportedRegardlessOfLegacySettings(t *testing.T) {
	c := Defaults()
	c.StateDir = t.TempDir()
	for _, allowed := range []bool{false, true} {
		c.AllowLiveProbes = allowed
		for _, contents := range []string{`{"schema":1,"economy_checks":false}`, `{"schema":1,"economy_checks":true}`, `corrupt`} {
			if err := os.WriteFile(filepath.Join(c.StateDir, "probe-mode.json"), []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			if live, err := c.EconomyChecks(); err != nil || !live {
				t.Fatalf("legacy configuration restored second core: %v %v", live, err)
			}
		}
	}
	if err := New(c).SetEconomyChecks(false); err == nil {
		t.Fatal("second core setting accepted")
	}
	if err := New(c).SetEconomyChecks(true); err != nil {
		t.Fatal(err)
	}
}
