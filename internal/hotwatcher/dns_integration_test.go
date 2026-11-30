package hotwatcher

import (
	"os"
	"path/filepath"
	"testing"
)

// Run with HOTWATCHER_TEST_XRAY=/path/to/xray to check the generated DNS
// fragment against an installed Xray and make a real isolated DoH query.
func TestGeneratedDNSWithInstalledXray(t *testing.T) {
	binary := os.Getenv("HOTWATCHER_TEST_XRAY")
	if binary == "" {
		t.Skip("set HOTWATCHER_TEST_XRAY to run the installed-Xray DNS check")
	}
	c := dnsTestConfig(t)
	c.XrayBinary = binary
	c.AssetDir = filepath.Dir(binary)
	src, err := findDNSSource(c)
	if err != nil {
		t.Fatal(err)
	}
	prepared, _, err := prepareDNS(src, dnsCandidates[:2])
	if err != nil {
		t.Fatal(err)
	}
	if err := validateDNSStaged(c, src.path, prepared); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src.path, prepared, 0600); err != nil {
		t.Fatal(err)
	}
	e := New(c)
	e.R = &fakeRuntime{}
	verification, err := e.DNSVerify()
	if err != nil || verification.Direct.Checked || verification.SelectedVLESS.Checked {
		t.Fatalf("DNS verification claimed an untested VLESS route: %+v, %v", verification, err)
	}
}

func TestDNSAutoOnOffWithInstalledXray(t *testing.T) {
	binary := os.Getenv("HOTWATCHER_TEST_XRAY")
	if binary == "" {
		t.Skip("set HOTWATCHER_TEST_XRAY to run the installed-Xray DNS check")
	}
	c := dnsTestConfig(t)
	c.XrayBinary = binary
	c.AssetDir = filepath.Dir(binary)
	e := New(c)
	change, err := e.DNSAutoOn()
	if err != nil {
		t.Fatalf("DNS auto refused reachable trusted providers: %v, probes: %+v", err, change.Probes)
	}
	if len(change.Servers) < 2 || len(change.Servers) > 3 {
		t.Fatalf("DNS auto did not select two or three responsive providers: %+v", change)
	}
	status, err := e.DNSStatus()
	if err != nil || !status.Managed || !status.ParallelQueries {
		t.Fatalf("DNS auto state not recorded: %+v, %v", status, err)
	}
	if err := e.DNSAutoOff(); err != nil {
		t.Fatalf("DNS auto rollback failed: %v", err)
	}
	if _, err := os.Lstat(change.ConfigFile); !os.IsNotExist(err) {
		t.Fatalf("generated DNS fragment remained after rollback: %v", err)
	}
}
