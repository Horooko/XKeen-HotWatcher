package hotwatcher

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testFetchedSource = "https://subscription.example.invalid/test-account-token"

func prepareFetchedCache(t *testing.T) (*Engine, *fakeRuntime, *string, string, string) {
	t.Helper()
	e, runtime, body, original, candidate := fetchedSelectionFixture(t)
	e.C.SubscriptionURLFile = filepath.Join(e.C.StateDir, "subscription.url")
	if err := os.WriteFile(e.C.SubscriptionURLFile, []byte(testFetchedSource), 0600); err != nil {
		t.Fatal(err)
	}
	if cachedCandidate := saveSelectionCandidate(t, e, *body); cachedCandidate != candidate {
		t.Fatal("cache changed the candidate identity")
	}
	return e, runtime, body, original, candidate
}

func TestSelectInventoryKeyUsesPrivateCacheWhenSubscriptionUnavailable(t *testing.T) {
	e, runtime, _, _, candidate := prepareFetchedCache(t)

	info, err := os.Stat(e.fetchedOutboundsPath())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("outbound cache is not private: %v", err)
	}
	cache, err := os.ReadFile(e.fetchedOutboundsPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cache), testFetchedSource) {
		t.Fatal("cached source URL was stored in plaintext")
	}
	report, err := e.KeysSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), testUUID) || strings.Contains(string(wire), testFetchedSource) || strings.Contains(string(wire), "source_digest") {
		t.Fatal("public inventory exposed protected cache data")
	}

	e.Fetcher = func(Config) ([]byte, error) { return nil, errors.New("subscription unavailable") }
	if err := e.SelectInventoryKey(candidate); err != nil || runtime.override != candidate {
		t.Fatalf("cached key could not be applied offline: %v", err)
	}
}

func TestSelectInventoryKeyRejectsOutdatedOrUnsafeCachedOutbounds(t *testing.T) {
	tests := map[string]func(*testing.T, *Engine, string){
		"outbound mark changed": func(t *testing.T, e *Engine, body string) {
			e.C.OutboundMark = 251
		},
		"TLS policy changed": func(t *testing.T, e *Engine, body string) {
			e.C.AllowTLS = !e.C.AllowTLS
		},
		"source changed": func(t *testing.T, e *Engine, body string) {
			if err := os.WriteFile(e.C.SubscriptionURLFile, []byte("https://subscription.example.invalid/replaced"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"cache older than display inventory": func(t *testing.T, e *Engine, body string) {
			old, err := os.ReadFile(e.fetchedOutboundsPath())
			if err != nil {
				t.Fatal(err)
			}
			// The fixture freezes the clock. Even identical timestamps and
			// tags cannot make a previous private generation current.
			saveSelectionCandidate(t, e, body)
			if err := os.WriteFile(e.fetchedOutboundsPath(), old, 0600); err != nil {
				t.Fatal(err)
			}
		},
		"legacy display metadata": func(t *testing.T, e *Engine, body string) {
			data, err := readPrivate(e.fetchedPath(), 128*1024)
			if err != nil {
				t.Fatal(err)
			}
			var display fetchedKeys
			if err := json.Unmarshal(data, &display); err != nil {
				t.Fatal(err)
			}
			display.Generation = ""
			if err := atomicWrite(e.fetchedPath(), encode(display), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"outbound configuration mismatch": func(t *testing.T, e *Engine, body string) {
			data, err := readPrivate(e.fetchedOutboundsPath(), maxFetchedOutboundsSize)
			if err != nil {
				t.Fatal(err)
			}
			var cached cachedFetchedOutbounds
			if err := json.Unmarshal(data, &cached); err != nil {
				t.Fatal(err)
			}
			cached.Nodes[0].Outbound["settings"] = map[string]any{}
			if err := atomicWrite(e.fetchedOutboundsPath(), encode(cached), 0600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			e, runtime, body, original, candidate := prepareFetchedCache(t)
			change(t, e, *body)
			e.Fetcher = func(Config) ([]byte, error) { return nil, errors.New("subscription unavailable") }
			if err := e.SelectInventoryKey(candidate); err == nil || runtime.override != original || runtime.tags[candidate] || e.pending() {
				t.Fatalf("outdated cache changed the active route: %v", err)
			}
		})
	}
}

func TestSelectInventoryKeyNeverUsesCacheToOverrideFreshRemoval(t *testing.T) {
	e, runtime, body, original, candidate := prepareFetchedCache(t)
	*body = uri(testUUID, "FI")
	if err := e.SelectInventoryKey(candidate); err == nil || !strings.Contains(err.Error(), "ключа больше нет") || runtime.override != original || runtime.tags[candidate] {
		t.Fatalf("removed fresh key accepted from cache: %v", err)
	}
}

func TestSelectInventoryKeyFreshSelectionInvalidatesOtherRemovedCachedKeys(t *testing.T) {
	e, runtime, body, _, candidate := prepareFetchedCache(t)
	current := *body
	*body += "\n" + uri("00000000-0000-4000-8000-000000000009", "Removed key")
	old, err := Parse([]byte(*body), e.C)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SaveFetched(old, nil, false); err != nil {
		t.Fatal(err)
	}
	var withdrawn string
	for _, node := range old.Nodes {
		if node.Name == "Removed key" {
			withdrawn = node.Tag
		}
	}
	*body = current
	if err := e.SelectInventoryKey(candidate); err != nil {
		t.Fatal(err)
	}
	e.Fetcher = func(Config) ([]byte, error) { return nil, errors.New("subscription unavailable") }
	if err := e.SelectInventoryKey(withdrawn); err == nil || runtime.override != candidate || runtime.tags[withdrawn] {
		t.Fatalf("obsolete cached key survived successful refresh: %v", err)
	}
}
