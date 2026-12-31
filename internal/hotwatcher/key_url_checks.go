package hotwatcher

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"time"
)

// KeyURLCheck is the last completed check through this key with the current
// configured sites. It is independent of the subscription's direct probes.
type KeyURLCheck struct {
	Time   time.Time `json:"time"`
	Passed bool      `json:"passed"`
}

const keyURLCheckLimit = 512 // Up to 256 applied keys plus 256 fetched keys.

type keyURLCheckCache struct {
	Schema int                    `json:"schema"`
	Sites  string                 `json:"sites_digest"`
	Checks map[string]KeyURLCheck `json:"checks"`
}

func (e *Engine) keyURLChecksPath() string {
	return filepath.Join(e.C.StateDir, "key-url-checks.json")
}

func siteSetDigest(sites []string) string {
	ordered := slices.Clone(sites)
	slices.Sort(ordered)
	return digest(encode(ordered))
}

func fullKeyURLCheck(report URLTestReport, sitesDigest string, numSites int) (KeyURLCheck, bool) {
	if report.Tag == "" || report.Time.IsZero() || numSites == 0 || len(report.Results) != numSites {
		return KeyURLCheck{}, false
	}
	sites := make([]string, 0, numSites)
	passed := true
	for _, result := range report.Results {
		if !result.Completed {
			return KeyURLCheck{}, false
		}
		sites = append(sites, result.Site)
		passed = passed && result.OK
	}
	if passed != report.Passed || siteSetDigest(sites) != sitesDigest {
		return KeyURLCheck{}, false
	}
	return KeyURLCheck{Time: report.Time, Passed: passed}, true
}

func (e *Engine) readKeyURLChecks(sitesDigest string) keyURLCheckCache {
	var cache keyURLCheckCache
	data, err := readPrivate(e.keyURLChecksPath(), 128*1024)
	if err == nil && json.Unmarshal(data, &cache) == nil && cache.Schema == 1 &&
		cache.Sites == sitesDigest && cache.Checks != nil && len(cache.Checks) <= keyURLCheckLimit {
		return cache
	}
	return keyURLCheckCache{Schema: 1, Sites: sitesDigest, Checks: make(map[string]KeyURLCheck)}
}

func (e *Engine) saveKeyURLCheck(report URLTestReport, sites []string) error {
	sitesDigest := siteSetDigest(sites)
	check, ok := fullKeyURLCheck(report, sitesDigest, len(sites))
	if !ok {
		return nil
	}
	cache := e.readKeyURLChecks(sitesDigest)
	if _, exists := cache.Checks[report.Tag]; !exists && len(cache.Checks) == keyURLCheckLimit {
		var oldestTag string
		var oldestTime time.Time
		for tag, candidate := range cache.Checks {
			if oldestTag == "" || candidate.Time.Before(oldestTime) ||
				(candidate.Time.Equal(oldestTime) && tag < oldestTag) {
				oldestTag, oldestTime = tag, candidate.Time
			}
		}
		delete(cache.Checks, oldestTag)
	}
	cache.Checks[report.Tag] = check
	return atomicWrite(e.keyURLChecksPath(), encode(cache), 0600)
}

func (e *Engine) addKeyURLChecks(inventory *KeyInventory) {
	if len(inventory.Keys) == 0 {
		return
	}
	sites, err := e.URLTestSites()
	if err != nil {
		return
	}
	sitesDigest := siteSetDigest(sites)
	cache := e.readKeyURLChecks(sitesDigest)
	// A previous version persisted one complete manual/automatic URL Test.
	// Reuse that result if it predates the per-key cache and still matches.
	if last, err := e.LastURLTest(); err == nil && last != nil && last.Mode == "main_xray" {
		if _, exists := cache.Checks[last.Tag]; !exists {
			if check, ok := fullKeyURLCheck(*last, sitesDigest, len(sites)); ok {
				cache.Checks[last.Tag] = check
			}
		}
	}
	for i := range inventory.Keys {
		key := &inventory.Keys[i]
		if check, ok := cache.Checks[key.Tag]; ok && !check.Time.IsZero() {
			key.URLCheck = &check
		}
	}
}
