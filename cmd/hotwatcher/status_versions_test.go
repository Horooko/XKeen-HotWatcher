package main

import (
	"errors"
	hw "local/xkeen-hot-watcher/internal/hotwatcher"
	"strings"
	"testing"
	"time"
)

func TestEntwareCurlCheckDistinguishesMismatchFromCompatibleRuntime(t *testing.T) {
	old := "curl - 8.23.0-1\nlibcurl - 8.12.1-2\n"
	check := entwareCurlCheck(old, nil, "undefined symbol: curl_multi_get_offt", errors.New("exit"))
	if check.State != "issue" || !strings.Contains(check.Detail, "8.12.1-2") {
		t.Fatalf("lost package mismatch: %+v", check)
	}
	check = entwareCurlCheck(old, nil, "curl 8.23.0 (aarch64-linux) libcurl/8.23.0 OpenSSL/3.5.0", nil)
	if check.State != "ok" {
		t.Fatalf("working runtime flagged: %+v", check)
	}
}

func TestInventoryReportHighlightsUnappliedAndRetirementCapacity(t *testing.T) {
	now := time.Now()
	failed := false
	inventory := hw.KeyInventory{
		FetchedAt: &now, LastCheckSuccess: &failed, SkippedTLS: 2,
		Keys: []hw.KeyInventoryEntry{{Latest: true}, {Latest: true, Applied: true}, {Applied: true}},
	}
	checks := inventoryStatusChecks(inventory, nil, map[string]any{"retired_nodes": 113}, 128)
	if len(checks) != 4 || checks[0].State != "issue" || !strings.Contains(checks[0].Detail, "Загружено 2, вне рабочего списка 1") || checks[3].State != "issue" {
		t.Fatalf("missing subscription or retirement details: %+v", checks)
	}
}
