package main

import (
	"context"
	"errors"
	hw "local/xkeen-hot-watcher/internal/hotwatcher"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type readyRuntime struct {
	listErr, balanceErr bool
	listCalls           *int
}

func (r readyRuntime) List() (map[string]bool, error) {
	if r.listCalls != nil {
		(*r.listCalls)++
	}
	if r.listErr {
		return nil, errors.New("unavailable")
	}
	return map[string]bool{}, nil
}
func (r readyRuntime) Balance() (hw.Balance, error) {
	if r.balanceErr {
		return hw.Balance{}, errors.New("unavailable")
	}
	return hw.Balance{}, nil
}
func (readyRuntime) Add(hw.Node) error                           { return nil }
func (readyRuntime) Remove(string) error                         { return nil }
func (readyRuntime) Override(string) error                       { return nil }
func (readyRuntime) Validate([]hw.Node, string) error            { return nil }
func (readyRuntime) Probe(hw.Node) error                         { return nil }
func (readyRuntime) ProbeLatency(hw.Node) (time.Duration, error) { return 0, nil }
func (readyRuntime) URLTest(n hw.Node, sites []string) (hw.URLTestReport, error) {
	report := hw.URLTestReport{Tag: n.Tag, Passed: true}
	for _, site := range sites {
		report.Results = append(report.Results, hw.URLTestResult{Site: site, OK: true})
	}
	return report, nil
}

func TestWaitXrayReadyChecksBalancerAsWellAsList(t *testing.T) {
	for _, test := range []struct {
		runtime readyRuntime
		want    string
	}{
		{readyRuntime{}, ""},
		{readyRuntime{balanceErr: true}, "API балансировщика"},
		{readyRuntime{listErr: true}, "API списка узлов"},
	} {
		e := &hw.Engine{R: test.runtime}
		err := waitXrayReady(e, 0, func() (bool, error) { return true, nil })
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Fatalf("runtime=%+v err=%v; want %q", test.runtime, err, test.want)
		}
	}
}

func TestWaitXrayReadyDoesNotCallAPIWithoutServer(t *testing.T) {
	listCalls := 0
	e := &hw.Engine{R: readyRuntime{listCalls: &listCalls}}
	err := waitXrayReady(e, 0, func() (bool, error) { return false, nil })
	if err == nil || !strings.Contains(err.Error(), "основной процесс Xray") || listCalls != 0 {
		t.Fatalf("missing server should fail before API checks: %v", err)
	}
}

func TestWaitXrayStoppedUsesProcessState(t *testing.T) {
	if err := waitXrayStopped(0, func() (bool, error) { return false, nil }); err != nil {
		t.Fatalf("stopped process rejected: %v", err)
	}
	if err := waitXrayStopped(0, func() (bool, error) { return false, errors.New("unreadable /proc") }); err == nil {
		t.Fatal("unknown process state was treated as stopped")
	}
}

func TestFetchWithoutVPNRestoresAfterFailure(t *testing.T) {
	for _, fail := range []string{"stop", "fetch", "start"} {
		t.Run(fail, func(t *testing.T) {
			var calls []string
			stop := func() error {
				calls = append(calls, "stop")
				if fail == "stop" {
					return errors.New("stop failed")
				}
				return nil
			}
			start := func() error {
				calls = append(calls, "start")
				if fail == "start" {
					return errors.New("start failed")
				}
				return nil
			}
			fetch := func() ([]byte, error) {
				calls = append(calls, "fetch")
				if fail == "fetch" {
					return nil, errors.New("fetch failed")
				}
				return []byte("keys"), nil
			}
			_, err := fetchWithoutVPN(stop, start, fetch)
			if err == nil {
				t.Fatal("expected error")
			}
			want := "stop,fetch,start"
			if fail == "stop" {
				want = "stop,start"
			}
			if strings.Join(calls, ",") != want {
				t.Fatalf("calls = %v; want %s", calls, want)
			}
		})
	}
}

func TestFetchWithoutVPNSuccess(t *testing.T) {
	var calls []string
	step := func(name string) func() error { return func() error { calls = append(calls, name); return nil } }
	body, err := fetchWithoutVPN(step("stop"), step("start"), func() ([]byte, error) {
		calls = append(calls, "fetch")
		return []byte("keys"), nil
	})
	if err != nil || string(body) != "keys" || strings.Join(calls, ",") != "stop,fetch,start" {
		t.Fatalf("body=%q err=%v calls=%v", body, err, calls)
	}
}

func TestRunXKeenCommandLimitsHungHook(t *testing.T) {
	script := filepath.Join(t.TempDir(), "xkeen")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 30 &\nwait\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := runXKeenCommand(ctx, script, "-stop")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hung XKeen returned %v; want deadline exceeded", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("hung XKeen returned after %v", took)
	}
}

func TestHardSyncProgressAfterError(t *testing.T) {
	for _, tc := range []struct {
		name         string
		stage        string
		mayBeStopped bool
		applyStarted bool
		routeSettled bool
		wantJournal  bool
	}{
		{name: "restart verified and download failed", stage: "applying"},
		{name: "restart not verified", stage: "starting_xkeen", mayBeStopped: true, wantJournal: true},
		{name: "application attempted, transaction or runtime uncertain", stage: "applying", applyStarted: true, wantJournal: true},
		{name: "application failed with complete routing verified", stage: "applying", applyStarted: true, routeSettled: true},
		{name: "production process uncertain", stage: "applying", mayBeStopped: true, applyStarted: true, wantJournal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := hw.New(hw.Config{StateDir: filepath.Join(t.TempDir(), "state")})
			if err := e.RecordHardSync(tc.stage, tc.mayBeStopped, ""); err != nil {
				t.Fatal(err)
			}
			cause := errors.New("hard-sync failed")
			if err := finishHardSyncProgress(e, cause, tc.stage, tc.mayBeStopped, tc.applyStarted, tc.routeSettled); !errors.Is(err, cause) {
				t.Fatalf("lost original failure: %v", err)
			}
			progress, err := e.HardSyncProgress()
			if err != nil || (progress != nil) != tc.wantJournal {
				t.Fatalf("unexpected recovery journal: %+v, %v", progress, err)
			}
			if progress != nil && (progress.Stage != "failed" || progress.XKeenMayBeStopped != tc.mayBeStopped) {
				t.Fatalf("incorrect recovery state: %+v", progress)
			}
		})
	}
}
