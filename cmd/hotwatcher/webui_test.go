package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	hw "local/xkeen-hot-watcher/internal/hotwatcher"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebUIPublicAssetsRevalidateWithoutCachingAPI(t *testing.T) {
	const host = "127.0.0.1:8787"
	w := &webUI{hosts: map[string]bool{host: true}}
	handler := w.handler()
	get := func(path, etag string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
		req.Header.Set("If-None-Match", etag)
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	const path = "/assets/hotwatcher-flags.woff2"
	first := get(path, "")
	etag := first.Header().Get("ETag")
	if first.Code != http.StatusOK || etag == "" || first.Body.Len() == 0 || first.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("wrong font response: %d, %d bytes, %v", first.Code, first.Body.Len(), first.Header())
	}
	cached := get(path, etag)
	if cached.Code != http.StatusNotModified || cached.Body.Len() != 0 || cached.Header().Get("ETag") != etag {
		t.Fatalf("wrong revalidation response: %d, %d bytes, %v", cached.Code, cached.Body.Len(), cached.Header())
	}
	api := get("/api/overview", etag)
	if api.Code != http.StatusUnauthorized || api.Header().Get("Cache-Control") != "no-store" || api.Header().Get("ETag") != "" {
		t.Fatalf("wrong API cache policy: %d, %v", api.Code, api.Header())
	}
}

func TestWebUIRequiresSessionAndCSRFToEditSites(t *testing.T) {
	c := hw.Defaults()
	root := t.TempDir()
	c.StateDir = filepath.Join(root, "state")
	c.AllowLiveProbes = true
	c.ConfigDir = filepath.Join(root, "configs")
	c.SubscriptionURLFile = filepath.Join(root, "subscription.url")
	if err := os.MkdirAll(c.ConfigDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.APIURLPath(), []byte(`{"api":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	w, err := newWebUI(c, hw.New(c))
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(c.StateDir, "webui-token")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("web token permissions: %v, %v", info, err)
	}
	handler := w.handler()
	call := func(method, path string, body []byte, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://"+c.WebUIListen+path, bytes.NewReader(body))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-HW-CSRF", csrf)
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	if got := call("PUT", "/api/sites", []byte(`{"sites":["example.com"]}`), nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated edit accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/key-priority", []byte(`{"tag":"main--VL--hw-test","priority":80}`), nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated key priority edit accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/probe-mode", []byte(`{"economy_checks":false}`), nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated probe mode edit accepted: %d", got.Code)
	}
	if got := call("POST", "/api/emergency", []byte(`{"uri":"vless://secret"}`), nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated emergency action accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/update/policy", []byte(`{"policy":"minor"}`), nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated updater edit accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/update/pin", []byte(`{"version":"0.3.4"}`), nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated updater pin accepted: %d", got.Code)
	}
	if got := call("GET", "/api/dns", nil, nil, ""); got.Code != 401 {
		t.Fatalf("unauthenticated DNS status accepted: %d", got.Code)
	}
	if got := call("GET", "/api/activity", nil, nil, ""); got.Code != 401 {
		t.Fatalf("unauthenticated activity status accepted: %d", got.Code)
	}
	if got := call("POST", "/api/activity/stop", nil, nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated background stop accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/subscription-url", []byte(`{"url":"https://example.com/sub"}`), nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated subscription edit accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/token", []byte(`{"current":"old","new":"new"}`), nil, ""); got.Code != 403 {
		t.Fatalf("unauthenticated token edit accepted: %d", got.Code)
	}
	if got := call("POST", "/api/login", []byte(`{"token":"wrong"}`), nil, ""); got.Code != 401 {
		t.Fatalf("bad token accepted: %d", got.Code)
	}
	login := call("POST", "/api/login", []byte(`{"token":"`+w.token+`"}`), nil, "")
	if login.Code != 200 || len(login.Result().Cookies()) != 1 {
		t.Fatalf("login failed: %d %s", login.Code, login.Body.String())
	}
	var session struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &session); err != nil || session.CSRF == "" {
		t.Fatalf("missing CSRF token: %v", err)
	}
	cookie := login.Result().Cookies()[0]
	if got := call("PUT", "/api/key-priority", []byte(`{"tag":"main--VL--hw-test","priority":80}`), cookie, ""); got.Code != 403 {
		t.Fatalf("key priority edit accepted without CSRF: %d", got.Code)
	}
	for _, invalid := range []string{"-1", "101", "2.5", "null"} {
		body := []byte(`{"tag":"main--VL--hw-test","priority":` + invalid + `}`)
		if got := call("PUT", "/api/key-priority", body, cookie, session.CSRF); got.Code != 400 {
			t.Fatalf("invalid key priority %s returned %d", invalid, got.Code)
		}
	}
	w.mu.Lock()
	w.job = webJob{ID: 7, Action: "startup-check", State: "running", Message: "private-progress-description", StartedAt: time.Now().Add(-65 * time.Second), Result: "private-result"}
	w.mu.Unlock()
	readActivity := func() (struct {
		Lock struct {
			Busy bool `json:"busy"`
		} `json:"lock"`
		Message string `json:"message"`
		WebJob  *struct {
			Action         string `json:"action"`
			ElapsedSeconds int64  `json:"elapsed_seconds"`
		} `json:"web_job"`
	}, string) {
		got := call("GET", "/api/activity", nil, cookie, "")
		if got.Code != 200 {
			t.Fatalf("activity request failed: %d %s", got.Code, got.Body.String())
		}
		var activity struct {
			Lock struct {
				Busy bool `json:"busy"`
			} `json:"lock"`
			Message string `json:"message"`
			WebJob  *struct {
				Action         string `json:"action"`
				ElapsedSeconds int64  `json:"elapsed_seconds"`
			} `json:"web_job"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &activity); err != nil {
			t.Fatal(err)
		}
		return activity, got.Body.String()
	}
	activity, body := readActivity()
	if activity.Lock.Busy || activity.WebJob == nil || activity.WebJob.Action != "startup-check" || activity.WebJob.ElapsedSeconds < 60 || strings.Contains(activity.Message, "нет") {
		t.Fatalf("unlocked web job reported idle: %s", body)
	}
	if strings.Contains(body, "private-progress-description") || strings.Contains(body, "private-result") {
		t.Fatalf("activity response leaked job details: %s", body)
	}
	if err := hw.WithLockNamed(c, "background sync", func() error {
		activity, body := readActivity()
		if !activity.Lock.Busy || activity.WebJob == nil {
			t.Fatalf("lock holder or waiting web job hidden: %s", body)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.job.State = "succeeded"
	w.mu.Unlock()
	activity, _ = readActivity()
	if activity.WebJob != nil {
		t.Fatal("completed web job still reported active")
	}
	if got := call("PUT", "/api/sites", []byte(`{"sites":["example.com"]}`), cookie, ""); got.Code != 403 {
		t.Fatalf("edit without CSRF accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/probe-mode", []byte(`{"economy_checks":false}`), cookie, ""); got.Code != 403 {
		t.Fatalf("probe mode edit without CSRF accepted: %d", got.Code)
	}
	if got := call("POST", "/api/activity/stop", nil, cookie, ""); got.Code != 403 {
		t.Fatalf("background stop without CSRF accepted: %d", got.Code)
	}
	if got := call("POST", "/api/activity/stop", nil, cookie, session.CSRF); got.Code != 200 {
		t.Fatalf("background stop failed: %d %s", got.Code, got.Body.String())
	}
	if paused, err := hw.BackgroundPaused(c); err != nil || !paused {
		t.Fatalf("background pause not saved: %v %v", paused, err)
	}
	if got := call("POST", "/api/activity/resume", nil, cookie, session.CSRF); got.Code != 200 {
		t.Fatalf("background resume failed: %d %s", got.Code, got.Body.String())
	}
	if got := call("PUT", "/api/probe-mode", []byte(`{"economy_checks":false}`), cookie, session.CSRF); got.Code != 409 {
		t.Fatalf("probe mode setting failed: %d %s", got.Code, got.Body.String())
	}
	if enabled, err := c.EconomyChecks(); err != nil || !enabled {
		t.Fatalf("probe mode setting not persisted: %v, %v", enabled, err)
	}
	if got := call("PUT", "/api/probe-mode", []byte(`{"economy_checks":true}`), cookie, session.CSRF); got.Code != 200 {
		t.Fatalf("probe mode setting failed: %d %s", got.Code, got.Body.String())
	}
	for _, auth := range []struct {
		cookie *http.Cookie
		csrf   string
		code   int
	}{{nil, "", 403}, {cookie, "", 403}, {cookie, session.CSRF, 200}} {
		if got := call("PUT", "/api/url-monitor", []byte(`{"enabled":false}`), auth.cookie, auth.csrf); got.Code != auth.code {
			t.Fatalf("monitor auth status %d want %d", got.Code, auth.code)
		}
	}
	if status, err := hw.New(c).URLMonitorStatus(); err != nil || status.Enabled {
		t.Fatalf("monitor setting not persisted: %+v %v", status, err)
	}
	if got := call("POST", "/api/emergency", []byte(`{"uri":"vless://secret"}`), cookie, ""); got.Code != 403 {
		t.Fatalf("emergency without CSRF accepted: %d", got.Code)
	}
	if got := call("POST", "/api/action", []byte(`{"action":"update-install"}`), cookie, ""); got.Code != 403 {
		t.Fatalf("update install without CSRF accepted: %d", got.Code)
	}
	if got := call("POST", "/api/action", []byte(`{"action":"dns-on"}`), cookie, ""); got.Code != 403 {
		t.Fatalf("DNS change without CSRF accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/update/pin", []byte(`{"version":"0.3.4"}`), cookie, ""); got.Code != 403 {
		t.Fatalf("update pin without CSRF accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/subscription-url", []byte(`{"url":"https://example.com/sub"}`), cookie, ""); got.Code != 403 {
		t.Fatalf("subscription edit without CSRF accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/token", []byte(`{"current":"old","new":"new"}`), cookie, ""); got.Code != 403 {
		t.Fatalf("token edit without CSRF accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/sites", []byte(`{"sites":["http://example.com"]}`), cookie, session.CSRF); got.Code != 400 {
		t.Fatalf("unsafe site accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/sites", []byte(`{"sites":["example.com","github.com"]}`), cookie, session.CSRF); got.Code != 200 {
		t.Fatalf("valid site update failed: %d %s", got.Code, got.Body.String())
	}
	if got := call("GET", "/api/dns", nil, cookie, ""); got.Code != 200 || !strings.Contains(got.Body.String(), `"managed":false`) {
		t.Fatalf("DNS status failed: %d %s", got.Code, got.Body.String())
	}
	if got := call("PUT", "/api/subscription-url", []byte(`{"url":"http://example.com/sub"}`), cookie, session.CSRF); got.Code != 400 {
		t.Fatalf("insecure subscription URL accepted: %d", got.Code)
	}
	privateURL := "https://example.com/private-subscription-token"
	if got := call("PUT", "/api/subscription-url", []byte(`{"url":"`+privateURL+`"}`), cookie, session.CSRF); got.Code != 200 || strings.Contains(got.Body.String(), privateURL) {
		t.Fatalf("subscription URL save failed or leaked URL: %d %s", got.Code, got.Body.String())
	}
	if saved, err := c.URL(); err != nil || saved != privateURL {
		t.Fatalf("subscription URL not saved: %q, %v", saved, err)
	}
	sites, err := w.engine.URLTestSites()
	if err != nil || len(sites) != 2 || sites[0] != "https://example.com/" {
		t.Fatalf("Web UI did not apply site list: %v, %v", sites, err)
	}
	lanRequest := httptest.NewRequest("POST", "http://"+c.WebUILANListen+"/api/login", strings.NewReader(`{"token":"`+w.token+`"}`))
	lanRequest.Header.Set("Content-Type", "application/json")
	lanLogin := httptest.NewRecorder()
	handler.ServeHTTP(lanLogin, lanRequest)
	if lanLogin.Code != 200 {
		t.Fatalf("LAN host rejected: %d %s", lanLogin.Code, lanLogin.Body.String())
	}
	var lanSession struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(lanLogin.Body.Bytes(), &lanSession); err != nil || lanSession.CSRF == "" {
		t.Fatalf("LAN login missing CSRF: %v", err)
	}
	lanEdit := httptest.NewRequest("PUT", "http://"+c.WebUILANListen+"/api/sites", strings.NewReader(`{"sites":["http://example.com"]}`))
	lanEdit.Header.Set("Content-Type", "application/json")
	lanEdit.Header.Set("Origin", "http://"+c.WebUILANListen)
	lanEdit.Header.Set("X-HW-CSRF", lanSession.CSRF)
	lanEdit.AddCookie(lanLogin.Result().Cookies()[0])
	lanEditResponse := httptest.NewRecorder()
	handler.ServeHTTP(lanEditResponse, lanEdit)
	if lanEditResponse.Code != 400 {
		t.Fatalf("LAN CSRF validation failed: %d %s", lanEditResponse.Code, lanEditResponse.Body.String())
	}
	oldToken := w.token
	newToken := "new-private-panel-token-2026"
	if err := setWebToken(c, "short"); err == nil {
		t.Fatal("short token accepted")
	}
	if got := call("PUT", "/api/token", []byte(`{"current":"wrong","new":"`+newToken+`"}`), cookie, session.CSRF); got.Code != 403 {
		t.Fatalf("wrong current token accepted: %d", got.Code)
	}
	if got := call("PUT", "/api/token", []byte(`{"current":"`+oldToken+`","new":"`+newToken+`"}`), cookie, session.CSRF); got.Code != 200 || strings.Contains(got.Body.String(), newToken) {
		t.Fatalf("token change failed or leaked token: %d %s", got.Code, got.Body.String())
	}
	if got := call("GET", "/api/session", nil, cookie, ""); got.Code != 200 || !strings.Contains(got.Body.String(), `"authenticated":false`) {
		t.Fatalf("old session stayed valid after token change: %d %s", got.Code, got.Body.String())
	}
	if got := call("POST", "/api/login", []byte(`{"token":"`+oldToken+`"}`), nil, ""); got.Code != 401 {
		t.Fatalf("old token stayed valid: %d %s", got.Code, got.Body.String())
	}
	if got := call("POST", "/api/login", []byte(`{"token":"`+newToken+`"}`), nil, ""); got.Code != 200 {
		t.Fatalf("new token login failed: %d %s", got.Code, got.Body.String())
	}
}

func TestWebUISessionLimitPrunesExpiredAndOldest(t *testing.T) {
	c := hw.Defaults()
	c.StateDir = filepath.Join(t.TempDir(), "state")
	w, err := newWebUI(c, hw.New(c))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	w.sessions["expired"] = webSession{Expires: now.Add(-time.Minute)}
	for i := range maxWebSessions {
		id := fmt.Sprintf("%064x", i)
		w.sessions[id] = webSession{Expires: now.Add(time.Hour + time.Duration(i)*time.Second), Token: w.token}
	}
	login := httptest.NewRequest("POST", "http://"+c.WebUIListen+"/api/login", strings.NewReader(`{"token":"`+w.token+`"}`))
	login.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	w.handler().ServeHTTP(response, login)
	if response.Code != http.StatusOK || len(response.Result().Cookies()) != 1 {
		t.Fatalf("login failed: status %d", response.Code)
	}
	if len(w.sessions) != maxWebSessions {
		t.Fatalf("got %d sessions, want %d", len(w.sessions), maxWebSessions)
	}
	for _, id := range []string{"expired", strings.Repeat("0", 64)} {
		if _, ok := w.sessions[id]; ok {
			t.Fatalf("old session still present: %s", id)
		}
	}
	if _, ok := w.sessions[response.Result().Cookies()[0].Value]; !ok {
		t.Fatal("new login session was not retained")
	}
}

func TestWebUIConcurrentTokenRotationsApplyOnlyOnce(t *testing.T) {
	c := hw.Defaults()
	c.StateDir = filepath.Join(t.TempDir(), "state")
	w, err := newWebUI(c, hw.New(c))
	if err != nil {
		t.Fatal(err)
	}
	oldToken := w.token
	id, csrf := strings.Repeat("a", 64), strings.Repeat("b", 64)
	w.sessions[id] = webSession{CSRF: csrf, Token: oldToken, Expires: time.Now().Add(time.Hour)}
	handler := w.handler()
	type outcome struct {
		code  int
		token string
	}
	start := make(chan struct{})
	done := make(chan outcome, 2)
	for _, next := range []string{"first-replacement-token", "second-replacement-token"} {
		go func() {
			request := httptest.NewRequest("PUT", "http://"+c.WebUIListen+"/api/token", strings.NewReader(`{"current":"`+oldToken+`","new":"`+next+`"}`))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-HW-CSRF", csrf)
			request.AddCookie(&http.Cookie{Name: "hw_session", Value: id})
			response := httptest.NewRecorder()
			<-start
			handler.ServeHTTP(response, request)
			done <- outcome{code: response.Code, token: next}
		}()
	}
	close(start)
	first, second := <-done, <-done
	if first.code != http.StatusOK {
		first, second = second, first
	}
	if first.code != http.StatusOK || second.code != http.StatusForbidden {
		t.Fatalf("competing rotations returned %d and %d", first.code, second.code)
	}
	persisted, err := webToken(c)
	if err != nil || persisted != first.token || w.token != persisted || len(w.sessions) != 0 {
		t.Fatalf("rotation did not keep the winning token and invalidate sessions: %v", err)
	}
}

func TestBusyOperationErrorNamesCurrentTask(t *testing.T) {
	c := hw.Defaults()
	c.StateDir = filepath.Join(t.TempDir(), "state")
	w := &webUI{config: c}
	if err := hw.WithLockNamed(c, "background sync", func() error {
		message := w.busyOperationError().Error()
		if !strings.Contains(message, "background sync") || !strings.Contains(message, "PID") {
			t.Fatalf("busy error omitted active task: %s", message)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestWebUIActionAllowlist(t *testing.T) {
	for _, action := range []string{"dns-test", "dns-verify", "dns-on", "dns-off", "doctor", "doctor-network", "plan", "keys-check", "adopt", "reconcile", "gc", "recover", "abort", "hold-on", "hold-off", "url-migrate", "update-auto", "update-disable", "update-pause-on", "update-pause-off", "update-download", "update-retry"} {
		if !webActionAllowed(action) {
			t.Fatalf("missing WebUI action: %s", action)
		}
	}
	for _, action := range []string{"hard-sync", "start", "stop", "update-rollback", "", "dns-restart"} {
		if webActionAllowed(action) {
			t.Fatalf("unexpected WebUI action: %s", action)
		}
	}
}
