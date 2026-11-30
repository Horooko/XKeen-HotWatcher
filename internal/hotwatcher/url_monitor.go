package hotwatcher

import (
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const URLMonitorInterval = 15 * time.Second

type URLMonitor struct {
	Enabled         bool                  `json:"enabled"`
	IntervalSeconds int                   `json:"interval_seconds"`
	Site            string                `json:"site,omitempty"`
	Tag             string                `json:"tag,omitempty"`
	CheckedAt       time.Time             `json:"checked_at,omitempty"`
	NextAt          time.Time             `json:"next_at,omitempty"`
	State           string                `json:"state"`
	Message         string                `json:"message"`
	CheckedKeys     int                   `json:"checked_keys"`
	TotalKeys       int                   `json:"total_keys"`
	SwitchedTo      string                `json:"switched_to,omitempty"`
	Remaining       []string              `json:"remaining,omitempty"`
	Sites           []string              `json:"sites,omitempty"`
	Results         []URLMonitorKeyResult `json:"results,omitempty"`
}
type URLMonitorKeyResult struct {
	Tag  string `json:"tag"`
	Name string `json:"name"`
	OK   bool   `json:"ok"`
}

func (e *Engine) monitorPath() string { return filepath.Join(e.C.StateDir, "url-monitor.json") }
func (e *Engine) monitorSettingPath() string {
	return filepath.Join(e.C.StateDir, "url-monitor-setting.json")
}
func (e *Engine) URLMonitorStatus() (URLMonitor, error) {
	m := URLMonitor{Enabled: true, IntervalSeconds: 15, State: "waiting", Message: "Ожидание фоновой проверки"}
	if err := mustJSON(e.monitorPath(), &m); err != nil && !os.IsNotExist(err) {
		return m, errors.New("не удалось прочитать состояние URL Test")
	}
	setting := struct {
		Enabled bool `json:"enabled"`
	}{true}
	if err := mustJSON(e.monitorSettingPath(), &setting); err != nil && !os.IsNotExist(err) {
		return m, errors.New("не удалось прочитать настройку URL Test")
	}
	m.Enabled, m.IntervalSeconds = setting.Enabled, 15
	if !m.Enabled {
		m.State, m.Message = "disabled", "Фоновый URL Test выключен"
	}
	return m, nil
}
func (e *Engine) SetURLMonitor(enabled bool) error {
	if err := privateDir(e.C.StateDir); err != nil {
		return err
	}
	return atomicWrite(e.monitorSettingPath(), encode(struct {
		Enabled bool `json:"enabled"`
	}{enabled}), 0600)
}
func (e *Engine) saveMonitor(m URLMonitor) error {
	return writeAtomic(e.monitorPath(), encode(m), 0600, false)
}

// URLMonitorTick must run under the common operation lock. Slow checks never
// overlap; overdue ticks are skipped without building a queue. Failed sites
// trigger a confirmed, same-site sweep; failures of every key never switch.
func (e *Engine) URLMonitorTick() (resultErr error) {
	m, err := e.URLMonitorStatus()
	if err != nil || !m.Enabled {
		return err
	}
	if e.Now().Before(m.NextAt) {
		return nil
	}
	if err := e.stopIfRequested(); err != nil {
		return err
	}
	if e.held() {
		return nil
	}
	if err := e.ensureSubscriptionMode(); err != nil {
		return err
	}
	if e.pending() {
		return errors.New("URL Test ожидает завершения транзакции")
	}
	s, err := e.state()
	if err != nil {
		return err
	}
	if s == nil {
		return nil
	}
	sites, err := e.URLTestSites()
	if err != nil {
		return err
	}
	// Editing the site list invalidates the old round immediately.
	if !slices.Equal(m.Sites, sites) {
		m.Remaining = nil
		m.Sites = slices.Clone(sites)
	}
	if len(m.Remaining) == 0 {
		m.Remaining = slices.Clone(sites)
		rand.Shuffle(len(m.Remaining), func(i, j int) { m.Remaining[i], m.Remaining[j] = m.Remaining[j], m.Remaining[i] })
	}
	m.Site, m.Remaining = m.Remaining[0], m.Remaining[1:]
	m.Tag, m.CheckedAt, m.NextAt = s.Selected, e.Now(), time.Time{}
	m.State, m.Message = "checking", "Проверяю случайный сайт через текущий ключ"
	m.CheckedKeys, m.TotalKeys, m.SwitchedTo, m.Results = 0, 1, "", nil
	if err := e.saveMonitor(m); err != nil {
		return err
	}
	defer func() {
		m.NextAt = m.CheckedAt.Add(URLMonitorInterval)
		if !m.NextAt.After(e.Now()) {
			m.NextAt = e.Now().Add(URLMonitorInterval)
		}
		if resultErr != nil {
			m.State, m.Message = "error", "Проверка прервана; текущий выбор сохранён. Проверьте состояние операций."
		}
		resultErr = errors.Join(resultErr, e.saveMonitor(m))
	}()
	node, ok := findNode(s.Active, s.Selected)
	if !ok {
		return errors.New("selected key missing")
	}
	if _, err := e.R.List(); err != nil {
		return err
	}
	bal, err := e.R.Balance()
	if err != nil {
		return err
	}
	if bal.Override != s.Selected {
		return errors.New("live selection differs; reconcile required")
	}
	if _, err := e.checkDisk(s); err != nil {
		return err
	}
	// Keep each background request short. Temporary handlers are still removed
	// by the runtime even when an HTTPS request times out.
	runtime := e.R
	switch x := runtime.(type) {
	case Xray:
		x.C.ProbeTimeoutSeconds = 4
		x.C.APITimeoutSeconds = 3
		runtime = x
	case *Xray:
		copy := *x
		copy.C.ProbeTimeoutSeconds = 4
		copy.C.APITimeoutSeconds = 3
		runtime = &copy
	}
	interrupted := func() error {
		if err := e.stopIfRequested(); err != nil {
			return err
		}
		current, err := e.URLMonitorStatus()
		if err != nil {
			return err
		}
		if !current.Enabled {
			return errors.New("URL Test выключен")
		}
		if info, err := os.Stat(filepath.Join(e.C.StateDir, "url-monitor-yield")); err == nil && !info.ModTime().Before(m.CheckedAt) {
			return errors.New("ручная операция имеет приоритет")
		}
		return nil
	}
	check := func(n Node) bool {
		report, err := runtime.URLTest(n, []string{m.Site})
		return err == nil && report.Passed && len(report.Results) == 1 && report.Results[0].OK
	}
	if check(node) {
		m.State, m.Message, m.CheckedKeys = "ok", "Сайт доступен через текущий ключ", 1
		return nil
	}
	// Confirm the current key's error before looking for a replacement.
	if err := interrupted(); err != nil {
		return err
	}
	if check(node) {
		m.State, m.Message, m.CheckedKeys = "ok", "Повторная проверка прошла; ключ сохранён", 1
		return nil
	}
	m.State, m.Message, m.TotalKeys = "scanning", "Ошибка повторилась; проверяю этот сайт через все ключи", len(s.Active)
	m.CheckedKeys = 1
	m.Results = append(m.Results, URLMonitorKeyResult{Tag: node.Tag, Name: safeLabel(node.Name), OK: false})
	if err := e.saveMonitor(m); err != nil {
		return err
	}
	var replacements []Node
	for _, candidate := range s.Active {
		if candidate.Tag == s.Selected {
			continue
		}
		if err := interrupted(); err != nil {
			return err
		}
		passed := check(candidate)
		m.CheckedKeys++
		m.Results = append(m.Results, URLMonitorKeyResult{Tag: candidate.Tag, Name: safeLabel(candidate.Name), OK: passed})
		if passed {
			replacements = append(replacements, candidate)
		}
		if err := e.saveMonitor(m); err != nil {
			return err
		}
	}
	if len(replacements) == 0 {
		m.State, m.Message = "unavailable", "Сайт не открылся ни через один ключ; текущий ключ сохранён"
		return nil
	}
	// The sweep may be long: recheck candidates before committing. If the
	// first one has degraded, another passing candidate may still be usable.
	slices.SortStableFunc(replacements, func(a, b Node) int {
		if a.Emergency == b.Emergency {
			return 0
		}
		if a.Emergency {
			return 1
		}
		return -1
	})
	for _, candidate := range replacements {
		if err := interrupted(); err != nil {
			return err
		}
		if !check(candidate) {
			continue
		}
		if err := interrupted(); err != nil {
			return err
		}
		if err := e.selectNode(candidate.Tag, true, false); err != nil {
			return err
		}
		m.SwitchedTo, m.State, m.Message = candidate.Tag, "switched", "Выбран ключ, через который сайт доступен: "+safeLabel(candidate.Name)
		e.event("url_monitor_switched", map[string]any{"from": s.Selected, "to": candidate.Tag, "site": m.Site})
		return nil
	}
	m.State, m.Message = "unavailable", "Кандидаты не прошли повторную проверку; текущий ключ сохранён"
	return nil
}

// Called before queuing a manual action so a long background sweep yields at
// the next request boundary. Old markers cannot interrupt a later sweep.
func (e *Engine) YieldURLMonitor() error {
	return writeAtomic(filepath.Join(e.C.StateDir, "url-monitor-yield"), []byte("manual request\n"), 0600, false)
}
