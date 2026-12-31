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
	Enabled          bool                  `json:"enabled"`
	IntervalSeconds  int                   `json:"interval_seconds"`
	Site             string                `json:"site,omitempty"`
	ConfirmationSite string                `json:"confirmation_site,omitempty"`
	Tag              string                `json:"tag,omitempty"`
	CheckedAt        time.Time             `json:"checked_at,omitempty"`
	NextAt           time.Time             `json:"next_at,omitempty"`
	State            string                `json:"state"`
	Message          string                `json:"message"`
	CheckedKeys      int                   `json:"checked_keys"`
	TotalKeys        int                   `json:"total_keys"`
	SwitchedTo       string                `json:"switched_to,omitempty"`
	Remaining        []string              `json:"remaining,omitempty"`
	Sites            []string              `json:"sites,omitempty"`
	Results          []URLMonitorKeyResult `json:"results,omitempty"`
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
// overlap; overdue ticks are skipped without building a queue. Automatic
// failover requires a confirmed failure on two distinct sites.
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
	// Site edits, a new route and stale sweep progress start a fresh round.
	sameSites := slices.Equal(m.Sites, sites)
	resume := sameSites && m.State == "scanning" && m.ConfirmationSite != "" && m.Tag == s.Selected && !m.NextAt.IsZero() &&
		e.Now().Sub(m.NextAt) < time.Minute && m.TotalKeys == len(s.Active) && len(m.Results) > 0
	checkedTags := make(map[string]bool, len(m.Results))
	if resume {
		for _, result := range m.Results {
			if _, ok := findNode(s.Active, result.Tag); !ok || checkedTags[result.Tag] {
				resume = false
				break
			}
			checkedTags[result.Tag] = true
		}
	}
	if !resume {
		if !sameSites {
			m.Remaining = nil
			m.Sites = slices.Clone(sites)
		}
		if len(m.Remaining) == 0 {
			m.Remaining = slices.Clone(sites)
			rand.Shuffle(len(m.Remaining), func(i, j int) { m.Remaining[i], m.Remaining[j] = m.Remaining[j], m.Remaining[i] })
		}
		m.Site, m.Remaining = m.Remaining[0], m.Remaining[1:]
		m.ConfirmationSite = ""
		m.State, m.Message = "checking", "Проверяю случайный сайт через текущий ключ"
		m.CheckedKeys, m.TotalKeys, m.SwitchedTo, m.Results = 0, 1, "", nil
		clear(checkedTags)
	}
	m.Tag, m.CheckedAt, m.NextAt = s.Selected, e.Now(), time.Time{}
	if err := e.saveMonitor(m); err != nil {
		return err
	}
	defer func() {
		m.NextAt = m.CheckedAt.Add(URLMonitorInterval)
		if !m.NextAt.After(e.Now()) {
			m.NextAt = e.Now().Add(URLMonitorInterval)
		}
		if m.State == "scanning" && resultErr == nil {
			m.NextAt = e.Now().Add(3 * time.Second)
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
	probe := func(n Node, sites []string) (int, error) {
		report, err := runtime.URLTest(n, sites)
		if err != nil {
			return 0, err
		}
		if len(report.Results) != len(sites) {
			return 0, errors.New("URL Test не вернул результаты проверки")
		}
		passed := 0
		for _, result := range report.Results {
			if !result.Completed {
				return 0, errors.New("URL Test не завершил проверку сайтов")
			}
			if result.OK {
				passed++
			}
		}
		return passed, nil
	}
	primary := []string{m.Site}
	passed, err := probe(node, primary)
	if err != nil {
		return err
	}
	if passed > 0 {
		m.State, m.Message, m.CheckedKeys, m.TotalKeys, m.Results = "ok", "Сайт доступен через текущий ключ", 1, 1, nil
		return nil
	}
	if len(sites) < 2 {
		m.State, m.Message, m.CheckedKeys = "site-failed", "Сайт не ответил. Для автоматической смены нужны проверки двух сайтов", 1
		return nil
	}
	if err := interrupted(); err != nil {
		return err
	}
	if m.ConfirmationSite == "" {
		for _, site := range sites {
			if site != m.Site {
				m.ConfirmationSite = site
				break
			}
		}
	}
	confirmation := []string{m.Site, m.ConfirmationSite}
	passed, err = probe(node, confirmation)
	if err != nil {
		return err
	}
	if passed == len(confirmation) {
		m.State, m.Message, m.CheckedKeys, m.TotalKeys, m.Results = "ok", "Повторная проверка прошла. Текущий ключ сохранён", 1, 1, nil
		return nil
	}
	if passed > 0 {
		m.State, m.Message, m.CheckedKeys, m.TotalKeys, m.Results = "site-failed", "Хотя бы один сайт ответил. Текущий ключ сохранён", 1, 1, nil
		return nil
	}
	if !resume {
		m.State, m.Message, m.TotalKeys = "scanning", "Два сайта не ответили. Ищу рабочий ключ", len(s.Active)
		m.CheckedKeys = 1
		m.Results = append(m.Results, URLMonitorKeyResult{Tag: node.Tag, Name: safeLabel(node.Name), OK: false})
		checkedTags[node.Tag] = true
		if err := e.saveMonitor(m); err != nil {
			return err
		}
	}
	ordered, err := e.rankedKeys(s.Active)
	if err != nil {
		return err
	}
	attempts := 0
	for _, candidate := range ordered {
		if candidate.Tag == s.Selected || checkedTags[candidate.Tag] {
			continue
		}
		if err := interrupted(); err != nil {
			return err
		}
		// Release the operation lock between chunks so an outage on one site
		// cannot hold up edits or sync while every key is checked.
		if attempts == 4 || (attempts > 0 && e.Now().Sub(m.CheckedAt) >= 15*time.Second) {
			m.Message = "Остальные ключи проверю в следующем цикле"
			return nil
		}
		attempts++
		passedCount, probeErr := probe(candidate, confirmation)
		passed := probeErr == nil && passedCount == len(confirmation)
		if passed {
			if err := interrupted(); err != nil {
				return err
			}
			passedCount, probeErr = probe(candidate, confirmation)
			passed = probeErr == nil && passedCount == len(confirmation)
		}
		m.CheckedKeys++
		m.Results = append(m.Results, URLMonitorKeyResult{Tag: candidate.Tag, Name: safeLabel(candidate.Name), OK: passed})
		if !passed {
			if err := e.saveMonitor(m); err != nil {
				return err
			}
			continue
		}
		if err := interrupted(); err != nil {
			return err
		}
		if err := e.applySelection(candidate.Tag, false, false, false); err != nil {
			return err
		}
		m.SwitchedTo, m.State, m.Message = candidate.Tag, "switched", "Оба сайта доступны через новый ключ: "+safeLabel(candidate.Name)
		e.event("url_monitor_switched", map[string]any{"from": s.Selected, "to": candidate.Tag, "site": m.Site, "confirmation_site": m.ConfirmationSite})
		return nil
	}
	m.State, m.Message = "unavailable", "Ключ, через который отвечают оба сайта, не найден. Текущий выбор сохранён"
	return nil
}

// Called before queuing a manual action so a long background sweep yields at
// the next request boundary. Old markers cannot interrupt a later sweep.
func (e *Engine) YieldURLMonitor() error {
	return writeAtomic(filepath.Join(e.C.StateDir, "url-monitor-yield"), []byte("manual request\n"), 0600, false)
}
