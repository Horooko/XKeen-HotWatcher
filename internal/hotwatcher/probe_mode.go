package hotwatcher

import "errors"

// Compatibility for older clients. A second core is no longer supported;
// saved probe-mode.json and allow_live_probes cannot enable one.
func (c Config) EconomyChecks() (bool, error) { return true, nil }
func (e *Engine) SetEconomyChecks(enabled bool) error {
	if !enabled {
		return errors.New("проверки доступны только через основной Xray; второй процесс отключён")
	}
	return nil
}
