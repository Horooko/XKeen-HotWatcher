package hotwatcher

import (
	"encoding/json"
	"errors"
	"strings"
)

type DNSRouteProbe struct {
	Checked   bool     `json:"checked"`
	Success   bool     `json:"success"`
	LatencyMS *float64 `json:"latency_ms,omitempty"`
	Reason    string   `json:"reason,omitempty"`
}

type DNSVerification struct {
	ConfigFile    string        `json:"config_file"`
	Managed       bool          `json:"managed"`
	ProductionAPI bool          `json:"production_api_reachable"`
	Direct        DNSRouteProbe `json:"direct"`
	SelectedVLESS DNSRouteProbe `json:"selected_vless"`
	SelectedTag   string        `json:"selected_tag,omitempty"`
	Scope         string        `json:"scope"`
}

func dnsBypassesRouting(dns map[string]json.RawMessage) bool {
	var servers []string
	if json.Unmarshal(dns["servers"], &servers) != nil || len(servers) == 0 {
		return false
	}
	for _, server := range servers {
		server = strings.ToLower(strings.TrimSpace(server))
		if server != "localhost" && !strings.HasPrefix(server, "https+local://") && !strings.HasPrefix(server, "tcp+local://") && !strings.HasPrefix(server, "quic+local://") {
			return false
		}
	}
	return true
}

// DNSVerify inspects settings and API without starting a second core. Direct
// DoH checks remain available through DNSTest; they do not verify loaded DNS.
func (e *Engine) DNSVerify() (DNSVerification, error) {
	result := DNSVerification{Scope: "Настройки DNS на диске и API основного Xray; сетевые DNS-маршруты не проверены"}
	src, err := findDNSSource(e.C)
	if err != nil {
		return result, err
	}
	if src.created {
		return result, errors.New("DNS-фрагмент Xray отсутствует")
	}
	result.ConfigFile = src.path
	status, err := e.DNSStatus()
	if err != nil {
		return result, err
	}
	result.Managed = status.Managed
	_, err = e.R.List()
	result.ProductionAPI = err == nil
	result.Direct.Reason = "Для прямой проверки используйте «Проверить DoH»; загруженная DNS-конфигурация не проверена"
	result.SelectedVLESS.Reason = "Проверка отдельным Xray удалена; DNS-маршрут выбранного ключа не проверен"
	if dnsBypassesRouting(src.dns) {
		result.SelectedVLESS.Reason = "Локальный DNS-режим обходит выбранный VLESS"
	}
	return result, nil
}
