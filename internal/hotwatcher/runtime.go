package hotwatcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type Balance struct {
	Override string   `json:"override"`
	Selected []string `json:"selected"`
}
type Runtime interface {
	List() (map[string]bool, error)
	Balance() (Balance, error)
	Add(Node) error
	Remove(string) error
	Override(string) error
	Validate([]Node, string) error
	Probe(Node) error
	ProbeLatency(Node) (time.Duration, error)
	URLTest(Node, []string) (URLTestReport, error)
}
type Xray struct{ C Config }

// No shell execution. All API commands are fixed here; user data travels in stdin.
// Clear inherited configuration variables for API client commands.
func isolatedEnv() []string {
	env := []string{}
	for _, e := range os.Environ() {
		k := strings.ToLower(strings.SplitN(e, "=", 2)[0])
		if k == "xray.location.asset" || k == "xray_location_asset" || strings.Contains(k, "confdir") || k == "xray.location.config" || k == "xray_location_config" || k == "v2ray.location.config" || k == "v2ray_location_config" {
			continue
		}
		env = append(env, e)
	}
	return env
}
func (x Xray) run(input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(x.C.APITimeoutSeconds+5)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, x.C.XrayBinary, args...)
	cmd.Env = append(isolatedEnv(), "XRAY_LOCATION_ASSET="+x.C.AssetDir)
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	// API ListOutbounds can contain credential material; never print or persist it.
	var out cappedBuffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	// Never start another core, including run -test (it loads routing assets).
	if len(args) == 0 || args[0] != "api" {
		return nil, errors.New("дополнительный Xray запрещён; доступны только команды API")
	}
	commandErr := cmd.Run()
	if commandErr != nil {
		if ctx.Err() != nil {
			return nil, errors.New("Xray command timeout")
		}
		return nil, errors.New("Xray command failed; raw output suppressed to protect credentials")
	}
	if out.Exceeded {
		return nil, errors.New("Xray command output limit exceeded")
	}
	return out.Bytes(), nil
}

type cappedBuffer struct {
	bytes.Buffer
	Exceeded bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remain := 8*1024*1024 - b.Len()
	if remain > 0 {
		if len(p) > remain {
			b.Buffer.Write(p[:remain])
			b.Exceeded = true
		} else {
			b.Buffer.Write(p)
		}
	} else {
		b.Exceeded = true
	}
	return n, nil
}
func (x Xray) api(command string, extra ...string) ([]byte, error) {
	a := []string{"api", command, "--server=" + x.C.APIAddress, fmt.Sprintf("--timeout=%d", x.C.APITimeoutSeconds)}
	return x.run(nil, append(a, extra...)...)
}
func (x Xray) List() (map[string]bool, error) {
	b, e := x.api("lso")
	if e != nil {
		return nil, fmt.Errorf("API lso: %w", e)
	}
	var v struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if e = json.Unmarshal(b, &v); e != nil {
		return nil, errors.New("API lso returned an unsupported response")
	}
	tags := map[string]bool{}
	for _, o := range v.Outbounds {
		if o.Tag != "" {
			tags[o.Tag] = true
		}
	}
	return tags, nil
}

var balanceRow = regexp.MustCompile(`^\s*\d+\s+(.+?)\s*$`)

func parseBalance(b []byte) (Balance, error) {
	r := Balance{}
	var obj struct {
		Balancer struct {
			Override struct {
				Target string `json:"target"`
			} `json:"override"`
			Principle struct {
				Tag []string `json:"tag"`
			} `json:"principleTarget"`
		} `json:"balancer"`
	}
	if json.Unmarshal(b, &obj) == nil && bytes.Contains(b, []byte(`"balancer"`)) {
		r.Override = obj.Balancer.Override.Target
		r.Selected = obj.Balancer.Principle.Tag
		return r, nil
	}
	section := ""
	recognized := false
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "Selecting Override:") {
			section = "override"
			recognized = true
			continue
		}
		if strings.Contains(l, "Selects:") {
			section = "selects"
			recognized = true
			continue
		}
		if m := balanceRow.FindStringSubmatch(l); len(m) == 2 {
			tag := strings.TrimSpace(m[1])
			if tag == "" {
				continue
			}
			if section == "override" {
				r.Override = tag
			} else if section == "selects" {
				r.Selected = append(r.Selected, tag)
			}
		}
	}
	if !recognized {
		return r, errors.New("unsupported API bi output; no changes applied")
	}
	return r, nil
}
func (x Xray) Balance() (Balance, error) {
	b, e := x.api("bi", x.C.BalancerTag)
	if e != nil {
		return Balance{}, fmt.Errorf("API bi: %w", e)
	}
	return parseBalance(b)
}
func (x Xray) Add(n Node) error {
	a := []string{"api", "ado", "--server=" + x.C.APIAddress, fmt.Sprintf("--timeout=%d", x.C.APITimeoutSeconds), "stdin:"}
	_, e := x.run(configBytes([]Node{n}, n.Tag), a...)
	return e
}
func (x Xray) Remove(tag string) error {
	if !strings.HasPrefix(tag, TagPrefix) {
		return errors.New("refusing to remove an unmanaged outbound")
	}
	_, e := x.api("rmo", tag)
	return e
}
func (x Xray) Override(tag string) error {
	if tag == "" {
		_, e := x.api("bo", "-b", x.C.BalancerTag, "-r")
		return e
	}
	_, e := x.api("bo", "-b", x.C.BalancerTag, tag)
	return e
}

// Validate checks generated data without loading a second Xray core. The
// running Xray validates each outbound again when it is added through its API.
func (x Xray) Validate(nodes []Node, selected string) error {
	if len(nodes) == 0 {
		return errors.New("empty outbound pool")
	}
	seen := map[string]bool{}
	for _, node := range nodes {
		if node.Tag == "" || seen[node.Tag] || node.Outbound["tag"] != node.Tag || node.Outbound["protocol"] == nil {
			return errors.New("invalid or duplicate outbound")
		}
		seen[node.Tag] = true
	}
	if !seen[selected] {
		return errors.New("selected outbound is absent")
	}
	return validateConfigFragments(x.C.ConfigDir, x.C.GeneratedFile, configBytes(nodes, selected))
}

// Probe uses the running Xray through temporary loopback-only API handlers.
func (x Xray) Probe(n Node) error {
	_, err := x.ProbeLatency(n)
	return err
}

func (x Xray) ProbeLatency(n Node) (time.Duration, error) {
	return x.probeLatencyLive(n)
}

func (x Xray) probeLatencyLive(n Node) (time.Duration, error) {
	var latency time.Duration
	err := x.withLiveProbe(n, func(proxy, control *url.URL) error {
		tc, err := tlsConfig(x.C)
		if err != nil {
			return err
		}
		transport := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: tc, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		controlTransport := &http.Transport{Proxy: http.ProxyURL(control), TLSClientConfig: tc, DisableKeepAlives: true}
		defer controlTransport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: time.Duration(x.C.ProbeTimeoutSeconds) * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("probe redirect refused") }}
		controlClient := &http.Client{Transport: controlTransport, Timeout: 3 * time.Second, CheckRedirect: client.CheckRedirect}
		for _, target := range x.C.ProbeURLs {
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "HotWatcher-Probe/"+Version)
			started := time.Now()
			res, err := client.Do(req)
			if err != nil {
				continue
			}
			io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
			res.Body.Close()
			if res.StatusCode == 204 {
				measured := time.Since(started)
				if controlRouteOpens(controlClient, req) {
					return errors.New("маршрутизация основного Xray обходит проверяемый ключ")
				}
				latency = measured
				return nil
			}
		}
		return errors.New("ключ не открыл HTTPS-адрес проверки со статусом 204")
	})
	return latency, err
}
