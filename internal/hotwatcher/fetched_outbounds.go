package hotwatcher

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
)

const maxFetchedOutboundsSize = 8 * 1024 * 1024

// cachedFetchedOutbounds contains endpoint credentials. It is separate from
// the display inventory and used only to apply a key explicitly selected by an
// administrator while the subscription is temporarily unavailable.
type cachedFetchedOutbounds struct {
	Schema       int    `json:"schema"`
	Generation   string `json:"generation"`
	SourceDigest string `json:"source_digest"`
	AllowTLS     bool   `json:"allow_tls_nodes"`
	OutboundMark int    `json:"outbound_mark"`
	Nodes        []Node `json:"nodes"`
}

func (e *Engine) fetchedOutboundsPath() string {
	return filepath.Join(e.C.StateDir, "last-fetched-outbounds.json")
}

func (e *Engine) saveFetchedOutbounds(parsed Parsed) (string, error) {
	source, err := e.C.URL()
	if err != nil {
		return "", err
	}
	if len(parsed.Nodes) == 0 || len(parsed.Nodes) > e.C.MaxNodes {
		return "", errors.New("исходный список ключей выходит за пределы кэша")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	cache := cachedFetchedOutbounds{
		Schema:       1,
		Generation:   hex.EncodeToString(nonce[:]),
		SourceDigest: digest([]byte(source)),
		AllowTLS:     e.C.AllowTLS,
		OutboundMark: e.C.OutboundMark,
		Nodes:        append([]Node(nil), parsed.Nodes...),
	}
	for i := range cache.Nodes {
		cache.Nodes[i].Name = safeLabel(cache.Nodes[i].Name)
	}
	data, err := json.Marshal(cache)
	if err != nil {
		return "", err
	}
	if len(data) > maxFetchedOutboundsSize {
		return "", errors.New("кэш исходных ключей превышает 8 МиБ")
	}
	if err := atomicWrite(e.fetchedOutboundsPath(), data, 0600); err != nil {
		return "", err
	}
	return cache.Generation, nil
}

// readFetchedOutbounds trusts only the generation still published by
// SaveFetched with the same source and config. Failed writes leave a mismatch,
// so a partial update cannot accidentally make an older key selectable.
func (e *Engine) readFetchedOutbounds() []Node {
	displayData, err := readPrivate(e.fetchedPath(), 128*1024)
	if err != nil {
		return nil
	}
	var display fetchedKeys
	if json.Unmarshal(displayData, &display) != nil || display.Schema != 1 || len(display.Generation) != 32 || len(display.Keys) == 0 || len(display.Keys) > e.C.MaxNodes {
		return nil
	}
	source, err := e.C.URL()
	if err != nil {
		return nil
	}
	data, err := readPrivate(e.fetchedOutboundsPath(), maxFetchedOutboundsSize)
	if err != nil {
		return nil
	}
	var cache cachedFetchedOutbounds
	if json.Unmarshal(data, &cache) != nil || cache.Schema != 1 || cache.Generation != display.Generation ||
		cache.SourceDigest != digest([]byte(source)) || cache.AllowTLS != e.C.AllowTLS ||
		cache.OutboundMark != e.C.OutboundMark || len(cache.Nodes) != len(display.Keys) {
		return nil
	}
	names := make(map[string]string, len(display.Keys))
	for _, key := range display.Keys {
		names[key.Tag] = key.Name
	}
	for i := range cache.Nodes {
		node := &cache.Nodes[i]
		name, listed := names[node.Tag]
		if !listed || node.Name != name || node.Emergency || !validCachedOutbound(*node) {
			return nil
		}
		delete(names, node.Tag)
	}
	return cache.Nodes
}

// The parser hashes the canonical outbound before adding its tag.
func validCachedOutbound(node Node) bool {
	if node.Outbound["tag"] != node.Tag || node.Outbound["protocol"] != "vless" {
		return false
	}
	outbound := maps.Clone(node.Outbound)
	delete(outbound, "tag")
	return node.Tag == TagPrefix+digest(encode(outbound))[:24]
}
