package hotwatcher

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Structural JSONC validation uses bounded reads and does not load geodata or
// claim the semantic validation previously performed by xray run -test.
func validateConfigFragments(dir, replacement string, candidate []byte) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errors.New("cannot read Xray configuration directory")
	}
	count := 0
	check := func(data []byte) error {
		if len(strings.TrimSpace(string(data))) == 0 {
			return nil
		}
		clean, err := jsoncToJSON(data)
		if err != nil {
			return err
		}
		if len(strings.TrimSpace(string(clean))) == 0 {
			return nil
		}
		_, err = parseDNSFragment(clean)
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == replacement || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		data, err := readLimited(filepath.Join(dir, entry.Name()), 8*1024*1024)
		if err != nil {
			return err
		}
		if err := check(data); err != nil {
			return errors.New("invalid local Xray JSONC fragment")
		}
		count++
	}
	if count == 0 {
		return errors.New("no existing Xray config fragments")
	}
	return check(candidate)
}
