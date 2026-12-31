package hotwatcher

import (
	"cmp"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const maxSavedKeyPriorities = 4096

type keyPriorities map[string]int

func (e *Engine) keyPrioritiesPath() string {
	return filepath.Join(e.C.StateDir, "key-priorities.json")
}

func (e *Engine) keyPriorities() (keyPriorities, error) {
	data, err := readPrivate(e.keyPrioritiesPath(), 768*1024)
	if os.IsNotExist(err) {
		return make(keyPriorities), nil
	}
	if err != nil {
		return nil, errors.New("не удалось прочитать приоритеты ключей")
	}
	var priorities keyPriorities
	if err := json.Unmarshal(data, &priorities); err != nil || priorities == nil || len(priorities) > maxSavedKeyPriorities {
		return nil, errors.New("файл приоритетов ключей повреждён")
	}
	for tag, value := range priorities {
		if !strings.HasPrefix(tag, TagPrefix) || len(tag) > 128 || value < 1 || value > 100 {
			return nil, errors.New("файл приоритетов ключей повреждён")
		}
	}
	return priorities, nil
}

// SetKeyPriority sets the preference for a key in the current inventory.
// Callers serialize the read-modify-write with the usual operation lock.
func (e *Engine) SetKeyPriority(tag string, priority int) error {
	return e.SetKeyPriorities(map[string]int{tag: priority})
}

// SetKeyPriorities validates the entire edit before committing one file write.
func (e *Engine) SetKeyPriorities(changes map[string]int) error {
	inventory, err := e.KeysSnapshot()
	if err != nil {
		return err
	}
	known := make(map[string]bool, len(inventory.Keys))
	for _, key := range inventory.Keys {
		known[key.Tag] = true
	}
	for tag, priority := range changes {
		if priority < 0 || priority > 100 {
			return errors.New("приоритет должен быть целым числом от 0 до 100")
		}
		if !known[tag] {
			return errors.New("один из ключей исчез из списка. Обновите список и повторите")
		}
	}
	priorities, err := e.keyPriorities()
	if err != nil {
		return err
	}
	changed := 0
	for tag, priority := range changes {
		if priorities[tag] == priority {
			continue
		}
		if priority == 0 {
			delete(priorities, tag)
		} else {
			priorities[tag] = priority
		}
		changed++
	}
	if changed == 0 {
		return nil
	}
	if len(priorities) > maxSavedKeyPriorities {
		return errors.New("достигнут предел сохранённых приоритетов")
	}
	if err := atomicWrite(e.keyPrioritiesPath(), encode(priorities), 0600); err != nil {
		return err
	}
	e.event("key_priorities_changed", map[string]any{"count": changed})
	return nil
}

// compare ranks by descending priority and ascending complete name. Lowercase
// preserves punctuation and date components as part of the saved name.
func (p keyPriorities) compare(aTag, aName, bTag, bName string) int {
	if order := cmp.Compare(p[bTag], p[aTag]); order != 0 {
		return order
	}
	if order := strings.Compare(strings.ToLower(aName), strings.ToLower(bName)); order != 0 {
		return order
	}
	return strings.Compare(aTag, bTag)
}

func (e *Engine) rankedKeys(nodes []Node) ([]Node, error) {
	priorities, err := e.keyPriorities()
	if err != nil {
		return nil, err
	}
	ordered := slices.Clone(nodes)
	slices.SortFunc(ordered, func(a, b Node) int {
		// Emergency keys are considered after regular subscription keys.
		if a.Emergency != b.Emergency {
			if a.Emergency {
				return 1
			}
			return -1
		}
		return priorities.compare(a.Tag, safeLabel(a.Name), b.Tag, safeLabel(b.Name))
	})
	return ordered, nil
}
