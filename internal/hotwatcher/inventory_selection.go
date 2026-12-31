package hotwatcher

import (
	"errors"
	"fmt"
	"time"
)

// SelectInventoryKey pins a key from the inventory shown by the Web UI.
// Callers must hold the same operation lock used by Sync and Select.
func (e *Engine) SelectInventoryKey(tag string) error {
	if err := e.ensureSubscriptionMode(); err != nil {
		return err
	}
	if e.pending() {
		return errors.New("сначала завершите или отмените незавершённое применение")
	}
	s, err := e.state()
	if err != nil {
		return err
	}
	if s == nil {
		return errors.New("ключи ещё не подключены")
	}
	if _, applied := findNode(s.Active, tag); applied {
		return e.Select(tag)
	}
	inventory, err := e.KeysSnapshot()
	if err != nil {
		return err
	}
	for _, key := range inventory.Keys {
		if key.Tag == tag && key.Latest {
			return e.applyFetchedKey(tag, s)
		}
	}
	return errors.New("ключа больше нет в списке. Обновите страницу")
}

func (e *Engine) applyFetchedKey(tag string, s *State) error {
	oldFile, err := e.checkDisk(s)
	if err != nil {
		return err
	}
	if err = checkSelector(e.C); err != nil {
		return err
	}

	parsed, fromCache, err := e.fetchedKeysForSelection(tag)
	if err != nil {
		return err
	}
	node, _ := findNode(parsed.Nodes, tag)
	stale, err := e.staleKeysToRetire(s, parsed.Nodes)
	if err != nil {
		return err
	}
	tags, err := e.R.List()
	if err != nil {
		return err
	}
	bal, err := e.R.Balance()
	if err != nil {
		return err
	}
	if !tags[s.Selected] || bal.Override != s.Selected {
		return errors.New("состояние активного ключа расходится с Xray. Согласуйте Xray перед выбором")
	}
	now := e.Now()
	next := *s
	retiring := make(map[string]bool, len(stale))
	for _, old := range stale {
		retiring[old.Tag] = true
	}
	next.Active = make([]Node, 0, len(s.Active)+1-len(stale))
	for _, old := range s.Active {
		if !retiring[old.Tag] {
			next.Active = append(next.Active, old)
		}
	}
	next.Active = append(next.Active, node)
	next.Retired = make([]Retired, 0, len(s.Retired)+len(stale))
	for _, retired := range s.Retired {
		if retired.Node.Tag != tag && !retiring[retired.Node.Tag] {
			next.Retired = append(next.Retired, retired)
		}
	}
	if len(next.Retired)+len(stale) > e.C.MaxRetired {
		return errors.New("пул отложенного удаления заполнен. Выполните очистку ключей после завершения периода ожидания")
	}
	graceUntil := now.Add(time.Duration(e.C.GraceSeconds) * time.Second)
	for _, old := range stale {
		next.Retired = append(next.Retired, Retired{Node: old, After: graceUntil})
	}
	next.Selected, next.SelectionMode = tag, "manual"
	next.UpdatedAt, next.SelectedAt = now, now
	next.DiskHash = digest(configBytes(next.Active, tag))
	if err := e.R.Validate(next.Active, tag); err != nil {
		return errors.New("Xray отклонил конфигурацию ключа. Текущий выбор сохранён")
	}
	t := Transaction{Schema: 1, Created: now, Previous: s, PreviousFile: oldFile, PreviousTarget: s.Selected, Next: next}
	journal := encode(t)
	if len(journal) > 16*1024*1024 {
		return errors.New("изменение превышает размер журнала. Текущий выбор сохранён")
	}
	if err := e.stopIfRequested(); err != nil {
		return err
	}
	if err := atomicWrite(e.journalPath(), journal, 0600); err != nil {
		return err
	}
	if err := e.commit(&t, false); err != nil {
		if e.pending() {
			if abortErr := e.Abort(); abortErr != nil {
				return errors.Join(err, fmt.Errorf("не удалось подтвердить откат. Проверьте состояние на странице «Система»: %w", abortErr))
			}
			return fmt.Errorf("ключ не применён, прежний выбор восстановлен: %w", err)
		}
		return err
	}
	e.event("fetched_key_selected", map[string]any{"tag": tag, "used_cached_outbound": fromCache})
	return nil
}

// fetchedKeysForSelection prefers the current subscription response. A
// failed request can fall back to the same downloaded inventory generation.
func (e *Engine) fetchedKeysForSelection(tag string) (Parsed, bool, error) {
	body, err := e.Fetcher(e.C)
	if err != nil {
		nodes := e.readFetchedOutbounds()
		if _, found := findNode(nodes, tag); found {
			return Parsed{Nodes: nodes}, true, nil
		}
		return Parsed{}, false, fmt.Errorf("загруженная конфигурация ключа недоступна. Повторите загрузку подписки: %w", err)
	}
	parsed, err := Parse(body, e.C)
	if err != nil {
		return Parsed{}, false, fmt.Errorf("не удалось проверить текущую подписку: %w", err)
	}
	// The provider may have withdrawn another key even when this one remains.
	// Publish the successful refresh before any later offline selection.
	if cacheErr := e.SaveFetched(parsed, nil, false); cacheErr != nil {
		e.event("fetched_inventory_write_failed", map[string]any{"message": cacheErr.Error()})
	}
	if _, found := findNode(parsed.Nodes, tag); !found {
		return Parsed{}, false, errors.New("ключа больше нет в подписке или его параметры изменились. Выберите ключ из обновлённого списка")
	}
	return parsed, false, nil
}

// staleKeysToRetire plans removal only for ordinary keys no longer present
// in a fresh subscription. Keep the selected route in the active pool when
// another stale key can make room. Retired handlers continue for the grace period.
func (e *Engine) staleKeysToRetire(s *State, fresh []Node) ([]Node, error) {
	needed := len(s.Active) + 1 - e.C.MaxNodes
	if needed <= 0 {
		return nil, nil
	}
	subscriptionTags := make(map[string]bool, len(fresh))
	for _, key := range fresh {
		subscriptionTags[key.Tag] = true
	}
	stale := make([]Node, 0, needed)
	var selected Node
	for _, key := range s.Active {
		if key.Emergency || subscriptionTags[key.Tag] {
			continue
		}
		if key.Tag == s.Selected {
			selected = key
			continue
		}
		stale = append(stale, key)
		if len(stale) == needed {
			return stale, nil
		}
	}
	if selected.Tag != "" {
		stale = append(stale, selected)
	}
	if len(stale) < needed {
		return nil, errors.New("достигнут предел max_nodes. Нет устаревших обычных ключей для освобождения места; увеличьте лимит")
	}
	return stale, nil
}
