'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// A strict, dependency-free DOM shim: deliberately reject invalid HTML tag names.
// The complete production app is executed, including event registration/timers.
class Element {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.listeners = {}; this.className = ''; this.value = ''; this.hidden = false; this._text = ''; this.dataset = {}; }
  get textContent() { return this._text + this.children.map(x => x.textContent).join(''); }
  set textContent(value) { this._text = String(value); this.children = []; }
  append(...nodes) { for (const node of nodes) { if (node.tagName === '#FRAGMENT') this.append(...node.children); else { node.parent = this; this.children.push(node); } } }
  replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  click() { this.clicked = true; }
  setAttribute() {}
  focus() {}
  remove() { this.parent.children = this.parent.children.filter(x => x !== this); }
  get classList() { return { toggle() {} }; }
  querySelectorAll(selector) {
    const result = [];
    for (const child of this.children) {
      if (selector.startsWith('.') ? child.className.split(' ').includes(selector.slice(1)) : child.tagName.toLowerCase() === selector) result.push(child);
      result.push(...child.querySelectorAll(selector));
    }
    return result;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}
function fixture(overrides = {}) {
  return { version: 'test', status: { api_reachable: true, balancer_api_reachable: true, adopted: true },
    system: { installed: true, command_ok: true, checked_at: '2026-09-26T00:00:00Z', xray_running: true },
    keys: { Keys: [{ tag: 'main--VL-fi', name: '🇫🇮 Финляндия', checked: true, verified: true, Selected: true, Applied: true }] },
    sites: ['https://example.com/'], economy_checks: false, live_probes_allowed: false, warnings: [], ...overrides };
}
async function app() {
  const elements = new Map();
  const html = fs.readFileSync(path.join(__dirname, '../cmd/hotwatcher/ui/index.html'), 'utf8');
  for (const match of html.matchAll(/<([a-z][a-z0-9-]*)\b[^>]*\bid="([^"]+)"[^>]*>/g)) elements.set(match[2], new Element(match[1]));
  const calls = [], intervals = [], timers = [], downloads = [];
  const context = {
    document: { hidden: false, getElementById: id => { assert(elements.has(id), `unknown ID ${id}`); return elements.get(id); }, querySelectorAll: () => [],
      createElement: tag => { if (!/^[a-z][a-z0-9-]*$/i.test(tag)) throw new Error('Document.createElement: Invalid element name'); return new Element(tag); },
      createElementNS: (_, tag) => new Element(tag), createDocumentFragment: () => new Element('#fragment') },
    location: { hash: '#keys' }, URLSearchParams,
    window: {
      scrollTo() {},
      addEventListener(name, handler) { this['on' + name] = handler; },
      history: { replaceState(_, __, hash) { context.location.hash = hash; } }
    },
    setInterval: (fn, delay) => { intervals.push({ fn, delay }); }, setTimeout: (fn, delay) => { timers.push({ fn, delay }); }, console,
    Blob, URL: { createObjectURL: blob => { downloads.push(blob); return 'blob:test'; }, revokeObjectURL() {} },
    fetch: async (url, options) => {
      calls.push({ url, options });
      const data = url === '/api/session' ? { authenticated: false } : url === '/api/overview' ? fixture() : url === '/api/system' ? fixture().system : url === '/api/action' ? { id: 1 } : { id: 1, state: 'succeeded', message: 'OK' };
      return { ok: true, json: async () => data };
    }
  };
  const source = fs.readFileSync(process.env.HW_UI_SOURCE || path.join(__dirname, '../cmd/hotwatcher/ui/app.js'), 'utf8');
  const instrumented = source.replace(/\}\)\(\);\s*$/, 'globalThis.testing = { renderOverview, renderKeys, renderResults, renderDNS, renderSystem, renderJobResult, renderActivity, downloadReport, refresh, refreshSystem, refreshActivity, setSession: () => { csrf = "test"; }, busy: () => { activeJob = 1; sitesDirty = true; }, setWebJob: job => { webJob = job; if (currentActivity) renderActivity(currentActivity); } };\n})();');
  assert.notEqual(source, instrumented, 'test hook could not be installed');
  vm.runInNewContext(instrumented, context, { filename: 'app.js' });
  await new Promise(resolve => setImmediate(resolve));
  return { ...context.testing, elements, calls, intervals, timers, downloads, context };
}

test('real Go JSON casing renders names, opaque tags, verification and actions', async () => {
  const a = await app();
  a.renderOverview(fixture());
  const body = a.elements.get('keysBody');
  assert.equal(body.children.length, 1);
  assert.match(body.textContent, /Финляндия/);
  assert.equal(body.querySelector('small').textContent, 'main--VL-fi');
  assert.match(body.textContent, /Проверен без VPN/);
  assert.equal(a.elements.get('selectedName').textContent, '🇫🇮 Финляндия');
  a.setSession();
  await a.elements.get('pinSelectedButton').listeners.click();
  const action = a.calls.find(c => c.url === '/api/action');
  assert.deepEqual(JSON.parse(action.options.body), { action: 'pin', tag: 'main--VL-fi' });
});
test('status report is generated only on demand, rendered and downloadable', async () => {
  const a = await app();
  assert.equal(a.calls.some(call => call.url === '/api/diagnostics/report'), false);
  const report = { generated_at: '2026-10-08T08:00:00Z', duration_ms: 1234, partial: true, sections: [{ title: 'Процессы и версии', lines: ['Xray: 1 процесс', 'Hot Watcher: 0.3.8'] }, { title: 'Активный ключ', lines: ['Проверка: 78 мс'] }], text: 'Hot Watcher\nXray: 1 процесс\n' };
  a.context.fetch = async (url) => { a.calls.push({ url }); return { ok: true, json: async () => report }; };
  a.setSession();
  await a.elements.get('generateStatusReportButton').listeners.click();
  assert.equal(a.calls.filter(call => call.url === '/api/diagnostics/report').length, 1);
  assert.match(a.elements.get('statusReportSections').textContent, /78 мс/);
  assert.match(a.elements.get('statusReportState').textContent, /Отчёт неполный/);
  assert.equal(a.elements.get('statusReportActions').hidden, false);
  a.elements.get('downloadStatusTextButton').listeners.click();
  a.elements.get('downloadStatusJSONButton').listeners.click();
  assert.equal(a.downloads.length, 2);
  assert.equal(await a.downloads[0].text(), report.text);
  assert.deepEqual(JSON.parse(await a.downloads[1].text()), report);
});
test('auto mode preserves an emergency tagged selection and shows why key choice is delayed', async () => {
  const a = await app();
  const keys = Array.from({ length: 19 }, (_, i) => ({ tag: `main--VL-${i}`, name: i === 0 ? '-WestKost' : `Ключ ${i}`, Selected: i === 0, Applied: true, Emergency: i === 0, checked: false, verified: false }));
  a.renderOverview(fixture({ status: { adopted: true, selection_mode: 'auto', api_reachable: true, balancer_api_reachable: true }, keys: { Keys: keys, LastCheckSuccess: false }, recovery: { hard_sync: { stage: 'failed' }, suggested_command: 'hotwatcher recovery resume' } }));
  assert.equal(a.elements.get('modeTitle').textContent, 'Автовыбор включён');
  assert.match(a.elements.get('modeDescription').textContent, /прежний выбор/);
  assert.equal(a.elements.get('autoButton').textContent, 'Повторить выбор');
  assert.equal(a.elements.get('autoButton').disabled, false);
  assert.equal(a.elements.get('selectedName').textContent, '-WestKost');
  assert.equal(a.elements.get('selectedOrigin').hidden, false);
  assert.match(a.elements.get('emergencyCurrent').textContent, /сейчас выбран/);
  assert.match(a.elements.get('keysBody').textContent, /Аварийная пометка/);
  assert.match(a.elements.get('keysWarning').textContent, /журнал прерванной прямой синхронизации/);
  assert.match(a.elements.get('keysWarning').textContent, /Восстановление в разделе «Система»/);
  assert.match(a.elements.get('keysWarning').textContent, /Последняя синхронизация завершилась ошибкой/);
  assert.doesNotMatch(a.elements.get('keysWarning').textContent, /нет результатов проверки/);
  assert.equal(a.elements.get('recoverButton').disabled, false);
  assert.equal(a.elements.get('abortButton').hidden, true);
  assert.equal(a.elements.get('keysWarning').hidden, false);
  a.setSession();
  await a.elements.get('autoButton').listeners.click();
  const action = a.calls.find(c => c.url === '/api/action');
  assert.deepEqual(JSON.parse(action.options.body), { action: 'auto', tag: '' });
});
test('unapplied subscription key offers manual selection regardless of URL Test result', async () => {
  const a = await app();
  const key = { tag: 'main--VL-new', name: '_VL_2026_11_20', Latest: true, Applied: false, url_check: { passed: false } };
  a.renderOverview(fixture({ keys: { Keys: [key] } }));
  const body = a.elements.get('keysBody');
  assert.match(body.textContent, /Из подписки/);
  assert.match(body.textContent, /URL Test не пройден/);
  const select = body.querySelectorAll('button').find(button => button.textContent === 'Добавить и выбрать');
  assert.equal(select.disabled, false);
  a.setSession();
  await select.listeners.click();
  const action = a.calls.find(call => call.url === '/api/action');
  assert.deepEqual(JSON.parse(action.options.body), { action: 'select', tag: key.tag });
});

test('priority defaults to zero, retains a draft after polling and saves a valid value', async () => {
  const a = await app();
  const key = { tag: 'main--VL-priority', name: '_VL_2026_11_20', Latest: true, Applied: false };
  let stored = 0;
  const data = () => fixture({ keys: { Keys: [{ ...key, priority: stored }] } });
  a.context.fetch = async (url, options) => {
    a.calls.push({ url, options });
    if (url === '/api/key-priorities') stored = JSON.parse(options.body).priorities[key.tag];
    return { ok: true, json: async () => url === '/api/overview' ? data() : { priority: stored } };
  };
  a.setSession();
  a.renderOverview(data());
  const body = a.elements.get('keysBody');
  let form = body.querySelector('form');
  const input = form.querySelector('input');
  assert.equal(input.value, '0');
  input.value = '101';
  input.listeners.input();
  await form.listeners.submit({ preventDefault() {} });
  assert.equal(a.calls.some(call => call.url === '/api/key-priorities'), false);

  input.value = '80';
  input.listeners.input();
  a.renderOverview(fixture({ keys: { Keys: [{ ...key, priority: 0, checked: true }] } }));
  form = body.querySelector('form');
  assert.equal(form.querySelector('input').value, '80');
  await form.listeners.submit({ preventDefault() {} });
  const request = a.calls.find(call => call.url === '/api/key-priorities');
  assert.deepEqual(JSON.parse(request.options.body), { priorities: { [key.tag]: 80 } });
  assert.equal(body.querySelector('form').querySelector('input').value, '80');
  assert.equal(a.elements.get('saveKeyPriorities').disabled, true);
});

test('one batch saves group assignments and drafts hidden by a filter', async () => {
  const a = await app();
  const keys = ['Alpha One', 'Alpha Two', 'Beta'].map((name, index) => ({ tag: 'key-' + index, name, priority: 0, Applied: true }));
  const state = () => fixture({ keys: { Keys: keys.map(key => ({ ...key })) } });
  a.context.fetch = async (url, options) => {
    a.calls.push({ url, options });
    if (url === '/api/key-priorities') {
      const { priorities } = JSON.parse(options.body);
      for (const key of keys) if (key.tag in priorities) key.priority = priorities[key.tag];
    }
    return { ok: true, json: async () => url === '/api/overview' ? state() : { saved: 3 } };
  };
  a.setSession();
  a.renderOverview(state());
  const elements = a.elements;
  const rows = elements.get('keysBody');
  const beta = rows.children[2].querySelector('form').querySelector('input');
  beta.value = '5';
  beta.listeners.input();
  elements.get('keySearch').value = 'alpha';
  elements.get('keySearch').listeners.input();
  const select = elements.get('selectVisibleKeys');
  select.checked = true;
  select.listeners.change();
  elements.get('bulkKeyPriority').value = '42';
  elements.get('bulkKeyPriority').listeners.input();
  elements.get('applyBulkKeyPriority').listeners.click();
  assert.match(elements.get('saveKeyPriorities').textContent, /3/);
  await elements.get('saveKeyPriorities').listeners.click();
  const requests = a.calls.filter(call => call.url === '/api/key-priorities');
  assert.equal(requests.length, 1);
  assert.deepEqual(JSON.parse(requests[0].options.body), { priorities: { 'key-0': 42, 'key-1': 42, 'key-2': 5 } });
  assert.equal(elements.get('saveKeyPriorities').disabled, true);
});

test('emergency removal addresses the displayed key and shows TLS filtering', async () => {
  const a = await app();
  const emergency = { tag: 'main--VL-rescue', name: 'Резерв', Emergency: true, Applied: true };
  a.renderOverview(fixture({ keys: { Keys: [{ ...emergency, Selected: true }], SkippedTLS: 2 } }));
  const remove = a.elements.get('forgetEmergencyButton');
  assert.equal(remove.disabled, true);
  assert.match(a.elements.get('emergencyHint').textContent, /выберите другой/);
  assert.match(a.elements.get('keysWarning').textContent, /VLESS\+TLS: 2/);
  a.renderOverview(fixture({ keys: { Keys: [emergency] } }));
  assert.equal(remove.disabled, false);
  assert.equal(remove.textContent, 'Удалить аварийный ключ');
  a.setSession();
  a.context.window.confirm = () => true;
  await remove.listeners.click();
  const action = a.calls.find(c => c.url === '/api/action');
  assert.deepEqual(JSON.parse(action.options.body), { action: 'delete-emergency', tag: emergency.tag });
});

test('manual pin is shown separately from emergency provenance', async () => {
  const a = await app();
  a.renderOverview(fixture({ status: { adopted: true, selection_mode: 'manual' }, keys: { Keys: [{ tag: 'main--VL-fi', name: '-WestKost', Selected: true, Applied: true, Emergency: true }] } }));
  assert.equal(a.elements.get('modeTitle').textContent, 'Закреплён вручную');
  assert.equal(a.elements.get('autoButton').textContent, 'Включить автовыбор');
  assert.equal(a.elements.get('selectedOrigin').hidden, false);
  assert.match(a.elements.get('emergencyCurrent').textContent, /сейчас выбран/);
});
test('legacy names and literal HTML-looking names stay text, search uses normalized tag', async () => {
  const a = await app();
  a.renderKeys({ Keys: [{ Tag: 'main--VL-legacy', Name: '<img onerror=alert(1)>', Applied: true }] });
  assert.match(a.elements.get('keysBody').textContent, /<img/);
  assert.equal(a.elements.get('keysBody').querySelectorAll('img').length, 0);
  a.elements.get('keySearch').value = 'main--VL-fi';
  a.renderKeys(fixture().keys);
  assert.equal(a.elements.get('keysBody').children.length, 1);
});
test('API failure is not reported as a stopped Xray process; keys remain visible', async () => {
  const a = await app();
  a.renderOverview(fixture({ status: { api_reachable: false, balancer_api_reachable: false } }));
  assert.equal(a.elements.get('topStatus').textContent, 'Xray: процесс запущен');
  assert.match(a.elements.get('apiDetail').textContent, /не означает обрыв VPN/);
  assert.equal(a.elements.get('keysBody').children.length, 1);
  assert.equal(a.elements.get('xkeenTopStatus').textContent, 'XKeen: команда доступна');
});

test('stopped Xray is not presented as an applied live key', async () => {
  const a = await app();
  a.renderOverview(fixture({ status: { api_reachable: false, balancer_api_reachable: false, adopted: true }, system: { installed: true, command_ok: true, checked_at: '2026-10-08T00:00:00Z', xray_running: false } }));
  assert.match(a.elements.get('systemDiagnosis').textContent, /Xray не запущен/);
  assert.equal(a.elements.get('xkeenTopStatus').textContent, 'XKeen: Xray остановлен');
  assert.match(a.elements.get('keysBody').textContent, /Сохранённый выбор/);
  assert.doesNotMatch(a.elements.get('keysBody').textContent, /Выбран в Xray/);
});

test('a restarted Xray without the saved balancer pin is not presented as the selected key', async () => {
  const a = await app();
  a.renderOverview(fixture({ status: { api_reachable: true, balancer_api_reachable: true, selected_present: true, balancer_pin_matches: false, adopted: true }, system: { installed: true, command_ok: true, checked_at: '2026-10-08T00:00:00Z', xray_running: true } }));
  assert.match(a.elements.get('systemDiagnosis').textContent, /не закреплён/);
  assert.match(a.elements.get('keysBody').textContent, /Сохранённый выбор/);
  assert.doesNotMatch(a.elements.get('keysBody').textContent, /Выбран в Xray/);
});
test('pending or uninspectable health is not a false offline result', async () => {
  const a = await app();
  a.renderOverview(fixture({ status: null, system: {} }));
  assert.equal(a.elements.get('topStatus').textContent, 'Xray: проверяю');
  assert.equal(a.elements.get('xkeenTopStatus').textContent, 'XKeen: проверяю');
  a.renderOverview(fixture({ status: { api_reachable: false, balancer_api_reachable: false }, system: { xray_running: null } }));
  assert.equal(a.elements.get('topStatus').textContent, 'Xray: ошибка проверки API');
});

test('reachable API with unknown process does not confirm Xray or a live selected key', async () => {
  const a = await app();
  a.renderOverview(fixture({ status: { api_reachable: true, balancer_api_reachable: true, selected_present: true, balancer_pin_matches: true, adopted: true }, system: { xray_running: null } }));
  assert.match(a.elements.get('topStatus').textContent, /процесс не подтверждён/);
  assert.doesNotMatch(a.elements.get('topStatus').className, /online/);
  assert.match(a.elements.get('systemDiagnosis').textContent, /не удалось подтвердить/);
  assert.doesNotMatch(a.elements.get('systemDiagnosis').className, /ready/);
  assert.match(a.elements.get('keysBody').textContent, /Сохранённый выбор/);
});
test('global health refresh continues on the keys tab during jobs and site editing', async () => {
  const a = await app();
  a.setSession(); a.busy();
  a.renderOverview(fixture());
  a.elements.get('siteRows').replaceChildren();
  a.calls.length = 0;
  for (const timer of a.intervals) timer.fn();
  await new Promise(resolve => setImmediate(resolve));
  assert(a.calls.some(c => c.url === '/api/overview'));
  assert(a.calls.some(c => c.url === '/api/activity'));
  assert.equal(a.elements.get('siteRows').children.length, 0, 'dirty site input was overwritten');
});
test('idle tabs poll activity only while System is visible', async () => {
  const a = await app();
  a.setSession();
  const poll = () => a.intervals.find(timer => timer.delay === 5000).fn();
  a.calls.length = 0;
  poll();
  await new Promise(resolve => setImmediate(resolve));
  assert(a.calls.some(c => c.url === '/api/overview'));
  assert(!a.calls.some(c => c.url === '/api/activity'));
  a.context.location.hash = '#system';
  a.calls.length = 0;
  poll();
  await new Promise(resolve => setImmediate(resolve));
  assert(a.calls.some(c => c.url === '/api/activity'));
});
test('activity panel distinguishes the lock from a web job and labels deferred pause', async () => {
  const a = await app();
  a.renderActivity({ lock: { busy: true, pid: 321, operation: 'sync' }, elapsed_seconds: 85, background_paused: false, stop_requested: false, can_stop: true, message: 'Загрузка подписки' });
  assert.match(a.elements.get('activityState').textContent, /Выполняется: Синхронизация/);
  assert.equal(a.elements.get('activityElapsed').textContent, '1 мин 25 сек');
  assert.match(a.elements.get('activityMessage').textContent, /Загрузка подписки/);
  assert.equal(a.elements.get('stopActivityButton').disabled, false);
  a.setWebJob({ action: 'pin', state: 'running', message: 'Ожидает блокировку' });
  assert.match(a.elements.get('activityWebJob').textContent, /Запрос из панели: Закрепление ключа\s+Ожидает блокировку/);
  assert.equal(a.elements.get('activityWebJob').hidden, false);
  a.setWebJob({ action: 'pin', state: 'waiting', message: 'Ожидает блокировку' });
  assert.match(a.elements.get('activityWebJob').textContent, /В очереди панели: Закрепление ключа/);
  a.renderActivity({ lock: { busy: true, operation: 'sync' }, elapsed_seconds: 90, stop_requested: true, can_stop: false });
  assert.match(a.elements.get('activityState').textContent, /Завершает перед паузой/);
  assert.equal(a.elements.get('stopActivityButton').disabled, true);
});
test('activity from another browser tab stays visible without a shared lock', async () => {
  const a = await app();
  a.renderActivity({ lock: { busy: false }, web_job: { id: 9, action: 'update-check', state: 'running', elapsed_seconds: 68 }, message: 'Задача панели выполняется или ожидает блокировки', can_stop: true });
  assert.match(a.elements.get('activityState').textContent, /Задача панели: Проверка обновлений/);
  assert.equal(a.elements.get('activityElapsed').textContent, '1 мин 8 сек');
  assert.match(a.elements.get('activityWebJob').textContent, /выполняется или ожидает блокировки/);
  assert.equal(a.elements.get('activityWebJob').hidden, false);
  assert.doesNotMatch(a.elements.get('activityState').textContent, /Нет активных операций/);
  a.renderActivity({ lock: { busy: false }, message: 'Нет операции под общей блокировкой', can_stop: true });
  assert.equal(a.elements.get('activityState').textContent, 'Нет общей блокировки');
  assert.equal(a.elements.get('activityWebJob').hidden, true);
  assert.equal(a.elements.get('activityElapsed').hidden, true);
  assert.equal(a.elements.get('activityMessage').hidden, true);
});
test('unknown Xray log settings are not presented as disabled logging', async () => {
  const a = await app();
  a.renderSystem({ installed: true, checked_at: '2026-10-08T00:00:00Z', xray_log_config_known: false, xray_error_path_known: false, xray_access_path_known: false });
  assert.match(a.elements.get('xrayLogDetail').textContent, /Путь не определён/);
  assert.match(a.elements.get('xrayLogText').textContent, /Не удалось прочитать настройки/);
  assert.match(a.elements.get('xrayAccessLogDetail').textContent, /Путь не определён/);
});
test('system shows LAN interception rules and packet deltas without claiming client success', async () => {
  const a = await app();
  const base = { installed: true, checked_at: '2026-10-08T00:00:00Z' };
  a.renderSystem({ ...base, lan_interception: { checked_at: '2026-10-08T00:01:00Z', tcp: { known: true, present: true, expected_port: 61219, ingress_packets: 10, redirected_packets: 4 }, udp: { known: true, present: false, expected_port: 61219, missing: 'prerouting_jump_missing' } } });
  assert.match(a.elements.get('lanTCPState').textContent, /Правило найдено/);
  assert.match(a.elements.get('lanUDPDetail').textContent, /PREROUTING/);
  a.renderSystem({ ...base, lan_interception: { checked_at: '2026-10-08T00:02:00Z', tcp: { known: true, present: true, expected_port: 61219, ingress_packets: 12, redirected_packets: 6 }, udp: { known: true, present: false, expected_port: 61219, missing: 'prerouting_jump_missing' }, tcp_ipv6: { known: false, missing: 'iptables_save_unavailable' }, udp_ipv6: { known: false, missing: 'iptables_save_unavailable' } } });
  assert.match(a.elements.get('lanTCPDetail').textContent, /с прошлого снимка \+2/);
  assert.match(a.elements.get('lanIPv6TCPState').textContent, /Проверка недоступна/);
  assert.doesNotMatch(a.elements.get('lanTCPDetail').textContent, /сайт работает/);
});
test('missing LAN interception overrides healthy Xray API indicator', async () => {
  const a = await app();
  a.renderOverview(fixture());
  a.renderSystem({ ...fixture().system, lan_interception: { checked_at: '2026-10-08T09:05:00Z', tcp: { known: true, present: false, missing: 'xkeen_chain_missing' }, udp: { known: true, present: false, missing: 'xkeen_chain_missing' } } });
  assert.equal(a.elements.get('xkeenTopStatus').textContent, 'XKeen: нет перехвата LAN');
  assert.equal(a.elements.get('repairLANButton').disabled, false);
  a.renderOverview(fixture());
  assert.match(a.elements.get('systemDiagnosis').textContent, /Перехват трафика LAN отсутствует/);
  assert.match(a.elements.get('systemDiagnosis').className, /failed/);
  assert.equal(a.elements.get('xkeenTopStatus').textContent, 'XKeen: нет перехвата LAN');
});
test('LAN repair remains available when only IPv6 interception is missing', async () => {
  const a = await app();
  a.renderOverview(fixture());
  a.renderSystem({ ...fixture().system, lan_interception: { checked_at: '2026-10-08T09:05:00Z', tcp: { known: true, present: true }, udp: { known: true, present: true }, tcp_ipv6: { known: true, present: false }, udp_ipv6: { known: true, present: false } } });
  assert.equal(a.elements.get('repairLANButton').disabled, false);
  assert.equal(a.elements.get('lanIPv6Warning').hidden, false);
  assert.equal(a.elements.get('lanRepair').hidden, false);
  a.renderSystem({ ...fixture().system, lan_interception: { tcp: { known: true, present: true }, udp: { known: true, present: true } } });
  assert.equal(a.elements.get('lanRepair').hidden, true);
  assert.equal(a.elements.get('repairLANButton').disabled, true);
});
test('LAN repair result shows postcheck and sanitized diagnostic summary', async () => {
  const a = await app();
  a.renderJobResult({ action: 'lan-repair', result: { mode: 'xkeen_start_existing_xray', main_xray_pid: 1599, before: { tcp: { known: true, present: false }, udp: { known: true, present: false } }, after: { tcp: { known: true, present: true }, udp: { known: true, present: true } }, recovered: true, syslog_after: ['XKeen: rules applied'] } });
  assert.match(a.elements.get('systemResult').textContent, /правила восстановлены/);
  assert.match(a.elements.get('systemResult').textContent, /правило отсутствует → правило найдено/);
  assert.match(a.elements.get('systemResult').textContent, /XKeen: rules applied/);
});
test('activity stop and resume use authenticated POST requests', async () => {
  const a = await app();
  a.setSession();
  a.renderActivity({ lock: { busy: false }, can_stop: true });
  await a.elements.get('stopActivityButton').listeners.click();
  const stop = a.calls.find(c => c.url === '/api/activity/stop');
  assert.equal(stop.options.method, 'POST');
  assert.equal(stop.options.headers['X-HW-CSRF'], 'test');
  a.renderActivity({ lock: { busy: false }, background_paused: true, can_stop: false });
  assert.equal(a.elements.get('resumeActivityButton').hidden, false);
  await a.elements.get('resumeActivityButton').listeners.click();
  const resume = a.calls.find(c => c.url === '/api/activity/resume');
  assert.equal(resume.options.method, 'POST');
  assert.equal(resume.options.headers['X-HW-CSRF'], 'test');
});
test('system forms submit private fields in authenticated PUT bodies and clear them on success', async () => {
  const a = await app();
  a.setSession();
  const send = async (id, endpoint, payload) => {
    let prevented = false;
    await a.elements.get(id).listeners.submit({ preventDefault() { prevented = true; } });
    assert.equal(prevented, true);
    const request = a.calls.find(c => c.url === endpoint);
    assert.equal(request.options.method, 'PUT');
    assert.equal(request.options.headers['X-HW-CSRF'], 'test');
    assert.deepEqual(JSON.parse(request.options.body), payload);
  };
  const url = 'https://example.org/subscription/test';
  a.elements.get('subscriptionURL').value = url;
  await send('subscriptionURLForm', '/api/subscription-url', { url });
  assert.equal(a.elements.get('subscriptionURL').value, '');
  a.elements.get('currentToken').value = 'previous-test-token';
  a.elements.get('newToken').value = 'replacement-test-token';
  await send('changeTokenForm', '/api/token', { current: 'previous-test-token', new: 'replacement-test-token' });
  assert.equal(a.elements.get('currentToken').value, '');
  assert.equal(a.elements.get('newToken').value, '');
  assert.equal(a.elements.get('appScreen').hidden, true);
});
test('empty key inventories are rendered without throwing', async () => {
  const a = await app();
  a.renderOverview(fixture({ keys: { Keys: [] } }));
  assert.equal(a.elements.get('keysBody').children.length, 0);
  assert.equal(a.elements.get('keysEmpty').hidden, false);
});
test('active automatic pin is identified and both URL Test controls share its setting', async () => {
  const a = await app();
  a.renderOverview(fixture({ status: { adopted: true, selection_mode: 'auto', balancer_pin_matches: true }, keys: { Keys: [{ tag: 'main--VL-1', name: 'FI', Selected: true, Applied: true }] }, url_monitor: { enabled: true, state: 'scanning', site: 'https://github.com/', message: 'Ошибка повторилась', checked_keys: 2, total_keys: 25, results: [{name:'DEU_4',ok:false},{name:'FI',ok:true}] } }));
  assert.equal(a.elements.get('modeTitle').textContent, 'Закреплён автоматически');
  assert.equal(a.elements.get('modeSelectedKey').textContent, 'FI');
  assert.equal(a.elements.get('urlMonitorEnabled').checked, true);
  assert.equal(a.elements.get('pinnedURLMonitor').checked, true);
  assert.match(a.elements.get('urlMonitorState').textContent, /github.com.*2\/25/);
  assert.match(a.elements.get('urlMonitorResults').textContent, /Сбой: DEU_4.*Успешно: FI/);
  assert.equal(a.elements.has('economyChecks'), false);
  a.setSession();
  a.elements.get('pinnedURLMonitor').checked = false;
  await a.elements.get('pinnedURLMonitor').listeners.change();
  assert.equal(a.elements.get('urlMonitorEnabled').checked, false);
  const save = a.calls.find(c => c.url === '/api/url-monitor');
  assert.equal(save.options.method, 'PUT');
  assert.deepEqual(JSON.parse(save.options.body), { enabled: false });
});
test('job polling follows a newer job created in another tab', async () => {
  const a = await app();
  const originalFetch = a.context.fetch;
  const jobs = [
    { id: 1, action: 'sync', state: 'running', message: 'Синхронизация' },
    { id: 2, action: 'check-key', state: 'running', message: 'Проверка из второй вкладки' },
    { id: 2, action: 'check-key', state: 'succeeded', message: 'Проверка завершена' }
  ];
  a.context.fetch = async (url, options) => {
    if (url !== '/api/job' && url !== '/api/activity') return originalFetch(url, options);
    const reply = url === '/api/job' ? jobs.shift() : { lock: { busy: false } };
    assert(reply, 'unexpected job poll');
    return { ok: true, json: async () => reply };
  };
  a.setSession();
  await a.elements.get('syncButton').listeners.click();
  assert.match(a.elements.get('activityState').textContent, /Синхронизация/);
  await a.timers.shift().fn();
  assert.match(a.elements.get('activityState').textContent, /Проверка ключа/);
  assert.match(a.elements.get('activityWebJob').textContent, /Проверка из второй вкладки/);
  await a.timers.shift().fn();
  assert.equal(a.elements.get('activityWebJob').hidden, true);
  assert.equal(a.elements.get('operationMessage').textContent, 'Проверка завершена');
  assert.equal(a.timers.length, 0);
});

test('a pending poll response cannot overwrite a newer local job', async () => {
  const a = await app();
  const originalFetch = a.context.fetch;
  let actionID = 0;
  let polls = 0;
  let finishOldPoll;
  a.context.fetch = async (url, options) => {
    let reply;
    if (url === '/api/action') reply = { id: ++actionID };
    else if (url === '/api/activity') reply = { lock: { busy: false } };
    else if (url === '/api/job') {
      if (++polls === 1) {
        reply = await new Promise(resolve => { finishOldPoll = resolve; });
      } else {
        reply = { id: 2, action: 'check-key', state: 'running', message: 'Новая операция' };
      }
    } else return originalFetch(url, options);
    return { ok: true, json: async () => reply };
  };
  a.setSession();
  const first = a.elements.get('syncButton').listeners.click();
  await new Promise(resolve => setImmediate(resolve));
  await a.elements.get('checkButton').listeners.click();
  finishOldPoll({ id: 1, action: 'sync', state: 'succeeded', message: 'Старый ответ' });
  await first;
  assert.equal(a.elements.get('operationMessage').textContent, 'Новая операция');
  assert.equal(a.timers.length, 1);
});

test('URL Test shows live site progress and a completed report', async () => {
  const a = await app();
  const report = { tag: 'main--VL-fi', time: '2026-09-26T00:00:00Z', passed: false, progress_known: true, results: [
    { site: 'https://github.com/', ok: true, completed: true, status: 200, latency_ms: 45 },
    { site: 'https://chatgpt.com/', ok: false, completed: true, status: 403 },
    { site: 'https://youtube.com/', ok: false, reason: 'проверка не завершена' }
  ] };
  a.renderResults(report, true);
  assert.match(a.elements.get('resultSummary').textContent, /Проверено 2 из 3.*HTTPS-ответов: 1.*Ошибок: 1/);
  assert.match(a.elements.get('resultList').textContent, /HTTP 403/);
  assert.match(a.elements.get('resultList').textContent, /Ожидает проверки/);
  assert.equal(a.elements.get('downloadReportButton').disabled, true);
  a.renderResults(report);
  assert.match(a.elements.get('resultBadge').textContent, /Прервано/);
  assert.match(a.elements.get('resultList').textContent, /Не проверено/);
  assert.equal(a.elements.get('downloadReportButton').disabled, false);
  a.renderResults({ ...report, mode: 'main_xray', results: [{ site: 'https://example.com/', ok: false, completed: true, status: 200, reason: 'маршрут обошёл ключ' }] });
  assert.match(a.elements.get('resultList').textContent, /маршрут обошёл ключ/);
  assert.match(a.elements.get('resultSummary').textContent, /основной Xray/);
  assert.match(a.elements.get('resultSummary').textContent, /маршрут устройств в сети не проверен/);
});

test('exported URL Test describes an endpoint HTTPS check, not site availability', async () => {
  const a = await app();
  a.renderResults({ tag: 'main--VL-fi', time: '2026-10-08T00:00:00Z', progress_known: true, results: [
    { site: 'https://github.com/', completed: true, ok: true, status: 200 },
    { site: 'https://chatgpt.com/', completed: true, ok: false, status: 403 }
  ] });
  a.downloadReport();
  assert.equal(a.downloads.length, 1);
  const body = await a.downloads[0].text();
  assert.match(body, /Успешных HTTPS-проверок: 1/);
  assert.match(body, /Маршрут устройств в сети, их DNS и перехват трафика XKeen не проверены/);
  assert.match(body, /HTTPS-проверка не прошла \| https:\/\/chatgpt.com\//);
  assert.doesNotMatch(body, /Открывается|Не открывается/);
});

test('DNS page shows file state and probe results without treating a local DoH route as VLESS', async () => {
  const a = await app();
  a.renderDNS({ config_file: '/opt/etc/xray/configs/02_hotwatcher_dns.json', generated_config_file: '/opt/etc/xray/configs/02_hotwatcher_dns.json', managed: true, parallel_queries: true, servers: ['https+local://1.1.1.1/dns-query'], runtime_activation_unverified: true, applied_provider_ids: ['cloudflare'], auto_selection_enabled: true, providers: [{ id: 'cloudflare', name: 'Cloudflare', url: 'https://1.1.1.1/dns-query', selected: true, eligible: true }, { id: 'google', name: 'Google', url: 'https://8.8.8.8/dns-query', selected: true, eligible: true }, { id: 'yandex', name: 'Яндекс', url: 'https://77.88.8.8/dns-query', selected: false, eligible: true }] });
  assert.match(a.elements.get('dnsBadge').textContent, /подготовлен/);
  assert.match(a.elements.get('dnsNote').textContent, /ручной перезапуск/);
  assert.match(a.elements.get('dnsConfigFile').textContent, /02_hotwatcher_dns.json/);
  assert.match(a.elements.get('dnsAppliedProviders').textContent, /cloudflare/);
  assert.match(a.elements.get('dnsCatalogText').value, /^https:\/\/1\.1\.1\.1\/dns-query$/m);
  assert.match(a.elements.get('dnsCatalogText').value, /^# https:\/\/77\.88\.8\.8\/dns-query$/m);
  assert.equal(a.elements.get('dnsOnButton').disabled, false);
  assert.match(a.elements.get('dnsOnButton').textContent, /обновить DNS auto/);
  assert.equal(a.elements.get('dnsOffButton').disabled, false);
  a.renderJobResult({ action: 'dns-test', result: [{ name: 'Cloudflare', success: true, median_ms: 28, responses: 3 }] });
  const probe = a.elements.get('dnsResult').querySelector('.dns-probe');
  assert.deepEqual(probe.children.map(cell => cell.textContent), ['Cloudflare', 'Доступен', '28 мс', '3/3 ответов']);
  a.renderJobResult({ action: 'dns-verify', result: { direct: { success: true }, selected_vless: { checked: false, reason: 'неприменим' }, scope: 'Временный Xray' } });
  assert.match(a.elements.get('dnsResult').textContent, /Выбранный VLESS: неприменим/);
  a.setSession();
  await a.elements.get('dnsTestButton').listeners.click();
  const call = a.calls.find(c => c.url === '/api/action');
  assert.deepEqual(JSON.parse(call.options.body), { action: 'dns-test', tag: '', providers: ['cloudflare', 'google'], auto_select: true });
});

test('DNS auto sends provider choice and ranking preference', async () => {
  const a = await app();
  a.renderDNS({ managed: false, providers: [{ id: 'cloudflare', name: 'Cloudflare', url: 'https://1.1.1.1/dns-query', selected: true, eligible: true }, { id: 'google', name: 'Google', url: 'https://8.8.8.8/dns-query', selected: true, eligible: true }, { id: 'quad9', name: 'Quad9', url: 'https://9.9.9.9/dns-query', selected: true, eligible: true }] });
  a.elements.get('dnsCatalogText').value = a.elements.get('dnsCatalogText').value.replace('https://1.1.1.1/dns-query', '# https://1.1.1.1/dns-query');
  a.elements.get('dnsAutoSelect').checked = false;
  a.setSession();
  await a.elements.get('dnsOnButton').listeners.click();
  const call = a.calls.find(c => c.url === '/api/action');
  assert.deepEqual(JSON.parse(call.options.body), { action: 'dns-on', tag: '', providers: ['google', 'quad9'], auto_select: false });
  a.renderJobResult({ action: 'dns-on', result: { probes: [], config_file: '/opt/etc/xray/configs/02_hotwatcher_dns.json', selected_providers: ['google'] } });
  assert.match(a.elements.get('dnsResult').textContent, /Выбраны: google/);
});

test('DNS auto blocks a single provider while allowing its probe', async () => {
  const a = await app();
  a.renderDNS({ managed: false, providers: [{ id: 'cloudflare', name: 'Cloudflare', url: 'https://1.1.1.1/dns-query', selected: true, eligible: true }] });
  a.setSession();
  await a.elements.get('dnsOnButton').listeners.click();
  assert.equal(a.calls.some(c => c.url === '/api/action'), false);
  await a.elements.get('dnsTestButton').listeners.click();
  assert.deepEqual(JSON.parse(a.calls.find(c => c.url === '/api/action').options.body).providers, ['cloudflare']);
});

test('DNS catalog lists reference endpoints but refuses unsupported or unknown active lines', async () => {
  const a = await app();
  a.renderDNS({ providers: [
    { id: 'cloudflare', name: 'Cloudflare', url: 'https://1.1.1.1/dns-query', selected: true, eligible: true },
    { id: 'google-alt', name: 'Google', url: 'https://8.8.4.4/dns-query', selected: true, eligible: true },
    { id: 'ref-cloudflare-udp', name: 'Cloudflare', url: 'udp://1.1.1.1', selected: false, eligible: false, reason: 'UDP входит в routing Xray' }
  ] });
  const field = a.elements.get('dnsCatalogText');
  assert.match(field.value, /^# udp:\/\/1\.1\.1\.1$/m);
  a.setSession();
  field.value += '\nudp://1.1.1.1';
  await a.elements.get('dnsOnButton').listeners.click();
  assert.equal(a.calls.some(c => c.url === '/api/action'), false);
  assert.match(a.elements.get('operationMessage').textContent, /UDP входит в routing Xray/);
  field.value = 'https://10.0.0.1/dns-query';
  await a.elements.get('dnsTestButton').listeners.click();
  assert.equal(a.calls.some(c => c.url === '/api/action'), false);
  assert.match(a.elements.get('operationMessage').textContent, /неизвестный адрес/);
  field.value = 'https://1.1.1.1/dns-query\nhttps://8.8.4.4/dns-query';
  await a.elements.get('dnsTestButton').listeners.click();
  assert.deepEqual(JSON.parse(a.calls.find(c => c.url === '/api/action').options.body).providers, ['cloudflare', 'google-alt']);
});

test('DNS catalog keeps unsaved edits during a status rerender', async () => {
  const a = await app();
  const state = { providers: [
    { id: 'cloudflare', name: 'Cloudflare', url: 'https://1.1.1.1/dns-query', selected: true, eligible: true },
    { id: 'google', name: 'Google', url: 'https://8.8.8.8/dns-query', selected: true, eligible: true }
  ] };
  a.renderDNS(state);
  const field = a.elements.get('dnsCatalogText');
  field.value = '# https://1.1.1.1/dns-query\nhttps://8.8.8.8/dns-query';
  field.listeners.input();
  a.renderDNS(state);
  assert.equal(field.value, '# https://1.1.1.1/dns-query\nhttps://8.8.8.8/dns-query');
});

test('advanced update controls send distinct disable, pause and pin requests', async () => {
  const a = await app();
  a.setSession();
  a.elements.get('pinnedVersion').value = '0.3.4';
  await a.elements.get('pinUpdateButton').listeners.click();
  const pin = a.calls.find(c => c.url === '/api/update/pin');
  assert.deepEqual(JSON.parse(pin.options.body), { version: '0.3.4' });
  a.calls.length = 0;
  await a.elements.get('pauseInstallButton').listeners.click();
  const pause = a.calls.find(c => c.url === '/api/action');
  assert.equal(JSON.parse(pause.options.body).action, 'update-pause-on');
  a.calls.length = 0;
  await a.elements.get('pauseUpdateButton').listeners.click();
  const disable = a.calls.find(c => c.url === '/api/action');
  assert.equal(JSON.parse(disable.options.body).action, 'update-disable');
});

test('health-only refresh preserves key and URL Test control nodes', async () => {
  const a = await app();
  const key = fixture().keys.Keys[0];
  a.renderOverview(fixture());
  const keys = a.elements.get('keysBody');
  const sites = a.elements.get('siteRows');
  const keyButton = keys.querySelector('button');
  const siteInput = sites.querySelector('.site-input');
  assert.ok(keyButton);
  assert.ok(siteInput);
  a.renderOverview(fixture({ keys: { Keys: [key], LastCheckAgo: 5e9 } }));
  assert.equal(keys.querySelector('button'), keyButton);
  assert.equal(sites.querySelector('.site-input'), siteInput);
  a.renderOverview(fixture({ keys: { Keys: [{ ...key, name: 'New name' }] }, sites: ['https://example.org/'] }));
  assert.match(keys.textContent, /New name/);
  assert.equal(sites.querySelector('.site-input').value, 'example.org');
});

test('update policy draft survives polling and drops pre-save responses', async () => {
  const a = await app();
  a.setSession();
  a.context.location.hash = '#updates';
  const select = a.elements.get('updatePolicy');
  const poll = () => a.intervals.find(timer => timer.delay === 5000).fn();
  const tick = () => new Promise(resolve => setImmediate(resolve));
  const ok = data => ({ ok: true, json: async () => data });
  let stored = 'patch';
  let delayUpdate = false;
  let releaseOldUpdate;
  a.context.fetch = async (url, options) => {
    if (url === '/api/update/policy') {
      stored = JSON.parse(options.body).policy;
      return ok({});
    }
    if (url === '/api/update') {
      const response = ok({ policy: stored });
      if (delayUpdate) {
        delayUpdate = false;
        return new Promise(resolve => { releaseOldUpdate = () => resolve(response); });
      }
      return response;
    }
    return ok(fixture());
  };
  poll();
  await tick();
  assert.equal(select.value, 'patch');
  select.value = 'minor';
  select.listeners.change();
  poll();
  await tick();
  assert.equal(select.value, 'minor');
  delayUpdate = true;
  poll();
  await tick();
  await a.elements.get('savePolicyButton').listeners.click();
  releaseOldUpdate();
  await tick();
  assert.equal(stored, 'minor');
  assert.equal(select.value, 'minor');
  stored = 'patch';
  poll();
  await tick();
  assert.equal(select.value, 'patch');
});

test('DNS catalog and provider checkboxes share the same draft', async () => {
  const a = await app();
  const state = { providers: [
    { id: 'cloudflare', name: 'Cloudflare', url: 'https://1.1.1.1/dns-query', selected: true, eligible: true },
    { id: 'google', name: 'Google', url: 'https://8.8.8.8/dns-query', selected: false, eligible: true },
    { id: 'ref', name: 'Reference', url: 'udp://1.1.1.1', eligible: false }
  ] };
  a.renderDNS(state);
  const field = a.elements.get('dnsCatalogText');
  const choices = () => a.elements.get('dnsChoices').querySelectorAll('input');
  const toggle = a.elements.get('dnsAutoSelect');
  assert.deepEqual(choices().map(c => c.checked), [true, false]);
  const google = choices()[1];
  google.checked = true;
  google.listeners.change();
  assert.match(field.value, /^https:\/\/8\.8\.8\.8\/dns-query$/m);
  field.value = field.value.replace('https://1.1.1.1', '# https://1.1.1.1');
  field.listeners.input();
  assert.deepEqual(choices().map(c => c.checked), [false, true]);
  toggle.checked = false;
  toggle.listeners.change();
  a.renderDNS(state);
  assert.equal(toggle.checked, false);
  assert.deepEqual(choices().map(c => c.checked), [false, true]);
  a.setSession();
  await a.elements.get('dnsTestButton').listeners.click();
  const payload = JSON.parse(a.calls.find(c => c.url === '/api/action').options.body);
  assert.deepEqual(payload.providers, ['google']);
  assert.equal(payload.auto_select, false);
});

test('show more preserves drafts and bulk selection covers all filtered keys', async () => {
  const a = await app();
  const keys = Array.from({ length: 34 }, (_, index) => ({ tag: 'tag-' + index, name: index === 33 ? 'Other' : 'Match ' + index, Applied: true }));
  a.renderOverview(fixture({ keys: { Keys: keys } }));
  const elements = a.elements;
  const body = elements.get('keysBody');
  const more = elements.get('showMoreKeys');
  const search = elements.get('keySearch');
  assert(body.children.length < keys.length);
  assert.equal(more.hidden, false);
  search.value = 'Match';
  search.listeners.input();
  const select = elements.get('selectVisibleKeys');
  select.checked = true;
  select.listeners.change();
  elements.get('bulkKeyPriority').value = '85';
  elements.get('applyBulkKeyPriority').listeners.click();
  more.listeners.click();
  assert.equal(body.children.length, 33);
  assert.equal(more.hidden, true);
  assert.equal(body.children[32].querySelector('form').querySelector('input').value, '85');
  search.value = 'Other';
  search.listeners.input();
  assert.equal(body.children[0].querySelector('form').querySelector('input').value, '0');
  assert.match(elements.get('saveKeyPriorities').textContent, /33/);
});

test('overview route reflects runtime pin and process without duplicate tag labels', async () => {
  const a = await app();
  const status = { adopted:true, api_reachable:true, balancer_api_reachable:true, selected_present:true, balancer_pin_matches:true };
  a.renderOverview(fixture({ status }));
  assert.equal(a.elements.get('connectionBadge').textContent, 'Выбран в Xray');
  assert.equal(a.elements.get('apiDetail').hidden, true);
  assert.equal(a.elements.get('testMetric').textContent, '1 сайт');
  assert.equal(a.elements.get('selectedTag').hidden, false);
  assert.match(a.elements.get('checkEffect').textContent, /сменить ключ/);
  a.renderOverview(fixture({ status: { ...status, balancer_pin_matches: false, selection_mode:'manual' }, sites: Array(5).fill('https://example.com/') }));
  assert.equal(a.elements.get('connectionBadge').textContent, 'Сохранённый выбор');
  assert.match(a.elements.get('apiDetail').textContent, /не закреплён/);
  assert.equal(a.elements.get('checkEffect').textContent, '');
  assert.equal(a.elements.get('testMetric').textContent, '5 сайтов');
  a.renderOverview(fixture({ status, system: {xray_running: null}, keys: {Keys: [{Selected:true,tag:'x',name:'x'}]} }));
  assert.equal(a.elements.get('connectionBadge').textContent, 'Сохранённый выбор');
  assert.equal(a.elements.get('selectedTag').hidden, true);
  a.renderOverview(fixture({ status: {adopted: false}, keys: {} }));
  assert.equal(a.elements.get('connectionBadge').hidden, true);
  assert.equal(a.elements.get('checkButton').disabled, true);
  assert.match(a.elements.get('apiDetail').textContent, /первому подключению/);
});

test('key filters survive navigation in a fragment without reaching the API', async () => {
  const a = await app();
  a.setSession();
  a.renderOverview(fixture());
  const search = a.elements.get('keySearch');
  const query = 'Финляндия & +#?';
  search.value = query;
  search.listeners.input();
  const fragment = a.context.location.hash;
  assert.match(fragment, /^#keys\?q=/);
  assert.equal(new URLSearchParams(fragment.slice(5)).get('q'), query);
  assert.equal(a.elements.get('keysBody').children.length, 0);
  const go = hash => {
    a.context.location.hash = hash;
    a.context.window.onhashchange({ type: 'hashchange' });
  };
  go('#keys');
  assert.equal(search.value, '');
  assert.equal(a.elements.get('keysBody').children.length, 1);
  go(fragment);
  assert.equal(search.value, query);
  assert.equal(a.elements.get('keysBody').children.length, 0);
  a.elements.get('clearKeySearch').listeners.click();
  assert.equal(a.context.location.hash, '#keys');
  assert.equal(a.elements.get('keysBody').children.length, 1);
  assert(!a.calls.some(call => call.url.includes('q=')));
});

test('status results prioritize issues, keep unknown states and avoid duplicate rows on repeat', async () => {
  const a = await app();
  a.setSession();
  const report = { generated_at: '2026-10-08T08:00:00Z', sections:[{title:'Журнал',lines:['<body>']}], checks:[
    {state:'unknown',group:'Сеть',title:'Порт',detail:'Отключён'},
    {state:'issue',group:'Сеть',title:'LAN',detail:'Ошибка'},
    {state:'issue',group:'Сеть',title:'DNS',detail:'Сбой'},
    {state:'ok',group:'Версии',title:'Xray',detail:'Версия получена'},
    {state:'other',group:'Версии',title:'Другое',detail:'Примечание'}], text:'OK' };
  a.context.fetch = async () => ({ ok:true, json: async () => report });
  for (let i=0;i<2;i++) {
    await a.elements.get('generateStatusReportButton').listeners.click();
    const rows = a.elements.get('statusReportChecklist').children;
    assert.equal(rows.length, 4);
    assert.equal(rows[0].open, true);
    assert.match(rows[0].textContent, /Требуют внимания \(2\)/);
    assert.equal(rows[0].querySelectorAll('dl').length,1);
    assert.equal(rows[0].querySelectorAll('dt').length,2);
    assert.equal(rows[1].open, false);
    assert.match(rows[3].textContent,/Примечание/);
    assert.equal(a.elements.get('statusReportSections').querySelector('pre').textContent,'<body>');
  }
  await a.elements.get('logoutButton').listeners.click();
  assert.equal(a.elements.get('statusReportChecklist').textContent,'');
  assert.equal(a.elements.get('statusReportSections').textContent,'');
  assert.equal(a.elements.get('statusReportIntro').hidden,false);
});

test('late status response cannot repopulate the screen after logout', async () => {
  const a = await app();
  a.setSession();
  let resolve;
  a.context.fetch = async url => {
    if(url === '/api/diagnostics/report') await new Promise(done => {resolve = done});
    return {ok:true,json:async()=>({sections:[{title:'private',lines:['private']}],text:'private'})};
  };
  const pending = a.elements.get('generateStatusReportButton').listeners.click();
  await a.elements.get('logoutButton').listeners.click();
  resolve();
  await pending;
  assert.equal(a.elements.get('statusReportSections').textContent,'');
  assert.equal(a.elements.get('statusReportActions').hidden, true);
  assert.equal(a.elements.get('generateStatusReportButton').disabled,false);
});

test('update page selects one context-aware primary, preserving restrictions', async () => {
  const a = await app();
  a.setSession();
  a.context.location.hash = '#updates';
  let data;
  a.context.fetch = async url => ({ok:true, json: async()=>url==="/api/update"?data:fixture()});
  const e = id => a.elements.get(id);
  const ids = ["enableUpdateButton","checkUpdateButton","installUpdateButton"];
  const step = async (overrides,main) => {
    data = {enabled:true,mode:"notify",installed:"0.3.3",...overrides};
    a.intervals.find(timer=>timer.delay===5000).fn();
    await new Promise(resolve=>setImmediate(resolve));
    assert.deepEqual(ids.filter(id=>!e(id).hidden && e(id).className==="button primary"),[main]);
  };
  const release = {available:"0.3.4",verified:true};
  await step({enabled:false},ids[0]);
  assert.equal(e("pauseUpdateButton").hidden,true);
  await step({},ids[1]);
  assert.match(e("availableVersion").textContent,/ещё не проверялись/);
  await step(release,ids[2]);
  assert.equal(e(ids[2]).disabled,false);
  await step({...release,mode:"auto",paused:true,pinned_version:"0.3.4"},ids[1]);
  assert.match(e("updateAdvancedState").textContent,/Закреплена/);
  assert.equal(e("resumeInstallButton").hidden,false);
  assert.equal(e(ids[2]).disabled,true);
  await step({...release,state_invalid:true},ids[1]);
  assert.equal(e(ids[1]).disabled,true);
  assert.equal(e(ids[2]).disabled,true);
  await step({...release,pending_phase:"rolling_back"},ids[1]);
  assert.match(e("updatePhase").textContent,/Возврат/);
  await step({...release,check_failed:true,last_result:{outcome:"rolled_back",target:"0.3.4"}},ids[1]);
  assert.match(e("updateResult").textContent,/откат/);
  assert.match(e("availableVersion").textContent,/Ранее найдена/);
});

test('site editor keeps newer changes made while the saved list is in flight', async () => {
  const a = await app();
  a.renderOverview(fixture());
  const sites = a.elements.get('siteRows');
  const save = a.elements.get('saveSitesButton');
  const input = sites.querySelector('.site-input');
  assert.equal(save.disabled, true);
  input.value = 'first.example.com';
  input.listeners.input();
  assert.equal(save.disabled, false);
  let finish;
  a.context.fetch = async (path, options) => {
    assert.equal(path, '/api/sites');
    assert.equal(options.method, 'PUT');
    assert.deepEqual(JSON.parse(options.body), { sites: ['first.example.com'] });
    return new Promise(resolve => { finish = () => resolve({ ok: true, json: async () => ({ sites: ['https://first.example.com/'] }) }); });
  };
  const pending = save.listeners.click();
  assert.equal(save.disabled, true);
  input.value = 'newer.example.com';
  input.listeners.input();
  finish();
  await pending;
  a.renderOverview(fixture({ sites: ['https://first.example.com/'] }));
  assert.equal(sites.querySelector('.site-input'), input);
  assert.equal(input.value, 'newer.example.com');
  assert.equal(save.disabled, false);
  assert.equal(a.elements.get('siteDraftHint').hidden, false);
});

test('site editor guards the one-to-twelve domain limit and has no empty report action', async () => {
  const a = await app();
  a.renderOverview(fixture());
  const rows = a.elements.get('siteRows');
  const add = a.elements.get('addSiteButton');
  rows.querySelector('.site-remove').listeners.click();
  assert.equal(a.elements.get('saveSitesButton').disabled, true);
  assert.match(a.elements.get('siteDraftHint').textContent, /хотя бы один/);
  for(let i = 0; i < 13; i++) add.listeners.click();
  assert.equal(add.disabled, true);
  assert.equal(rows.children.length, 12);
  assert.equal(a.elements.get('downloadReportButton').hidden, true);
  await a.elements.get('saveSitesButton').listeners.click();
  assert.equal(a.calls.some(call => call.url === '/api/sites'), false);
});
