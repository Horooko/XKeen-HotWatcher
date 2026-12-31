(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  let csrf = "";
  let current = null;
  let sitesDirty = false;
  let savingSites = false;
  let keyRowsSnapshot;
  let updatePolicyDirty = false;
  let updatePolicyRevision = 0;
  let subscriptionIntervalDirty = false;
  let activeJob = 0;
  let liveReport = null;
  let lastReport = null;
  let refreshing = false;
  let refreshAgain = false;
  const priorityDrafts = new Map();
  let savingPriorities = false;
  const selectedPriorityKeys = new Set();
  let visiblePriorityKeys = [];
  let priorityKeys = new Map();
  let systemRefreshing = false;
  let activityRefreshing = false;
  let currentActivity = null;
  let webJob = null;
  let dnsRefreshing = false;
  let dnsCatalog = [];
  let dnsCatalogDirty = false;
  let previousLAN = null;
  let currentLAN = null;
  let statusReport = null;
  let statusReportLoading = false;
  let savingURLMonitor = false;
  const pageTitles = { overview: "Обзор подключения", keys: "Управление ключами", "url-test": "Проверка сайтов", dns: "DNS Xray", statuses: "Отчёт о состоянии", system: "XKeen и Xray", updates: "Обновления" };

  async function api(path, options = {}) {
    let response;
    try {
      response = await fetch(path, {
        credentials: "same-origin",
        cache: "no-store",
        ...options,
        headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...(csrf ? { "X-HW-CSRF": csrf } : {}), ...(options.headers || {}) }
      });
    } catch (_) {
      throw new Error("Нет связи с Hot Watcher на роутере. Проверьте сеть и повторите.");
    }
    let data;
    try { data = await response.json(); } catch (_) { throw new Error("Сервер вернул неверный ответ"); }
    if (!response.ok) {
      const error = new Error(data.error || "Не удалось выполнить запрос");
      error.status = response.status;
      if (response.status === 401 && path !== "/api/login" && path !== "/api/session") { csrf = ""; activeJob = 0; showLogin("Панель перезапустилась или сессия завершилась. Войдите снова."); }
      throw error;
    }
    return data;
  }

  function text(id, value) { $(id).textContent = value == null || value === "" ? "—" : String(value); }
  function badge(el, label, type) { el.className = "status-badge " + type; el.textContent = label; }
  function siteName(value) { return String(value || "").replace(/^https:\/\//, "").replace(/\/$/, ""); }
  function timeAgo(nanoseconds) {
    if (nanoseconds == null) return "нет данных";
    const seconds = Math.max(0, Math.floor(Number(nanoseconds) / 1e9));
    if (seconds < 60) return "только что";
    if (seconds < 3600) return Math.floor(seconds / 60) + " мин назад";
    if (seconds < 86400) return Math.floor(seconds / 3600) + " ч назад";
    return Math.floor(seconds / 86400) + " д назад";
  }
  function dateLabel(value) {
    if (!value) return "Результата ещё нет";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "Результата ещё нет" : date.toLocaleString("ru-RU", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  }
  function elapsedLabel(value) {
    const seconds = Math.max(0, Math.floor(Number(value)));
    if (!Number.isFinite(seconds)) return "—";
    const hours = Math.floor(seconds / 3600);
    const minutes = Math.floor(seconds % 3600 / 60);
    const rest = seconds % 60;
    return (hours ? hours + " ч " : "") + (hours || minutes ? minutes + " мин " : "") + rest + " сек";
  }
  function renderActivity(state) {
    currentActivity = state;
    const lock = state?.lock || {};
    const busy = lock.busy === true;
    const paused = state?.background_paused === true;
    const stopRequested = state?.stop_requested === true;
    const serverJob = state?.web_job && ["queued", "waiting", "running"].includes(state.web_job.state) ? state.web_job : null;
    const localJob = webJob && ["queued", "waiting", "running"].includes(webJob.state) ? webJob : null;
    const visibleJob = serverJob || localJob;
    const operation = (lock.operation || "").replace(/^(web|background) /, "");
    const lockName = actionNames[operation] || operation || "операция";
    const jobName = actionNames[visibleJob?.action] || visibleJob?.action || "операция";
    const title = busy ? (stopRequested ? "Завершает перед паузой: " : "Выполняется: ") + lockName
      : visibleJob ? "Задача панели: " + jobName
      : paused ? "Фоновые задачи приостановлены" : "Нет общей блокировки";
    text("activityState", title);
    const message = busy && state.message && state.message !== "Операция выполняется" ? state.message : "";
    $("activityMessage").hidden = !message;
    if (message) text("activityMessage", message);
    const elapsed = busy ? state.elapsed_seconds : serverJob?.elapsed_seconds;
    $("activityElapsed").hidden = elapsed == null;
    if (elapsed != null) text("activityElapsed", elapsedLabel(elapsed));
    $("activityWebJob").hidden = !visibleJob;
    if (visibleJob) {
      const detail = !serverJob || localJob?.id === serverJob.id ? localJob?.message : "";
      const lines = [];
      if (busy && lock.operation !== "web " + visibleJob.action) {
        lines.push((visibleJob.state === "running" ? "Запрос из панели: " : "В очереди панели: ") + jobName);
        if (serverJob?.elapsed_seconds != null) lines.push(elapsedLabel(serverJob.elapsed_seconds));
      }
      if (detail !== jobName) lines.push(detail || "Задача выполняется или ожидает блокировки.");
      $("activityWebJob").hidden = !lines.length;
      text("activityWebJob", lines.join("\n"));
    }
    $("activityHint").hidden = false;
    $("stopActivityButton").hidden = paused;
    $("stopActivityButton").disabled = state?.can_stop !== true || paused || stopRequested;
    $("resumeActivityButton").hidden = !paused;
    $("resumeActivityButton").disabled = !paused;
    text("activityHint", paused
      ? "Снимите паузу, чтобы после перезапуска XKeen выбор ключа восстановился автоматически."
      : "Пауза действует после текущего этапа. Xray и ручные задачи продолжают работать.");
  }
  async function refreshActivity() {
    if (activityRefreshing) return;
    activityRefreshing = true;
    try { renderActivity(await api("/api/activity")); }
    catch (error) {
      if (error.status !== 401) {
        text("activityState", "Состояние операций недоступно");
        text("activityMessage", error.message);
        $("activityMessage").hidden = false;
        $("activityElapsed").hidden = true;
        $("activityWebJob").hidden = true;
        $("activityHint").hidden = true;
        $("stopActivityButton").hidden = false;
        $("stopActivityButton").disabled = true;
        $("resumeActivityButton").hidden = true;
      }
    } finally { activityRefreshing = false; }
  }
  async function controlActivity(path, title) {
    $("stopActivityButton").disabled = true;
    $("resumeActivityButton").disabled = true;
    try {
      const result = await api(path, { method: "POST", body: "{}" });
      showBanner(title, result.message || "Состояние фоновых задач обновлено.", "succeeded");
    } catch (error) { showBanner(title, error.message, "failed"); }
    await refreshActivity();
  }
  function showBanner(title, message, state = "running") {
    const box = $("operationBanner");
    box.hidden = false;
    box.className = "operation-banner " + state;
    text("operationTitle", title);
    text("operationMessage", message);
    $("operationIcon").replaceChildren(uiIcon(state === "succeeded" ? "check" : state === "failed" ? "warning" : "refresh"));
  }
  function showLogin(error) {
    current = null;
    currentActivity = null;
    sitesDirty = false;
    subscriptionIntervalDirty = false;
    for (const id of ["emergencyInput", "subscriptionURL", "currentToken", "newToken"]) $(id).value = "";
    $("operationBanner").hidden = true;
    keyRowsLimit = keyPageSize;
    keyRowsSnapshot = undefined;
    updatePolicyDirty = false;
    updatePolicyRevision++;
    activeJob = 0;
    webJob = null;
    liveReport = null;
    dnsCatalogDirty = false;
    priorityDrafts.clear();
    selectedPriorityKeys.clear();
    currentLAN = null;
    previousLAN = null;
    resetStatusReport();
    $("sessionLoading").hidden = true;
    document.title = "Вход — Hot Watcher";
    $("loginScreen").hidden = false;
    $("appScreen").hidden = true;
    $("loginError").hidden = !error;
    $("loginError").textContent = error || "";
    $("tokenInput").focus();
  }
  function showApp() {
    $("sessionLoading").hidden = true;
    $("loginScreen").hidden = true;
    $("appScreen").hidden = false;
    navigate();
    if (activePage() !== "system") {
      refreshSystem();
      refreshActivity();
    }
  }

  function activePage() {
    const name = location.hash.slice(1).split("?", 1)[0];
    return Object.hasOwn(pageTitles, name) ? name : "overview";
  }

  // Keep the filter in the fragment. Typing should not add history entries.
  function filterKeys() {
    const query = $("keySearch").value;
    const fragment = query ? "#keys?" + new URLSearchParams({ q: query }) : "#keys";
    window.history.replaceState(null, "", fragment);
    if (current) renderKeys(current.keys);
  }

  function setMobileMenu(open) {
    $("mobileMenuButton").setAttribute("aria-expanded", String(open));
    $("panelNavigation").classList.toggle("menu-open", open);
  }

  function navigate(event) {
    const page = activePage();
    if (page === "keys") {
      const query = new URLSearchParams(location.hash.slice("#keys".length)).get("q") || "";
      if ($("keySearch").value !== query) {
        $("keySearch").value = query;
        if (current) renderKeys(current.keys);
      }
    }
    for (const section of document.querySelectorAll("[data-page]")) {
      section.hidden = section.dataset.page !== page;
      if (!section.hidden && event?.type === "hashchange") section.querySelector("h1")?.focus({ preventScroll: true });
    }
    for (const link of document.querySelectorAll(".nav-link")) {
      const active = link.getAttribute("href") === "#" + page;
      if (active) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    setMobileMenu(false);
    $("versionLabel").hidden = page === "updates";
    if (csrf) document.title = pageTitles[page] + " — Hot Watcher";
    window.scrollTo(0, 0);
    if (csrf && page === "system") {
      refreshSystem();
      refreshActivity();
    }
    if (csrf && page === "dns") refreshDNS();
    if (csrf && page === "updates") refreshUpdate();
  }

  function make(tag, className, content) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (content != null) el.textContent = content;
    return el;
  }
  function uiIcon(name) {
    const namespace = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(namespace, "svg");
    const use = document.createElementNS(namespace, "use");
    svg.setAttribute("class", "ui-icon");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    use.setAttribute("href", "#hw-icon-" + name);
    svg.append(use);
    return svg;
  }

  function resetStatusReport(loading = false) {
    statusReport = null;
    statusReportLoading = loading;
    $("generateStatusReportButton").disabled = loading;
    $("statusReportIntro").hidden = loading;
    $("statusReportState").textContent = "";
    $("statusReportState").className = "";
    $("statusReportActions").hidden = true;
    $("statusReportChecklist").hidden = true;
    $("statusReportChecklist").replaceChildren();
    $("statusReportDetails").hidden = true;
    $("statusReportSections").replaceChildren();
  }
  function renderStatusReport(report) {
    const checklist = $("statusReportChecklist");
    const checks = Array.isArray(report.checks) ? report.checks : [];
    const byState = { issue: [], unknown: [], ok: [], info: [] };
    for (const check of checks) {
      const state = Object.hasOwn(byState, check.state) ? check.state : "info";
      byState[state].push(check);
    }
    for (const [state, label] of [["issue", "Требуют внимания"], ["unknown", "Нет данных"], ["ok", "Успешные проверки"], ["info", "Сведения"]]) {
      const items = byState[state];
      if (!items.length) continue;
      const group = make("details", "status-check-group " + state);
      group.open = state === "issue";
      const summary = make("summary", "", label);
      summary.append(make("span", "status-check-count", " (" + items.length + ")"));
      group.append(summary);
      const lists = new Map();
      for (const check of items) {
        const name = check.group || "Прочее";
        if (!lists.has(name)) {
          const list = make("dl", "status-check-list");
          lists.set(name, list);
          group.append(make("h2", "", name), list);
        }
        const row = make("div", "status-check-row");
        row.append(make("dt", "", check.title || "Проверка"), make("dd", "", check.detail || "Нет описания"));
        lists.get(name).append(row);
      }
      checklist.append(group);
    }
    checklist.hidden = !checks.length;
    const sections = $("statusReportSections");
    for (const section of Array.isArray(report.sections) ? report.sections : []) {
      const block = make("details", "status-report-section");
      const lines = make("pre", "", Array.isArray(section.lines) ? section.lines.join("\n") : "Нет данных");
      lines.tabIndex = 0;
      block.append(make("summary", "", section.title || "Раздел"), lines);
      sections.append(block);
    }
    const details = $("statusReportDetails");
    details.hidden = !sections.children.length;
    details.open = !checks.length;
    $("statusReportState").className = report.partial ? "partial" : "";
    text("statusReportState", (report.partial ? "Отчёт неполный. " : "") + "Состояние на " + dateLabel(report.generated_at));
    $("statusReportActions").hidden = false;
  }
  async function generateStatusReport() {
    if (statusReportLoading) return;
    const session = csrf;
    resetStatusReport(true);
    text("statusReportState", "Собираю отчёт. Проверка может занять несколько секунд…");
    try {
      const report = await api("/api/diagnostics/report");
      if (session !== csrf) return;
      if (!Array.isArray(report.sections) || typeof report.text !== "string") throw new Error("Сервер вернул неполный отчёт");
      statusReport = report;
      renderStatusReport(report);
    } catch (error) {
      if (session !== csrf) return;
      $("statusReportState").className = "failed";
      text("statusReportState", "Не удалось собрать отчёт: " + error.message);
    } finally {
      if (session === csrf) {
        statusReportLoading = false;
        $("generateStatusReportButton").disabled = false;
      }
    }
  }
  function downloadStatusReport(format) {
    if (!statusReport) return;
    const content = format === "json" ? JSON.stringify(statusReport, null, 2) + "\n" : statusReport.text;
    const filename = "hotwatcher-status-" + String(statusReport.generated_at || "report").slice(0, 19).replace(/[^0-9A-Za-z]/g, "-") + "." + format;
    const link = document.createElement("a");
    const fileURL = URL.createObjectURL(new Blob([content], { type: format === "json" ? "application/json;charset=utf-8" : "text/plain;charset=utf-8" }));
    link.href = fileURL;
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(fileURL), 1000);
  }
  // FetchedKey is embedded in KeyInventoryEntry. Its JSON fields are lowercase,
  // while the inventory flags keep their Go names. Accept legacy clients too.
  function inventoryKeys(inventory) {
    const keys = Array.isArray(inventory?.Keys) ? inventory.Keys : [];
    return keys.filter((key) => key && typeof key === "object").map((key) => ({
      ...key,
      Tag: String(key.tag ?? key.Tag ?? ""),
      Name: String(key.name ?? key.Name ?? ""),
      Checked: key.checked ?? key.Checked ?? false,
      Verified: key.verified ?? key.Verified ?? false,
      Priority: key.priority ?? key.Priority ?? 0,
      URLCheck: key.url_check ?? key.URLCheck
    }));
  }
  function priorityNumber(value) {
    return /^[0-9]{1,3}$/.test(value) && Number(value) <= 100 ? Number(value) : null;
  }

  function updatePriorityToolbar() {
    const select = $("selectVisibleKeys");
    const visibleSelected = visiblePriorityKeys.filter((tag) => selectedPriorityKeys.has(tag)).length;
    select.checked = visiblePriorityKeys.length > 0 && visibleSelected === visiblePriorityKeys.length;
    select.indeterminate = visibleSelected > 0 && !select.checked;
    select.disabled = savingPriorities || visiblePriorityKeys.length === 0;
    $("keySelectionCount").hidden = $("keyBulkAssignment").hidden = !selectedPriorityKeys.size;
    text("keySelectionCount", "Выделено: " + selectedPriorityKeys.size);
    const bulk = $("bulkKeyPriority");
    const bulkValue = priorityNumber(bulk.value);
    bulk.disabled = savingPriorities;
    bulk.setAttribute("aria-invalid", String(bulkValue == null));
    $("applyBulkKeyPriority").disabled = savingPriorities || selectedPriorityKeys.size === 0 || bulkValue == null;
    const invalid = [...priorityDrafts.values()].some((value) => priorityNumber(value) == null);
    const count = priorityDrafts.size;
    $("saveKeyPriorities").disabled = savingPriorities || count === 0 || invalid;
    text("saveKeyPriorities", savingPriorities ? "Сохраняю…" : count ? `Сохранить изменения (${count})` : "Сохранить изменения");
    $("keyPriorityFeedback").textContent = invalid || (selectedPriorityKeys.size && bulkValue == null) ? "Укажите целые значения от 0 до 100." : "";
  }

  function setPriorityDraft(tag, value) {
    if (priorityNumber(value) === priorityKeys.get(tag)?.Priority) priorityDrafts.delete(tag);
    else priorityDrafts.set(tag, value);
  }

  async function saveKeyPriorities() {
    if (savingPriorities || !priorityDrafts.size) return;
    const batch = [...priorityDrafts.entries()];
    if (batch.some(([, value]) => priorityNumber(value) == null)) return;
    const priorities = Object.fromEntries(batch.map(([tag, value]) => [tag, priorityNumber(value)]));
    const previousSession = csrf;
    savingPriorities = true;
    renderKeys(current?.keys);
    try {
      await api("/api/key-priorities", { method: "PUT", body: JSON.stringify({ priorities }) });
      if (!csrf || csrf !== previousSession) return;
      for (const [tag] of batch) priorityDrafts.delete(tag);
      showBanner("Приоритеты сохранены", `Ключей: ${batch.length}. Порядок изменится при следующем автовыборе.`, "succeeded");
      await refresh(true);
    } catch (error) {
      if (csrf && csrf === previousSession) showBanner("Не удалось сохранить приоритеты", error.message, "failed");
    } finally {
      savingPriorities = false;
      if (current?.keys && csrf && csrf === previousSession) {
        keyRowsSnapshot = null;
        renderPolledKeys(current.keys);
      }
    }
  }

  function keyPriorityEditor(key, name) {
    const form = make("form", "key-priority-editor");
    const input = make("input", "key-priority-input");
    input.type = "number";
    input.min = "0";
    input.max = "100";
    input.step = "1";
    input.inputMode = "numeric";
    input.dataset.priorityTag = key.Tag;
    input.setAttribute("aria-label", "Приоритет: " + name);
    input.setAttribute("aria-describedby", "keyOrderHint");
    const saved = String(key.Priority);
    input.value = priorityDrafts.get(key.Tag) ?? saved;
    input.disabled = savingPriorities;
    function describeInput() {
      input.setAttribute("aria-invalid", String(priorityNumber(input.value) == null));
      input.classList.toggle("draft", priorityDrafts.has(key.Tag));
    }
    input.addEventListener("input", () => {
      setPriorityDraft(key.Tag, input.value);
      describeInput();
      updatePriorityToolbar();
    });
    input.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      input.value = saved;
      setPriorityDraft(key.Tag, saved);
      describeInput();
      updatePriorityToolbar();
    });
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      return saveKeyPriorities();
    });
    form.append(input);
    describeInput();
    return { form, input };
  }

  const keyPageSize = 30;
  let keyRowsLimit = keyPageSize;
  let lastKeyQuery = "";

  function renderKeys(inventory) {
    const keys = inventoryKeys(inventory);
    priorityKeys = new Map(keys.filter((key) => key.Tag).map((key) => [key.Tag, key]));
    visiblePriorityKeys = [];
    for (const tag of selectedPriorityKeys) if (!priorityKeys.has(tag)) selectedPriorityKeys.delete(tag);
    for (const [tag, value] of priorityDrafts) {
      if (!priorityKeys.has(tag) || priorityNumber(value) === priorityKeys.get(tag).Priority) priorityDrafts.delete(tag);
    }
    const live = current?.status?.api_reachable === true && current?.status?.balancer_api_reachable === true && current?.status?.selected_present === true && current?.status?.balancer_pin_matches === true && current?.system?.xray_running === true;
    const body = $("keysBody");
    const rows = document.createDocumentFragment();
    const focusedPriorityTag = document.activeElement?.dataset?.priorityTag;
    let priorityFocus = null;
    const selectionBlocked = !!current?.recovery?.pending_transaction;
    const retained = keys.filter((key) => key.Applied && !key.Latest).length;
    const sourceNote = inventory?.FetchedAt
      ? `Подписка от ${dateLabel(inventory.FetchedAt)}.${retained ? ` Вне подписки: ${retained}.` : ""}`
      : "Показаны сохранённые ключи.";
    $("keysNote").hidden = !inventory?.Note && !keys.length;
    text("keysNote", inventory?.Note ? `${inventory.Note} ${sourceNote}` : sourceNote);
    const query = $("keySearch").value.trim().toLocaleLowerCase("ru-RU");
    if (lastKeyQuery !== query) {
      keyRowsLimit = keyPageSize;
      lastKeyQuery = query;
    }
    let visible = 0;
    for (const key of keys) {
      const name = key.Name || key.Tag || "Без имени";
      if (query && !(name + " " + key.Tag).toLocaleLowerCase("ru-RU").includes(query)) continue;
      visible++;
      if (key.Tag) visiblePriorityKeys.push(key.Tag);
      // Bulk selection includes all matching keys, even those beyond "Show more".
      if (visible > keyRowsLimit) continue;
      const row = make("tr");
      row.setAttribute("role", "row");
      row.className = key.Selected ? "key-row selected" : "key-row";
      const identity = make("td", "key-identity");
      const identityWrap = make("div", "key-name");
      const identityText = make("span");
      const label = make("strong", "", name);
      label.title = name;
      identityText.append(label);
      if (key.Tag && name !== key.Tag) {
        const tag = make("small", "mono", key.Tag);
        tag.title = key.Tag;
        identityText.append(tag);
      }
      if (key.Emergency) identityText.append(make("span", "key-emergency-mark", "Аварийная пометка"));
      if (key.Tag) {
        const choose = make("input", "key-row-checkbox");
        choose.type = "checkbox";
        choose.checked = selectedPriorityKeys.has(key.Tag);
        choose.disabled = savingPriorities;
        choose.setAttribute("aria-label", "Выделить ключ: " + name);
        choose.addEventListener("change", () => {
          if (choose.checked) selectedPriorityKeys.add(key.Tag);
          else selectedPriorityKeys.delete(key.Tag);
          updatePriorityToolbar();
        });
        row.addEventListener("click", (event) => {
          if (event.target.closest("button, input, form") || window.getSelection()?.toString()) return;
          choose.click();
        });
        identityWrap.append(choose);
      }
      identityWrap.append(identityText); identity.append(identityWrap);
      const state = make("td", "key-state");
      state.append(make("span", key.Selected && live ? "key-confirmed" : "muted", key.Selected ? (live ? "Выбран в Xray" : "Сохранённый выбор") : key.Applied ? "В рабочем списке" : "Из подписки"));
      const checked = make("td", "key-check");
      const evidence = key.URLCheck;
      if (evidence && typeof evidence.passed === "boolean") {
        const result = make("span", evidence.passed ? "key-confirmed" : "key-failed", evidence.passed ? "URL Test пройден" : "URL Test не пройден");
        checked.append(result);
        if (evidence.time) {
          const checkedAt = make("time", "key-check-time", dateLabel(evidence.time));
          checkedAt.dateTime = evidence.time;
          checked.append(checkedAt);
        }
      } else {
        checked.append(make("span", key.Verified ? "key-confirmed" : key.Checked ? "key-failed" : "muted", key.Verified ? "Проверен без VPN" : key.Checked ? "Не прошёл" : "Не проверен"));
      }
      const priority = make("td", "key-priority");
      if (key.Tag) {
        const editor = keyPriorityEditor(key, name);
        priority.append(editor.form);
        if (key.Tag === focusedPriorityTag) priorityFocus = editor.input;
      }
      const actions = make("td", "actions-col");
      const group = make("div", "inline-actions");
      if (key.Applied) {
        const test = make("button", "row-button", "URL Test");
        test.type = "button";
        test.setAttribute("aria-label", "URL Test: " + name);
        test.addEventListener("click", () => startAction("url-test", key.Tag));
        group.append(test);
      }
      if ((key.Applied || key.Latest) && !key.Selected) {
        const select = make("button", "row-button select", key.Applied ? "Выбрать" : "Добавить и выбрать");
        select.type = "button";
        select.disabled = selectionBlocked;
        select.setAttribute("aria-label", select.textContent + ": " + name);
        select.title = "Сразу переключить новые соединения и закрепить ключ";
        select.addEventListener("click", () => startAction("select", key.Tag));
        group.append(select);
      }
      actions.append(group);
      for (const cell of [identity, state, checked, priority, actions]) cell.setAttribute("role", "cell");
      row.append(identity, state, checked, priority, actions);
      rows.append(row);
    }
    body.replaceChildren(rows);
    priorityFocus?.focus({ preventScroll: true });
    text("keyCount", query ? `Найдено ${visible} из ${keys.length}` : `Всего: ${keys.length}`);
    $("keyInventory").hidden = !visible && !priorityDrafts.size && !selectedPriorityKeys.size;
    $("showMoreKeys").hidden = visible <= keyRowsLimit;
    if (visible > keyRowsLimit) text("showMoreKeys", `Показать ещё ${Math.min(keyPageSize, visible - keyRowsLimit)}`);
    $("keyTable").hidden = visible === 0;
    $("keysEmpty").hidden = visible !== 0;
    text("keysEmptyText", query ? "По этому запросу ключи не найдены." : "После синхронизации здесь появятся ключи из подписки.");
    $("keySyncLink").hidden = !!query;
    $("clearKeySearch").hidden = !query;
    updatePriorityToolbar();
  }

  function renderPolledKeys(inventory) {
    const { Keys, FetchedAt, Note, SkippedTLS } = inventory;
    const status = current.status || {};
    const snapshot = JSON.stringify([
      Keys, FetchedAt, Note, SkippedTLS, status.selection_mode, status.api_reachable,
      status.balancer_api_reachable, status.selected_present, status.balancer_pin_matches,
      current.system?.xray_running, current.recovery?.pending_transaction
    ]);
    if (snapshot === keyRowsSnapshot) return;
    renderKeys(inventory);
    keyRowsSnapshot = snapshot;
  }

  function addSiteRow(value = "") {
    const rows = $("siteRows");
    if (rows.children.length >= 12) return;
    const row = make("div", "site-row");
    const prefix = make("span", "site-prefix mono", "https://");
    const input = make("input", "site-input");
    input.type = "text";
    input.inputMode = "url";
    input.autocapitalize = "none";
    input.value = siteName(value);
    input.placeholder = "example.com";
    input.title = "Публичный HTTPS-домен без пути и параметров";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.addEventListener("input", () => { sitesDirty = true; updateSiteControls(); });
    const remove = make("button", "site-remove icon-button");
    remove.append(uiIcon("close"));
    remove.type = "button";
    remove.addEventListener("click", () => {
      const index = [...rows.children].indexOf(row);
      row.remove();
      sitesDirty = true;
      updateSiteControls();
      const next = rows.children[index] || rows.children[index - 1];
      (next ? next.querySelector(".site-input") : $("addSiteButton")).focus();
    });
    row.append(prefix, input, remove);
    rows.append(row);
    if (!value) {
      sitesDirty = true;
      updateSiteControls();
      input.focus();
    }
  }
  function updateSiteControls() {
    const rows = [...$("siteRows").children];
    rows.forEach((row, i) => {
      const input = row.querySelector(".site-input");
      const remove = row.querySelector(".site-remove");
      input.setAttribute("aria-label", "Домен сайта " + (i + 1));
      remove.title = "Удалить сайт " + (input.value.trim() || i + 1);
      remove.setAttribute("aria-label", remove.title);
    });
    text("siteCount", rows.length + " из 12");
    $("addSiteButton").disabled = rows.length >= 12;
    $("saveSitesButton").disabled = !sitesDirty || !rows.length || savingSites;
    $("siteDraftHint").hidden = !sitesDirty && rows.length > 0;
    text("siteDraftHint", rows.length ? "До сохранения проверяется прежний список." : "Добавьте хотя бы один публичный HTTPS-домен.");
  }
  function renderSites(sites) {
    if (sitesDirty) return;
    const rows = $("siteRows");
    const inputs = [...rows.querySelectorAll(".site-input")];
    if (sites.length !== inputs.length || sites.some((site, index) => siteName(site) !== inputs[index].value)) {
      rows.replaceChildren();
      for (const site of sites) addSiteRow(site);
    }
    updateSiteControls();
  }
  async function saveSites() {
    if (savingSites) return;
    const inputs = [...$("siteRows").querySelectorAll(".site-input")];
    const empty = inputs.find((input) => !input.value.trim());
    if (empty) {
      showBanner("Список сайтов", "Укажите домен или удалите пустую строку.", "failed");
      empty.focus();
      return;
    }
    const sites = inputs.map((input) => input.value.trim());
    savingSites = true;
    updateSiteControls();
    try {
      const saved = await api("/api/sites", { method: "PUT", body: JSON.stringify({ sites }) });
      const draft = [...$("siteRows").querySelectorAll(".site-input")];
      sitesDirty = draft.length !== sites.length || draft.some((el, i) => el.value.trim() !== sites[i]);
      renderSites(saved.sites || []);
      showBanner("Список сохранён", "Новые проверки будут использовать обновлённые сайты.", "succeeded");
      await refresh();
    } catch (error) { showBanner("Не удалось сохранить", error.message, "failed"); }
    finally { savingSites = false; updateSiteControls(); }
  }

  function renderResults(report, running = false) {
    const list = $("resultList");
    const summary = $("resultSummary");
    const download = $("downloadReportButton");
    const available = Array.isArray(report?.results) && report.results.length > 0;
    $("resultBadge").hidden = !available;
    $("resultTime").hidden = !available || !report.time;
    $("resultKey").hidden = !available || !report.tag;
    download.hidden = download.disabled = !available || running;
    list.replaceChildren();
    if (!available) {
      lastReport = null;
      summary.textContent = "После проверки здесь появится время HTTPS-ответа или причина ошибки для каждого сайта. Запросы идут с роутера.";
      return;
    }
    text("resultKey", report.tag);
    text("resultTime", dateLabel(report.time));
    const completed = (report.progress_known || running) ? report.results.filter((item) => item.completed).length : report.results.length;
    const opened = report.results.filter((item) => item.ok).length;
    const route = report.mode === "main_xray" ? " через основной Xray" : report.mode === "isolated" ? " через отдельный Xray" : "";
    const scope = make("p", "result-scope", "Запросы идут с роутера" + route + ", маршрут устройств в сети не проверен.");
    scope.title = "Проверка не подтверждает работу DNS на устройствах и перехват трафика XKeen.";
    summary.replaceChildren(
      make("span", "", "Проверено " + completed + " из " + report.results.length),
      make("span", "", "HTTPS-ответов: " + opened),
      make("span", "", "Ошибок: " + (completed - opened)),
      scope
    );
    badge($("resultBadge"), running ? "Идёт проверка" : completed < report.results.length ? "Прервано" : report.passed ? "Все проверки прошли" : "Есть ошибки", running || completed < report.results.length ? "neutral" : report.passed ? "good" : "bad");
    if (!running) lastReport = report;
    for (const item of report.results) {
      const pending = (running || report.progress_known) && !item.completed;
      const row = make("div", "result-row " + (pending ? "pending" : item.ok ? "ok" : "failed"));
      const site = make("span", "result-site", siteName(item.site));
      site.title = site.textContent;
      const status = item.status ? "HTTP " + item.status : "";
      const detail = pending ? running ? "Ожидает проверки" : "Не проверено"
        : item.ok ? (item.latency_ms == null ? "Получен ответ" : Math.round(item.latency_ms) + " мс")
        : [status, item.reason].filter(Boolean).join(": ") || "Ошибка проверки";
      row.append(site, make("span", "result-detail", detail));
      list.append(row);
    }
  }

  function downloadReport() {
    if (!lastReport?.results?.length) return;
    const opened = lastReport.results.filter((item) => item.ok).length;
    const completed = lastReport.progress_known ? lastReport.results.filter((item) => item.completed).length : lastReport.results.length;
    const lines = ["Hot Watcher — отчёт URL Test", "Время: " + new Date(lastReport.time).toLocaleString("ru-RU"), "Ключ: " + (lastReport.tag || "—"), "Режим: " + (lastReport.mode === "main_xray" ? "основной Xray" : lastReport.mode === "isolated" ? "отдельный Xray" : "не указан"), "Проверено: " + completed + " из " + lastReport.results.length, "Успешных HTTPS-проверок: " + opened, "Маршрут устройств в сети, их DNS и перехват трафика XKeen не проверены.", ""];
    for (const item of lastReport.results) {
      const outcome = lastReport.progress_known && !item.completed ? "Не проверено" : item.ok ? "HTTPS-проверка успешна" : "HTTPS-проверка не прошла";
      lines.push(outcome + " | " + item.site + " | " + (item.status ? "HTTP " + item.status : item.reason || "") + (item.latency_ms != null ? " | " + Math.round(item.latency_ms) + " мс" : ""));
    }
    const link = document.createElement("a");
    const fileURL = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" }));
    link.href = fileURL;
    link.download = "hotwatcher-url-test.txt";
    link.click();
    setTimeout(() => URL.revokeObjectURL(fileURL), 1000);
  }

  function renderOverview(data) {
    current = data;
    const monitor = data.url_monitor || {};
    if (!savingURLMonitor) {
      for (const id of ["urlMonitorEnabled", "pinnedURLMonitor"]) $(id).checked = monitor.enabled === true;
    }
    const state = $("urlMonitorState");
    state.hidden = !monitor.enabled;
    state.replaceChildren(make("p", "", monitor.message || "Ожидание фоновой проверки"));
    if (monitor.site) state.append(make("span", "", [monitor.site, monitor.confirmation_site].filter(Boolean).map(siteName).join(", ")));
    if (monitor.total_keys > 1) state.append(make("span", "", `Ключей проверено: ${monitor.checked_keys || 0}/${monitor.total_keys}`));
    if (monitor.checked_at && !String(monitor.checked_at).startsWith("0001-")) state.append(make("span", "", dateLabel(monitor.checked_at)));
    $("urlMonitorDetails").hidden = !monitor.enabled || !monitor.results?.length;
    const monitorResults = document.createDocumentFragment();
    for (const result of monitor.results || []) {
      const row = make("div", "monitor-result" + (result.ok ? " ok" : ""));
      row.append(make("span", "", result.ok ? "Успешно: " : "Сбой: "), make("span", "", result.name || result.tag));
      monitorResults.append(row);
    }
    $("urlMonitorResults").replaceChildren(monitorResults);
    const status = data.status || {};
    const keys = data.keys || {};
    const list = inventoryKeys(keys);
    const selected = list.find((key) => key.Selected);
    const checked = typeof status.api_reachable === "boolean" && typeof status.balancer_api_reachable === "boolean";
    const online = status.api_reachable === true && status.balancer_api_reachable === true;
    const system = data.system || {};
    const processRunning = system.xray_running;
    text("versionLabel", "v" + (data.version || "—"));
    const xrayLabel = processRunning === false ? "процесс не найден" : online ? processRunning === true ? "API доступен" : "API доступен, процесс не подтверждён" : processRunning === true ? "процесс запущен" : !checked ? "проверяю" : "ошибка проверки API";
    text("topStatus", "Xray: " + xrayLabel);
    $("topStatus").className = "top-status" + (online && processRunning === true ? " online" : checked && processRunning === false ? " offline" : "");
    if (data.system) renderSystem(system);
    const pinMismatch = online && status.adopted && (status.selected_present === false || status.balancer_pin_matches === false);
    const lanMissing = currentLAN?.tcp?.known === true && currentLAN?.tcp?.present === false && currentLAN?.udp?.known === true && currentLAN?.udp?.present === false;
    const diagnosis = !checked ? "Проверяю процесс Xray и API…"
      : processRunning === false ? "Xray не запущен. Сохранённый ключ не обслуживает трафик. Проверьте запуск XKeen и журнал ошибок Xray."
      : processRunning !== true ? "Запуск Xray не удалось подтвердить. Состояние ключа и маршрута неизвестно."
      : lanMissing ? "Перехват трафика LAN отсутствует. Восстановите правила XKeen, чтобы направить соединения устройств в Xray."
      : !online ? "Xray запущен, но API управления недоступен. Проверьте настройки API."
      : pinMismatch ? "Сохранённый ключ не закреплён в балансировщике. В разделе «Обслуживание ключей» нажмите «Согласовать Xray», затем запустите URL Test."
      : "";
    $("systemDiagnosis").hidden = !diagnosis;
    text("systemDiagnosis", diagnosis);
    $("systemDiagnosis").className = "system-diagnosis" + (checked && (processRunning === false || lanMissing || !online || pinMismatch) ? " failed" : "");
    const tag = selected?.Tag || status.selected;
    const hasKey = !!(selected || tag);
    const live = online && processRunning === true && status.selected_present === true && status.balancer_pin_matches === true;
    text("selectedName", selected?.Name || tag || (status.adopted === false ? "Ключ не выбран" : "Нет данных о ключе"));
    text("selectedTag", tag);
    $("selectedTag").hidden = !tag || !selected?.Name || tag === selected.Name;
    badge($("connectionBadge"), live ? "Выбран в Xray" : "Сохранённый выбор", live ? "good" : "neutral");
    $("connectionBadge").hidden = !hasKey;
    $("selectedOrigin").hidden = !selected?.Emergency;
    let warning = "";
    if (status.adopted === false) warning = "Перейти к первому подключению";
    else if (processRunning === false) warning = "Xray остановлен. Проверить запуск XKeen";
    else if (checked && !online) warning = processRunning === true
      ? "API управления недоступен. Это не означает обрыв VPN."
      : "Не удалось проверить подключение через API Xray.";
    else if (lanMissing) warning = "Нет перехвата трафика LAN. Проверить правила XKeen";
    else if (pinMismatch) warning = "Ключ не закреплён в Xray. Перейти к согласованию";
    $("apiDetail").onclick = status.adopted === false || (pinMismatch && !lanMissing && processRunning !== false)
      ? () => { $("keyMaintenance").open = true; }
      : null;
    $("apiDetail").textContent = warning;
    $("apiDetail").hidden = !warning;
    $("checkButton").disabled = !hasKey;
    $("checkEffect").textContent = hasKey && status.selection_mode !== "manual" ? "При сбое автовыбор может сменить ключ." : "";
    text("keyMetric", String(status.active_nodes ?? list.filter((item) => item.Applied).length));
    const siteCount = (data.sites || []).length;
    const siteForm = siteCount === 1 ? "сайт" : siteCount >= 2 && siteCount <= 4 ? "сайта" : "сайтов";
    text("testMetric", siteCount + " " + siteForm);
    text("syncMetric", timeAgo(keys.LastCheckAgo));
    renderSubscriptionSchedule(data.subscription_schedule, status.hold, keys.LastCheckSuccess);
    text("configState", status.disk_matches_state === true ? "Согласован" : status.adopted ? "Нужна проверка" : "Не настроен");
    $("configDetail").hidden = status.disk_matches_state === true;
    const recovery = data.recovery || {};
    const hardSyncRunning = !!recovery.lock?.busy && recovery.lock.operation === "hard-sync";
    const interrupted = !!recovery.pending_transaction || !!recovery.hard_sync;
    $("recoveryRow").hidden = !interrupted && !hardSyncRunning;
    text("recoveryState", hardSyncRunning ? "Прямая синхронизация" : "Операция прервана");
    text("recoveryDetail", hardSyncRunning ? "Дождитесь завершения синхронизации." : recovery.pending_transaction ?
      "Завершите или откатите применение ключей." :
      "Проверка закроет журнал после подтверждения Xray и правил LAN. При необходимости она запустит XKeen.");
    $("recoveryActions").hidden = !interrupted || hardSyncRunning;
    $("holdOnButton").hidden = !!status.hold;
    $("holdOffButton").hidden = !status.hold;
    $("holdOnButton").disabled = !!status.hold;
    $("holdOffButton").disabled = !status.hold;
    $("adoptButton").hidden = !!status.adopted;
    $("adoptButton").disabled = !!status.adopted;
    $("recoverButton").disabled = !interrupted || hardSyncRunning;
    $("abortButton").hidden = !recovery.pending_transaction;
    $("abortButton").disabled = !recovery.pending_transaction || hardSyncRunning;
    const manual = status.selection_mode === "manual";
    text("modeTitle", manual ? "Закреплён вручную" : status.balancer_pin_matches === true && selected ? "Закреплён автоматически" : "Автовыбор включён");
    text("modeSelectedKey", selected?.Name || selected?.Tag || "");
    $("modeSelectedKey").hidden = !selected;
    text("modeDescription", monitor.enabled ? "Если два сайта не отвечают, URL Test может заменить даже закреплённый ключ." : manual ? "При синхронизации ключ останется закреплённым." : "После проверки соединения Hot Watcher может сохранить прежний выбор.");
    $("pinSelectedButton").hidden = !selected || manual;
    $("pinSelectedButton").disabled = !selected || manual;
    text("autoButton", manual ? "Включить автовыбор" : "Повторить выбор");
    $("autoButton").disabled = !status.adopted;
    const emergency = list.find((key) => key.Emergency);
    text("emergencyCurrent", emergency ? "Аварийный ключ: " + (emergency.Name || emergency.Tag) + (emergency.Selected ? " (сейчас выбран)" : " (сейчас не выбран)") : "Добавить аварийный ключ");
    const forget = $("forgetEmergencyButton");
    forget.hidden = !emergency;
    forget.disabled = !!recovery.pending_transaction || !!(emergency?.Selected && !emergency.Latest);
    text("forgetEmergencyButton", emergency?.Latest ? "Снять аварийную пометку" : "Удалить аварийный ключ");
    $("emergencyHint").hidden = !emergency;
    if (emergency) {
      text("emergencyHint", recovery.pending_transaction ? "Завершите или отмените текущее применение ключей в разделе «Система»." :
        emergency.Latest ? "Ключ есть в подписке и останется в списке после снятия пометки." :
        emergency.Selected ? "Сначала выберите другой ключ в таблице." :
        "Ключ хранится отдельно от последней загрузки. Его можно удалить из рабочего списка.");
    }
    const keyWarnings = [];
    if (keys.SkippedTLS > 0) keyWarnings.push(`Пропущено строк VLESS+TLS: ${keys.SkippedTLS}. Для их импорта включите allow_tls_nodes в config.json.`);
    if (keys.LastCheckSuccess === false && !hardSyncRunning) keyWarnings.push("Последняя синхронизация завершилась ошибкой.");
    const warningsList = keyWarnings.map((warning) => make("li", "", warning));
    if (hardSyncRunning) warningsList.push(make("li", "", "Прямая синхронизация выполняется."));
    else if (interrupted) {
      const warning = make("li", "", recovery.pending_transaction ?
        "Применение ключей прервано. Для смены ключа сначала завершите или откатите операцию. " :
        "Сохранился журнал прерванной прямой синхронизации (hard-sync). ");
      const link = make("a", "warning-link", "Восстановление в разделе «Система»");
      link.href = "#system";
      warning.append(link);
      warningsList.push(warning);
    }
    $("keysWarning").hidden = warningsList.length === 0;
    $("keysWarning").replaceChildren(...warningsList);
    renderPolledKeys(keys);
    renderSites(data.sites || []);
    renderResults(liveReport || data.last_test, !!liveReport);
    const warnings = Array.isArray(data.warnings) ? [...data.warnings] : [];
    if (status.api_error) warnings.push("HandlerService: " + status.api_error);
    if (status.balancer_api_error) warnings.push("RoutingService: " + status.balancer_api_error);
    $("warningList").hidden = warnings.length === 0;
    $("warningList").replaceChildren(...warnings.map(warning => make("li", "", warning)));
  }

  async function refresh(force = false) {
    if (refreshing) {
      refreshAgain ||= force;
      return;
    }
    refreshing = true;
    try {
      const data = await api("/api/overview");
      if (csrf) renderOverview(data);
    } catch (error) { showBanner("Не удалось обновить панель", error.message, "failed"); }
    finally {
      refreshing = false;
      if (refreshAgain) {
        refreshAgain = false;
        if (csrf) void refresh();
      }
    }
  }
  function renderSubscriptionSchedule(schedule, hold, lastSuccess) {
    const label = ({ disabled: "Автосинхронизация выключена", paused: "Фоновые задачи приостановлены", held: "Автосинхронизация на паузе", recovery: "Требуется восстановление", static: "Включён статический ключ", not_adopted: "Hot Watcher ещё не подключён", unavailable: "Расписание недоступно", due: "Автосинхронизация ожидает запуска" })[schedule?.state] ||
      (schedule?.next_at ? "Следующая автосинхронизация " + dateLabel(schedule.next_at) : "Плановая синхронизация");
    text("syncDetail", (lastSuccess === false ? "Последняя проверка с ошибкой. " : "") + label);
    text("holdState", hold ? "Обновление подписки приостановлено" : label);
    if (!subscriptionIntervalDirty && schedule?.state !== "unavailable" && Number.isInteger(schedule?.interval_minutes)) {
      $("subscriptionInterval").value = String(schedule.interval_minutes);
    }
  }
  $("subscriptionInterval").addEventListener("input", () => { subscriptionIntervalDirty = true; });
  $("subscriptionScheduleForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const field = $("subscriptionInterval");
    const button = $("saveSubscriptionInterval");
    if (button.disabled) return;
    const minutes = Number(field.value);
    if (!field.value.trim() || !Number.isSafeInteger(minutes) || minutes < 0) return;
    const feedback = $("subscriptionScheduleFeedback");
    feedback.hidden = false;
    feedback.textContent = "Сохраняю…";
    button.disabled = true;
    field.disabled = true;
    try {
      const schedule = await api("/api/subscription/schedule", { method: "PUT", body: JSON.stringify({ interval_minutes: minutes }) });
      renderSubscriptionSchedule(schedule, current?.status?.hold, current?.keys?.LastCheckSuccess);
      feedback.textContent = minutes === 0 ? "Автосинхронизация выключена" : "Интервал сохранён";
      await refresh(true);
      subscriptionIntervalDirty = false;
    } catch (error) {
      feedback.textContent = error.message;
    } finally {
      field.disabled = false;
      button.disabled = false;
    }
  });
  function renderLAN(lan) {
    if (!lan) return;
    currentLAN = lan;
    const previous = previousLAN && previousLAN.checked_at !== lan.checked_at ? previousLAN : null;
    const reasons = { xray_inbound_unknown: "Не найден подходящий вход Xray в 03_inbounds.json", iptables_save_unavailable: "iptables-save недоступен", rules_unavailable: "Не удалось прочитать правила", xkeen_chain_missing: "Цепочка xkeen не найдена в проверенном наборе правил", prerouting_jump_missing: "Нет перехода из PREROUTING", redirect_target_missing: "Нет перенаправления на порт Xray", route_disconnected: "Правило не связано с входом LAN" };
    text("lanChecked", "Проверено " + dateLabel(lan.checked_at) + ". Счётчики показывают пакеты всей сети.");
    for (const [name, key] of [["TCP", "tcp"], ["UDP", "udp"], ["IPv6TCP", "tcp_ipv6"], ["IPv6UDP", "udp_ipv6"]]) {
      const path = lan[key] || {};
      const before = previous?.[key];
      const status = $("lan" + name + "State");
      status.textContent = !path.known ? "Проверка недоступна" : path.present ? "Правило найдено" : "Правило отсутствует";
      status.classList.toggle("rule-missing", path.known === true && path.present === false);
      let detail = path.missing ? reasons[path.missing] || "Правило не подтверждено" : "Порт Xray: " + (path.expected_port || "?");
      if (path.known) {
        detail += ". Вход: " + (path.ingress_packets ?? 0) + ", в Xray: " + (path.redirected_packets ?? 0);
        if (before && before.known && Number(path.redirected_packets) >= Number(before.redirected_packets)) detail += ", с прошлого снимка +" + (Number(path.redirected_packets) - Number(before.redirected_packets));
      }
      text("lan" + name + "Detail", detail);
    }
    if (!previousLAN || previousLAN.checked_at !== lan.checked_at) previousLAN = lan;
    const missing = key => lan[key]?.known === true && lan[key]?.present === false;
    const missingIPv6 = missing("tcp_ipv6") || missing("udp_ipv6");
    const needsRepair = missing("tcp") || missing("udp") || missingIPv6;
    $("lanIPv6Warning").hidden = !missingIPv6;
    $("lanRepair").hidden = !needsRepair;
    $("repairLANButton").disabled = !needsRepair || current?.system?.xray_running !== true;
    text("lanRepairRisk", current?.system?.xray_running === true
      ? "Восстановление может ненадолго прервать соединения. Если Xray остановится, XKeen может запустить его снова."
      : "Восстановление правил доступно только при работающем Xray.");
  }
  function renderSystem(state) {
    const checked = !!state.checked_at && !state.checked_at.startsWith("0001");
    const lan = state.lan_interception || currentLAN;
    const lanMissing = lan?.tcp?.known === true && lan?.tcp?.present === false && lan?.udp?.known === true && lan?.udp?.present === false;
    const label = !checked ? "Проверяю" : !state.installed ? "XKeen не найден" : state.command_ok ? "Статус получен" : "Ошибка команды";
    text("xkeenState", label);
    text("xkeenTopStatus", "XKeen: " + (!checked ? "проверяю" : !state.installed ? "не найден" : state.xray_running === false ? "Xray остановлен" : lanMissing ? "нет перехвата LAN" : state.command_ok ? "команда доступна" : "ошибка статуса"));
    $("xkeenTopStatus").className = "top-status" + (checked && (state.xray_running === false || !state.installed || lanMissing) ? " offline" : checked && state.command_ok ? " online" : "");
    text("xkeenChecked", checked ? "Проверено: " + dateLabel(state.checked_at) : "Проверка ещё не завершена");
    text("xkeenStatusText", (state.status || []).join("\n") || "Статус пока недоступен");
    text("xkeenLogText", (state.detached_log || []).join("\n") || "Фоновых команд start/stop нет.");
    const logSettingsUnknown = state.xray_log_config_known === false;
    const errorPathUnknown = logSettingsUnknown || state.xray_error_path_known === false;
    const accessPathUnknown = logSettingsUnknown || state.xray_access_path_known === false;
    text("xrayLogDetail", (errorPathUnknown ? "Путь не определён" : state.xray_error_path || "Файл отключён") + (state.xray_log_level ? ", уровень " + state.xray_log_level : ", уровень неизвестен"));
    text("xrayLogText", (state.xray_error_log || []).join("\n") || (logSettingsUnknown ? "Не удалось прочитать настройки журнала Xray." : errorPathUnknown ? "Путь журнала ошибок в конфигурации Xray не распознан." : state.xray_log_level === "none" ? "Журнал ошибок отключён в конфигурации Xray: loglevel = none." : !state.xray_error_path ? "Запись в файл отключена в конфигурации Xray." : "Журнал ошибок пуст или не создан. Это не подтверждает исправность Xray."));
    text("xrayAccessLogDetail", accessPathUnknown ? "Путь не определён" : state.xray_access_path || "Файл отключён");
    text("xrayAccessLogText", (state.xray_access_log || []).join("\n") || (logSettingsUnknown ? "Не удалось прочитать настройки журнала Xray." : accessPathUnknown ? "Путь журнала доступа в конфигурации Xray не распознан." : !state.xray_access_path ? "Журнал доступа отключён в конфигурации Xray." : "Журнал доступа пуст или не создан."));
    renderLAN(lan);
  }
  async function refreshSystem() {
    if (systemRefreshing) return;
    systemRefreshing = true;
    try {
      const state = await api("/api/system");
      if (csrf) renderSystem(state);
    } catch (error) { showBanner("Статус XKeen", error.message, "failed"); }
    finally { systemRefreshing = false; }
  }
  function dnsAddress(url) {
    return (url || "").replace(/^https:\/\//, "").replace(/\/dns-query$/, "");
  }

  // Both input methods use the same text, including comments and custom ordering.
  function renderDNSChoices() {
    const field = $("dnsCatalogText");
    const active = new Set(field.value.split(/\r?\n/).map(line => line.trim()));
    const choices = document.createDocumentFragment();
    for (const provider of dnsCatalog) {
      if (provider.eligible !== true) continue;
      const label = make("label", "dns-choice");
      const input = make("input");
      input.type = "checkbox";
      input.checked = active.has(provider.url);
      input.addEventListener("change", () => {
        let found = false;
        const lines = field.value.split(/\r?\n/).map(line => {
          const address = line.trim().replace(/^#\s*/, "");
          if (address !== provider.url) return line;
          const enabled = input.checked && !found;
          found = true;
          return enabled ? address : "# " + address;
        });
        if (!found && input.checked) lines.unshift(provider.url);
        field.value = lines.join("\n");
        dnsCatalogDirty = true;
      });
      label.append(input, make("span", "", provider.name), make("span", "mono", dnsAddress(provider.url)));
      choices.append(label);
    }
    $("dnsChoices").replaceChildren(choices);
  }

  function renderDNS(state) {
    text("dnsConfigFile", state.generated_config_file || state.config_file || "DNS-фрагмент не найден");
    badge($("dnsBadge"), state.managed ? "DNS auto подготовлен" : "Ручная конфигурация", state.managed ? "good" : "neutral");
    text("dnsServers", state.servers?.length ? state.servers.join("\n") : "Не указаны");
    $("dnsApplied").hidden = !state.applied_provider_ids?.length;
    text("dnsAppliedProviders", state.applied_provider_ids?.join(", "));
    text("dnsParallel", state.parallel_queries ? "Включены" : "Выключены");
    $("dnsNote").hidden = !state.note && !state.runtime_activation_unverified;
    text("dnsNote", state.note || "Загрузка файла в Xray не подтверждена. Для применения изменений нужен ручной перезапуск.");

    dnsCatalog = state.providers || [];
    const hasChoices = dnsCatalog.some(provider => provider.eligible === true);
    if (!dnsCatalogDirty) {
      const lines = [];
      let name = "";
      let supported = true;
      for (const provider of dnsCatalog) {
        const eligible = provider.eligible === true;
        if (supported !== eligible) {
          supported = eligible;
          lines.push("", supported ? "# Поддерживаемые адреса DoH" : "# Только для справки. Эти адреса нельзя включить.");
          name = "";
        }
        if (provider.name !== name) lines.push("# " + provider.name);
        name = provider.name;
        const selected = provider.selected ?? state.selected_provider_ids?.includes(provider.id);
        lines.push((eligible && selected ? "" : "# ") + provider.url);
      }
      $("dnsCatalogText").value = lines.join("\n");
      $("dnsAutoSelect").checked = state.auto_selection_enabled !== false;
    }
    renderDNSChoices();
    text("dnsCatalogInfo", hasChoices
      ? "При проверке роутер сохраняет выбор и отправляет запросы напрямую, без VLESS."
      : "В каталоге нет поддерживаемых адресов DoH.");
    $("dnsAutoSelect").disabled = !hasChoices;
    $("dnsCatalogText").disabled = !dnsCatalog.length;
    $("dnsOnButton").disabled = !hasChoices;
    $("dnsTestButton").disabled = !hasChoices;
    text("dnsOnButton", state.managed ? "Проверить и обновить DNS auto" : "Проверить и включить DNS auto");
    $("dnsOffButton").hidden = !state.managed;
    $("dnsOffButton").disabled = !state.managed;
  }
  function selectedDNSProviders() {
    const catalog = new Map(dnsCatalog.map(provider => [provider.url, provider]));
    const selected = [];
    const seen = new Set();
    const lines = $("dnsCatalogText").value.split(/\r?\n/);
    if (lines.length > 128 || $("dnsCatalogText").value.length > 16384) throw new Error("Список DNS слишком длинный (максимум 128 строк и 16 КБ).");
    for (let index = 0; index < lines.length; index++) {
      const address = lines[index].trim();
      if (!address || address.startsWith("#")) continue;
      const provider = catalog.get(address);
      if (!provider) throw new Error(`Строка ${index + 1}: неизвестный адрес «${address}». Разрешены только адреса из каталога.`);
      if (provider.eligible !== true) throw new Error(`Строка ${index + 1}: ${address} — ${provider.reason || "не поддерживается DNS auto"}.`);
      if (seen.has(provider.id)) throw new Error(`Строка ${index + 1}: ${address} указан дважды.`);
      seen.add(provider.id);
      selected.push(provider.id);
    }
    return selected;
  }
  function startDNSAction(action) {
    let providers;
    try { providers = selectedDNSProviders(); }
    catch (error) {
      $("dnsEditor").open = true;
      $("dnsCatalogText").focus();
      showBanner("Список DNS", error.message, "failed");
      return;
    }
    if (!providers.length) { showBanner("Провайдеры DNS", "Выберите хотя бы один DNS-сервер.", "failed"); return; }
    if (action === "dns-on" && providers.length < 2) { showBanner("Провайдеры DNS", "Для DNS auto выберите хотя бы два сервера. Оба должны ответить при проверке.", "failed"); return; }
    startAction(action, "", { providers, auto_select: !!$("dnsAutoSelect").checked });
  }
  async function refreshDNS() {
    if (dnsRefreshing) return;
    dnsRefreshing = true;
    try { renderDNS(await api("/api/dns")); }
    catch (error) {
      if (!dnsCatalog.length) {
        text("dnsCatalogInfo", "Не удалось загрузить каталог. Обновите статус.");
        badge($("dnsBadge"), "Нет данных", "neutral");
      }
      showBanner("Состояние DNS", error.message, "failed");
    }
    finally { dnsRefreshing = false; }
  }
  function renderDNSResult(job) {
    const box = $("dnsResult");
    box.hidden = true;
    box.replaceChildren();
    const result = job.result;
    if (!result) return;
    if (job.action === "dns-verify") {
      box.append(make("h2", "", "Проверка файла и API"));
      if (result.config_file) box.append(make("p", "mono", result.config_file));
      if (typeof result.production_api_reachable === "boolean") {
        box.append(make("p", "", "API Xray: " + (result.production_api_reachable ? "доступен" : "недоступен")));
      }
      const route = probe => probe?.success ? "DNS ответил" : probe?.reason || "не проверен";
      box.append(make("p", "", "Прямой маршрут: " + route(result.direct)),
        make("p", "", "Выбранный VLESS: " + route(result.selected_vless)));
      if (result.scope) box.append(make("p", "detail-text", result.scope));
    } else {
      const probes = Array.isArray(result) ? result : result.probes || [];
      if (!probes.length && !result.config_file) return;
      box.append(make("h2", "", "Проверка DoH"));
      if (job.action === "dns-on" && job.state !== "failed") {
        if (result.config_file) box.append(make("p", "", "Записан файл: " + result.config_file));
        if (result.selected_providers?.length) box.append(make("p", "", "Выбраны: " + result.selected_providers.join(", ")));
      }
      for (const probe of probes) {
        const row = make("div", "dns-probe");
        const name = make("div", "dns-probe-name");
        name.append(make("strong", "", probe.name));
        if (probe.url) name.append(make("span", "mono", dnsAddress(probe.url)));
        row.append(name, make("span", probe.success ? "good" : "bad", probe.success ? "Доступен" : "Ошибка"),
          make("span", "", probe.median_ms == null ? "—" : Math.round(probe.median_ms) + " мс"),
          make("span", "muted", probe.responses + "/3 ответов"));
        if (probe.note) row.append(make("span", "dns-probe-note", probe.note));
        box.append(row);
      }
    }
    box.hidden = false;
  }

  function renderJobResult(job) {
    if (job.action?.startsWith("dns-")) {
      renderDNSResult(job);
      return;
    }
    const result = job.result;
    if (!result) return;
    let lines = [];
    if (job.action === "doctor-network") {
      lines = (result.checks || []).map(c => `${c.name}: ${c.ok ? "норма" : "сбой"}. ${c.detail}${c.action ? "\n" + c.action : ""}`);
    } else if (job.action === "doctor") {
      lines = Object.entries(result.checks || {}).map(([name, ok]) => `${name}: ${ok ? "норма" : "сбой"}`);
    } else if (job.action === "startup-check") {
      const format = (title, check) => `${title}: ${check?.skipped ? "пропущено" : check?.ok ? "успешно" : "сбой"}\n${(check?.lines || []).join("\n") || "нет вывода"}`;
      lines = [format("xkeen -xtest", result.config_test), format("XKeen PBR", result.pbr_status), format("Entware proxy", result.proxy_status), `Метка генерируемых VLESS: ${result.outbound_mark || "не задана"}`];
      if (!result.config_test?.ok && !result.config_test?.skipped) lines.push("Конфигурация Xray не прошла проверку.");
      lines.push("Проверка API выполняется отдельно.");
    } else if (job.action === "lan-repair") {
      const path = (status, key) => status?.[key]?.known ? status[key].present ? "правило найдено" : "правило отсутствует" : "проверка недоступна";
      lines = [
        `Результат: ${result.recovered ? "правила восстановлены" : "перехват не подтверждён"}`,
        `Способ: ${result.mode === "netfilter_hook" ? "хук XKeen" : result.mode === "xkeen_start_existing_xray" ? "повторная генерация XKeen" : result.mode === "already_present" ? "правила уже были" : "не запускалось"}`,
        `Основной Xray PID: ${result.main_xray_pid || "не определён"}`,
        `IPv4 TCP: ${path(result.before, "tcp")} → ${path(result.after, "tcp")}`,
        `IPv4 UDP: ${path(result.before, "udp")} → ${path(result.after, "udp")}`,
        `IPv6 TCP: ${path(result.before, "tcp_ipv6")} → ${path(result.after, "tcp_ipv6")}`,
        `IPv6 UDP: ${path(result.before, "udp_ipv6")} → ${path(result.after, "udp_ipv6")}`
      ];
      if (result.command_output?.length) lines.push("Вывод XKeen:", ...result.command_output.slice(-12));
      if (result.syslog_before?.length) lines.push("Системный журнал до действия:", ...result.syslog_before.slice(-8));
      if (result.syslog_after?.length) lines.push("Последние сообщения netfilter:", ...result.syslog_after.slice(-8));
      if (!result.recovered) lines.push("Соберите новый отчёт на вкладке «Статусы» для точной причины.");
    } else if (job.action === "plan") {
      lines = [`Поддерживаемых ключей: ${result.supported_nodes ?? 0}`, `Новых или изменённых: ${result.new_or_changed ?? 0}`, `Не-VLESS записей пропущено: ${result.ignored_non_vless ?? 0}`, `Конфигурация изменится: ${result.configuration_changed ? "да" : "нет"}`];
    } else if (job.action === "sync") {
      lines = [`Из подписки: ${result.fetched_nodes ?? "?"}${result.fetched_at ? ` (${dateLabel(result.fetched_at)})` : ""}`, `Применено из подписки: ${result.applied_nodes ?? "?"}`, `Новых ключей в ответе: ${result.new_nodes ?? "?"}`, `Обновлено названий: ${result.renamed_nodes ?? "?"}`, `Убрано из рабочего списка: ${result.removed_nodes ?? "?"}`];
      if (result.skipped_tls > 0) lines.push(`Пропущено строк VLESS+TLS: ${result.skipped_tls}. Параметр allow_tls_nodes выключен.`);
      if (result.skipped_other > 0) lines.push(`Пропущено записей других протоколов: ${result.skipped_other}.`);
      if (result.duplicate_rows > 0) lines.push(`Совпадающих конфигураций в ответе: ${result.duplicate_rows}. Каждая добавляется один раз.`);
    } else if (job.action === "keys-check") {
      lines = (result.Keys || []).map(k => `${k.Name || k.Tag}${k.Active ? " (активный)" : ""}: ${k.PingMS == null ? "нет ответа" : Math.round(k.PingMS) + " мс"}`);
      if (result.APIWarning) lines.unshift(result.APIWarning);
    }
    if (lines.length) {
      text("systemResult", lines.join("\n"));
      $("systemResult").hidden = false;
    }
  }
  const updatePhases = {
    staged: "Пакет подготовлен", quiescing: "Остановка Hot Watcher", stopped: "Hot Watcher остановлен",
    installed: "Файлы заменены", validating: "Проверка новой версии", restarting: "Перезапуск Hot Watcher",
    committed: "Установка завершена", rolling_back: "Возврат к предыдущей версии", rolled_back: "Выполнен откат"
  };

  async function refreshUpdate() {
    const policyRevision = updatePolicyRevision;
    try {
      const state = await api("/api/update");
      text("installedVersion", state.installed);
      const checked = state.last_check && !state.last_check.startsWith("0001");
      const available = state.available && state.verified;
      const auto = state.enabled && state.mode === "auto";
      const canInstall = state.enabled && available && !state.paused && !state.pending_phase && !state.state_invalid;
      const failed = state.state_invalid || state.check_failed;
      let description = checked ? "Подходящих обновлений нет" : "Обновления ещё не проверялись";
      if (state.available) description = available ? "Доступна версия " + state.available : "Новая версия не подтверждена";
      if (state.check_failed) description = "Ошибка проверки" + (available ? ". Ранее найдена версия " + state.available : "");
      if (state.state_invalid) description = "Данные обновлений повреждены. Установка заблокирована.";
      text("availableVersion", description);
      $("availableVersion").className = failed ? "update-error" : available ? "update-available" : "";
      $("lastUpdateCheck").hidden = !checked;
      if (checked) text("lastUpdateCheck", "Последняя проверка " + dateLabel(state.last_check));

      const last = state.last_result;
      $("updatePhase").hidden = !state.pending_phase;
      if (state.pending_phase) text("updatePhase", updatePhases[state.pending_phase] || "Этап установки: " + state.pending_phase);
      $("updateResult").hidden = !last || !!state.pending_phase;
      if (last) {
        if (last.outcome === "installed") {
          const version = last.target && last.target !== state.installed ? " версии " + last.target : "";
          text("updateResult", "Установка" + version + " завершена" + (last.time ? " " + dateLabel(last.time) : ""));
        } else if (last.outcome === "rolled_back") {
          text("updateResult", "После попытки установить " + last.target + " выполнен откат");
        } else {
          text("updateResult", "Установка " + last.target + " отложена: " + (last.reason || "проверьте журнал"));
        }
        $("updateResult").className = last.outcome === "installed" ? "detail-text" : "update-warning";
      }

      text("updateMode", !state.enabled ? "Обновления отключены" : auto ? "Автоустановка" : "Ручная установка");
      const restrictions = [];
      if (state.paused) restrictions.push(state.enabled ? "Установка приостановлена. Проверки продолжаются." : "Установка приостановлена.");
      if (state.pinned_version) restrictions.push("Закреплена версия " + state.pinned_version + "." + (auto ? " Автоустановка недоступна." : ""));
      $("updateAdvancedState").hidden = !restrictions.length;
      if (restrictions.length) text("updateAdvancedState", restrictions.join(" "));
      if (!updatePolicyDirty && policyRevision === updatePolicyRevision) $("updatePolicy").value = state.policy || "patch";
      $("enableUpdateButton").hidden = !!state.enabled;
      $("enableUpdateButton").disabled = !!state.state_invalid;
      $("autoUpdateButton").hidden = auto;
      $("autoUpdateButton").disabled = !!state.state_invalid;
      $("pauseUpdateButton").hidden = !state.enabled;
      $("pauseInstallButton").hidden = !state.enabled || !!state.paused;
      $("resumeInstallButton").hidden = !state.paused;
      $("unpinUpdateButton").hidden = !state.pinned_version;
      $("downloadUpdateButton").disabled = !state.enabled || !!state.state_invalid;
      $("retryUpdateButton").disabled = !!state.state_invalid || !!state.pending_phase;
      $("installUpdateButton").hidden = !canInstall;
      $("installUpdateButton").disabled = !canInstall;
      $("checkUpdateButton").hidden = !state.enabled;
      $("checkUpdateButton").disabled = !state.enabled || !!state.state_invalid;
      const primary = !state.enabled ? "enableUpdateButton" : canInstall && !failed ? "installUpdateButton" : "checkUpdateButton";
      for (const id of ["enableUpdateButton", "installUpdateButton", "checkUpdateButton"]) {
        $(id).className = id === primary ? "button primary" : "button secondary";
      }
    } catch (error) { showBanner("Обновления", error.message, "failed"); }
  }
  const actionNames = {
    sync: "Синхронизация",
    "check-key": "Проверка ключа",
    "url-test": "URL Test",
    select: "Выбор ключа",
    pin: "Закрепление ключа",
    auto: "Автовыбор",
    "delete-emergency": "Аварийный ключ",
    "lan-repair": "Восстановление правил XKeen",
    "update-enable": "Включение обновлений",
    "update-check": "Проверка обновлений",
    "update-install": "Установка обновления",
    "update-auto": "Автоустановка обновлений",
    "update-disable": "Отключение обновлений",
    "update-pause-on": "Пауза установки",
    "update-pause-off": "Возобновление установки",
    "update-download": "Загрузка пакета",
    "update-retry": "Повторная попытка",
    "dns-test": "Проверка DoH",
    "dns-verify": "Проверка файла DNS и API",
    "dns-on": "Включение DNS auto",
    "dns-off": "Откат DNS auto",
    doctor: "Проверка готовности",
    "startup-check": "Проверка условий запуска XKeen",
    "doctor-network": "Диагностика сети",
    plan: "План подписки",
    "keys-check": "Проверка ключей",
    adopt: "Первое подключение",
    reconcile: "Согласование Xray",
    gc: "Очистка ключей",
    recover: "Завершение операции",
    abort: "Откат операции",
    "hold-on": "Пауза синхронизации",
    "hold-off": "Возобновление синхронизации",
    "url-migrate": "Перенос адреса подписки",
    "hard-sync": "Прямая синхронизация",
    emergency: "Применение аварийного ключа",
    "key priority": "Сохранение приоритетов",
    "subscription schedule": "Изменение расписания"
  };
  async function startAction(action, tag = "", extra = {}) {
    try {
      const job = await api("/api/action", { method: "POST", body: JSON.stringify({ action, tag, ...extra }) });
      activeJob = job.id;
      webJob = { id: job.id, action, state: "running", message: "Ожидает завершения" };
      if (currentActivity) renderActivity(currentActivity);
      refreshActivity();
      if (action === "url-test") {
        liveReport = null;
        if (activePage() !== "url-test") location.hash = "#url-test";
      }
      showBanner(actionNames[action] || "Операция", action === "update-install" ? "Установщик запущен. Панель может ненадолго перезапуститься." : "Выполняется…");
      await pollJob(job.id);
    } catch (error) { showBanner(actionNames[action] || "Операция", error.message, "failed"); }
  }
  async function pollJob(expectedID) {
    if (!expectedID || expectedID !== activeJob) return;
    try {
      const job = await api("/api/job");
      if (expectedID !== activeJob) return;
      if (job.id !== expectedID) liveReport = null;
      if (job.id && ["queued", "waiting", "running"].includes(job.state)) {
        activeJob = job.id;
        webJob = job;
        if (currentActivity) renderActivity(currentActivity);
        showBanner(job.action === "url-test" ? "URL Test" : job.state === "running" ? "Операция выполняется" : "Операция ожидает", job.message);
        if (job.action === "url-test" && job.report?.results?.length) { liveReport = job.report; renderResults(liveReport, true); }
        setTimeout(() => pollJob(job.id), 1200);
        return;
      }
      activeJob = 0;
      webJob = null;
      if (currentActivity) renderActivity(currentActivity);
      liveReport = null;
      if (!job.id) {
        showBanner("Состояние операции недоступно", "Панель больше не хранит результат операции.", "failed");
        await refreshActivity();
        return;
      }
      if (job.id !== expectedID) {
        await refresh();
        await refreshActivity();
        return;
      }
      showBanner(job.state === "succeeded" ? (job.action === "sync" ? "Подписка синхронизирована" : "Операция завершена") : "Операция не выполнена", job.message, job.state);
      if (job.report?.results?.length) renderResults(job.report);
      renderJobResult(job);
      await refresh();
      await refreshActivity();
      if (job.action === "lan-repair") await refreshSystem();
      if (job.state === "succeeded" && (job.action === "dns-test" || job.action === "dns-on")) dnsCatalogDirty = false;
      if (activePage() === "dns" || job.action.startsWith("dns-")) await refreshDNS();
      if (activePage() === "updates") await refreshUpdate();
    } catch (error) {
      if (error.status === 401 || expectedID !== activeJob) return;
      showBanner("Проверка состояния", error.message, "failed");
      setTimeout(() => pollJob(expectedID), 2500);
    }
  }

  async function startEmergency() {
    const uri = $("emergencyInput").value.trim();
    if (!uri.startsWith("vless://")) { showBanner("Аварийный ключ", "Вставьте полный vless:// URI.", "failed"); return; }
    try {
      const job = await api("/api/emergency", { method: "POST", body: JSON.stringify({ uri }) });
      $("emergencyInput").value = "";
      activeJob = job.id;
      webJob = { id: job.id, action: "emergency", state: "running", message: "Ожидает завершения" };
      if (currentActivity) renderActivity(currentActivity);
      refreshActivity();
      showBanner("Аварийный ключ", "Проверяю формат и конфигурацию Xray…");
      await pollJob(job.id);
    } catch (error) { showBanner("Аварийный ключ", error.message, "failed"); }
  }

  async function saveUpdatePolicy() {
    const select = $("updatePolicy");
    const policy = select.value;
    const button = $("savePolicyButton");
    button.disabled = true;
    try {
      await api("/api/update/policy", { method: "PUT", body: JSON.stringify({ policy }) });
      updatePolicyRevision++;
      updatePolicyDirty = select.value !== policy;
      showBanner("Политика обновлений", "Сохранено. Теперь можно проверить релизы.", "succeeded");
      await refreshUpdate();
    } catch (error) { showBanner("Политика обновлений", error.message, "failed"); }
    finally { button.disabled = false; }
  }
  async function saveURLMonitor(enabled) {
    if (savingURLMonitor) return;
    const checkboxes = [$("urlMonitorEnabled"), $("pinnedURLMonitor")];
    savingURLMonitor = true;
    for (const checkbox of checkboxes) {
      checkbox.checked = enabled;
      checkbox.disabled = true;
    }
    try {
      await api("/api/url-monitor", { method: "PUT", body: JSON.stringify({ enabled }) });
      showBanner("Фоновый URL Test", enabled ? "Фоновая проверка включена и для закреплённого ключа." : "Фоновая проверка выключена.", "succeeded");
      await refresh(true);
    } catch (error) {
      for (const checkbox of checkboxes) checkbox.checked = !enabled;
      showBanner("Фоновый URL Test", error.message, "failed");
    } finally {
      savingURLMonitor = false;
      for (const checkbox of checkboxes) checkbox.disabled = false;
    }
  }
  async function pinUpdate(version) {
    try {
      await api("/api/update/pin", { method: "PUT", body: JSON.stringify({ version }) });
      $("pinnedVersion").value = "";
      showBanner("Версия обновления", version ? "Закреплена версия " + version : "Ограничение версии снято", "succeeded");
      await refreshUpdate();
    } catch (error) { showBanner("Версия обновления", error.message, "failed"); }
  }
  async function saveSubscriptionURL() {
    const input = $("subscriptionURL");
    if (!input.value.trim()) { showBanner("Адрес подписки", "Введите HTTPS URL подписки.", "failed"); return; }
    try {
      await api("/api/subscription-url", { method: "PUT", body: JSON.stringify({ url: input.value.trim() }) });
      input.value = "";
      showBanner("Адрес подписки", "Сохранён. Следующая синхронизация использует новый адрес.", "succeeded");
    } catch (error) { showBanner("Адрес подписки", error.message, "failed"); }
  }
  async function changeToken() {
    try {
      await api("/api/token", { method: "PUT", body: JSON.stringify({ current: $("currentToken").value, new: $("newToken").value }) });
      $("currentToken").value = "";
      $("newToken").value = "";
      csrf = "";
      showLogin("Токен изменён. Войдите с новым токеном.");
    } catch (error) { showBanner("Токен доступа", error.message, "failed"); }
  }

  $("tokenInput").addEventListener("input", () => {
    $("tokenInput").setAttribute("aria-invalid", "false");
    $("loginError").hidden = true;
    $("loginError").textContent = "";
  });
  $("loginForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("loginButton");
    if (button.disabled) return;
    const input = $("tokenInput");
    const label = button.textContent;
    button.disabled = true;
    button.textContent = "Проверка токена…";
    input.readOnly = true;
    $("loginError").hidden = true;
    try {
      const data = await api("/api/login", { method: "POST", body: JSON.stringify({ token: input.value }) });
      csrf = data.csrf;
      input.value = "";
    } catch (error) {
      const invalid = error.status === 401;
      input.setAttribute("aria-invalid", String(invalid));
      $("loginError").hidden = false;
      text("loginError", invalid ? "Неверный токен. Попробуйте ещё раз." : error.message);
      if (invalid) input.select();
      return;
    } finally {
      input.readOnly = false;
      button.disabled = false;
      button.textContent = label;
    }
    showApp();
    await refresh();
  });
  $("logoutButton").addEventListener("click", async () => { try { await api("/api/logout", { method: "POST", body: "{}" }); } catch (_) {} csrf = ""; showLogin(); });
  $("syncButton").addEventListener("click", () => startAction("sync"));
  $("checkButton").addEventListener("click", () => startAction("check-key"));
  $("testSelectedButton").addEventListener("click", () => startAction("url-test"));
  for (const id of ["urlMonitorEnabled", "pinnedURLMonitor"]) {
    $(id).addEventListener("change", () => saveURLMonitor($(id).checked));
  }
  $("downloadReportButton").addEventListener("click", downloadReport);
  $("generateStatusReportButton").addEventListener("click", generateStatusReport);
  $("downloadStatusTextButton").addEventListener("click", () => downloadStatusReport("txt"));
  $("downloadStatusJSONButton").addEventListener("click", () => downloadStatusReport("json"));
  $("pinSelectedButton").addEventListener("click", () => { const key = inventoryKeys(current?.keys).find((item) => item.Selected); if (key) startAction("pin", key.Tag); });
  $("autoButton").addEventListener("click", () => startAction("auto"));
  $("emergencyButton").addEventListener("click", startEmergency);
  $("forgetEmergencyButton").addEventListener("click", () => {
    const emergency = inventoryKeys(current?.keys).find((key) => key.Emergency);
    if (!emergency || $("forgetEmergencyButton").disabled) return;
    if (emergency.Latest || window.confirm("Удалить сохранённый аварийный ключ из рабочего списка?")) {
      return startAction("delete-emergency", emergency.Tag);
    }
  });
  $("refreshSystemButton").addEventListener("click", () => { refreshSystem(); refreshActivity(); refresh(true); });
  $("repairLANButton").addEventListener("click", () => {
    if (window.confirm("XKeen пересоздаст правила перехвата LAN. Это может кратко прервать соединения. Продолжить?")) startAction("lan-repair");
  });
  $("stopActivityButton").addEventListener("click", () => controlActivity("/api/activity/stop", "Пауза фоновых задач"));
  $("resumeActivityButton").addEventListener("click", () => controlActivity("/api/activity/resume", "Возобновление фоновых задач"));
  $("refreshDNSButton").addEventListener("click", refreshDNS);
  $("dnsCatalogText").addEventListener("input", () => {
    dnsCatalogDirty = true;
    renderDNSChoices();
  });
  $("dnsAutoSelect").addEventListener("change", () => { dnsCatalogDirty = true; });
  $("dnsOnButton").addEventListener("click", () => startDNSAction("dns-on"));
  $("dnsTestButton").addEventListener("click", () => startDNSAction("dns-test"));
  for (const [id, action] of Object.entries({
    dnsOffButton: "dns-off",
    dnsVerifyButton: "dns-verify",
    doctorButton: "doctor",
    startupCheckButton: "startup-check",
    doctorNetworkButton: "doctor-network",
    planButton: "plan",
    keysCheckButton: "keys-check",
    adoptButton: "adopt",
    reconcileButton: "reconcile",
    gcButton: "gc",
    recoverButton: "recover",
    abortButton: "abort",
    holdOnButton: "hold-on",
    holdOffButton: "hold-off",
    migrateSubscriptionButton: "url-migrate",
    autoUpdateButton: "update-auto",
    pauseUpdateButton: "update-disable",
    pauseInstallButton: "update-pause-on",
    resumeInstallButton: "update-pause-off",
    downloadUpdateButton: "update-download",
    retryUpdateButton: "update-retry"
  })) {
    $(id).addEventListener("click", () => startAction(action));
  }
  $("pinUpdateButton").addEventListener("click", () => {
    const version = $("pinnedVersion").value.trim();
    if (version) pinUpdate(version);
    else showBanner("Версия обновления", "Введите номер версии.", "failed");
  });
  $("unpinUpdateButton").addEventListener("click", () => pinUpdate(""));
  $("subscriptionURLForm").addEventListener("submit", event => {
    event.preventDefault();
    return saveSubscriptionURL();
  });
  $("changeTokenForm").addEventListener("submit", event => {
    event.preventDefault();
    return changeToken();
  });
  $("enableUpdateButton").addEventListener("click", () => startAction("update-enable"));
  $("checkUpdateButton").addEventListener("click", () => startAction("update-check"));
  $("installUpdateButton").addEventListener("click", () => startAction("update-install"));
  $("updatePolicy").addEventListener("change", () => { updatePolicyDirty = true; });
  $("savePolicyButton").addEventListener("click", saveUpdatePolicy);
  $("saveSitesButton").addEventListener("click", saveSites);
  $("addSiteButton").addEventListener("click", () => addSiteRow());
  $("keySearch").addEventListener("input", filterKeys);
  $("selectVisibleKeys").addEventListener("change", () => {
    const selected = $("selectVisibleKeys").checked;
    for (const tag of visiblePriorityKeys) {
      if (selected) selectedPriorityKeys.add(tag);
      else selectedPriorityKeys.delete(tag);
    }
    renderKeys(current?.keys);
  });
  $("showMoreKeys").addEventListener("click", () => {
    const firstNew = keyRowsLimit;
    keyRowsLimit += keyPageSize;
    renderKeys(current?.keys);
    $("keysBody").children[firstNew]?.querySelector("input")?.focus();
  });
  $("bulkKeyPriority").addEventListener("input", updatePriorityToolbar);
  $("applyBulkKeyPriority").addEventListener("click", () => {
    const value = $("bulkKeyPriority").value;
    if (savingPriorities || priorityNumber(value) == null) return;
    for (const tag of selectedPriorityKeys) setPriorityDraft(tag, value);
    renderKeys(current?.keys);
  });
  $("saveKeyPriorities").addEventListener("click", saveKeyPriorities);
  $("clearKeySearch").addEventListener("click", () => {
    $("keySearch").value = "";
    $("keySearch").focus();
    filterKeys();
  });
  $("mobileMenuButton").addEventListener("click", () => {
    setMobileMenu($("mobileMenuButton").getAttribute("aria-expanded") !== "true");
  });
  for (const name of ["click", "focusin"]) {
    window.addEventListener(name, (event) => {
      if ($("mobileMenuButton").getAttribute("aria-expanded") !== "true") return;
      if (!event.target.closest(".sidebar")) setMobileMenu(false);
      else if (name === "click" && event.target.closest("a")) {
        setMobileMenu(false);
        if (event.target.closest('[aria-current="page"]')) $("mobileMenuButton").focus();
      }
    });
  }
  window.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && $("mobileMenuButton").getAttribute("aria-expanded") === "true") {
      setMobileMenu(false);
      $("mobileMenuButton").focus();
    }
  });
  window.matchMedia?.("(max-width: 900px)").addEventListener("change", () => setMobileMenu(false));
  $("dismissBanner").addEventListener("click", () => { $("operationBanner").hidden = true; });
  window.addEventListener("hashchange", (event) => { if (csrf) navigate(event); });

  (async () => {
    try {
      const session = await api("/api/session");
      if (session.authenticated) {
        csrf = session.csrf;
        showApp();
        await refresh();
        const job = await api("/api/job");
        if (job.id && !activeJob && ["queued", "waiting", "running"].includes(job.state)) { activeJob = job.id; webJob = job; if (currentActivity) renderActivity(currentActivity); showBanner("Операция выполняется", job.message); pollJob(job.id); }
        else renderJobResult(job);
      } else showLogin();
    } catch (error) { showLogin(error.message); }
  })();
  setInterval(() => {
    if (!csrf || document.hidden) return;
    const page = activePage();
    refresh();
    if (page === "system" || activeJob) refreshActivity();
    if (page === "updates" && !activeJob) refreshUpdate();
  }, 5000);
})();
