/* AEGIS SOC dashboard - main module (vanilla JavaScript ES modules, no framework, no CDN).
 *
 * Architecture
 *   - Hash routing (#/overview, #/alerts, #/alerts/42 ...): one "view" is mounted in <main>.
 *     A view is a function that builds its DOM and returns hooks {refresh, onAlert, onAlertUpdate,
 *     onAction, onStats, unmount}. Views refresh themselves on a timer while visible.
 *   - Live updates: Server-Sent Events from /api/stream (alerts appear instantly, statistics every
 *     ~2 s), polling every 5 s as a fallback (see api.js).
 *   - Drawers: alert detail / IP investigation (right) and the AI analyst panel (on top).
 *   - Human-in-the-loop: the AI assistant only returns PROPOSALS. They are rendered as buttons; a
 *     confirmation dialog is shown, then the normal REST endpoint is called (the same one the
 *     analyst uses manually). Nothing is ever executed automatically.
 *
 * XSS safety: every value from the server (attacker payloads included) is inserted as TEXT through
 * h() (see dom.js). There is no HTML-string sink in this code base (checked by tests/test_soc.py).
 */
import { $, $$, cweUrl, debounce, h, looksLikeIp, mitreUrl, owaspUrl, throttle } from "./dom.js";
import { applyStaticI18n, fmtAgo, fmtDateTime, fmtDuration, fmtMs, fmtNum, fmtPct, fmtTime, getLang, setLang, t } from "./i18n.js";
import { renderMarkdown } from "./markdown.js";
import { hbars, meter, timelineChart } from "./charts.js";
import { api, fetchText, LiveStream } from "./api.js";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = ["new", "acknowledged", "closed", "false_positive"];
const VIEW_NAMES = ["overview", "alerts", "response", "traffic", "models", "scoreboard", "assistant"];
const LIVE_TYPES = ["hello", "alert", "alert_update", "action", "stats", "mode"];
const TTL_CHOICES = [300, 900, 3600, 86400];
const MAX_CHAT_CHARS = 4000;

const state = {
  taxonomy: { attacks: {}, mitre: {} },
  status: null,
  serverOffset: 0,                   // server clock - browser clock (seconds)
  conn: "connecting",                // what the indicator shows
  liveState: "connecting",           // state of the live stream itself (live / polling / connecting)
  feed: [],                          // live alert feed, newest first
  lastAlertId: 0,
  newAlerts: 0,                      // badge on the "Alerts" menu entry
  alerts: [],                        // rows of the Alerts view
  alertFilters: { severity: "", type: "", status: "", plane: "", ip: "", order: "recent", limit: 200 },
  alertSort: { key: null, dir: -1 },
  defaultTtl: 900,
  traffic: { paused: false, ip: "", deniedOnly: false, flaggedOnly: false },
  drawer: { kind: null, id: null },  // {kind: "alert", id: 12} | {kind: "ip", id: "127.66.1.5"}
  chat: { messages: [], pending: null, contextAlertId: null },
};

// =====================================================================================  helpers
const serverNow = () => Date.now() / 1000 + state.serverOffset;
function syncClock(serverTime) {
  if (Number.isFinite(serverTime)) state.serverOffset = serverTime - Date.now() / 1000;
}
const sevKey = (s) => (SEVERITIES.includes(s) ? s : "info");
const statusKey = (s) => (STATUSES.includes(s) ? s : "new");
const attackInfo = (label) => (state.taxonomy.attacks || {})[label] || null;
function typeName(label) {
  const info = attackInfo(label);
  if (!info) return String(label ?? "?");
  return getLang() === "fr" ? info.name_fr || info.name : info.name;
}
const typeSeverity = (label) => sevKey(attackInfo(label)?.severity);
function actionName(action) {
  const key = `action.${action}`;
  const text = t(key);
  return text === key ? String(action) : text;
}
const assistantAvailable = () => Boolean(state.status && state.status.assistant);
const fmtClock = (ts, withSeconds = false) => new Date(ts * 1000).toLocaleTimeString(getLang() === "fr" ? "fr-FR" : "en-GB",
  { hour: "2-digit", minute: "2-digit", second: withSeconds ? "2-digit" : undefined, hour12: false });

function sevChip(severity) {
  const k = sevKey(severity);
  return h("span", { class: `sev sev-${k}` }, t(`sev.${k}`));
}
function statusChip(status) {
  const k = statusKey(status);
  return h("span", { class: `status status-${k}` }, t(`status.${k}`));
}
function chip(text, cls = "") {
  return h("span", { class: ["chip", cls] }, text);
}
function kv(label, ...value) {
  return [h("dt", null, label), h("dd", null, ...value)];
}
function extLink(url, text) {
  return url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text) : text;
}
function ipButton(ip) {
  if (!ip) return "–";
  return h("button", { class: "btn-link mono", type: "button", title: t("ad.investigate"), onclick: (e) => { e.stopPropagation(); openIp(ip); } }, ip);
}
function alertLink(id) {
  return id ? h("button", { class: "btn-link", type: "button", onclick: (e) => { e.stopPropagation(); openAlert(id); } }, `#${id}`) : "–";
}
function codeClass(code) {
  const c = String(code || "")[0];
  return ["2", "3", "4", "5"].includes(c) ? `code-${c}xx` : "";
}
function ipKey(ip) {
  const parts = String(ip || "").split(".");
  return parts.length === 4 ? parts.map((p) => p.padStart(3, "0")).join(".") : String(ip || "");
}
function detectorChips(sources) {
  const kinds = new Map();
  for (const src of sources || []) {
    const s = String(src);
    const kind = s.startsWith("signature:") ? "signature" : ["ml", "anomaly", "honeyport"].includes(s) ? s : "other";
    if (!kinds.has(kind)) kinds.set(kind, []);
    kinds.get(kind).push(s);
  }
  return [...kinds.entries()].map(([kind, list]) => h("span", {
    class: ["chip", (kind === "ml" || kind === "anomaly") && "accent"], title: list.join(", "),
  }, kind === "other" ? list[0] : `${t(`det.${kind}`)}${kind === "signature" && list.length > 1 ? ` ×${list.length}` : ""}`));
}
function responseCell(alert) {
  // list rows carry action NAMES in `actions`; the alert detail API replaces `actions` by the action
  // RECORDS (what was done) and moves the names to `action_names`
  const raw = alert.action_names || alert.actions || [];
  const names = raw.map((a) => actionName(a && typeof a === "object" ? a.action : a));
  if (!names.length) return h("span", { class: "muted" }, "–");
  const prefix = alert.enforced ? t("act.enforced") : t("act.recommended");
  return h("span", { class: ["chip", alert.enforced ? "danger" : "warn", "trunc", "narrow"], title: `${prefix}: ${names.join(", ")}` },
    `${alert.enforced ? "✓ " : ""}${names.join(" + ")}`);
}
function viewHead(title, sub, ...right) {
  return h("div", { class: "view-head" },
    h("div", null, h("h1", null, title), sub ? h("div", { class: "view-sub" }, sub) : null),
    h("span", { class: "spacer" }), ...right);
}
function refreshButton(fn) {
  return h("button", { class: "btn", type: "button", onclick: () => fn() }, t("app.refresh"));
}
function fileName(url) {
  const last = String(url).split("/").pop() || String(url);
  try {
    return decodeURIComponent(last);
  } catch (_err) {
    return last;
  }
}
function safeDecode(text, plusIsSpace) {
  let out = String(text);
  for (let k = 0; k < 3; k += 1) {                 // up to 3 levels: reveals double encoding (%2527)
    try {
      const next = decodeURIComponent(plusIsSpace ? out.replace(/\+/g, " ") : out);
      if (next === out) break;
      out = next;
    } catch (_err) {
      break;
    }
  }
  return out;
}

// =====================================================================================  toasts, banner, dialogs
let lastToastAt = 0;
let suppressedToasts = 0;
let suppressTimer = null;
function toast(text, kind = "info", { throttled = false } = {}) {
  if (throttled) {                                  // floods: at most one alert toast every 1.5 s
    const now = Date.now();
    if (now - lastToastAt < 1500) {
      suppressedToasts += 1;
      clearTimeout(suppressTimer);
      suppressTimer = setTimeout(() => {
        if (suppressedToasts) toast(t("toast.more", { n: suppressedToasts }), "warn");
        suppressedToasts = 0;
      }, 1600);
      return;
    }
    lastToastAt = now;
  }
  const box = $("#toasts");
  const el = h("div", { class: ["toast", `is-${kind}`], role: kind === "error" ? "alert" : "status" },
    h("span", { class: "toast-text" }, text),
    h("button", { type: "button", "aria-label": t("app.close"), onclick: () => el.remove() }, "×"));
  box.append(el);
  while (box.children.length > 4) box.firstElementChild.remove();
  setTimeout(() => el.remove(), kind === "error" ? 9000 : 6000);
}
function showBanner(text) {
  const b = $("#banner");
  b.textContent = text;
  b.hidden = false;
}
const hideBanner = () => { $("#banner").hidden = true; };

let confirmResolve = null;
/** Modal confirmation (the "confirm()" step of every risky or AI-proposed action). Resolves true/false. */
function confirmAction({ title, body = [], confirmLabel, danger = false }) {
  const dlg = $("#confirm-dialog");
  if (confirmResolve) finishConfirm(false);
  if (typeof dlg.showModal !== "function") return Promise.resolve(window.confirm(title));
  return new Promise((resolve) => {
    confirmResolve = resolve;
    const cancel = h("button", { class: "btn", type: "button", onclick: () => finishConfirm(false) }, t("app.cancel"));
    const ok = h("button", { class: ["btn", danger ? "btn-danger" : "btn-primary"], type: "button", onclick: () => finishConfirm(true) },
      confirmLabel || t("app.confirm"));
    dlg.replaceChildren(h("div", { class: "dialog-body" }, h("h2", null, title), body), h("div", { class: "dialog-actions" }, cancel, ok));
    dlg.showModal();
    cancel.focus();                                   // safe default: Enter does not confirm
  });
}
function finishConfirm(value) {
  const resolve = confirmResolve;
  confirmResolve = null;
  const dlg = $("#confirm-dialog");
  if (dlg.open) dlg.close();
  if (resolve) resolve(value);
}

async function openReport(url, title) {
  const dlg = $("#viewer-dialog");
  const body = h("div", { class: "dialog-body md" }, t("app.loading"));
  dlg.replaceChildren(
    h("div", { class: "drawer-head" }, h("h2", null, title),
      h("button", { class: "btn btn-sm", type: "button", onclick: () => dlg.close() }, t("app.close"))),
    body);
  dlg.showModal();
  try {
    body.replaceChildren(renderMarkdown(await fetchText(url)));   // Markdown -> DOM nodes (no HTML)
  } catch (e) {
    body.replaceChildren(h("div", { class: "error-box" }, t("app.error", { e: e.message })));
  }
}

// =====================================================================================  top bar
function setConn(kind) {
  state.conn = kind;
  const el = $("#conn");
  el.classList.remove("is-live", "is-polling", "is-offline");
  if (kind !== "connecting") el.classList.add(`is-${kind}`);
  $("#conn-text").textContent = t(`conn.${kind}`);
}

function applyMode(mode) {
  if (!mode) return;
  if (state.status) state.status.mode = mode;
  document.body.classList.remove("mode-ids", "mode-ips", "mode-unknown");
  document.body.classList.add(mode === "ids" || mode === "ips" ? `mode-${mode}` : "mode-unknown");
  $("#mode-ids").setAttribute("aria-pressed", String(mode === "ids"));
  $("#mode-ips").setAttribute("aria-pressed", String(mode === "ips"));
  $("#mode-hint").textContent = mode === "ips" ? t("top.ips_hint") : mode === "ids" ? t("top.ids_hint") : "";
  current?.onMode?.(mode);
}

function updateIndicators() {
  const st = state.status;
  if (!st) return;
  const m = st.metrics || {};
  const lat = m.detection_latency_ms || {};
  $("#ind-rps").textContent = fmtNum(m.rps_10s ?? 0, 1);
  $("#ind-alerts").textContent = fmtNum(st.alerts_created ?? 0);
  $("#ind-blocked").textContent = fmtNum(st.blocked_ips ?? 0);
  $("#ind-p95").textContent = lat.n ? `${fmtNum(lat.p95, 2)} ms` : "–";
  const det = st.detection || {};
  const names = [];
  if (det.http?.supervised) names.push(`HTTP ${det.http.supervised.display_name || det.http.supervised.name}`);
  if (det.network?.supervised) names.push(`NET ${det.network.supervised.display_name || det.network.supervised.name}`);
  const models = names.length ? names.join(" · ") : t("top.signatures_only", { n: det.signatures ?? 0 });
  $("#ind-models").textContent = models;
  $("#ind-models").setAttribute("title", models);
  applyMode(st.mode);
  updateAssistantBadge();
}

/** Privacy note of the assistant in the UI language (the assistant may provide privacy_note_fr). */
function privacyNote(info) {
  const own = getLang() === "fr" ? info.privacy_note_fr || info.privacy_note : info.privacy_note;
  return own || (info.cloud ? t("ai.privacy_cloud") : t("ai.privacy_local"));
}

function updateAssistantBadge() {
  const info = state.status?.assistant || null;
  const badge = $("#assistant-badge");
  badge.classList.remove("is-cloud", "is-local", "is-off");
  if (!info) {
    $("#assistant-badge-name").textContent = t("top.ai_off");
    $("#assistant-badge-kind").textContent = "";
    badge.classList.add("is-off");
    badge.setAttribute("title", t("ai.unavailable"));
    return;
  }
  $("#assistant-badge-name").textContent = info.model ? `${info.provider} · ${info.model}` : String(info.provider || "AI");
  $("#assistant-badge-kind").textContent = info.cloud ? t("top.cloud") : t("top.local");
  badge.classList.add(info.cloud ? "is-cloud" : "is-local");
  // privacy note: a cloud assistant sends alert data (attacker payloads included) to a third party
  badge.setAttribute("title", `${t("ai.open_panel")} — ${privacyNote(info)}`);
}

function updateNavBadge() {
  const b = $("#nav-badge-alerts");
  if (state.newAlerts > 0) {
    b.hidden = false;
    b.textContent = state.newAlerts > 99 ? "99+" : String(state.newAlerts);
  } else {
    b.hidden = true;
  }
}

async function refreshStatus() {
  try {
    const st = await api("/api/status");
    const hadAssistant = assistantAvailable();
    syncClock(st.server_time);
    state.status = st;
    hideBanner();
    if (state.conn === "offline") setConn(state.liveState);       // server is back: show the stream's real state
    updateIndicators();
    if (hadAssistant !== assistantAvailable()) renderChats();      // assistant appeared / disappeared
    return st;
  } catch (e) {
    if (e.status === 0) {
      showBanner(t("app.unreachable"));
      setConn("offline");
    }
    return null;
  }
}

async function requestMode(mode) {
  if (!state.status || state.status.mode === mode) return;
  const ok = await confirmAction({
    title: t(`mode.to_${mode}.title`), body: h("p", null, t(`mode.to_${mode}.body`)),
    confirmLabel: t(`mode.to_${mode}.confirm`), danger: mode === "ids",
  });
  if (!ok) return;
  try {
    const r = await api("/api/mode", { method: "POST", body: { mode } });
    applyMode(r.mode);
    toast(t("mode.switched", { mode: String(r.mode).toUpperCase() }), "ok");
  } catch (e) {
    toast(t("app.error", { e: e.message }), "error");
  }
}

// =====================================================================================  analyst actions (shared)
async function blockIpFlow(ip, { ttl = null, reason = "", source = "manual" } = {}) {
  const ttlS = ttl || state.defaultTtl || 900;
  const ok = await confirmAction({
    title: t("rs.confirm_block", { ip, ttl: fmtDuration(ttlS) }), body: h("p", null, t("rs.confirm_block_body")),
    confirmLabel: t("rs.block_btn"), danger: true,
  });
  if (!ok) return false;
  try {
    await api("/api/blocks", { method: "POST", body: { ip, ttl_s: ttlS, reason: reason ? reason.slice(0, 300) : undefined, source } });
    toast(t("rs.done_block", { ip, ttl: fmtDuration(ttlS) }), "ok");
    afterAction();
    return true;
  } catch (e) {
    toast(t("app.error", { e: e.message }), "error");
    return false;
  }
}

async function unblockIpFlow(ip) {
  const ok = await confirmAction({ title: t("rs.confirm_unblock", { ip }), body: h("p", null, t("rs.confirm_unblock_body")), confirmLabel: t("rs.unblock") });
  if (!ok) return false;
  try {
    await api(`/api/blocks/${encodeURIComponent(ip)}`, { method: "DELETE" });
    toast(t("rs.done_unblock", { ip }), "ok");
    afterAction();
    return true;
  } catch (e) {
    toast(t("app.error", { e: e.message }), "error");
    return false;
  }
}

async function unlockAccountFlow(user) {
  const ok = await confirmAction({ title: t("rs.confirm_unlock", { user }), body: h("p", null, t("rs.confirm_unlock_body")), confirmLabel: t("rs.unlock") });
  if (!ok) return false;
  try {
    await api(`/api/accounts/${encodeURIComponent(user)}/lock`, { method: "DELETE" });
    toast(t("rs.done_unlock", { user }), "ok");
    afterAction();
    return true;
  } catch (e) {
    toast(t("app.error", { e: e.message }), "error");
    return false;
  }
}

async function setAlertStatus(id, status, notes) {
  try {
    const updated = await api(`/api/alerts/${id}/status`, { method: "POST", body: { status, notes } });
    for (const list of [state.feed, state.alerts]) {
      const row = list.find((a) => a.id === id);
      if (row) Object.assign(row, { status: updated.status, notes: updated.notes });
    }
    current?.onAlertUpdate?.({ id, status: updated.status });
    return updated;
  } catch (e) {
    toast(t("app.error", { e: e.message }), "error");
    return null;
  }
}

function afterAction() {
  refreshStatus();
  current?.refresh?.();
}

// =====================================================================================  live events
let helloCount = 0;
function onLive(msg) {
  const data = msg.data;
  switch (msg.type) {
    case "hello":
      helloCount += 1;
      if (data && data.mode) applyMode(data.mode);
      if (helloCount > 1) resync();                  // reconnected: fetch what we missed
      break;
    case "alert":
      handleNewAlert(data, true);
      break;
    case "alert_update":
      handleAlertUpdate(data);
      break;
    case "action":
      current?.onAction?.(data);
      break;
    case "stats":
      handleStats(data);
      break;
    case "mode":
      if (data && data.mode) applyMode(data.mode);
      break;
    default:
      break;
  }
}

function handleNewAlert(alert, notify) {
  if (!alert || typeof alert.id !== "number" || state.feed.some((a) => a.id === alert.id)) return;
  state.feed.unshift(alert);
  if (state.feed.length > 60) state.feed.length = 60;
  state.lastAlertId = Math.max(state.lastAlertId, alert.id);
  if (state.status) state.status.alerts_created = (state.status.alerts_created || 0) + 1;
  updateIndicators();
  if (current?.name !== "alerts") {
    state.newAlerts += 1;
    updateNavBadge();
  }
  current?.onAlert?.(alert);
  if (notify && (alert.severity === "critical" || alert.severity === "high")) {
    toast(t("toast.alert", { sev: t(`sev.${sevKey(alert.severity)}`), type: typeName(alert.attack_type), ip: alert.src_ip }),
      alert.severity, { throttled: true });
  }
}

const refreshOpenAlertSoon = debounce(() => {
  if (state.drawer.kind === "alert") loadAlertDrawer(state.drawer.id);
}, 800);

function handleAlertUpdate(update) {
  if (!update || typeof update.id !== "number") return;
  for (const list of [state.feed, state.alerts]) {
    const row = list.find((a) => a.id === update.id);
    if (row) Object.assign(row, update);
  }
  current?.onAlertUpdate?.(update);
  if (state.drawer.kind === "alert" && state.drawer.id === update.id) refreshOpenAlertSoon();
}

function handleStats(snap) {
  if (!snap || typeof snap !== "object" || !state.status) return;
  const { mode, blocked_ips: blocked, ...metrics } = snap;
  state.status.metrics = Object.assign({}, state.status.metrics, metrics);
  if (Number.isFinite(blocked)) state.status.blocked_ips = blocked;
  if (mode) state.status.mode = mode;
  updateIndicators();
  current?.onStats?.();
}

async function fetchNewAlerts() {
  try {
    const d = await api(`/api/alerts?since_id=${state.lastAlertId}&limit=100`);
    const fresh = (d.alerts || []).slice().reverse();              // oldest first
    fresh.forEach((a, k) => handleNewAlert(a, k >= fresh.length - 3));
  } catch (_err) {
    /* next poll will retry */
  }
}

async function poll() {                                           // fallback when SSE is unavailable
  await refreshStatus();
  await fetchNewAlerts();
}

async function resync() {
  await refreshStatus();
  await fetchNewAlerts();
  current?.refresh?.();
}

// =====================================================================================  routing
let current = null;
let viewTimer = null;
const VIEWS = {
  overview: { mount: mountOverview, every: 10000 },
  alerts: { mount: mountAlerts, every: 15000 },
  response: { mount: mountResponse, every: 5000 },
  traffic: { mount: mountTraffic, every: 2000 },
  models: { mount: mountModels, every: 0 },
  scoreboard: { mount: mountScoreboard, every: 5000 },
  assistant: { mount: mountAssistant, every: 0 },
};

function route() {
  const [name, arg] = location.hash.replace(/^#\/?/, "").split("/");
  const view = VIEW_NAMES.includes(name) ? name : "overview";
  if (!current || current.name !== view) mountView(view);
  if (view === "alerts" && /^\d{1,12}$/.test(arg || "")) openAlert(Number(arg));
}

function mountView(view) {
  if (current?.unmount) current.unmount();
  clearInterval(viewTimer);
  const main = $("#main");
  main.replaceChildren();
  const impl = VIEWS[view];
  current = Object.assign({ name: view }, impl.mount(main) || {});
  for (const a of $$(".nav-item")) {
    if (a.dataset.view === view) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  if (impl.every) {
    viewTimer = setInterval(() => {
      if (!document.hidden && current?.refresh) current.refresh();
    }, impl.every);
  }
  if (view === "alerts") {
    state.newAlerts = 0;
    updateNavBadge();
  }
  if (view === "assistant") closeAssistantDrawer();
  main.scrollTop = 0;
}

// =====================================================================================  view: overview
function feedItem(alert, fresh) {
  const k = sevKey(alert.severity);
  return h("button", { class: ["feed-item", `edge-${k}`, fresh && "is-new"], type: "button", title: `#${alert.id}`, onclick: () => openAlert(alert.id) },
    h("span", { class: "feed-time mono" }, fmtTime(alert.last_seen || alert.ts)),
    sevChip(alert.severity),
    h("span", { class: "feed-main" },
      h("span", { class: "feed-type" }, typeName(alert.attack_type)),
      h("span", { class: "feed-ip mono" }, `${alert.src_ip} → ${alert.dst || "?"}`)),
    h("span", { class: "feed-count" }, alert.count > 1 ? `×${fmtNum(alert.count)}` : ""));
}

function kpi(label, value, sub, cls, unit) {
  return h("div", { class: ["kpi", cls] },
    h("div", { class: "kpi-label", title: label }, label),
    h("div", { class: "kpi-value" }, value, unit ? h("span", { class: "unit" }, unit) : null),
    h("div", { class: "kpi-sub", title: sub }, sub));
}

function mountOverview(main) {
  const kpis = h("section", { class: "kpis", "aria-label": t("ov.title") });
  const chartHost = h("div", { class: "chart-host" });
  const feedList = h("ol", { class: "feed" });
  const typesHost = h("div");
  const ipsHost = h("div");
  main.append(
    viewHead(t("ov.title"), t("ov.sub")),
    kpis,
    h("div", { class: "overview-grid" },
      h("section", { class: "panel panel-chart" }, h("h2", { class: "panel-title" }, t("ov.timeline")), chartHost),
      h("section", { class: "panel panel-feed" },
        h("h2", { class: "panel-title" }, t("ov.feed"), h("span", { class: "live-pill" }, t("ov.live"))), feedList),
      h("div", { class: "overview-lower" },
        h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("ov.by_type")), typesHost),
        h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("ov.top_ips")), ipsHost))));

  let summary = null;
  let timeline = null;
  let blocks = null;
  let freshIds = new Set();

  function renderKpis() {
    const st = state.status || {};
    const m = st.metrics || {};
    const c = m.counters || {};
    const lat = m.detection_latency_ms || {};
    const sev = summary?.by_severity || {};
    const crit = sev.critical || 0;
    const high = sev.high || 0;
    kpis.replaceChildren(
      kpi(t("ov.kpi.rps"), fmtNum(m.rps_10s ?? 0, 1), t("ov.kpi.rps_sub", { v: fmtNum(m.rps_60s ?? 0, 1) }), "is-accent"),
      kpi(t("ov.kpi.requests"), fmtNum(c.requests ?? 0), t("ov.kpi.requests_sub", { f: fmtNum(c.forwarded ?? 0), d: fmtNum(c.denied ?? 0) })),
      kpi(t("ov.kpi.alerts"), summary ? fmtNum(summary.alerts) : "–",
        t("ov.kpi.alerts_sub", { h: fmtNum(summary?.hits ?? 0), n: fmtNum(summary?.by_status?.new ?? 0) }), summary?.alerts ? "is-warn" : null),
      kpi(t("ov.kpi.critical"), `${fmtNum(crit)} / ${fmtNum(high)}`, t("ov.kpi.critical_sub"), crit ? "is-critical" : high ? "is-warn" : null),
      kpi(t("ov.kpi.blocked"), fmtNum(st.blocked_ips ?? 0),
        t("ov.kpi.blocked_sub", { r: fmtNum(st.rate_limited_ips ?? 0), a: fmtNum(st.locked_accounts ?? 0) }), st.blocked_ips ? "is-warn" : null),
      kpi(t("ov.kpi.latency"), lat.n ? fmtNum(lat.p95, 2) : "–",
        t("ov.kpi.latency_sub", { p50: fmtNum(lat.p50 ?? 0, 2), n: fmtNum(lat.n ?? 0) }), null, lat.n ? "ms" : null),
    );
  }

  function renderChart() {
    if (!timeline) return;
    chartHost.replaceChildren(timelineChart(timeline.points || [], {
      width: chartHost.clientWidth || 800,
      height: 230,
      series: [
        { key: "total", label: t("ov.series.total"), cls: "s-total", area: true },
        { key: "denied", label: t("ov.series.denied"), cls: "s-denied" },
        { key: "attacks", label: t("ov.series.attacks"), cls: "s-attacks" },
      ],
      formatX: (ts, full) => fmtClock(ts, Boolean(full)),
      formatY: (v) => fmtNum(v, Number.isInteger(v) ? 0 : 1),
      emptyText: t("ov.no_traffic"),
      ariaLabel: t("ov.timeline"),
    }));
  }

  function renderFeed() {
    const items = state.feed.slice(0, 40);
    feedList.replaceChildren(...(items.length
      ? items.map((a) => h("li", null, feedItem(a, freshIds.has(a.id))))
      : [h("li", { class: "empty" }, t("ov.no_alerts"))]));
    freshIds = new Set();
  }

  function renderTypes() {
    const entries = Object.entries(summary?.by_type || {})
      .sort((a, b) => (b[1].hits || 0) - (a[1].hits || 0)).slice(0, 10);
    typesHost.replaceChildren(hbars(entries.map(([label, v]) => ({
      label: typeName(label), value: v.hits || v.alerts || 0, cls: `fill-${typeSeverity(label)}`,
      title: `${typeName(label)} — ${t("col.alerts")}: ${v.alerts} · ${t("col.hits")}: ${v.hits}`,
    })), { formatValue: (x) => fmtNum(x), emptyText: t("ov.no_attackers") }));
  }

  function renderIps() {
    const rows = summary?.top_sources || [];
    if (!rows.length) {
      ipsHost.replaceChildren(h("div", { class: "empty" }, t("ov.no_attackers")));
      return;
    }
    const blocked = new Map((blocks?.blocked || []).map((b) => [b.ip, b]));
    ipsHost.replaceChildren(h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
      h("thead", null, h("tr", null, h("th", null, t("col.ip")), h("th", { class: "num" }, t("col.hits")),
        h("th", null, t("col.types")), h("th", null, t("col.last_seen")), h("th", null, ""))),
      h("tbody", null, rows.map((r) => h("tr", null,
        h("td", null, ipButton(r.src_ip)),
        h("td", { class: "num" }, fmtNum(r.hits)),
        h("td", null, (r.types || []).filter(Boolean).slice(0, 3).map((tp) => chip(typeName(tp)))),
        h("td", { class: "muted small" }, fmtAgo(r.last_seen, serverNow())),
        h("td", null, blocked.has(r.src_ip)
          ? chip(t("ad.blocked_left", { t: fmtDuration(blocked.get(r.src_ip).expires - serverNow()) }), "danger")
          : h("button", { class: "btn btn-sm btn-danger", type: "button", onclick: () => blockIpFlow(r.src_ip, { reason: "blocked from the SOC overview" }) }, t("rs.block_btn")))))))));
  }

  async function refresh() {
    try {
      const [s, tl, b] = await Promise.all([
        api("/api/stats/summary?minutes=60"), api("/api/stats/timeline?minutes=30&bucket=10"), api("/api/blocks")]);
      syncClock(s.server_time);
      summary = s;
      timeline = tl;
      blocks = b;
      state.defaultTtl = b.default_ttl_s || state.defaultTtl;
      if (state.status) {
        Object.assign(state.status, { rate_limited_ips: s.rate_limited_ips, locked_accounts: s.locked_accounts, blocked_ips: s.blocked_ips });
      }
      renderKpis();
      renderChart();
      renderTypes();
      renderIps();
    } catch (e) {
      if (e.status !== 0) toast(t("app.error", { e: e.message }), "error");
    }
  }

  const renderFeedSoon = throttle(renderFeed, 400);
  const onResize = debounce(renderChart, 150);
  window.addEventListener("resize", onResize);
  renderKpis();
  renderFeed();
  refresh();
  return {
    refresh,
    onAlert(alert) {
      freshIds.add(alert.id);
      renderFeedSoon();
      if (summary) {                                 // instant KPI feedback, exact values at next refresh
        summary.alerts = (summary.alerts || 0) + 1;
        summary.by_severity = summary.by_severity || {};
        summary.by_severity[alert.severity] = (summary.by_severity[alert.severity] || 0) + 1;
        summary.by_status = summary.by_status || {};
        summary.by_status.new = (summary.by_status.new || 0) + 1;
      }
      renderKpis();
    },
    onAlertUpdate: () => renderFeedSoon(),
    onStats: () => renderKpis(),
    unmount: () => window.removeEventListener("resize", onResize),
  };
}

// =====================================================================================  view: alerts
const SORTERS = {
  time: (a) => a.last_seen || a.ts || 0,
  severity: (a) => SEVERITIES.length - SEVERITIES.indexOf(sevKey(a.severity)),
  type: (a) => typeName(a.attack_type),
  source: (a) => ipKey(a.src_ip),
  confidence: (a) => a.confidence || 0,
  count: (a) => a.count || 0,
  status: (a) => STATUSES.indexOf(statusKey(a.status)),
};

function mountAlerts(main) {
  const f = state.alertFilters;
  const countEl = h("span", { class: "muted" });
  const ipError = h("span", { class: "form-error", role: "alert" });
  const tableHost = h("div", { class: "table-wrap tall" }, h("p", { class: "empty" }, t("app.loading")));
  const fresh = new Set();

  const select = (key, label, options) => h("label", { class: "field" }, label,
    h("select", { class: "input", onchange: (e) => { f[key] = e.target.value; load(); } },
      options.map(([value, text]) => h("option", { value, selected: String(f[key]) === String(value) }, text))));
  const types = Object.keys(state.taxonomy.attacks || {}).filter((k) => k !== "benign")
    .sort((a, b) => typeName(a).localeCompare(typeName(b)));
  const ipInput = h("input", {
    class: "input mono", type: "search", value: f.ip, placeholder: "127.66.1.5", maxlength: 64, "aria-label": t("al.f.ip"),
    onkeydown: (e) => { if (e.key === "Enter") applyIp(); }, onchange: () => applyIp(),
  });
  function applyIp() {
    const v = ipInput.value.trim();
    if (v && !looksLikeIp(v)) {
      ipError.textContent = t("al.bad_ip");
      return;
    }
    ipError.textContent = "";
    if (v !== f.ip) {
      f.ip = v;
      load();
    }
  }
  const all = ["", t("app.all")];
  main.append(
    viewHead(t("al.title"), t("al.sub"), refreshButton(() => load())),
    h("div", { class: "toolbar" },
      select("severity", t("al.f.severity"), [all, ...SEVERITIES.map((s) => [s, t(`sev.${s}`)])]),
      select("type", t("al.f.type"), [all, ...types.map((k) => [k, typeName(k)])]),
      select("status", t("al.f.status"), [all, ...STATUSES.map((s) => [s, t(`status.${s}`)])]),
      select("plane", t("al.f.plane"), [all, ["http", t("plane.http")], ["network", t("plane.network")]]),
      h("label", { class: "field" }, t("al.f.ip"), ipInput),
      select("order", t("al.f.order"), [["recent", t("al.order.recent")], ["severity", t("al.order.severity")]]),
      select("limit", t("al.f.limit"), [[100, "100"], [200, "200"], [500, "500"], [1000, "1000"]]),
      h("button", {
        class: "btn", type: "button",
        onclick: () => {
          Object.assign(f, { severity: "", type: "", status: "", plane: "", ip: "", order: "recent", limit: 200 });
          state.alertSort = { key: null, dir: -1 };
          mountView("alerts");
        },
      }, t("al.clear")),
      h("span", { class: "spacer" }), ipError, countEl),
    tableHost);

  function matches(a) {
    return (!f.severity || a.severity === f.severity) && (!f.type || a.attack_type === f.type)
      && (!f.status || a.status === f.status) && (!f.plane || a.plane === f.plane) && (!f.ip || a.src_ip === f.ip);
  }

  function sorted() {
    const { key, dir } = state.alertSort;
    if (!key || !SORTERS[key]) return state.alerts;
    const fn = SORTERS[key];
    return state.alerts.slice().sort((a, b) => {
      const x = fn(a);
      const y = fn(b);
      return (x < y ? -1 : x > y ? 1 : 0) * dir || (b.id - a.id);
    });
  }

  function sortBy(key) {
    const s = state.alertSort;
    if (s.key === key) s.dir = -s.dir;
    else {
      s.key = key;
      s.dir = ["type", "source"].includes(key) ? 1 : -1;
    }
    render();
  }

  function head(key, label, num = false) {
    const s = state.alertSort;
    const active = s.key === key;
    return h("th", { class: num ? "num" : null, "aria-sort": active ? (s.dir > 0 ? "ascending" : "descending") : null },
      h("button", { class: "sort", type: "button", onclick: () => sortBy(key) }, label,
        active ? h("span", { class: "sort-arrow", "aria-hidden": "true" }, s.dir > 0 ? "▲" : "▼") : null));
  }

  function row(a) {
    const closed = a.status === "closed" || a.status === "false_positive";
    return h("tr", {
      class: ["clickable", closed && "row-closed", fresh.has(a.id) && "is-new"], tabindex: 0,
      onclick: () => openAlert(a.id),
      onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openAlert(a.id); } },
    },
    h("td", { class: "mono", title: fmtDateTime(a.ts) }, fmtTime(a.last_seen || a.ts)),
    h("td", null, sevChip(a.severity)),
    h("td", null, typeName(a.attack_type)),
    h("td", { class: "mono" }, a.src_ip),
    h("td", null, h("span", { class: "mono trunc", title: a.dst || "" }, a.dst || "–")),
    h("td", { class: "num" }, meter(a.confidence, "fill-accent"), fmtPct(a.confidence, 0)),
    h("td", { class: "num" }, fmtNum(a.count)),
    h("td", null, detectorChips(a.sources)),
    h("td", null, responseCell(a)),
    h("td", null, statusChip(a.status)));
  }

  function render() {
    const rows = sorted();
    countEl.textContent = t("al.count", { n: fmtNum(rows.length) });
    if (!rows.length) {
      tableHost.replaceChildren(h("div", { class: "empty" }, t("al.empty")));
      return;
    }
    tableHost.replaceChildren(h("table", { class: "data" },
      h("thead", null, h("tr", null,
        head("time", t("col.time")), head("severity", t("col.severity")), head("type", t("col.type")),
        head("source", t("col.source")), h("th", null, t("col.target")), head("confidence", t("col.confidence"), true),
        head("count", t("col.count"), true), h("th", null, t("col.detectors")), h("th", null, t("col.action")),
        head("status", t("col.status")))),
      h("tbody", null, rows.map(row))));
    fresh.clear();
  }
  const renderSoon = throttle(render, 300);

  async function load() {
    const params = new URLSearchParams();
    for (const k of ["severity", "type", "status", "plane", "order"]) if (f[k]) params.set(k, f[k]);
    if (f.ip) params.set("ip", f.ip);
    params.set("limit", String(f.limit));
    try {
      const d = await api(`/api/alerts?${params}`);
      state.alerts = d.alerts || [];
      render();
    } catch (e) {
      tableHost.replaceChildren(h("div", { class: "error-box" }, t("app.error", { e: e.message })));
    }
  }

  load();
  return {
    refresh: load,
    onAlert(a) {
      if (!matches(a) || state.alerts.some((x) => x.id === a.id)) return;
      state.alerts.unshift({ ...a });
      fresh.add(a.id);
      renderSoon();
    },
    onAlertUpdate: () => renderSoon(),
  };
}

// =====================================================================================  alert detail drawer
function drawerHead(title, ...extra) {
  return h("div", { class: "drawer-head" }, h("h2", { title }, title), ...extra,
    h("button", { class: "btn btn-sm", type: "button", "aria-label": t("app.close"), onclick: closeDrawer }, "✕"));
}

function closeDrawer() {
  state.drawer = { kind: null, id: null };
  $("#alert-drawer").hidden = true;
}

async function openAlert(id) {
  if (!Number.isInteger(id) || id < 1) return;
  state.drawer = { kind: "alert", id };
  const dr = $("#alert-drawer");
  dr.hidden = false;
  dr.setAttribute("aria-label", t("ad.title", { id }));
  dr.replaceChildren(drawerHead(t("ad.title", { id })), h("div", { class: "drawer-body" }, h("p", { class: "muted" }, t("ad.loading", { id }))));
  await loadAlertDrawer(id);
}

async function loadAlertDrawer(id) {
  try {
    const alert = await api(`/api/alerts/${id}`);
    if (state.drawer.kind !== "alert" || state.drawer.id !== id) return;
    renderAlertDrawer(alert);
  } catch (e) {
    if (state.drawer.kind !== "alert" || state.drawer.id !== id) return;
    $("#alert-drawer").replaceChildren(drawerHead(t("ad.title", { id })),
      h("div", { class: "drawer-body" }, h("div", { class: "error-box" }, t("app.error", { e: e.message }))));
  }
}

/** Attacker-controlled field shown as inert monospace text (+ URL-decoded view when it differs). */
function payloadBlock(label, value, decode = false, plusIsSpace = false) {
  if (value === null || value === undefined || value === "") return null;
  const text = String(value);
  const out = [h("div", { class: "payload-label" }, label), h("pre", { class: "payload" }, text)];
  if (decode) {
    const decoded = safeDecode(text, plusIsSpace);
    if (decoded !== text) out.push(h("div", { class: "payload-label" }, `${label} · ${t("ad.decoded")}`), h("pre", { class: "payload" }, decoded));
  }
  return out;
}

function sigHit(hit) {
  return h("div", { class: "sig-hit" },
    h("div", { class: "sig-hit-head" }, chip(String(hit.id || "?"), "accent mono"), sevChip(hit.severity), h("span", null, hit.msg || ""),
      (hit.mitre || []).map((m) => extLink(mitreUrl(m), String(m)))),
    hit.match ? [h("div", { class: "payload-label" }, t("ad.sig_match")), h("pre", { class: "payload" }, String(hit.match))] : null);
}

function actionDetails(x) {
  const det = x.details || {};
  const parts = [];
  if (x.reason) parts.push(h("div", { class: "small" }, x.reason));
  if (det.command) {
    parts.push(h("div", { class: "small muted" }, `${t("rs.command")}${det.dry_run ? " (dry-run)" : ""}: `, h("code", { class: "mono" }, det.command)));
  }
  if (det.source && ["auto", "manual", "assistant"].includes(det.source)) parts.push(chip(t(`src.${det.source}`)));
  if (det.expired) parts.push(chip(t("rs.expired"), "dim"));
  return parts.length ? parts : "–";
}

function actionsTable(actions, withAlert = true) {
  return h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
    h("thead", null, h("tr", null, h("th", null, t("col.time")), h("th", null, t("col.action")), h("th", null, t("col.target")),
      h("th", null, t("col.status")), h("th", { class: "num" }, t("col.ttl")), h("th", null, t("col.details")),
      withAlert ? h("th", null, t("col.alert")) : null)),
    h("tbody", null, actions.map((x) => h("tr", null,
      h("td", { class: "mono", title: fmtDateTime(x.ts) }, fmtTime(x.ts)),
      h("td", null, chip(actionName(x.action))),
      h("td", { class: "mono" }, x.target),
      h("td", null, chip(x.enforced ? t("act.enforced") : t("act.recommended"), x.enforced ? "danger" : "warn"), " ",
        h("span", { class: "muted small" }, String(x.mode || "").toUpperCase())),
      h("td", { class: "num" }, Number.isFinite(x.ttl_s) ? fmtDuration(x.ttl_s) : "–"),
      h("td", null, actionDetails(x)),
      withAlert ? h("td", null, alertLink(x.alert_id)) : null)))));
}

function renderAlertDrawer(a) {
  const dr = $("#alert-drawer");
  const previous = dr.querySelector("textarea.notes");          // keep unsaved notes across live refreshes
  const dirtyNotes = previous && previous.dataset.dirty === "1" ? previous.value : null;
  const info = a.attack_info || {};
  const fr = getLang() === "fr";
  const d = a.details || {};
  const blocked = a.source?.blocked || null;
  const body = h("div", { class: "drawer-body" });

  // ---- summary
  body.append(h("h3", { class: "section-title" }, t("ad.summary")), h("dl", { class: "kv" },
    kv(t("ad.source"), ipButton(a.src_ip), " ",
      blocked ? chip(t("ad.blocked_left", { t: fmtDuration(blocked.expires - serverNow()) }), "danger") : null,
      a.source?.rate_limited ? chip(t("ad.rate_limited"), "warn") : null),
    kv(t("ad.target"), h("span", { class: "mono" }, a.dst || "–")),
    kv(t("ad.first_seen"), fmtDateTime(a.ts)),
    kv(t("ad.last_seen"), `${fmtDateTime(a.last_seen)} (${fmtAgo(a.last_seen, serverNow())})`),
    kv(t("ad.count"), fmtNum(a.count)),
    kv(t("ad.confidence"), meter(a.confidence, "fill-accent", true), fmtPct(a.confidence, 1)),
    kv(t("ad.plane"), t(`plane.${a.plane}`)),
    kv(t("ad.mode"), String(a.mode || "").toUpperCase()),
    kv(t("ad.detectors"), detectorChips(a.sources)),
    kv(t("ad.enforced"), responseCell(a)),
    a.username ? kv(t("ad.username"), h("span", { class: "mono" }, a.username)) : null));

  // ---- the request itself (attacker-controlled: inert text only)
  if (a.method || a.path || a.query || a.body) {
    body.append(h("h3", { class: "section-title" }, t("ad.request")), h("p", { class: "payload-caption" }, t("ad.request_caption")),
      h("div", null,
        payloadBlock(t("ad.method"), a.method),
        payloadBlock(t("ad.path"), a.path, true),
        payloadBlock(t("ad.query"), a.query, true, true),
        payloadBlock(t("ad.body"), a.body, true, true),
        payloadBlock(t("ad.ua"), a.user_agent)));
  }

  // ---- evidence: signatures, ML probabilities, anomaly score, explanation
  body.append(h("h3", { class: "section-title" }, t("ad.evidence")));
  const hits = Array.isArray(a.signature_hits) ? a.signature_hits : [];
  if (hits.length) body.append(h("div", { class: "payload-label" }, t("ad.signatures")), ...hits.map(sigHit));
  const top3 = Array.isArray(d.ml_top3) ? d.ml_top3.filter((x) => Array.isArray(x) && x.length >= 2) : [];
  if (d.ml_label || top3.length) {
    body.append(h("div", { class: "payload-label" }, t("ad.ml")));
    if (d.ml_label) body.append(h("div", null, `${t("ad.ml_label")}: `, h("b", null, typeName(d.ml_label))));
    for (const [label, p] of top3) {
      body.append(h("div", { class: "prob-row" }, h("span", null, typeName(label)),
        meter(p, label === "benign" ? "fill-good" : `fill-${typeSeverity(label)}`, true), h("span", { class: "num" }, fmtPct(p, 1))));
    }
  }
  if (Number.isFinite(d.anomaly_score) && Number.isFinite(d.anomaly_threshold)) {
    const anomalous = d.anomaly_score >= d.anomaly_threshold;
    body.append(h("div", { class: "payload-label" }, t("ad.anomaly")), h("div", null,
      meter(Math.min(1, d.anomaly_score / (2 * Math.max(Math.abs(d.anomaly_threshold), 1e-9))), anomalous ? "fill-critical" : "fill-good", true),
      t("ad.anomaly_vs", { score: fmtNum(d.anomaly_score, 4), thr: fmtNum(d.anomaly_threshold, 4) })));
  }
  const explanation = Array.isArray(a.explanation) ? a.explanation : [];
  if (!d.ml_label && !top3.length && !explanation.length) body.append(h("p", { class: "muted small" }, t("ad.no_ml")));
  if (Number.isFinite(d.detection_ms)) body.append(h("p", { class: "muted small" }, `${t("ad.detection_ms")}: ${fmtMs(d.detection_ms)}`));
  if (explanation.length) {
    const maxC = Math.max(1e-9, ...explanation.map((e) => Math.abs(Number(e.contribution) || 0)));
    body.append(h("div", { class: "payload-label" }, t("ad.explanation")), h("p", { class: "muted small" }, t("ad.expl_help")),
      ...explanation.map((e) => h("div", { class: "evidence-row" },
        h("div", null,
          h("div", { class: "expl-feature mono" }, String(e.feature)),
          h("div", { class: "expl-desc" }, (fr ? e.description_fr : e.description) || e.description || ""),
          h("div", { class: "expl-values" }, `${t("ad.value")} `, h("b", null, fmtNum(e.value, 3)),
            ` · ${t("ad.baseline")} `, h("b", null, fmtNum(e.baseline, 3)))),
        h("div", null, meter(Math.abs(Number(e.contribution) || 0) / maxC, "fill-high"),
          h("div", { class: "small num" }, `+${fmtNum(e.contribution, 3)}`)))));
  }

  // ---- classification: what this attack is, MITRE ATT&CK, OWASP, CWE
  const techniques = Object.entries(a.mitre_names || {});
  body.append(h("h3", { class: "section-title" }, t("ad.classification")),
    h("p", null, h("b", null, typeName(a.attack_type)), " — ", (fr ? info.description_fr : info.description) || info.description || ""),
    h("dl", { class: "kv" },
      kv(t("ad.mitre"), techniques.length
        ? h("div", { class: "link-list" }, techniques.map(([id, name]) => extLink(mitreUrl(id), `${id} — ${name}`)))
        : "–"),
      kv(t("ad.owasp"), info.owasp ? extLink(owaspUrl(info.owasp), info.owasp) : "–"),
      kv(t("ad.cwe"), info.cwe ? extLink(cweUrl(info.cwe), info.cwe) : "–")));

  // ---- other details (network plane, honeyports ...)
  const known = ["ml_label", "ml_top3", "anomaly_score", "anomaly_threshold", "detection_ms", "truth_campaign"];
  const extra = Object.entries(d).filter(([k, v]) => !known.includes(k) && v !== null && v !== undefined);
  if (extra.length) {
    body.append(h("h3", { class: "section-title" }, t("ad.details")), h("dl", { class: "kv" },
      extra.map(([k, v]) => kv(k.replace(/_/g, " "), h("span", { class: "mono" }, typeof v === "object" ? JSON.stringify(v) : String(v))))));
  }

  // ---- response actions
  body.append(h("h3", { class: "section-title" }, t("ad.actions")));
  if ((a.action_names || []).length) {
    body.append(h("p", null, `${t("ad.playbook")}: `, a.action_names.map((n) => chip(actionName(n))), " ",
      chip(a.enforced ? t("act.enforced") : t("act.recommended"), a.enforced ? "danger" : "warn")));
  }
  body.append((a.actions || []).length ? actionsTable(a.actions, false) : h("p", { class: "muted small" }, t("ad.no_actions")));

  // ---- lab ground truth (scoring only)
  if (a.truth_label) {
    body.append(h("h3", { class: "section-title" }, t("ad.truth")),
      h("p", null, chip(typeName(a.truth_label)), d.truth_campaign ? chip(String(d.truth_campaign), "mono") : null),
      h("p", { class: "muted small" }, t("ad.truth_help")));
  }

  // ---- analyst decision
  const notes = h("textarea", { class: "input notes", rows: 3, maxlength: 2000, placeholder: t("ad.notes_ph"), "aria-label": t("ad.notes") });
  notes.value = dirtyNotes ?? (a.notes || "");
  if (dirtyNotes !== null) notes.dataset.dirty = "1";
  notes.addEventListener("input", () => { notes.dataset.dirty = "1"; });
  body.append(h("h3", { class: "section-title" }, t("ad.analyst")), h("p", null, `${t("col.status")}: `, statusChip(a.status)), notes);

  const setStatus = async (status, notesOnly = false) => {
    const updated = await setAlertStatus(a.id, status, notes.value);
    if (!updated) return;
    notes.dataset.dirty = "0";
    toast(notesOnly ? t("ad.notes_saved") : t("ad.updated", { id: a.id, status: t(`status.${statusKey(status)}`) }), "ok");
    loadAlertDrawer(a.id);
  };
  const closed = a.status === "closed" || a.status === "false_positive";
  const ai = assistantAvailable();
  const actions = h("div", { class: "drawer-actions" },
    !closed && a.status !== "acknowledged" ? h("button", { class: "btn", type: "button", onclick: () => setStatus("acknowledged") }, t("ad.ack")) : null,
    !closed ? h("button", { class: "btn", type: "button", onclick: () => setStatus("closed") }, t("ad.close")) : null,
    !closed
      ? h("button", { class: "btn", type: "button", onclick: () => setStatus("false_positive") }, t("ad.fp"))
      : h("button", { class: "btn", type: "button", onclick: () => setStatus("new") }, t("ad.reopen")),
    h("button", { class: "btn btn-ghost", type: "button", onclick: () => setStatus(statusKey(a.status), true) }, t("ad.save_notes")),
    blocked || a.source?.rate_limited
      ? h("button", { class: "btn", type: "button", onclick: async () => { if (await unblockIpFlow(a.src_ip)) loadAlertDrawer(a.id); } }, t("ad.unblock"))
      : h("button", {
        class: "btn btn-danger", type: "button",
        onclick: async () => { if (await blockIpFlow(a.src_ip, { reason: `alert #${a.id} (${a.attack_type})` })) loadAlertDrawer(a.id); },
      }, t("ad.block")),
    h("button", { class: "btn btn-primary", type: "button", disabled: !ai, title: ai ? null : t("ai.unavailable"), onclick: () => askAssistant("explain", a.id) }, t("ad.ask_ai")),
    h("button", { class: "btn", type: "button", disabled: !ai, title: ai ? null : t("ai.unavailable"), onclick: () => askAssistant("report", a.id) }, t("ad.report")));

  const title = `${t("ad.title", { id: a.id })} · ${typeName(a.attack_type)}`;
  const scroll = dr.querySelector(".drawer-body")?.scrollTop || 0;
  dr.replaceChildren(drawerHead(title, sevChip(a.severity), statusChip(a.status)), body, actions);
  if (state.drawer.kind === "alert") body.scrollTop = scroll;   // live refresh keeps the reading position
}

// =====================================================================================  IP investigation drawer
async function openIp(ip) {
  state.drawer = { kind: "ip", id: ip };
  const dr = $("#alert-drawer");
  dr.hidden = false;
  dr.setAttribute("aria-label", t("ip.title", { ip }));
  dr.replaceChildren(drawerHead(t("ip.title", { ip })), h("div", { class: "drawer-body" }, h("p", { class: "muted" }, t("app.loading"))));
  try {
    const d = await api(`/api/ip/${encodeURIComponent(ip)}`);
    if (state.drawer.kind !== "ip" || state.drawer.id !== ip) return;
    renderIpDrawer(d);
  } catch (e) {
    if (state.drawer.kind !== "ip" || state.drawer.id !== ip) return;
    dr.replaceChildren(drawerHead(t("ip.title", { ip })), h("div", { class: "drawer-body" }, h("div", { class: "error-box" }, t("app.error", { e: e.message }))));
  }
}

function trafficTable(rows) {
  return h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
    h("thead", null, h("tr", null, h("th", null, t("col.time")), h("th", null, t("col.source")), h("th", null, t("col.method")),
      h("th", null, t("col.target")), h("th", { class: "num" }, t("col.code")), h("th", null, t("col.stage")),
      h("th", null, t("col.verdict")), h("th", { class: "num" }, t("col.confidence")), h("th", { class: "num" }, t("col.latency")),
      h("th", null, t("col.alert")))),
    h("tbody", null, rows.map((r) => {
      const attack = r.label && r.label !== "benign";
      return h("tr", { class: [r.denied && "row-denied", !r.denied && attack && "row-attack"] },
        h("td", { class: "mono", title: fmtDateTime(r.ts) }, fmtClock(r.ts, true)),
        h("td", null, ipButton(r.src_ip)),
        h("td", { class: "mono" }, r.method),
        h("td", null, h("span", { class: "mono trunc", title: r.target }, r.target)),
        h("td", { class: ["num", "mono", codeClass(r.status)] }, String(r.status)),
        h("td", null, r.denied ? chip(t(`stage.${r.stage}`) === `stage.${r.stage}` ? String(r.stage) : t(`stage.${r.stage}`), "danger") : ""),
        h("td", null, attack ? chip(typeName(r.label), "warn") : h("span", { class: "muted small" }, r.label ? typeName(r.label) : "–")),
        h("td", { class: "num" }, Number.isFinite(r.confidence) ? fmtPct(r.confidence, 0) : "–"),
        h("td", { class: "num" }, Number.isFinite(r.latency_ms) ? fmtMs(r.latency_ms) : "–"),
        h("td", null, alertLink(r.alert_id)));
    }))));
}

const fmtBytes = (n) => (n >= 1048576 ? `${fmtNum(n / 1048576, 1)} MB` : n >= 1024 ? `${fmtNum(n / 1024, 1)} kB` : `${fmtNum(n)} B`);

function realFlowTable(rows) {
  return h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
    h("thead", null, h("tr", null, h("th", null, t("col.time")), h("th", null, t("rf.process")), h("th", null, t("rf.server")),
      h("th", null, t("rf.remote")), h("th", null, t("rf.proto")), h("th", { class: "num" }, t("rf.packets")),
      h("th", { class: "num" }, t("rf.bytes")), h("th", { class: "num" }, t("rf.duration")), h("th", null, t("rf.verdict")),
      h("th", { class: "num" }, t("rf.score")))),
    h("tbody", null, rows.map((r) => {
      const remote = r.direction === "inbound" ? r.src : r.dst;
      const scored = Number.isFinite(r.anomaly_score);
      const verdict = r.flagged
        ? chip(r.label === "anomaly" ? t("rf.anomalous") : typeName(r.label), "danger")
        : h("span", { class: "muted small" }, scored ? t("rf.in_baseline") : t("rf.unscored"));
      const proto = { 1: "ICMP", 6: "TCP", 17: "UDP" }[r.protocol] || String(r.protocol ?? "?");
      return h("tr", { class: [r.flagged && "row-attack"] },
        h("td", { class: "mono", title: fmtDateTime(r.ts) }, fmtClock(r.ts, true)),
        h("td", { class: "mono" }, r.process || "–"),
        h("td", null, h("span", { class: "mono trunc", title: r.server_name || "" }, r.server_name || "–")),
        h("td", { class: "mono" }, remote || "–"),
        h("td", { class: "mono", title: r.direction || "" }, `${proto}${r.direction ? ` ${r.direction === "inbound" ? "⇠" : "⇢"}` : ""}`),
        h("td", { class: "num" }, fmtNum(r.packets ?? 0)),
        h("td", { class: "num" }, fmtBytes(r.bytes ?? 0)),
        h("td", { class: "num" }, Number.isFinite(r.duration_ms) ? fmtMs(r.duration_ms) : "–"),
        h("td", null, verdict),
        h("td", { class: "num" }, Number.isFinite(r.anomaly_score) ? fmtNum(r.anomaly_score, 2) : "–"));
    }))));
}

function renderIpDrawer(d) {
  const blocked = d.blocked || null;
  const body = h("div", { class: "drawer-body" });
  const seen = d.requests !== undefined;
  body.append(h("dl", { class: "kv" },
    kv(t("ip.state"), blocked ? chip(t("ad.blocked_left", { t: fmtDuration(blocked.expires - serverNow()) }), "danger") : chip(t("ip.not_blocked"), "good"),
      d.rate_limited ? chip(t("ad.rate_limited"), "warn") : null),
    kv(t("ip.offenses"), fmtNum(d.offenses_5min ?? 0)),
    seen ? kv(t("ip.first_seen"), fmtDateTime(d.first_seen)) : null,
    seen ? kv(t("ip.last_seen"), `${fmtDateTime(d.last_seen)} (${fmtAgo(d.last_seen, serverNow())})`) : null,
    seen ? kv(t("ip.requests"), fmtNum(d.requests)) : null,
    seen ? kv(t("ip.denied"), fmtNum(d.denied)) : null));
  if (!seen) body.append(h("p", { class: "muted" }, t("ip.unknown")));
  const attacks = Object.entries(d.attacks || {});
  if (attacks.length) {
    body.append(h("h3", { class: "section-title" }, t("ip.attacks")),
      hbars(attacks.map(([l, n]) => ({ label: typeName(l), value: n, cls: `fill-${typeSeverity(l)}` })), { formatValue: (x) => fmtNum(x) }));
  }
  const statuses = Object.entries(d.statuses || {});
  if (statuses.length) {
    body.append(h("h3", { class: "section-title" }, t("ip.statuses")),
      h("p", null, statuses.map(([code, n]) => h("span", { class: ["chip", "mono", codeClass(code)] }, `${code} × ${fmtNum(n)}`))));
  }
  const paths = Array.isArray(d.top_paths) ? d.top_paths : [];
  if (paths.length) {
    body.append(h("h3", { class: "section-title" }, t("ip.top_paths")), h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
      h("tbody", null, paths.map(([p, n]) => h("tr", null, h("td", null, h("span", { class: "mono trunc", title: p }, p)), h("td", { class: "num" }, fmtNum(n))))))));
  }
  const alerts = Array.isArray(d.alerts) ? d.alerts : [];
  if (alerts.length) body.append(h("h3", { class: "section-title" }, t("ip.alerts")), h("ol", { class: "feed" }, alerts.map((a) => h("li", null, feedItem(a, false)))));
  const recent = Array.isArray(d.recent_requests) ? d.recent_requests : [];
  if (recent.length) body.append(h("h3", { class: "section-title" }, t("ip.recent")), trafficTable(recent.slice().reverse()));
  const actions = h("div", { class: "drawer-actions" }, blocked || d.rate_limited
    ? h("button", { class: "btn", type: "button", onclick: async () => { if (await unblockIpFlow(d.ip)) openIp(d.ip); } }, t("ad.unblock"))
    : h("button", { class: "btn btn-danger", type: "button", onclick: async () => { if (await blockIpFlow(d.ip, { reason: "blocked after IP investigation" })) openIp(d.ip); } }, t("ad.block")));
  $("#alert-drawer").replaceChildren(drawerHead(t("ip.title", { ip: d.ip })), body, actions);
}

// =====================================================================================  view: response (IPS)
function mountResponse(main) {
  const banner = h("div", { class: "note" });
  const enforcerInfo = h("p", { class: "muted small" });
  const blockedHost = h("div", null, h("p", { class: "empty" }, t("app.loading")));
  const limitedHost = h("div");
  const lockedHost = h("div");
  const actionsHost = h("div");
  const ipIn = h("input", { class: "input mono", name: "ip", required: true, maxlength: 64, placeholder: t("rs.ip_ph"), "aria-label": t("col.ip") });
  const ttlSel = h("select", { class: "input", name: "ttl", "aria-label": t("col.ttl") },
    TTL_CHOICES.map((v) => h("option", { value: v, selected: v === 900 }, fmtDuration(v))));
  const reasonIn = h("input", { class: "input", name: "reason", maxlength: 300, placeholder: t("rs.reason_ph"), "aria-label": t("col.reason") });
  const formError = h("span", { class: "form-error", role: "alert" });
  const form = h("form", {
    class: "inline-form",
    onsubmit: async (e) => {
      e.preventDefault();
      const ip = ipIn.value.trim();
      if (!looksLikeIp(ip)) {
        formError.textContent = t("al.bad_ip");
        return;
      }
      formError.textContent = "";
      if (await blockIpFlow(ip, { ttl: Number(ttlSel.value), reason: reasonIn.value.trim() || "manual block by analyst" })) {
        ipIn.value = "";
        reasonIn.value = "";
      }
    },
  }, ipIn, ttlSel, reasonIn, h("button", { class: "btn btn-danger", type: "submit" }, t("rs.block_btn")), formError);

  main.append(
    viewHead(t("rs.title"), t("rs.sub"), refreshButton(() => load())),
    h("div", { class: "stack" },
      h("div", null, banner, enforcerInfo),
      h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("rs.manual")), form),
      h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("rs.blocked")), blockedHost),
      h("div", { class: "cards-2" },
        h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("rs.rate_limited")), limitedHost),
        h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("rs.locked")), lockedHost)),
      h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("rs.actions")), actionsHost)));

  const countdown = (expires) => h("td", { class: "num mono countdown", dataset: { expires: String(expires) } }, fmtDuration(expires - serverNow()));
  const sourceChip = (src) => chip(["auto", "manual", "assistant"].includes(src) ? t(`src.${src}`) : String(src || "?"), src === "assistant" ? "warn" : src === "manual" ? "accent" : "");

  function render(b, actions) {
    const ips = b.mode === "ips";
    banner.className = ips ? "note" : "note warn";
    banner.textContent = ips ? t("rs.ips_banner") : t("rs.ids_banner");
    const enf = b.enforcer || {};
    enforcerInfo.replaceChildren(t("rs.enforcer", { name: enf.name || "inline" }), enf.name !== "inline" && enf.dry_run ? ` — ${t("rs.dry_run")}` : "");

    blockedHost.replaceChildren((b.blocked || []).length ? h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
      h("thead", null, h("tr", null, h("th", null, t("col.ip")), h("th", null, t("col.reason")), h("th", null, t("col.origin")),
        h("th", { class: "num" }, t("col.offense")), h("th", null, t("col.time")), h("th", { class: "num" }, t("col.expires")),
        h("th", null, t("col.alert")), h("th", null, ""))),
      h("tbody", null, b.blocked.map((e) => h("tr", null,
        h("td", null, ipButton(e.ip)),
        h("td", null, h("span", { class: "trunc", title: e.reason }, e.reason || "–")),
        h("td", null, sourceChip(e.source)),
        h("td", { class: "num" }, `#${fmtNum(e.offense)}`),
        h("td", { class: "mono", title: fmtDateTime(e.created) }, fmtTime(e.created)),
        countdown(e.expires),
        h("td", null, alertLink(e.alert_id)),
        h("td", null, h("button", { class: "btn btn-sm", type: "button", onclick: () => unblockIpFlow(e.ip) }, t("rs.unblock")))))))) : h("p", { class: "empty" }, t("rs.none_blocked")));

    limitedHost.replaceChildren((b.rate_limited || []).length ? h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
      h("thead", null, h("tr", null, h("th", null, t("col.ip")), h("th", { class: "num" }, t("col.rate")), h("th", { class: "num" }, t("col.refused")),
        h("th", { class: "num" }, t("col.expires")), h("th", null, ""))),
      h("tbody", null, b.rate_limited.map((r) => h("tr", { title: r.reason || "" },
        h("td", null, ipButton(r.ip)),
        h("td", { class: "num" }, `${fmtNum(r.rate, 1)}/s (${fmtNum(r.burst)})`),
        h("td", { class: "num" }, fmtNum(r.refused)),
        countdown(r.expires),
        h("td", null, h("button", { class: "btn btn-sm", type: "button", onclick: () => unblockIpFlow(r.ip) }, t("rs.lift")))))))) : h("p", { class: "empty" }, t("rs.none_limited")));

    lockedHost.replaceChildren((b.locked_accounts || []).length ? h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
      h("thead", null, h("tr", null, h("th", null, t("col.account")), h("th", { class: "num" }, t("col.refused")),
        h("th", { class: "num" }, t("col.expires")), h("th", null, t("col.alert")), h("th", null, ""))),
      h("tbody", null, b.locked_accounts.map((acc) => h("tr", { title: acc.reason || "" },
        h("td", { class: "mono" }, acc.username),
        h("td", { class: "num" }, fmtNum(acc.refused)),
        countdown(acc.expires),
        h("td", null, alertLink(acc.alert_id)),
        h("td", null, h("button", { class: "btn btn-sm", type: "button", onclick: () => unlockAccountFlow(acc.username) }, t("rs.unlock")))))))) : h("p", { class: "empty" }, t("rs.none_locked")));

    actionsHost.replaceChildren(actions.length ? actionsTable(actions, true) : h("p", { class: "empty" }, t("rs.none_actions")));
  }

  async function load() {
    try {
      const [b, a] = await Promise.all([api("/api/blocks"), api("/api/actions?limit=60")]);
      syncClock(b.server_time);
      state.defaultTtl = b.default_ttl_s || state.defaultTtl;
      render(b, a.actions || []);
    } catch (e) {
      blockedHost.replaceChildren(h("div", { class: "error-box" }, t("app.error", { e: e.message })));
    }
  }
  const loadSoon = debounce(load, 500);
  load();
  return { refresh: load, onAction: () => loadSoon(), onMode: () => loadSoon() };
}

// =====================================================================================  view: traffic
function mountTraffic(main) {
  const tr = state.traffic;
  const countEl = h("span", { class: "muted" });
  const ipError = h("span", { class: "form-error", role: "alert" });
  const host = h("div", null, h("p", { class: "empty" }, t("app.loading")));
  const pauseBtn = h("button", { class: "btn", type: "button", onclick: () => { tr.paused = !tr.paused; updatePause(); if (!tr.paused) load(); } });
  const ipIn = h("input", {
    class: "input mono", type: "search", value: tr.ip, placeholder: t("tr.ip_ph"), maxlength: 64, "aria-label": t("tr.ip_ph"),
    onkeydown: (e) => { if (e.key === "Enter") applyIp(); }, onchange: () => applyIp(),
  });
  const denied = h("input", { type: "checkbox", checked: tr.deniedOnly, onchange: (e) => { tr.deniedOnly = e.target.checked; load(); } });
  function applyIp() {
    const v = ipIn.value.trim();
    if (v && !looksLikeIp(v)) {
      ipError.textContent = t("al.bad_ip");
      return;
    }
    ipError.textContent = "";
    tr.ip = v;
    load();
  }
  function updatePause() {
    pauseBtn.textContent = tr.paused ? `▶ ${t("tr.resume")}` : `❚❚ ${t("tr.pause")}`;
    pauseBtn.classList.toggle("btn-primary", tr.paused);
  }
  updatePause();
  // This PC's real traffic (metadata only). Never labelled "benign": a flow is either inside the
  // PC's learned normality baseline or flagged by the detectors.
  const flowCount = h("span", { class: "muted" });
  const flowHost = h("div", null, h("p", { class: "empty" }, t("app.loading")));
  const flaggedOnly = h("input", { type: "checkbox", checked: !!tr.flaggedOnly, onchange: (e) => { tr.flaggedOnly = e.target.checked; load(); } });
  main.append(viewHead(t("tr.title"), t("tr.sub")),
    h("div", { class: "toolbar" }, pauseBtn, h("label", { class: "field" }, t("al.f.ip"), ipIn),
      h("label", { class: "check" }, denied, t("tr.denied_only")), ipError, h("span", { class: "spacer" }), countEl),
    host,
    h("h3", { class: "section-title", id: "real-flows" }, t("rf.title")),
    h("p", { class: "muted small" }, t("rf.sub")),
    h("div", { class: "toolbar" }, h("label", { class: "check" }, flaggedOnly, t("rf.flagged_only")), h("span", { class: "spacer" }), flowCount),
    flowHost);

  let inflight = false;
  async function load() {
    if (inflight) return;
    inflight = true;
    const params = new URLSearchParams({ limit: "200" });
    if (tr.ip) params.set("ip", tr.ip);
    if (tr.deniedOnly) params.set("denied", "1");
    const fparams = new URLSearchParams({ limit: "150" });
    if (tr.flaggedOnly) fparams.set("flagged", "1");
    try {
      const [d, f] = await Promise.all([api(`/api/traffic/recent?${params}`), api(`/api/traffic/flows?${fparams}`)]);
      const rows = d.requests || [];
      countEl.textContent = `${t("tr.count", { n: fmtNum(rows.length), b: fmtNum(d.buffer) })}${tr.paused ? ` · ${t("tr.paused")}` : ""}`;
      host.replaceChildren(rows.length ? trafficTable(rows) : h("div", { class: "panel empty" }, t("tr.empty")));
      const flows = f.flows || [];
      flowCount.textContent = t("rf.count", { n: fmtNum(flows.length), b: fmtNum(f.buffer), k: fmtNum(f.flagged) });
      flowHost.replaceChildren(flows.length ? realFlowTable(flows)
        : h("div", { class: "panel empty" }, f.sensor ? t("rf.empty_wait") : t("rf.empty_off")));
    } catch (e) {
      host.replaceChildren(h("div", { class: "error-box" }, t("app.error", { e: e.message })));
    } finally {
      inflight = false;
    }
  }
  load();
  return { refresh: () => { if (!tr.paused) load(); } };
}

// =====================================================================================  view: models
const firstString = (...xs) => {
  for (const x of xs) {
    if (typeof x === "string" && x.trim()) return x;
    if (Array.isArray(x) && x.length && x.every((s) => typeof s === "string")) return x.map((s) => `- ${s}`).join("\n");
  }
  return null;
};
const firstNumber = (...xs) => xs.find((x) => typeof x === "number" && Number.isFinite(x)) ?? null;
const isPlainObject = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const firstObject = (...xs) => xs.find((x) => isPlainObject(x) && Object.keys(x).length) || null;
function asRows(x) {
  if (Array.isArray(x)) return x.filter(isPlainObject);
  if (isPlainObject(x) && Object.values(x).every(isPlainObject)) return Object.entries(x).map(([name, v]) => ({ model: name, ...v }));
  return null;
}
const firstRows = (...xs) => {
  for (const x of xs) {
    const rows = asRows(x);
    if (rows && rows.length) return rows;
  }
  return null;
};
const prettyKey = (k) => String(k).replace(/_/g, " ");

function fmtMetric(key, v) {
  if (typeof v === "boolean") return v ? t("app.yes") : t("app.no");
  if (typeof v !== "number") return String(v ?? "–");
  if (!Number.isFinite(v)) return "–";
  const k = String(key);
  if (/_ms$/.test(k)) return fmtMs(v);
  if (/(seconds|_s)$/.test(k)) return fmtDuration(v);
  // rates / scores in [0, 1] as percentages (checked before integers: a perfect 1.0 is "100 %", not "1")
  if (v >= 0 && v <= 1 && /acc|prec|rec|f1|auc|rate|tpr|fpr|fnr|ap$|score|ratio|detect/i.test(k)) return fmtPct(v, 2);
  if (Number.isInteger(v)) return fmtNum(v);
  return fmtNum(v, Math.abs(v) < 10 ? 4 : 2);
}

/** /reports URL of a Markdown report path written in a model card ("reports/ml/<dataset>/report.md"). */
function reportUrl(path) {
  if (typeof path !== "string") return null;
  let p = path.replace(/\\/g, "/");
  if (p.startsWith("reports/")) p = `/${p}`;
  if (!p.startsWith("/reports/") || p.includes("..") || !/^\/reports\/[A-Za-z0-9_./ -]+\.md$/.test(p)) return null;
  return p.split("/").map((seg) => encodeURIComponent(seg)).join("/");
}

// Most informative columns of the ML engine's comparison tables (aegis/ml/study.py CSV columns).
const SUPERVISED_COLUMNS = ["display_name", "macro_f1_attacks", "detection_rate", "fpr", "precision", "roc_auc", "pr_auc",
  "latency_p99_ms", "fit_seconds", "device", "status"];
const ANOMALY_COLUMNS = ["display_name", "test_detection_rate", "test_fpr", "test_precision", "test_roc_auc",
  "zeroday_detection_rate", "latency_p99_ms", "fit_seconds", "device", "status"];

function figureUrl(f) {
  let p = typeof f === "string" ? f : isPlainObject(f) ? f.url || f.path || f.file : null;
  if (typeof p !== "string") return null;
  p = p.replace(/\\/g, "/");
  if (p.startsWith("reports/")) p = `/${p}`;
  else if (!p.startsWith("/reports/")) p = `/reports/${p.replace(/^\/+/, "")}`;
  if (p.includes("..") || !/^\/reports\/[A-Za-z0-9_./ %-]+\.(png|svg|jpe?g|gif|webp)$/i.test(p)) return null;
  return p.split("/").map((seg) => (seg.includes("%") ? seg : encodeURIComponent(seg))).join("/");
}

function figureGrid(urls) {
  return h("div", { class: "figures" }, urls.slice(0, 60).map((u) => h("a", { class: "figure", href: u, target: "_blank", rel: "noopener noreferrer" },
    h("img", { src: u, alt: fileName(u), loading: "lazy" }), h("span", { title: fileName(u) }, fileName(u)))));
}

function kvTable(entries) {
  return h("div", { class: "table-wrap" }, h("table", { class: "data compact" }, h("tbody", null,
    entries.map(([k, v]) => h("tr", null, h("td", null, prettyKey(k)),
      h("td", { class: "num" }, isPlainObject(v) || Array.isArray(v) ? JSON.stringify(v).slice(0, 160) : fmtMetric(k, v)))))));
}

function matrixTable(obj) {
  const rows = Object.entries(obj).slice(0, 40);
  if (!rows.every(([, v]) => isPlainObject(v))) return kvTable(rows);
  const cols = [...new Set(rows.flatMap(([, v]) => Object.keys(v)))].slice(0, 10);
  return h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
    h("thead", null, h("tr", null, h("th", null, ""), cols.map((c) => h("th", { class: "num" }, prettyKey(c))))),
    h("tbody", null, rows.map(([k, v]) => h("tr", null, h("td", null, typeName(k)),
      cols.map((c) => h("td", { class: "num" }, v[c] === undefined ? "–" : isPlainObject(v[c]) ? "…" : fmtMetric(c, v[c]))))))));
}

function metricsBlock(obj) {
  const entries = Object.entries(obj);
  const scalars = entries.filter(([, v]) => !isPlainObject(v) && !Array.isArray(v)).slice(0, 40);
  const nested = entries.filter(([, v]) => isPlainObject(v)).slice(0, 6);
  return h("div", null, scalars.length ? kvTable(scalars) : null,
    nested.map(([k, v]) => [h("div", { class: "payload-label" }, prettyKey(k)), matrixTable(v)]));
}

function comparisonTable(rows, selectedName, preferred = null) {
  const list = rows.slice(0, 40);
  const present = (c) => list.some((r) => r[c] !== undefined && r[c] !== null && r[c] !== "");
  let cols = preferred ? preferred.filter(present) : [];
  if (!cols.length) {
    cols = [...new Set(list.flatMap((r) => Object.keys(r).filter((k) => ["string", "number", "boolean"].includes(typeof r[k]))))].slice(0, 10);
  }
  const header = (c) => (c === "display_name" || c === "model" ? t("col.model") : prettyKey(c));
  return h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
    h("thead", null, h("tr", null, cols.map((c) => h("th", null, header(c))))),
    h("tbody", null, list.map((r) => {
      const selected = r.selected === true || [r.name, r.display_name, r.model].includes(selectedName);
      return h("tr", { class: selected ? "row-selected" : null, title: selected ? t("md.selected") : null },
        cols.map((c) => h("td", { class: typeof r[c] === "number" ? "num" : null }, r[c] === undefined || r[c] === null ? "–" : fmtMetric(c, r[c]))));
    }))));
}

function engineSummary(engine) {
  const cell = (m, digits) => (m
    ? [h("b", null, m.display_name || m.name), h("span", { class: "muted small" }, ` · ${t("md.threshold")} ${fmtNum(m.threshold, digits)}`)]
    : h("span", { class: "muted" }, t("md.not_loaded")));
  const row = (plane) => h("tr", null, h("td", null, t(`md.plane_${plane}`)),
    h("td", null, cell(engine[plane]?.supervised, 3)), h("td", null, cell(engine[plane]?.anomaly, 4)));
  return h("div", null,
    h("div", { class: "model-meta" }, chip(t("md.signatures", { n: engine.signatures ?? 0 }), "accent"),
      chip(engine.anomaly_enabled ? t("md.anomaly_on") : t("md.anomaly_off"), engine.anomaly_enabled ? "good" : "dim")),
    h("div", { class: "table-wrap" }, h("table", { class: "data compact" },
      h("thead", null, h("tr", null, h("th", null, t("al.f.plane")), h("th", null, t("md.supervised")), h("th", null, t("md.anomaly_model")))),
      h("tbody", null, row("http"), row("network")))));
}

/** Card written by the AEGIS ML engine (format "aegis-model-card/1", see aegis/ml/study.py _model_card). */
function aegisCardPanel(plane, card, figures, used) {
  const ds = isPlainObject(card.dataset) ? card.dataset : {};
  const dsName = typeof card.dataset === "string" ? card.dataset : typeof ds.name === "string" ? ds.name : null;
  const sup = isPlainObject(card.supervised) ? card.supervised : null;
  const ano = isPlainObject(card.anomaly) ? card.anomaly : null;
  const gpu = card.hardware?.gpu?.name;
  const nClasses = Array.isArray(sup?.classes) ? sup.classes.length : Array.isArray(ds.classes) ? ds.classes.length : null;
  const report = reportUrl(card.report);
  let figs = [];
  if (dsName && Array.isArray(figures[dsName])) {
    used.add(dsName);
    figs = figures[dsName];
  }
  const part = (p, kind) => {
    const label = kind === "supervised" ? t("md.supervised") : t("md.anomaly_model");
    if (!p) return [h("h3", { class: "section-title" }, label), h("p", { class: "muted" }, t("md.not_trained"))];
    const metrics = isPlainObject(p.metrics) ? p.metrics : {};
    const why = firstString(card.selection?.[kind]?.justification);
    return [
      h("h3", { class: "section-title" }, label),
      h("div", { class: "model-name" }, String(p.display_name || p.name || "?")),
      h("div", { class: "model-meta" },
        Number.isFinite(p.threshold) ? chip(`${t("md.threshold")}: ${fmtNum(p.threshold, 3)}`, "accent") : null,
        p.device_trained_on ? chip(t("md.trained_on", { device: String(p.device_trained_on) })) : null,
        Number.isFinite(p.train_rows) ? chip(t("md.train_rows", { n: fmtNum(p.train_rows) })) : null,
        Number.isFinite(p.fit_seconds) ? chip(t("md.fit", { t: fmtDuration(p.fit_seconds) })) : null,
        isPlainObject(p.latency) && Number.isFinite(p.latency.p99_ms) ? chip(`p99 ${fmtMs(p.latency.p99_ms)}`) : null),
      why ? h("div", { class: "md note" }, renderMarkdown(why)) : null,
      isPlainObject(metrics.binary) ? [h("div", { class: "payload-label" }, t("md.binary")), metricsBlock(metrics.binary)] : null,
      isPlainObject(metrics.multiclass) ? [h("div", { class: "payload-label" }, t("md.multiclass")), metricsBlock(metrics.multiclass)] : null,
    ];
  };
  const cmp = isPlainObject(card.comparison) ? card.comparison : {};
  const cmpSup = Array.isArray(cmp.supervised) ? cmp.supervised.filter(isPlainObject) : [];
  const cmpAno = Array.isArray(cmp.anomaly) ? cmp.anomaly.filter(isPlainObject) : [];
  return h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t(`md.plane_${plane}`)),
    h("div", { class: "model-meta" },
      dsName ? chip(`${t("md.dataset")}: ${dsName}`) : null,
      card.trained_at ? chip(`${t("md.trained")}: ${card.trained_at}`) : null,
      Number.isFinite(ds.n_features) ? chip(t("md.features", { n: ds.n_features })) : null,
      nClasses ? chip(t("md.classes", { n: nClasses })) : null,
      gpu ? chip(t("md.gpu", { name: String(gpu) }), "good") : null),
    part(sup, "supervised"),
    part(ano, "anomaly"),
    cmpSup.length ? [h("h3", { class: "section-title" }, t("md.cmp_supervised")), comparisonTable(cmpSup, sup?.name, SUPERVISED_COLUMNS)] : null,
    cmpAno.length ? [h("h3", { class: "section-title" }, t("md.cmp_anomaly")), comparisonTable(cmpAno, ano?.name, ANOMALY_COLUMNS)] : null,
    report ? h("p", null, h("button", { class: "btn btn-sm", type: "button", onclick: () => openReport(report, fileName(report)) }, t("md.report"))) : null,
    figs.length ? [h("h3", { class: "section-title" }, t("md.figures")), figureGrid(figs)] : null,
    h("details", { class: "raw" }, h("summary", null, t("md.raw")), h("pre", { class: "json" }, JSON.stringify(card, null, 2).slice(0, 200000))));
}

function modelCardPanel(plane, card, figures, used, hint) {
  const title = h("h2", { class: "panel-title" }, t(`md.plane_${plane}`));
  if (!card) return h("section", { class: "panel" }, title, h("p", null, t("md.no_card")), h("p", { class: "hint-cmd" }, hint || "python -m aegis ml study ..."));
  if (card.error && Object.keys(card).length <= 2) return h("section", { class: "panel" }, title, h("div", { class: "error-box" }, String(card.error)));
  if (card.format === "aegis-model-card/1" || isPlainObject(card.supervised) || isPlainObject(card.anomaly)) {
    return aegisCardPanel(plane, card, figures, used);
  }
  // Model cards are written by the ML engine; read them defensively (several key names accepted).
  const sel = firstObject(card.selected, card.model, card.best) || {};
  const name = firstString(card.display_name, card.model_display_name, sel.display_name, card.name, sel.name, card.model_name,
    typeof card.model === "string" ? card.model : null) || "?";
  const ds = typeof card.dataset === "string" ? card.dataset : firstString(card.dataset?.name, card.dataset_name);
  const trained = firstString(card.trained_at, card.created_at, card.generated_at, sel.trained_at);
  const threshold = firstNumber(card.threshold, card.decision_threshold, sel.threshold, card.thresholds?.decision);
  const metrics = firstObject(card.metrics?.test, card.test_metrics, card.metrics, sel.metrics, card.evaluation?.test, card.performance);
  const why = firstString(card.selection_justification, card.justification, card.selection?.justification, card.selection?.reason,
    card.selection?.rationale, card.rationale, card.why_selected, card.why);
  const comparison = firstRows(card.comparison, card.leaderboard, card.selection?.candidates, card.candidates, card.selection?.comparison);
  const nFeatures = Array.isArray(card.feature_names) ? card.feature_names.length : firstNumber(card.n_features, sel.n_features);
  const nClasses = Array.isArray(card.classes) ? card.classes.length : null;
  const figs = [];
  for (const f of Array.isArray(card.figures) ? card.figures : []) {
    const url = figureUrl(f);
    if (url) figs.push(url);
  }
  if (ds && figures[ds]) {
    used.add(ds);
    figs.push(...figures[ds]);
  }
  return h("section", { class: "panel" }, title,
    h("div", { class: "model-name" }, name),
    h("div", { class: "model-meta" },
      ds ? chip(`${t("md.dataset")}: ${ds}`) : null,
      trained ? chip(`${t("md.trained")}: ${trained}`) : null,
      threshold !== null ? chip(`${t("md.threshold")}: ${fmtNum(threshold, 3)}`, "accent") : null,
      nFeatures ? chip(t("md.features", { n: nFeatures })) : null,
      nClasses ? chip(t("md.classes", { n: nClasses })) : null),
    metrics ? [h("h3", { class: "section-title" }, t("md.metrics")), metricsBlock(metrics)] : null,
    why ? [h("h3", { class: "section-title" }, t("md.justification")), h("div", { class: "md" }, renderMarkdown(why))] : null,
    comparison ? [h("h3", { class: "section-title" }, t("md.comparison")), comparisonTable(comparison, name)] : null,
    figs.length ? [h("h3", { class: "section-title" }, t("md.figures")), figureGrid([...new Set(figs)])] : null,
    h("details", { class: "raw" }, h("summary", null, t("md.raw")), h("pre", { class: "json" }, JSON.stringify(card, null, 2).slice(0, 200000))));
}

function mountModels(main) {
  const host = h("div", { class: "stack" }, h("p", { class: "muted" }, t("app.loading")));
  main.append(viewHead(t("md.title"), t("md.sub"), refreshButton(() => load())), host);
  async function load() {
    try {
      const d = await api("/api/models");
      const figures = isPlainObject(d.figures) ? d.figures : {};
      const used = new Set();
      const planes = ["http", "network"].map((plane) => modelCardPanel(plane, d[plane], figures, used, d.train_hint));
      const others = Object.entries(figures).filter(([ds]) => !used.has(ds));
      const reports = [
        ...(d.reports?.datasets || []).map((u) => ({ url: u, group: "datasets" })),
        ...Object.entries(d.reports?.ml || {}).flatMap(([ds, list]) => list.map((u) => ({ url: u, group: ds }))),
      ];
      host.replaceChildren(
        h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("md.engine")), engineSummary(d.engine || {})),
        h("div", { class: "cards-2" }, planes),
        ...others.map(([ds, urls]) => h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("md.other_figures", { ds })), figureGrid(urls))),
        reports.length ? h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("md.reports")),
          h("div", { class: "btn-group" }, reports.map((r) => h("button", { class: "btn btn-sm", type: "button", onclick: () => openReport(r.url, fileName(r.url)) },
            `${r.group} / ${fileName(r.url)}`)))) : null);
    } catch (e) {
      host.replaceChildren(h("div", { class: "error-box" }, t("app.error", { e: e.message })));
    }
  }
  load();
  return { refresh: load };
}

// =====================================================================================  view: lab scoreboard
function mountScoreboard(main) {
  const host = h("div", { class: "stack" }, h("p", { class: "muted" }, t("app.loading")));
  main.append(viewHead(t("sb.title"), t("sb.sub"), refreshButton(() => load())), h("div", { class: "note" }, t("sb.help")), h("div", { class: "spacer-v" }), host);

  const labelName = (label) => (String(label).startsWith("flow:") ? `${typeName(String(label).slice(5))} · ${t("plane.network")}` : typeName(label));
  function rateCell(row) {
    const fp = row.false_positive_rate !== undefined;
    const v = fp ? row.false_positive_rate : row.detection_rate;
    const cls = fp ? (v > 0.05 ? "fill-critical" : v > 0.01 ? "fill-medium" : "fill-good") : (v >= 0.9 ? "fill-good" : v >= 0.6 ? "fill-medium" : "fill-critical");
    return h("td", { class: "num" }, h("span", { class: "rate-cell" }, meter(v, cls), h("b", null, fmtPct(v, 1))),
      h("div", { class: "muted small" }, fp ? t("sb.fp_rate") : t("sb.detection_rate")));
  }

  function render(d) {
    const labels = Object.entries(d.per_label || {}).sort((a, b) => b[1].requests - a[1].requests);
    const camps = Array.isArray(d.campaigns) ? d.campaigns : [];
    if (!labels.length && !camps.length) {
      host.replaceChildren(h("div", { class: "panel empty" }, t("sb.empty")));
      return;
    }
    host.replaceChildren(
      h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("sb.per_label")), h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, h("th", null, t("col.label")), h("th", { class: "num" }, t("col.requests")), h("th", { class: "num" }, t("col.inspected")),
          h("th", { class: "num" }, t("col.detected")), h("th", { class: "num" }, t("col.denied")), h("th", { class: "num" }, t("col.rate")),
          h("th", { class: "num" }, t("col.denied_rate")))),
        h("tbody", null, labels.map(([label, r]) => h("tr", null,
          h("td", null, labelName(label)),
          h("td", { class: "num" }, fmtNum(r.requests)),
          h("td", { class: "num" }, fmtNum(r.inspected)),
          h("td", { class: "num" }, fmtNum(r.detected)),
          h("td", { class: "num" }, fmtNum(r.denied)),
          rateCell(r),
          h("td", { class: "num" }, fmtPct(r.denied_rate, 1)))))))),
      camps.length ? h("section", { class: "panel" }, h("h2", { class: "panel-title" }, t("sb.campaigns")), h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, h("th", null, t("col.campaign")), h("th", null, t("col.label")), h("th", null, t("col.variant")),
          h("th", { class: "num" }, t("col.requests")), h("th", { class: "num" }, t("col.detected")), h("th", { class: "num" }, t("col.denied")),
          h("th", { class: "num" }, t("col.ttd")), h("th", { class: "num" }, t("col.rbd")), h("th", { class: "num" }, t("col.ttb")),
          h("th", { class: "num" }, t("col.src_ips")))),
        h("tbody", null, camps.map((c) => h("tr", null,
          h("td", { class: "mono" }, c.campaign),
          h("td", null, typeName(c.label)),
          h("td", { class: "muted" }, c.variant || "–"),
          h("td", { class: "num" }, fmtNum(c.requests)),
          h("td", { class: "num" }, fmtNum(c.detected)),
          h("td", { class: "num" }, fmtNum(c.denied)),
          h("td", { class: "num" }, c.time_to_detect_s === null ? chip(t("sb.not_detected"), "danger") : fmtDuration(c.time_to_detect_s)),
          h("td", { class: "num" }, c.requests_before_detection === null ? "–" : fmtNum(c.requests_before_detection)),
          h("td", { class: "num" }, c.time_to_block_s === null ? h("span", { class: "muted" }, t("sb.not_blocked")) : fmtDuration(c.time_to_block_s)),
          h("td", { class: "num" }, fmtNum(c.src_ips)))))))) : null);
  }

  async function load() {
    try {
      render(await api("/api/scoreboard"));
    } catch (e) {
      host.replaceChildren(h("div", { class: "error-box" }, t("app.error", { e: e.message })));
    }
  }
  load();
  return { refresh: load };
}

// =====================================================================================  AI analyst (chat)
const chatPanels = new Set();
let drawerPanel = null;

const QUICK_PROMPTS = [
  { key: "ai.quick.summary", run: () => quickSummary() },
  { key: "ai.quick.ips", run: () => sendChat(t("ai.quick.ips")) },
  { key: "ai.quick.critical", run: () => sendChat(t("ai.quick.critical")) },
  { key: "ai.quick.todo", run: () => sendChat(t("ai.quick.todo")) },
];

function renderChats() {
  for (const panel of chatPanels) panel.render();
}

function pushMessage(message) {
  state.chat.messages.push(message);
  if (state.chat.messages.length > 100) state.chat.messages.splice(0, state.chat.messages.length - 100);
  renderChats();
}

function chatHistory() {
  return state.chat.messages
    .filter((m) => (m.role === "user" || m.role === "assistant") && m.text)
    .slice(-20)
    .map((m) => ({ role: m.role, text: String(m.text).slice(0, MAX_CHAT_CHARS) }));
}

async function assistantCall(request) {
  state.chat.pending = { since: Date.now() };
  renderChats();
  try {
    const reply = await request();
    pushMessage({ ...reply, role: "assistant" });
  } catch (e) {
    pushMessage({ role: "error", text: e.status === 503 ? t("ai.unavailable") : t("ai.error", { e: e.message }) });
  } finally {
    state.chat.pending = null;
    renderChats();
  }
}

function sendChat(text) {
  if (state.chat.pending || !assistantAvailable()) return;
  const history = chatHistory();
  pushMessage({ role: "user", text });
  assistantCall(() => api("/api/assistant/chat", {
    method: "POST",
    body: { message: text.slice(0, MAX_CHAT_CHARS), history, alert_id: state.chat.contextAlertId, lang: getLang() },
  }));
}

function quickSummary() {
  if (state.chat.pending || !assistantAvailable()) return;
  pushMessage({ role: "user", text: t("ai.quick.summary") });
  assistantCall(() => api(`/api/assistant/summary?minutes=15&lang=${getLang()}`));
}

function askAssistant(kind, id) {
  openAssistantDrawer();
  if (state.chat.pending || !assistantAvailable()) return;
  state.chat.contextAlertId = id;                  // follow-up questions are about this alert
  pushMessage({ role: "user", text: t(kind === "report" ? "ai.report_msg" : "ai.explain_msg", { id }) });
  assistantCall(() => api(`/api/assistant/${kind === "report" ? "report" : "explain"}/${id}?lang=${getLang()}`));
}

function proposalLabel(p) {
  switch (p.action) {
    case "block_ip": return t("prop.block_ip", { ip: p.target, ttl: fmtDuration(p.ttl_s || state.defaultTtl || 900) });
    case "unblock_ip": return t("prop.unblock_ip", { ip: p.target });
    case "unlock_account": return t("prop.unlock_account", { user: p.target });
    case "set_mode_ips": return t("prop.set_mode_ips");
    case "set_mode_ids": return t("prop.set_mode_ids");
    case "close_alert": return t("prop.close_alert", { id: p.target });
    case "mark_false_positive": return t("prop.mark_false_positive", { id: p.target });
    default: return String(p.action);
  }
}

/** Human-in-the-loop: confirmation, then the SAME REST endpoint the analyst would use by hand. */
async function runProposal(message, p) {
  const modeKey = p.action === "set_mode_ips" ? "to_ips" : p.action === "set_mode_ids" ? "to_ids" : null;
  const ok = await confirmAction({
    title: t("prop.confirm_title"),
    body: [
      h("p", { class: "confirm-action" }, proposalLabel(p)),
      modeKey ? h("p", null, t(`mode.${modeKey}.body`)) : null,
      p.reason ? [h("div", { class: "payload-label" }, t("prop.reason")), h("blockquote", { class: "note" }, p.reason)] : null,
      h("p", { class: "note warn" }, t("ai.proposal_warning")),
    ],
    confirmLabel: t("app.confirm"),
    danger: ["block_ip", "unblock_ip", "set_mode_ids", "unlock_account"].includes(p.action),
  });
  if (!ok) return;
  message.proposalState = message.proposalState || {};
  message.proposalState[p.id] = "pending";
  renderChats();
  try {
    switch (p.action) {
      case "block_ip":
        await api("/api/blocks", { method: "POST", body: { ip: p.target, ttl_s: p.ttl_s || undefined, source: "assistant",
          reason: `AI proposal approved by the analyst${p.reason ? `: ${p.reason}` : ""}`.slice(0, 300) } });
        break;
      case "unblock_ip":
        await api(`/api/blocks/${encodeURIComponent(p.target)}`, { method: "DELETE" });
        break;
      case "unlock_account":
        await api(`/api/accounts/${encodeURIComponent(p.target)}/lock`, { method: "DELETE" });
        break;
      case "set_mode_ips":
      case "set_mode_ids": {
        const r = await api("/api/mode", { method: "POST", body: { mode: p.action === "set_mode_ips" ? "ips" : "ids" } });
        applyMode(r.mode);
        break;
      }
      case "close_alert":
      case "mark_false_positive":
        await api(`/api/alerts/${Number(p.target)}/status`, { method: "POST", body: { status: p.action === "close_alert" ? "closed" : "false_positive" } });
        break;
      default:
        throw new Error(`unknown action ${p.action}`);
    }
    message.proposalState[p.id] = "done";
    toast(`${proposalLabel(p)} — ${t("ai.done")}`, "ok");
    afterAction();
  } catch (e) {
    message.proposalState[p.id] = `error:${e.message}`;
  }
  renderChats();
}

function messageNode(m) {
  if (m.role === "user") return h("div", { class: "msg msg-user" }, m.text);          // plain text, never parsed
  if (m.role === "error") return h("div", { class: "msg msg-error" }, m.text);
  const parts = [];
  if (m.refusal) parts.push(h("div", { class: "msg-note warn" }, t("ai.refusal")));
  parts.push(h("div", { class: "md" }, renderMarkdown(m.text || "")));             // safe Markdown -> DOM
  if (m.error) parts.push(h("div", { class: "msg-note err" }, t("ai.error", { e: m.error })));
  const calls = Array.isArray(m.tool_calls) ? m.tool_calls : [];
  if (calls.length) {
    parts.push(h("details", { class: "tool-calls" }, h("summary", null, t("ai.tools", { n: calls.length })),
      h("ul", null, calls.map((c) => h("li", null, h("code", null, String(c.name || "?")), c.summary ? ` — ${c.summary}` : "")))));
  }
  const proposals = Array.isArray(m.proposals) ? m.proposals : [];
  if (proposals.length) {
    parts.push(h("div", { class: "proposals" }, h("div", { class: "proposals-title" }, t("ai.proposals")),
      proposals.map((p) => {
        const st = (m.proposalState || {})[p.id];
        return h("div", { class: "proposal" },
          h("button", {
            class: ["btn", "btn-sm", ["block_ip", "set_mode_ids"].includes(p.action) ? "btn-danger" : "btn-primary"], type: "button",
            disabled: st === "done" || st === "pending", onclick: () => runProposal(m, p),
          }, proposalLabel(p)),
          st === "done" ? h("span", { class: "proposal-state ok" }, `✓ ${t("ai.done")}`) : null,
          st && st.startsWith("error:") ? h("span", { class: "proposal-state err" }, st.slice(6)) : null,
          p.reason ? h("div", { class: "proposal-reason" }, p.reason) : null);
      })));
  }
  if (m.proposals_rejected) parts.push(h("div", { class: "msg-note warn" }, t("ai.rejected", { n: m.proposals_rejected })));
  const meta = [m.provider, m.model].filter(Boolean).join(" · ");
  parts.push(h("div", { class: "msg-meta" }, [meta, Number.isFinite(m.elapsed_ms) ? fmtMs(m.elapsed_ms) : null,
    m.language ? String(m.language).toUpperCase() : null].filter(Boolean).join(" · ")));
  return h("div", { class: "msg msg-assistant" }, parts);
}

function chatHeader() {
  const info = state.status?.assistant;
  const items = [];
  if (info) {
    items.push(chip(info.model ? `${info.provider} · ${info.model}` : String(info.provider || "AI"), info.cloud ? "warn" : "accent"));
    items.push(h("span", { class: ["chat-privacy", info.cloud && "is-cloud"] }, privacyNote(info)));
  } else {
    items.push(chip(t("top.ai_off"), "dim"));
  }
  items.push(h("span", { class: "spacer" }), h("button", {
    class: "btn btn-sm btn-ghost", type: "button", disabled: Boolean(state.chat.pending),
    onclick: () => { state.chat.messages = []; state.chat.contextAlertId = null; renderChats(); },
  }, t("ai.clear")));
  return items;
}

function pendingText() {
  const s = state.chat.pending ? Math.round((Date.now() - state.chat.pending.since) / 1000) : 0;
  return t("ai.thinking", { s });
}

function createChatPanel() {
  const head = h("div", { class: "chat-head" });
  const list = h("div", { class: "chat-list", role: "log", "aria-live": "polite" });
  const context = h("div", { class: "chat-context" });
  const input = h("textarea", { class: "input chat-input", rows: 2, maxlength: MAX_CHAT_CHARS, placeholder: t("ai.placeholder"), "aria-label": t("ai.placeholder") });
  const counter = h("span", { class: "muted" }, `0 / ${MAX_CHAT_CHARS}`);
  const send = h("button", { class: "btn btn-primary", type: "submit" }, t("ai.send"));
  const quick = h("div", { class: "chat-quick" }, QUICK_PROMPTS.map((q) => h("button", { class: "btn btn-sm", type: "button", onclick: () => q.run() }, t(q.key))));
  const submit = () => {
    const text = input.value.trim();
    if (!text || state.chat.pending || !assistantAvailable()) return;
    input.value = "";
    counter.textContent = `0 / ${MAX_CHAT_CHARS}`;
    sendChat(text);
  };
  const form = h("form", { class: "chat-form", onsubmit: (e) => { e.preventDefault(); submit(); } }, input, h("div", { class: "chat-form-row" }, counter, send));
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      submit();
    }
  });
  input.addEventListener("input", () => { counter.textContent = `${input.value.length} / ${MAX_CHAT_CHARS}`; });
  const root = h("div", { class: "chat" }, head, list, context, quick, form);
  let shown = -1;
  let wasPending = false;

  function render() {
    const available = assistantAvailable();
    head.replaceChildren(...chatHeader());
    const nodes = [];
    if (!available) nodes.push(h("div", { class: "note warn chat-unavailable" }, t("ai.unavailable")));
    if (!state.chat.messages.length) nodes.push(h("div", { class: "chat-welcome" }, t("ai.welcome")));
    for (const m of state.chat.messages) nodes.push(messageNode(m));
    if (state.chat.pending) nodes.push(h("div", { class: "msg msg-pending" }, h("span", { class: "pending-text" }, pendingText())));
    const keepScroll = list.scrollTop;
    list.replaceChildren(...nodes);
    const changed = shown !== state.chat.messages.length || wasPending !== Boolean(state.chat.pending);
    list.scrollTop = changed ? list.scrollHeight : keepScroll;   // follow new messages, keep position otherwise
    shown = state.chat.messages.length;
    wasPending = Boolean(state.chat.pending);
    context.replaceChildren(...(state.chat.contextAlertId
      ? [chip(t("ai.context", { id: state.chat.contextAlertId }), "accent"),
        h("button", { class: "btn btn-sm btn-ghost", type: "button", onclick: () => { state.chat.contextAlertId = null; renderChats(); } }, t("ai.clear_context"))]
      : []));
    const busy = Boolean(state.chat.pending) || !available;
    send.disabled = busy;
    input.disabled = !available;
    for (const b of quick.querySelectorAll("button")) b.disabled = busy;
  }
  const panel = { root, input, render };
  chatPanels.add(panel);
  render();
  return panel;
}

function mountAssistant(main) {
  const panel = createChatPanel();
  main.append(h("div", { class: "assistant-view" }, viewHead(t("ai.title"), t("ai.sub")), panel.root));
  setTimeout(() => panel.input.focus(), 0);
  return { unmount: () => chatPanels.delete(panel), onStats: () => {}, refresh: () => panel.render() };
}

function openAssistantDrawer() {
  if (current?.name === "assistant") return;        // already shown full page
  const dr = $("#assistant-drawer");
  if (!drawerPanel) {
    drawerPanel = createChatPanel();
    dr.replaceChildren(
      h("div", { class: "drawer-head" }, h("h2", null, t("ai.title")),
        h("button", { class: "btn btn-sm", type: "button", "aria-label": t("app.close"), onclick: closeAssistantDrawer }, "✕")),
      h("div", { class: "drawer-body chat-drawer-body" }, drawerPanel.root));
  }
  dr.setAttribute("aria-label", t("ai.title"));
  dr.hidden = false;
  drawerPanel.render();
  setTimeout(() => drawerPanel.input.focus(), 0);
}

function closeAssistantDrawer() {
  $("#assistant-drawer").hidden = true;
}

// =====================================================================================  boot
function tick() {
  const now = serverNow();
  for (const el of $$(".countdown")) {
    const left = Number(el.dataset.expires) - now;
    el.textContent = left > 0 ? fmtDuration(left) : t("rs.expired");
  }
  if (state.chat.pending) for (const el of $$(".pending-text")) el.textContent = pendingText();
}

function toggleLang() {
  setLang(getLang() === "en" ? "fr" : "en");
  applyStaticI18n();
  setConn(state.conn);
  updateIndicators();
  if (drawerPanel) {                                // rebuild the assistant drawer in the new language
    chatPanels.delete(drawerPanel);
    drawerPanel = null;
    if (!$("#assistant-drawer").hidden) openAssistantDrawer();
  }
  mountView(current ? current.name : "overview");
  if (state.drawer.kind === "alert") loadAlertDrawer(state.drawer.id);
  else if (state.drawer.kind === "ip") openIp(state.drawer.id);
}

function wireStatic() {
  $("#mode-ids").addEventListener("click", () => requestMode("ids"));
  $("#mode-ips").addEventListener("click", () => requestMode("ips"));
  $("#assistant-badge").addEventListener("click", () => openAssistantDrawer());
  $("#lang-toggle").addEventListener("click", toggleLang);
  $("#confirm-dialog").addEventListener("cancel", (e) => {      // Esc on the dialog = Cancel
    e.preventDefault();
    finishConfirm(false);
  });
  $("#viewer-dialog").addEventListener("click", (e) => {         // click on the backdrop closes the viewer
    if (e.target === e.currentTarget) e.currentTarget.close();
  });
  window.addEventListener("hashchange", route);
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || $("#confirm-dialog").open || $("#viewer-dialog").open) return;
    if (!$("#assistant-drawer").hidden) closeAssistantDrawer();
    else if (!$("#alert-drawer").hidden) closeDrawer();
  });
}

async function boot() {
  setLang(getLang());
  applyStaticI18n();
  wireStatic();
  setConn("connecting");
  try {
    state.taxonomy = await api("/api/taxonomy");
  } catch (_err) {
    /* attack names fall back to their labels */
  }
  await refreshStatus();
  try {
    const d = await api("/api/alerts?limit=40");
    state.feed = d.alerts || [];
    state.lastAlertId = state.feed.reduce((m, a) => Math.max(m, a.id || 0), 0);
  } catch (_err) {
    /* the live stream / polling will fill the feed */
  }
  route();
  const onState = (kind) => {
    state.liveState = kind;
    setConn(kind);
  };
  new LiveStream({ onMessage: onLive, onPoll: poll, onState, types: LIVE_TYPES }).start();
  setInterval(tick, 1000);
  setInterval(() => { if (!document.hidden) refreshStatus(); }, 15000);
}

boot();
