
/* ------------------------------------------------------------ snapshot + sse */
const upsert = (arr, it, max) => {
  const i = arr.findIndex(x => x.id === it.id);
  if (i >= 0) arr[i] = it; else { arr.unshift(it); if (arr.length > max) arr.length = max; }
  return i < 0;
};
async function loadSnapshot() {
  const s = await get("/api/snapshot");
  S.snap = s;
  if (s.server_time) S.offset = new Date(s.server_time).getTime() - Date.now();
  S.lastId = s.last_event_id || 0;
  if (s.mode) S.mode = typeof s.mode === "string" ? { mode: s.mode, previous: S.mode.previous } : s.mode;
  if (s.brain) S.brain = s.brain;
  if (s.headline) S.headline = s.headline;
  if (s.metrics) { S.m = s.metrics; S.mAt = Date.now(); }
  S.protReady = s.protected_ready !== false;
  S.banner = s.banner || null;
  S.pol = s.policy || {};
  if (s.sudo && s.sudo.locked_until && new Date(s.sudo.locked_until) > nowMs()) S.privLock = s.sudo.locked_until;
  S.approvals = new Map((s.approvals || []).map(a => [a.approval_id, a]));
  S.incidents = new Map((s.incidents || []).map(i => [i.id, i]));
  for (const a of (s.activity || []).slice().reverse()) upsert(S.activity, a, 300);
  emit("snapshot", s);
  return s;
}
let es = null, lastEv = 0, backoff = 1000, openAt = 0, rtm = 0, sleeping = false, hiddenAt = 0, hidTmr = 0, hintTm = 0;
const EVT = ["hello", "hb", "metrics", "procs", "activity", "chat.message", "chat.delta", "chat.done", "approval", "incident", "brain", "mode", "toast", "protected", "permissions", "auth", "resync"];
function setConn(c) { if (S.conn !== c) { S.conn = c; emit("conn"); } }
function sseClose() { clearTimeout(rtm); if (es) { es.close(); es = null; } }
function sseOpen() {
  sseClose(); sleeping = false;
  es = new EventSource("/api/stream?visible=" + (document.hidden ? 0 : 1) + "&page=" + encodeURIComponent(S.page || "") + (S.lastId ? "&last=" + S.lastId : ""));
  lastEv = Date.now();
  es.onopen = () => { openAt = Date.now(); };
  for (const t of EVT) es.addEventListener(t, e => onSse(t, e));
  es.onerror = () => { if (es && es.readyState === 2) { sseClose(); reconnect(); } };
}
async function reconnect() {
  try { const s = await loadSession(); if (!s.authenticated) { emit("loggedout"); return; } } catch (_) { }
  if (openAt && Date.now() - openAt > 60000) backoff = 1000;
  const d = Math.min(30000, backoff) * (.75 + Math.random() * .5);
  backoff = Math.min(30000, backoff * 2);
  rtm = setTimeout(sseOpen, d);
}
setInterval(() => {
  if (!S.session || !S.session.authenticated || sleeping || document.hidden && !es) return;
  const idle = Date.now() - lastEv;
  if (es && idle > 40000) { sseOpen(); return; }
  setConn(idle > 5000 ? "down" : "up");
}, 3000);
function hint() {
  clearTimeout(hintTm);
  hintTm = setTimeout(() => { if (S.sid) post("/api/stream/hint", { sid: S.sid, visible: !document.hidden, page: S.page, procs_limit: S.procsLimit }).catch(() => {}); }, 60);
}
function onSse(t, e) {
  lastEv = Date.now();
  if (e.lastEventId) { const n = +e.lastEventId; if (n > S.lastId) S.lastId = n; }
  let d = {};
  try { d = e.data ? JSON.parse(e.data) : {}; } catch (_) { return; }
  const f = EV[t]; if (f) f(d);
}
function setApproval(a) {
  if (!a || !a.approval_id) return;
  const old = S.approvals.get(a.approval_id);
  if (old && old.status === "pending" && a.status !== "pending") a._fin = Date.now();
  else if (old && old._fin) a._fin = old._fin;
  S.approvals.set(a.approval_id, a);
  emit("approval", a);
}
// "Approved in Discord" (SPEC 10.1): say so once when a card is answered elsewhere, and once
// more with Undo when it finished and something can be undone.
const NOTED = new Map();
function noteElsewhere(old, a) {
  const c = a.channels || {}, via = c.answered_via, id = a.approval_id, k = NOTED.get(id) || 0;
  if (!via || via === "dashboard" || via === "web") return;
  const who = (a.status === "denied" ? "Denied" : "Approved") + " in " + (VIA[via] || via) + (c.answered_at ? " at " + hm(c.answered_at) : "");
  const u = ["done", "partial"].includes(a.status) ? undoable(a) : [];
  if (k < 2 && u.length) { NOTED.set(id, 2); toast(who + ": " + a.title, { sticky: true, action: { label: "Undo", fn: () => u.forEach(i => undoAct(i.action_id)) } }); }
  else if (k < 1 && old && old.status === "pending" && a.status !== "pending") { NOTED.set(id, 1); toast(who + ": " + a.title); }
}
const pendingList = () => [...S.approvals.values()].filter(a => a.status === "pending").sort((a, b) => new Date(a.created) - new Date(b.created));
const EV = {
  hello(d) {
    S.sid = d.sid;
    if (d.server_time) S.offset = new Date(d.server_time).getTime() - Date.now();
    const changed = S.boot && S.boot !== d.boot_id;
    if (S.ver && d.version && S.ver !== d.version) { location.reload(); return; }
    S.boot = d.boot_id; S.ver = d.version;
    setConn("up"); hint();
    if (changed) resync();
  },
  hb() {},
  metrics(d) {
    S.m = d; S.mAt = Date.now();
    if (d.headline) S.headline = d.headline;
    if (!document.hidden) pushLive(d);
    emit("metrics", d);
  },
  procs(d) { emit("procs", d); },
  activity(d) { const it = d.item; if (!it) return; upsert(S.activity, it, 300); emit("activity", it); },
  "chat.message"(d) { chatMsg(d); },
  "chat.delta"(d) { chatDelta(d); },
  "chat.done"(d) { chatDone(d); },
  approval(d) {
    const a = d.approval; if (!a) return;
    if (!a.approval_id) a.approval_id = d.approval_id;
    const old = S.approvals.get(a.approval_id);
    setApproval(a);
    if (d.kind === "created" && !old && a.status === "pending") toast("1 approval needs you", { action: { label: "View", href: "#/overview" } });
    noteElsewhere(old, a);
  },
  incident(d) { if (d.incident) { S.incidents.set(d.incident.id, d.incident); if (["resolved", "dismissed"].includes(d.incident.state)) S.incidents.delete(d.incident.id); } emit("incident", d); },
  brain(d) { S.brain = d; if (d.state !== "thinking" && d.state !== "acting") S.stopping = false; emit("brain", d); },
  mode(d) { S.mode = d; emit("mode", d); },
  // Executor notices are toasts too (internal/actions/events.go): "notice" names the kind and
  // the extra keys are ids. Undo runs here from journal_ids; other actions are links, and
  // #/approvals/<id> opens that card on the overview.
  toast(d) {
    const a = d.action, id = d.approval_id, js = d.journal_ids || [];
    if (d.notice === "approved_from_discord" && id) { if (NOTED.get(id) === 2) return; NOTED.set(id, 2); }
    if (d.locked_until) { S.privLock = d.locked_until; renderBanners(); emit("lock"); }
    const act = !a ? null : a.label === "Undo" && js.length ? { label: "Undo", fn: () => js.forEach(j => undoAct(j)) } : a.href ? a : null;
    toast(d.text, { level: d.level === "info" ? null : d.level, sticky: !!d.notice && !!act, action: act });
  },
  protected(d) { if (!S.protReady && d.ready !== false) { S.protReady = true; emit("lock"); } emit("protected", d); },
  permissions(d) { emit("permissions", d); },
  auth() { emit("loggedout"); },
  resync() { resync(); },
};
let resyncing = false;
async function resync() {
  if (resyncing) return;
  resyncing = true;
  try { await loadSnapshot(); await backfill(); S.chatLoaded = false; emit("resync"); sseOpen(); } catch (_) { }
  resyncing = false;
}
document.addEventListener("visibilitychange", () => {
  if (!S.session || !S.session.authenticated) return;
  if (document.hidden) {
    hiddenAt = Date.now(); hint();
    for (const i of document.querySelectorAll("input[type=password]")) i.value = "";
    hidTmr = setTimeout(() => { sleeping = true; sseClose(); }, 300000);
    return;
  }
  clearTimeout(hidTmr);
  const long = sleeping;
  if (!es) sseOpen();
  loadSnapshot().then(() => { if (long) emit("resync"); }).catch(() => {});
  backfill(); hint();
  for (const c of charts) c.touch();
  emit("visible");
});
addEventListener("pagehide", () => { for (const i of document.querySelectorAll("input[type=password]")) i.value = ""; });
