/* Mac Commander dashboard client. Vanilla JS, no build step. Text is always set with
   textContent. Sections: helpers, api, store, ui, charts, sse, approvals,
   views, shell. */
(() => {
"use strict";
const NOACT = "Nothing has happened yet. Activity appears when Commander or Claude does something.";

/* ------------------------------------------------------------ helpers */
const TH = "\u2009";
const $ = (s, r = document) => r.querySelector(s);
const SVGNS = "http://www.w3.org/2000/svg";
function add(e, kids) {
  for (const c of kids) {
    if (c == null || c === false) continue;
    if (Array.isArray(c)) add(e, c);
    else e.append(c instanceof Node ? c : c);
  }
  return e;
}
function h(tag, p, ...kids) {
  const e = document.createElement(tag);
  if (p) for (const k in p) {
    const v = p[k];
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = cl(v);
    else if (k === "s") { for (const n in v) e.style.setProperty(n, v[n]); }
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  return add(e, kids);
}
function ic(n, c) {
  const s = document.createElementNS(SVGNS, "svg");
  s.setAttribute("class", "i" + (c ? " " + c : ""));
  s.setAttribute("aria-hidden", "true");
  const u = document.createElementNS(SVGNS, "use");
  u.setAttribute("href", "#i-" + n);
  s.append(u);
  return s;
}
const CLEAN = /\x1b\[[0-9;?]*[ -\/]*[@-~]|[\u0000-\u0008\u000b-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
const cl = s => (s == null ? "" : String(s).replace(CLEAN, ""));
const enc = encodeURIComponent;
const row = (...k) => h("div", { class: "row" }, ...k);
const cap = t => h("span", { class: "cap", text: t });
const muted = t => h("p", { class: "muted", text: t });
const H2 = t => h("h2", { text: t });
const plist = (...k) => h("div", { class: "panel list" }, ...k);
const setText = (el, t) => { t = cl(t); if (el.textContent !== t) el.textContent = t; };
const two = n => String(n).padStart(2, "0");
const fb = n => {
  if (n == null || isNaN(n)) return "–";
  const U = ["B", "KB", "MB", "GB", "TB"];
  let i = 0; n = +n;
  while (n >= 1000 && i < 4) { n /= 1000; i++; }
  return (i < 2 || n >= 10 ? Math.round(n) : n.toFixed(1)) + TH + U[i];
};
const rate = n => fb(n) + "/s";
const pc = (n, d) => n == null || isNaN(n) ? "–" : (+n).toFixed(d == null ? (n < 10 ? 1 : 0) : d) + TH + "%";
const num = n => n == null ? "–" : Number(n).toLocaleString();
function hm(t, sec) {
  const d = t instanceof Date ? t : new Date(typeof t === "number" && t < 1e11 ? t * 1000 : t);
  if (isNaN(d)) return "–";
  let s = two(d.getHours()) + ":" + two(d.getMinutes()) + (sec ? ":" + two(d.getSeconds()) : "");
  if (d.toDateString() !== new Date().toDateString()) s = d.toLocaleDateString(undefined, { month: "short", day: "numeric" }) + " " + s;
  return s;
}
const dur = ms => ms == null ? "" : ms < 1000 ? Math.round(ms) + TH + "ms" : ms < 60000 ? (ms / 1000).toFixed(1) + TH + "s" : Math.floor(ms / 60000) + TH + "m " + Math.round(ms % 60000 / 1000) + TH + "s";
const ago = ms => { const s = Math.max(0, Math.round(ms / 1000)); return s < 3 ? "just now" : s < 60 ? s + TH + "s ago" : s < 3600 ? Math.floor(s / 60) + TH + "m ago" : Math.floor(s / 3600) + TH + "h ago"; };
const span = s => s < 60 ? s + TH + "s" : s < 3600 ? Math.round(s / 60) + TH + "m" : Math.floor(s / 3600) + TH + "h " + Math.round(s % 3600 / 60) + TH + "m";
const debounce = (f, ms) => { let t = 0; return (...a) => { clearTimeout(t); t = setTimeout(() => f(...a), ms); }; };
const isObj = v => v && typeof v === "object" && !Array.isArray(v);
const jstr = (v, n = 4000) => { let s; try { s = JSON.stringify(v, null, 1); } catch (_) { s = String(v); } s = cl(s); return s.length > n ? s.slice(0, n) + "…" : s; };

/* ------------------------------------------------------------ store */
const S = {
  session: null, csrf: "", offset: 0, snap: null, m: null, mAt: 0,
  brain: { state: "unavailable" }, mode: { mode: "assist" }, approvals: new Map(),
  incidents: new Map(), activity: [], chat: [], chatLoaded: false, chatNext: null,
  conn: "connecting", page: "overview", sid: null, boot: null, ver: null, lastId: 0,
  settings: null, headline: null, banner: null, protReady: true, procsLimit: 25, pol: {},
};
const nowMs = () => Date.now() + S.offset;
const L = {};
const on = (n, f) => { (L[n] || (L[n] = new Set())).add(f); return () => L[n].delete(f); };
const emit = (n, d) => { if (L[n]) for (const f of [...L[n]]) { try { f(d); } catch (e) { console.error("handler", n, e && e.message); } } };

/* ------------------------------------------------------------ api */
class ApiError extends Error {
  constructor(status, e, data) {
    super(e.message || "Request failed");
    this.status = status; this.code = e.code || "error"; this.detail = e.detail || {};
    this.field = e.field; this.retry_after = e.retry_after; this.data = data;
  }
}
async function api(method, path, body, opt = {}) {
  const o = { method, credentials: "same-origin", cache: "no-store", headers: {} };
  if (method !== "GET") {
    o.headers["Content-Type"] = "application/json";
    o.headers["X-CSRF-Token"] = S.csrf;
    o.body = JSON.stringify(body == null ? {} : body);
  }
  if (opt.ifMatch) o.headers["If-Match"] = opt.ifMatch;
  let r;
  try { r = await fetch(path, o); }
  catch (_) { throw new ApiError(0, { code: "network", message: "Couldn't reach Commander." }); }
  if (opt.res) opt.res.etag = r.headers.get("ETag");
  if (r.status === 204) return null;
  let j = null;
  try { j = await r.json(); } catch (_) { }
  if (!r.ok) {
    const err = new ApiError(r.status, (j && j.error) || { message: r.status + " " + r.statusText }, j);
    if (r.status === 403 && err.code === "csrf" && !opt.retried) {
      await loadSession();
      return api(method, path, body, { ...opt, retried: true });
    }
    if (r.status === 401 && err.code === "unauthenticated") emit("loggedout");
    throw err;
  }
  return j;
}
const get = (p, o) => api("GET", p, null, o);
const post = (p, b, o) => api("POST", p, b, o);
async function loadSession() {
  const s = await get("/api/session");
  S.session = s;
  if (s.csrf) S.csrf = s.csrf;
  if (s.server_time) S.offset = new Date(s.server_time).getTime() - Date.now();
  return s;
}
const bad = (e, c) => toast(errMsg(e), { level: c ? "crit" : "warn" });
const errMsg = e => e instanceof ApiError ? (e.status === 0 ? "Couldn't reach Commander. Nothing was run." : cl(e.message)) : "Something went wrong.";

/* ------------------------------------------------------------ ui */
const STAT = {
  ok: ["ok", "OK"], warn: ["warn", "Warning"], crit: ["crit", "Critical"], info: ["info", "Info"],
  working: ["working", "Running"], waiting: ["waiting", "Awaiting you"], off: ["off", "Off"],
};
function badge(st, label) {
  const s = STAT[st] || STAT.info;
  return h("span", { class: "badge s-" + s[0] }, ic(s[0]), h("span", { text: label || s[1] }));
}
const ASTAT = {
  running: ["working", "Running"], ok: ["ok", "Done"], error: ["crit", "Failed"], denied: ["off", "Denied"], stopped: ["off", "Stopped"],
  pending: ["waiting", "Awaiting you"], approved: ["working", "Approved"], done: ["ok", "Done"], failed: ["crit", "Failed"],
  expired: ["off", "Expired"], stale: ["warn", "Stale"], refused: ["crit", "Refused"],
};
const sbadge = s => { const a = ASTAT[s] || ["info", s]; return badge(a[0], a[1]); };
const sevBadge = s => badge(s === "crit" || s === "critical" ? "crit" : s === "warn" ? "warn" : s === "ok" ? "ok" : "info", s === "crit" ? "Critical" : s === "warn" ? "Warning" : s === "ok" ? "OK" : "Info");

function toast(text, o = {}) {
  const box = $("#toasts");
  while (box.children.length >= 3) box.firstChild.remove();
  let tm = 0;
  const el = h("div", { class: "toast" }, o.level ? ic(STAT[o.level] ? o.level : "info", "s-" + o.level) : null, h("span", { text: text }));
  const close = () => { clearTimeout(tm); el.remove(); };
  if (o.action) el.append(o.action.href ? h("a", { href: o.action.href, onclick: close, text: o.action.label }) : h("button", { class: "btn sm", onclick: () => { close(); o.action.fn(); }, text: o.action.label }));
  if (o.level === "crit" || o.level === "warn" || o.sticky) el.append(h("button", { class: "btn sm link", onclick: close, "aria-label": "Dismiss", text: "✕" }));
  else {
    const start = () => { tm = setTimeout(close, 6000); };
    el.addEventListener("pointerenter", () => clearTimeout(tm)); el.addEventListener("pointerleave", start); start();
  }
  box.append(el);
  return close;
}
function showTip(x, y, text) {
  const t = $("#tip");
  t.textContent = cl(text); t.hidden = false;
  const r = t.getBoundingClientRect();
  let l = x + 12, tp = y + 14;
  if (l + r.width > innerWidth - 8) l = x - r.width - 12;
  if (tp + r.height > innerHeight - 8) tp = y - r.height - 12;
  t.style.left = Math.max(4, l) + "px"; t.style.top = Math.max(4, tp) + "px";
}
const hideTip = () => { $("#tip").hidden = true; };
function tipOn(el, text) {
  const g = () => typeof text === "function" ? text() : text;
  el.addEventListener("pointerenter", e => showTip(e.clientX, e.clientY, g()));
  el.addEventListener("pointermove", e => showTip(e.clientX, e.clientY, g()));
  el.addEventListener("pointerleave", hideTip);
  el.addEventListener("focus", () => { const r = el.getBoundingClientRect(); showTip(r.left, r.bottom, g()); });
  el.addEventListener("blur", hideTip);
  return el;
}
function modal(title, body, btns) {
  return new Promise(res => {
    const d = $("#dlg");
    if (d.open) d.close();
    const opener = document.activeElement;
    let val = null, prim = null;
    const acts = btns.map(b => {
      const el = h("button", { class: "btn" + (b.primary ? " primary" : ""), type: "button", onclick: async () => {
        if (b.check && !(await b.check())) return;
        val = b.v; d.close();
      }, text: b.t });
      if (b.primary) prim = el;
      return el;
    });
    d.replaceChildren(H2(title), h("div", { class: "body" }, body), h("div", { class: "acts" }, acts));
    d.onkeydown = e => { if (e.key === "Enter" && e.target.tagName === "INPUT" && prim) { e.preventDefault(); prim.click(); } };
    d.onclose = () => { d.replaceChildren(); d.onclose = null; if (opener && opener.isConnected) opener.focus(); res(val); };
    d.showModal();
  });
}
const ask = (title, msg, ok = "Confirm") => modal(title, [typeof msg === "string" ? h("p", { text: msg }) : msg], [{ t: "Cancel", v: false }, { t: ok, v: true, primary: true }]).then(v => v === true);
const field = (label, input, hint, id) => {
  id = id || "f" + Math.random().toString(36).slice(2, 7);
  input.id = id;
  return h("div", { class: "field" }, h("label", { class: "lbl", for: id, text: label }), input, hint ? cap(hint) : null);
};
async function stepup() {
  const pw = h("input", { type: "password", autocomplete: "current-password", spellcheck: "false" });
  const err = h("p", { class: "s-crit" });
  const ok = await modal("Confirm it's you", [muted("This change widens what Commander may do. Enter your dashboard passphrase."), field("Passphrase", pw), err], [
    { t: "Cancel", v: false },
    { t: "Confirm", v: true, primary: true, check: async () => {
      const p = pw.value; pw.value = "";
      try { await post("/api/stepup", { passphrase: p }); return true; }
      catch (e) { err.textContent = e.code === "invalid_credentials" ? "Wrong passphrase." : e.code === "rate_limited" ? "Too many attempts. Try again in " + (e.retry_after || "a few") + " s." : errMsg(e); return false; }
    } },
  ]);
  return ok === true;
}
async function withStep(fn) {
  try { return await fn(); }
  catch (e) { if (e.code === "stepup_required" && await stepup()) return fn(); throw e; }
}
function empty(text, action) { return h("div", { class: "empty" }, h("p", { text }), action || null); }
function errState(e, retry) {
  const computing = e && e.code === "computing";
  return h("div", { class: "errst", role: "alert" }, computing ? badge("waiting", "Computing…") : badge("crit", "Couldn't load"), h("span", { class: "muted", text: computing ? "Commander is still working this out." : errMsg(e) }), retry ? h("button", { class: "btn sm", onclick: retry, text: "Retry" }) : null);
}
function load(box, fn, render) {
  let seq = 0;
  const run = async () => {
    const me = ++seq; let done = false;
    const sk = setTimeout(() => { if (!done && me === seq) box.replaceChildren(h("div", { class: "skel" })); }, 150);
    try {
      const d = await fn();
      done = true; clearTimeout(sk);
      if (me !== seq || !box.isConnected) return;
      box.replaceChildren(); render(d, box);
    } catch (e) {
      done = true; clearTimeout(sk);
      if (me === seq && box.isConnected) box.replaceChildren(errState(e, run));
    }
  };
  run();
  return run;
}
function sortable(cols, state, onSort) {
  return h("tr", {}, cols.map(c => {
    const th = h("th", { class: (c.num ? "num " : "") + (c.cls || ""), scope: "col" });
    if (!c.key) { th.textContent = c.t; return th; }
    const b = h("button", { type: "button", onclick: () => { state.dir = state.key === c.key ? -state.dir : (c.num ? -1 : 1); state.key = c.key; onSort(); }, text: c.t });
    th.append(b); th.dataset.key = c.key;
    return th;
  }));
}
function markSort(tr, st) {
  for (const th of tr.children) if (th.dataset.key) th.setAttribute("aria-sort", th.dataset.key === st.key ? (st.dir > 0 ? "ascending" : "descending") : "none");
}
function bar(name, tag, frac, valueText, tip, cls) {
  const row = h("div", { class: "bar" }, h("span", { class: "n" }, h("span", { text: name }), tag ? cap(" " + tag) : null),
    h("div", { class: "track" }, h("div", { class: "fill" + (cls ? " " + cls : ""), s: { "--w": Math.max(0, Math.min(100, frac * 100)).toFixed(1) + "%" } })),
    h("span", { class: "num", s: { "text-align": "right" }, text: valueText }));
  if (tip) { row.tabIndex = 0; tipOn(row, tip); }
  return row;
}
const toTop = () => { const v = $("#view"); v.focus({ preventScroll: true }); };
