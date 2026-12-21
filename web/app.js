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
settings: null, headline: null, banner: null, protReady: true, procsLimit: 25,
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

/* ------------------------------------------------------------ theme */
let COL = {};
const cssv = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function loadCol() { COL = { accent: cssv("--accent"), text: cssv("--text"), muted: cssv("--muted"), faint: cssv("--faint"), border: cssv("--border"), strong: cssv("--border-strong"), warn: cssv("--warn"), crit: cssv("--crit") }; }
const mq = matchMedia("(prefers-color-scheme: light)");
let themePref = "dark";
function applyTheme(t) {
if (t) themePref = t;
const eff = themePref === "system" ? (mq.matches ? "light" : "dark") : themePref;
document.documentElement.dataset.theme = eff === "light" ? "light" : "dark";
loadCol();
for (const c of charts) c.touch();
}
mq.addEventListener("change", () => { if (themePref === "system") applyTheme(); });

/* ------------------------------------------------------------ series + charts */
class Ser {
constructor(max = 300) { this.t = []; this.v = []; this.max = max; }
set(t0, step, vals) {
this.t = []; this.v = [];
for (let i = Math.max(0, vals.length - this.max); i < vals.length; i++) { this.t.push(t0 + i * step); this.v.push(vals[i]); }
}
push(t, v) {
const n = this.t.length;
if (n && t <= this.t[n - 1]) return;
if (n && t - this.t[n - 1] > 8 && this.v[n - 1] != null) { this.t.push(this.t[n - 1] + 1); this.v.push(null); }
this.t.push(t); this.v.push(v);
if (this.t.length > this.max) { this.t.shift(); this.v.shift(); }
}
last() { for (let i = this.v.length - 1; i >= 0; i--) if (this.v[i] != null) return this.v[i]; return null; }
}
const IDS = ["cpu", "mem_used", "swap_used", "disk_free", "net_down", "net_up", "gpu", "thermal", "self_rss"];
const HS = {}; for (const id of IDS) HS[id] = new Ser();
const THERM = { nominal: 0, fair: 1, serious: 2, critical: 3 };
const THN = ["Nominal", "Fair", "Serious", "Critical"];
function pushLive(m) {
const t = m.t;
HS.cpu.push(t, m.cpu.total); HS.mem_used.push(t, m.mem.used); HS.swap_used.push(t, m.swap.used);
HS.disk_free.push(t, m.disk.free); HS.net_down.push(t, m.net.down_bps); HS.net_up.push(t, m.net.up_bps);
HS.gpu.push(t, m.gpu); HS.thermal.push(t, THERM[m.thermal] ?? null); HS.self_rss.push(t, m.self.commanderd_rss);
}
function seriesMap(r) {
const o = {}, s = r && r.series;
if (Array.isArray(s)) for (const x of s) o[x.id] = x; else if (s) Object.assign(o, s);
return o;
}
async function backfill() {
try {
const r = await get("/api/metrics?series=" + IDS.join(",") + "&range=5m");
const m = seriesMap(r);
for (const id of IDS) if (m[id] && m[id].v) HS[id].set(m[id].t0, m[id].step || 2, m[id].v);
for (const c of charts) c.touch();
} catch (_) { }
}

const MET = {
cpu: { label: "CPU", ids: ["cpu"], fmt: pc, max: 100, warn: null },
mem: { label: "Memory", ids: ["mem_used"], fmt: fb, max: () => S.m && S.m.mem.total },
swap: { label: "Swap", ids: ["swap_used"], fmt: fb },
disk: { label: "Disk free", ids: ["disk_free"], fmt: fb, max: () => S.m && S.m.disk.total },
net: { label: "Network", ids: ["net_down", "net_up"], names: ["down", "up"], fmt: rate },
gpu: { label: "GPU", ids: ["gpu"], fmt: pc, max: 100 },
thermal: { label: "Thermal", ids: ["thermal"], fmt: v => THN[Math.round(v)] || "–", max: 3 },
self: { label: "Commander", ids: ["self_rss"], fmt: fb },
};
const niceMax = v => { if (!(v > 0)) return 1; const p = Math.pow(10, Math.floor(Math.log10(v))), f = v / p; return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p; };

const charts = new Set();
let raf = 0;
function sched() {
if (raf) return;
raf = requestAnimationFrame(() => { raf = 0; if (document.hidden) return; for (const c of charts) if (c.dirty) c.draw(); });
}
const ro = new ResizeObserver(es => { for (const e of es) if (e.target._c) e.target._c.touch(); });

class Chart {
constructor(o) {
this.o = o; this.hi = null; this.dirty = true; this.dom = null;
const cv = this.cv = h("canvas", { class: o.big ? "cv" : "", role: "img" });
cv._c = this;
if (o.big) { cv.tabIndex = 0; cv.addEventListener("keydown", e => this.key(e)); }
cv.addEventListener("pointermove", e => this.hover(e.clientX, e.clientY, cv.getBoundingClientRect()));
cv.addEventListener("pointerleave", () => { this.hi = null; hideTip(); this.touch(); });
cv.addEventListener("blur", () => { this.hi = null; hideTip(); this.touch(); });
charts.add(this); ro.observe(cv);
}
touch() { this.dirty = true; sched(); }
dispose() { charts.delete(this); ro.unobserve(this.cv); }
idxAt(px) {
const d = this.dom, s = this.o.series[0];
if (!d || !s.t.length) return null;
const t = d.t0 + (px - d.L) / d.pw * (d.t1 - d.t0);
let best = null, bd = Infinity;
for (let i = 0; i < s.t.length; i++) { if (s.v[i] == null) continue; const dd = Math.abs(s.t[i] - t); if (dd < bd) { bd = dd; best = i; } }
return best;
}
hover(cx, cy, r) {
this.hi = this.idxAt(cx - r.left);
this.tip(cx, cy); this.touch();
}
tip(x, y) {
if (this.hi == null) return hideTip();
const o = this.o, s0 = o.series[0], lines = [hm(s0.t[this.hi] * 1000, true)];
o.series.forEach((s, k) => { const v = s.v[this.hi]; lines.push((o.names ? o.names[k] + ": " : "") + (v == null ? "no data" : o.fmt(v))); });
showTip(x, y, lines.join("\n"));
}
key(e) {
const s = this.o.series[0], n = s.t.length;
if (!n) return;
let i = this.hi == null ? n - 1 : this.hi;
if (e.key === "ArrowLeft") i = Math.max(0, i - 1); else if (e.key === "ArrowRight") i = Math.min(n - 1, i + 1);
else if (e.key === "Home") i = 0; else if (e.key === "End") i = n - 1;
else if (e.key === "t" && this.o.onTable) { e.preventDefault(); return this.o.onTable(); }
else return;
e.preventDefault(); this.hi = i; this.touch();
const r = this.cv.getBoundingClientRect(), d = this.dom;
if (d) this.tip(r.left + d.L + (s.t[i] - d.t0) / ((d.t1 - d.t0) || 1) * d.pw, r.top + 20);
}
describe() {
const o = this.o, s = o.series[0], l = s.last();
let pk = null; for (const v of s.v) if (v != null && (pk == null || v > pk)) pk = v;
this.cv.setAttribute("aria-label", l == null ? o.label + ", no data" : o.label + ", " + (o.range || "last 5 minutes") + ", now " + o.fmt(l) + ", peak " + o.fmt(pk));
}
draw() {
this.dirty = false;
const cv = this.cv, o = this.o;
const w = cv.clientWidth, hh = cv.clientHeight;
if (!cv.isConnected || !w || !hh) return;
const dpr = devicePixelRatio || 1;
if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(hh * dpr)) { cv.width = Math.round(w * dpr); cv.height = Math.round(hh * dpr); }
const g = cv.getContext("2d");
g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, hh);
const big = o.big, L = big ? 52 : 2, R = big ? 10 : 4, T = big ? 8 : 4, B = big ? 18 : 4;
const pw = w - L - R, ph = hh - T - B;
let t0 = Infinity, t1 = -Infinity, mx = 0;
for (const s of o.series) {
if (s.t.length) { t0 = Math.min(t0, s.t[0]); t1 = Math.max(t1, s.t[s.t.length - 1]); }
for (const v of s.v) if (v != null && v > mx) mx = v;
}
if (!isFinite(t0)) { this.describe(); return; }
if (o.xwin) t0 = t1 - o.xwin;
const fx = typeof o.max === "function" ? o.max() : o.max;
const ymax = fx || niceMax(mx * 1.05) || 1;
const X = t => L + (t1 === t0 ? pw : (t - t0) / (t1 - t0) * pw), Y = v => T + ph - Math.min(v, ymax) / ymax * ph;
this.dom = { L, pw, t0, t1 };
g.font = "11px " + cssv("--font-sans"); g.textBaseline = "middle";
if (big) {
g.strokeStyle = COL.border; g.fillStyle = COL.faint; g.lineWidth = 1; g.textAlign = "right";
for (const f of [0, .5, 1]) { const y = Math.round(T + ph - f * ph) + .5; g.beginPath(); g.moveTo(L, y); g.lineTo(L + pw, y); g.stroke(); g.fillText(o.fmt(f * ymax), L - 6, Math.min(Math.max(y, T + 6), T + ph - 2)); }
g.textAlign = "left"; g.fillText(hm(t0 * 1000), L, hh - 6); g.textAlign = "right"; g.fillText(hm(t1 * 1000), L + pw, hh - 6);
for (const th of (o.thresholds ? o.thresholds() : [])) {
if (th.v > ymax) continue;
const y = Math.round(Y(th.v)) + .5, col = COL[th.c] || COL.warn;
g.strokeStyle = col; g.fillStyle = col; g.setLineDash([2, 3]); g.beginPath(); g.moveTo(L, y); g.lineTo(L + pw, y); g.stroke(); g.setLineDash([]);
g.textAlign = "left"; g.fillText(th.label, L + 4, y - 7);
}
} else { g.strokeStyle = COL.strong; g.lineWidth = 1; g.beginPath(); g.moveTo(L, T + ph + .5); g.lineTo(L + pw, T + ph + .5); g.stroke(); }
o.series.forEach((s, k) => {
g.setLineDash(k ? [4, 3] : []); g.lineWidth = big ? 1.6 : 1.3;
g.strokeStyle = k ? COL.text : COL.accent; g.globalAlpha = k ? .6 : 1;
let pen = false;
g.beginPath();
for (let i = 0; i < s.t.length; i++) {
const v = s.v[i];
if (v == null) { pen = false; continue; }
const x = X(s.t[i]), y = Y(v);
if (!pen) { g.moveTo(x, y); pen = true; } else g.lineTo(x, y);
}
g.stroke(); g.setLineDash([]); g.globalAlpha = 1;
if (!k && (big || o.fill !== false)) {
g.save(); g.globalAlpha = .12; g.fillStyle = COL.accent; let st = -1;
const seg = (a, b) => { g.beginPath(); g.moveTo(X(s.t[a]), T + ph); for (let i = a; i <= b; i++) g.lineTo(X(s.t[i]), Y(s.v[i])); g.lineTo(X(s.t[b]), T + ph); g.closePath(); g.fill(); };
for (let i = 0; i < s.t.length; i++) { if (s.v[i] == null) { if (st >= 0) seg(st, i - 1); st = -1; } else if (st < 0) st = i; }
if (st >= 0) seg(st, s.t.length - 1);
g.restore();
}
let li = s.v.length - 1; while (li >= 0 && s.v[li] == null) li--;
if (li >= 0 && !k) { g.fillStyle = COL.accent; g.beginPath(); g.arc(X(s.t[li]), Y(s.v[li]), big ? 3 : 2.5, 0, 6.3); g.fill(); }
});
if (this.hi != null) {
const s0 = o.series[0], x = X(s0.t[this.hi]);
g.strokeStyle = COL.muted; g.lineWidth = 1; g.beginPath(); g.moveTo(Math.round(x) + .5, T); g.lineTo(Math.round(x) + .5, T + ph); g.stroke();
o.series.forEach((s, k) => { const v = s.v[this.hi]; if (v != null) { g.fillStyle = k ? COL.text : COL.accent; g.beginPath(); g.arc(x, Y(v), 3.2, 0, 6.3); g.fill(); } });
}
this.describe();
}
}
function chartPanel(o) {
let tbl = null;
const val = h("span", { class: "num" }), toggle = h("button", { class: "btn sm", type: "button", "aria-pressed": "false", text: "Table" });
const ch = new Chart({ ...o, big: true, onTable: () => toggle.click() });
const holder = h("div", {}, ch.cv);
toggle.onclick = () => {
const on = toggle.getAttribute("aria-pressed") !== "true";
toggle.setAttribute("aria-pressed", on); toggle.textContent = on ? "Chart" : "Table";
if (!on) { holder.replaceChildren(ch.cv); ch.touch(); ch.cv.focus(); return; }
const s0 = o.series[0], n = s0.t.length, step = Math.max(1, Math.ceil(n / 120)), rows = [];
for (let i = 0; i < n; i += step) rows.push(h("tr", {}, h("td", { text: hm(s0.t[i] * 1000, true) }), o.series.map(s => h("td", { class: "num", text: s.v[i] == null ? "–" : o.fmt(s.v[i]) }))));
tbl = h("div", { class: "twrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", { text: "Time" }), o.series.map((_, k) => h("th", { class: "num", text: o.names ? o.names[k] : o.label })))), h("tbody", {}, rows)));
holder.replaceChildren(tbl);
};
const upd = () => { const l = o.series[0].last(); setText(val, l == null ? "no data" : o.names ? o.series.map((s, k) => o.names[k] + " " + o.fmt(s.last())).join(" · ") : o.fmt(l)); ch.touch(); };
const el = h("div", { class: "chart" }, h("div", { class: "hd" }, h("h3", { text: o.label }), h("span", { class: "muted" }, "now ", val), h("span", { class: "grow", s: { flex: 1 } }), toggle), holder);
upd();
return { el, chart: ch, upd };
}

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
const isNew = !S.approvals.has(a.approval_id);
setApproval(a);
if (d.kind === "created" && isNew && a.status === "pending") toast("1 approval needs you", { action: { label: "View", href: "#/overview" } });
if (a.status !== "pending") { const c = a.channels; if (c && c.answered_via && c.answered_via !== "web" && c.answered_via !== "dashboard") toast("Already " + a.status + " in " + c.answered_via + (c.answered_at ? " at " + hm(c.answered_at) : "")); }
},
incident(d) { if (d.incident) { S.incidents.set(d.incident.id, d.incident); if (["resolved", "dismissed"].includes(d.incident.state)) S.incidents.delete(d.incident.id); } emit("incident", d); },
brain(d) { S.brain = d; if (d.state !== "thinking" && d.state !== "acting") S.stopping = false; emit("brain", d); },
mode(d) { S.mode = d; emit("mode", d); },
toast(d) { toast(d.text, { level: d.level === "info" ? null : d.level, action: d.action && d.action.href ? d.action : null }); },
protected(d) { emit("protected", d); },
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

/* ------------------------------------------------------------ approval card (dashboard.md 1.6, 5.1, 5.2) */
const CS = new Map();
const cstate = id => { let s = CS.get(id); if (!s) CS.set(id, s = { un: new Set(), open: false, pw: false, msg: "", busy: false }); return s; };
const leftTxt = iso => {
const s = Math.round((new Date(iso) - nowMs()) / 1000);
return isNaN(s) ? "" : s <= 0 ? "expired" : "expires in " + span(s);
};
function expSpan(a) { const el = h("span", { class: "cap exp", text: leftTxt(a.expires) }); el.dataset.t = a.expires || ""; return el; }
const SRC = { claude: "Claude", playbook: "a playbook", you: "you" };
function approvalError(a, e) {
const st = cstate(a.approval_id);
if (e.code === "already_answered" || e.code === "stale") {
const d = e.data, ap = d && (d.approval_id ? d : d.approval || (d.error && d.error.detail && d.error.detail.approval));
if (ap && ap.approval_id) { setApproval(ap); const c = ap.channels || {}; toast(e.code === "stale" ? "The process changed since this was proposed. Nothing was done." : "Already " + ap.status + (c.answered_via ? " in " + c.answered_via : "") + (c.answered_at ? " at " + hm(c.answered_at) : "")); return; }
get("/api/approvals/" + a.approval_id).then(setApproval).catch(() => {});
toast(e.code === "stale" ? "The process changed since this was proposed. Nothing was done." : "Already answered elsewhere.");
} else if (e.code === "wrong_password") {
const n = e.detail && e.detail.attempts_left;
st.msg = "Wrong password." + (n != null ? " " + n + " " + (n === 1 ? "try" : "tries") + " left before privileged actions lock for 15 minutes." : ""); st.pw = true; st.focus = true;
} else if (e.code === "privileged_locked") {
S.privLock = e.detail && e.detail.until; st.pw = false; st.msg = ""; emit("lock");
} else if (e.status === 0) {
st.msg = "Couldn't reach Commander. Nothing was run." + (st.pw ? " Check Audit before retrying." : ""); st.pw = false;
get("/api/approvals/" + a.approval_id).then(setApproval).catch(() => {});
} else if (e.code === "paused") toast("Paused. Resume to approve.", { level: "warn" });
else if (e.code === "local_only") toast("Approve in the dashboard.", { level: "warn" });
else bad(e, 1);
emit("approval", S.approvals.get(a.approval_id) || a);
}
async function decide(a, decision, extra) {
const st = cstate(a.approval_id);
st.busy = true; st.msg = ""; emit("approval", a);
try { setApproval(await post("/api/approvals/" + a.approval_id, { decision, ...extra })); }
catch (e) { approvalError(a, e); }
st.busy = false; emit("approval", S.approvals.get(a.approval_id) || a);
}
async function sendPw(input, url, base) {
const pw = input.value;
const body = JSON.stringify({ ...base, password: pw });
input.value = "";
let r;
try { r = await fetch(url, { method: "POST", body, headers: { "Content-Type": "application/json", "X-CSRF-Token": S.csrf }, credentials: "same-origin", cache: "no-store" }); }
catch (_) { throw new ApiError(0, { code: "network", message: "Couldn't reach Commander. Nothing was run." }); }
let j = null; try { j = await r.json(); } catch (_) { }
if (!r.ok) throw new ApiError(r.status, (j && j.error) || {}, j);
return j;
}
function pwBlock(label, run, st) {
const input = h("input", { type: "password", name: "admin-password", autocomplete: "current-password", spellcheck: "false", autocapitalize: "off", required: true });
const btn = h("button", { class: "btn primary", type: "submit", text: label });
let tm = 0;
input.addEventListener("keydown", () => { clearTimeout(tm); tm = setTimeout(() => { input.value = ""; }, 60000); });
const form = h("form", { class: "pw", autocomplete: "on", onsubmit: async e => {
e.preventDefault(); btn.disabled = true; btn.textContent = "Running…";
await run(input);
clearTimeout(tm);
} },
h("input", { type: "text", name: "username", value: S.session && S.session.account || "", autocomplete: "username", hidden: true }),
h("label", { class: "lbl", for: "pw-" + (st.id || "x"), text: "Admin password" }), input, btn,
h("p", { class: "cap", text: "Your password goes to this Mac only. It is not stored, logged, or shown to Claude or Discord." }));
input.id = "pw-" + (st.id || "x");
if (st.focus) { st.focus = false; setTimeout(() => input.focus(), 0); }
return form;
}
async function alwaysDialog(a, ids) {
const d = (a.always_allow && a.always_allow.draft) || {};
const exp = h("select", {}, [["7", "7 days"], ["30", "30 days"], ["90", "90 days"]].map(([v, t], i) => h("option", { value: v, text: t, selected: i === 1 })));
const ok = await modal("Always allow this?", [
muted("Creates a rule so a matching request is approved automatically. It never covers privileged, local-only or protected targets."),
h("dl", { class: "kv" }, h("dt", { text: "Action" }), h("dd", { class: "mono", text: d.tool || "" }), h("dt", { text: "Matches" }), h("dd", { class: "mono", text: jstr(d.match || {}, 600) })),
field("Expires", exp)], [{ t: "Cancel", v: false }, { t: "Approve and create rule", v: true, primary: true }]);
if (ok !== true) return;
const draft = { ...d, expires: new Date(nowMs() + (+exp.value) * 864e5).toISOString() };
decide(a, "approve", { items: ids, always: { draft } });
}
async function overrideDialog(a) {
const r = a.refusal || {};
const pw = h("input", { type: "password", autocomplete: "current-password", spellcheck: "false" });
const err = h("p", { class: "s-crit" });
const ok = await modal("Override once", [
h("p", { text: "This allows exactly this one action on a protected target: " + a.title }),
muted(r.reason || "" + " The target stays protected afterwards."),
field("Dashboard passphrase", pw), err], [{ t: "Cancel", v: false }, { t: "Override and run", v: true, primary: true, check: async () => {
const p = pw.value; pw.value = "";
try { setApproval(await post("/api/approvals/" + a.approval_id, { decision: "approve", override: true, passphrase: p })); return true; }
catch (e) { err.textContent = e.code === "invalid_credentials" || e.code === "stepup_required" ? "Wrong passphrase." : errMsg(e); return false; }
} }]);
void ok;
}
function approvalCard(a, o = {}) {
const id = a.approval_id, st = cstate(id); st.id = id.replace(/\W/g, "");
const pending = a.status === "pending", paused = S.mode.mode === "paused";
const items = a.items || [], chosen = items.filter(i => !st.un.has(i.id)), ids = chosen.map(i => i.id);
const locked = S.privLock && new Date(S.privLock) > nowMs();
const root = h("article", { class: "apr " + a.status + (o.compact ? " compact" : ""), "data-id": id });
const top = h("div", { class: "top" }, sbadge(a.status), h("span", { class: "t", text: a.title }),
cap([a.tier, a.privileged ? "needs admin password" : a.local_only ? "local only" : ""].filter(Boolean).join(" · ")), pending ? expSpan(a) : null);
if (o.compact) {
root.append(top, h("div", { class: "acts" },
h("button", { class: "btn sm", onclick: () => { st.open = true; emit("approval", a); }, text: "Review" }),
pending ? h("button", { class: "btn sm primary", disabled: paused || a.privileged || a.local_only || st.busy || !items.length, onclick: () => decide(a, "approve", { items: items.map(i => i.id) }), text: "Approve all" }) : null));
return root;
}
const src = [SRC[a.source] || a.source, a.incident_id ? "incident " + (S.incidents.get(a.incident_id)?.display_id || a.incident_id.slice(0, 8)) : null, a.channels && a.channels.discord === "sent" ? "also sent to Discord" : null].filter(Boolean).join(" · ");
root.append(top, h("div", { class: "cap", text: src }));
if (a.reason) root.append(h("p", { text: a.reason }));
if (items.length) root.append(h("div", { class: "items" }, items.map(it => {
const ck = pending ? h("input", { type: "checkbox", checked: !st.un.has(it.id), "aria-label": "Include " + it.label, onchange: e => { e.target.checked ? st.un.delete(it.id) : st.un.add(it.id); emit("approval", a); } }) : h("span");
return h("div", { class: "it" }, ck, h("span", { text: it.label }), h("span", { class: "id", text: [it.identity, it.detail].filter(Boolean).join(" · ") }),
h("span", { class: "num cap", text: it.status && it.status !== "pending" ? it.status : it.est_bytes ? "≈ " + fb(it.est_bytes) : "" }));
})));
for (const ps of a.protected_stops || []) root.append(h("div", { class: "cap", text: "Will stop protected: " + ps.name + (ps.pid ? " (pid " + ps.pid + ")" : "") + " · " + ps.reason }));
if (a.kind === "power") root.append(muted("Approving this counts as the one-time protected override for these processes."));
if (a.impact) root.append(h("div", {}, h("span", { class: "lbl", text: "Impact  " }), a.impact));
root.append(h("div", {}, h("span", { class: "lbl", text: "Undo  " }), a.undo && a.undo.available ? a.undo.recipe || "Available" : "Cannot be undone"));
if (a.refusal) root.append(h("p", { class: "s-crit", text: a.refusal.reason || "Refused" }));
if (a.status === "stale") root.append(muted("The process changed since this was proposed. Nothing was done."));
const c = a.channels || {};
if (!pending && c.answered_via) root.append(h("p", { class: "cap", text: "Answered in " + c.answered_via + (c.answered_by ? " by " + c.answered_by : "") + (c.answered_at ? " at " + hm(c.answered_at) : "") }));
const det = h("details", { open: a.privileged || st.det || null }, h("summary", { text: "Exact parameters" }));
det.addEventListener("toggle", () => { st.det = det.open; });
det.append(h("pre", { text: jstr(items.map(i => i.argv || i.identity), 3000) }));
if (a.privileged_ops) det.append(h("pre", { text: "Runs as root, once:\n" + jstr(a.privileged_ops, 2000) }));
if (items.length || a.privileged_ops) root.append(det);
if (st.msg) root.append(h("p", { class: "s-warn", role: "alert", text: st.msg }));
if (pending) {
if (a.privileged && locked) root.append(h("p", { class: "s-crit", text: "Privileged actions are locked until " + hm(S.privLock) + " after wrong passwords. Non-privileged items still work." }));
else if (a.privileged && st.pw) root.append(pwBlock("Approve and run", input => sendPw(input, "/api/approvals/" + id, { decision: "approve", items: ids }).then(r => { st.pw = false; setApproval(r); }).catch(e => approvalError(a, e)), st));
const acts = h("div", { class: "acts" });
if (!(a.privileged && st.pw)) acts.append(h("button", { class: "btn primary", disabled: !ids.length || paused || st.busy || (a.privileged && locked) || null, title: paused ? "Paused" : null, onclick: () => a.privileged ? (st.pw = true, st.id = id, st.focus = true, emit("approval", a)) : decide(a, "approve", { items: ids }), text: (a.privileged ? "Approve with password… " : "Approve ") + (items.length > 1 ? ids.length + " of " + items.length : "") }));
acts.append(h("button", { class: "btn", disabled: st.busy || null, onclick: () => decide(a, "deny"), text: "Deny" }));
if (!a.privileged && !a.local_only && a.always_allow && a.always_allow.offered) acts.append(h("button", { class: "btn", disabled: !ids.length || paused || null, onclick: () => alwaysDialog(a, ids), text: "Always allow…" }));
if (a.privileged && st.pw) acts.append(h("button", { class: "btn", type: "button", onclick: () => { st.pw = false; st.msg = ""; emit("approval", a); }, text: "Cancel" }));
root.append(acts);
} else if (a.status === "refused" && a.refusal && a.refusal.overridable) {
root.append(h("div", { class: "acts" }, h("button", { class: "btn", onclick: () => overrideDialog(a), text: "Override once…" })));
} else if (a.status === "approved" || a.status === "running") root.append(h("p", { class: "s-working", text: "Running…" }));
else if (a.status === "done") root.append(h("a", { href: "#/audit", text: "View in Audit" }));
return root;
}
function cardList(box, filter, compact, emptyText) {
const render = () => {
const list = [...S.approvals.values()].filter(filter).sort((a, b) => new Date(a.created) - new Date(b.created));
const have = new Map([...box.children].map(c => [c.dataset.id, c]));
const want = list.map(a => { const st = cstate(a.approval_id); const el = approvalCard(a, { compact: compact && !st.open }); el.dataset.id = a.approval_id; return el; });
const act = document.activeElement, inBox = box.contains(act), key = inBox && act.closest("[data-id]");
const cardId = key && key.dataset.id, idx = inBox ? [...key.querySelectorAll("button,input,summary")].indexOf(act) : -1;
void have;
box.replaceChildren(...(want.length || !emptyText ? want : [muted(emptyText)]));
if (cardId && idx >= 0) { const nc = box.querySelector('[data-id="' + cardId + '"]'); const f = nc && [...nc.querySelectorAll("button,input,summary")][idx]; if (f && !f.disabled) f.focus(); }
emit("cards", list.length);
};
render();
return render;
}

/* ------------------------------------------------------------ shell: header, banners, nav, router, keys */
const BRAIN = {
idle: ["waiting", "Idle"], thinking: ["working", "Thinking"], acting: ["working", "Acting"],
awaiting_you: ["waiting", "Awaiting you"], paused: ["off", "Paused"], unavailable: ["off", "Unavailable"],
};
const NAV = [["overview", "Overview", 1], ["activity", "Activity", 1], ["chat", "Chat", 1], ["processes", "Processes"], ["storage", "Storage"], ["inventory", "Inventory"],
["incidents", "Incidents"], ["rules", "Rules & Notebook"], ["protected", "Protected"], ["audit", "Audit"], ["settings", "Settings"]];
function buildNav() {
const nav = $("#nav");
nav.replaceChildren(
...NAV.map(([id, t, pri]) => h("a", { href: "#/" + id, class: pri ? "" : "sec", "data-p": id }, h("span", { text: t }), id === "incidents" ? h("span", { class: "cnt", id: "ninc" }) : null)),
h("a", { href: "#/overview", class: "m-only", id: "nneeds" }, h("span", { text: "Needs you" }), h("span", { class: "cnt", id: "nneeds-n" })),
h("button", { class: "m-only", id: "more", "aria-expanded": "false", onclick: () => { const o = nav.classList.toggle("open"); $("#more").setAttribute("aria-expanded", o); }, "aria-label": "More sections" }, ic("more"), h("span", { text: "More" })),
h("div", { class: "brk" }),
h("div", { class: "foot" }, h("span", { id: "ver", text: "v" + (S.session && S.session.version || "") }), " · ", h("button", { class: "btn link sm", id: "themebtn", onclick: cycleTheme, text: "Theme" })));
}
async function cycleTheme() {
const next = themePref === "dark" ? "light" : themePref === "light" ? "system" : "dark";
applyTheme(next); localStorage.setItem("theme", next);
toast("Theme: " + next);
saveSettings({ ui: { theme: next } }).catch(() => {});
}
async function loadSettings() {
const res = {};
try {
S.settings = await get("/api/settings", { res }); S.etag = res.etag;
const t = S.settings && S.settings.ui && S.settings.ui.theme;
if (t) { localStorage.setItem("theme", t); applyTheme(t); }
} catch (_) { }
}
async function saveSettings(patch) {
const res = {};
const r = await api("PUT", "/api/settings", patch, { ifMatch: S.etag || undefined, res });
S.settings = r; if (res.etag) S.etag = res.etag;
return r;
}
let lastHl = null;
function renderTop() {
const hl = S.headline || { status: "info", text: "Loading…" }, hd = $("#headline");
if (lastHl !== hl.status) { hd.replaceChildren(ic(STAT[hl.status] ? hl.status : "info", "s-" + (STAT[hl.status] ? hl.status : "info")), h("span", {})); lastHl = hl.status; }
setText(hd.lastChild, hl.text);
const b = S.brain || {}, bs = BRAIN[b.state] || BRAIN.unavailable, pill = $("#brainpill");
if (pill._s !== b.state) { pill.className = "badge s-" + bs[0]; pill.replaceChildren(ic(bs[0]), h("span", { text: bs[1] })); pill._s = b.state; }
const run = b.state === "thinking" || b.state === "acting" || !!b.run_id, stop = $("#stop");
stop.disabled = !run || !!S.stopping; setText(stop.lastChild, S.stopping ? " Stopping…" : " Stop");
const m = S.mode.mode, sel = $("#mode");
if (!sel.options.length) for (const [v, t] of [["observe", "Observe"], ["assist", "Assist"], ["autopilot", "Autopilot"], ["paused", "Paused"]]) sel.append(h("option", { value: v, text: t }));
sel.value = m; sel.disabled = m === "paused"; sel.options[3].hidden = m !== "paused";
const pb = $("#pause"); pb.replaceChildren(ic(m === "paused" ? "play" : "pause"), " ", h("span", { text: m === "paused" ? "Resume" : "Pause" }));
const n = pendingList().length;
setText($("#needs-n"), String(n)); $("#needs").classList.toggle("on", n > 0); setText($("#nneeds-n"), n ? String(n) : "");
document.title = (n ? "(" + n + ") " : "") + "Mac Commander";
setText($("#ninc"), S.incidents.size ? String(S.incidents.size) : "");
renderBanners();
}
let bkey = "";
function renderBanners() {
const out = [], m = S.mode, b = S.brain || {};
if (m.mode === "paused") out.push(["off", m.paused_by === "file" ? "Paused by file. Delete the file or resume here." : "Paused. Nothing will run. Resume to continue.", ["Resume", resumeDialog]]);
if (S.conn === "down") out.push(["warn", "Reconnecting…"]);
if (b.state === "unavailable") out.push(["off", "Claude is unavailable" + (b.reason ? " (" + b.reason + ")" : "") + ". Detectors still run." + (b.retry_at ? " Retry at " + hm(b.retry_at) + "." : "")]);
if (S.privLock && new Date(S.privLock) > nowMs()) out.push(["crit", "Privileged actions locked until " + hm(S.privLock)]);
if (!S.protReady) out.push(["warn", "Computing the protected set. Destructive actions stay disabled until it is ready."]);
if (S.banner) out.push(["info", typeof S.banner === "string" ? S.banner : S.banner.text]);
const key = out.map(o => o[1]).join("|") + S.conn;
if (key === bkey) return;
bkey = key;
$("#banner").replaceChildren(...out.map(([st, t, act]) => h("div", { class: "banner", role: "status" }, ic(st), h("span", { text: t }), act ? h("button", { class: "btn sm", onclick: act[1], text: act[0] }) : null)));
}
async function resumeDialog() {
const prev = S.mode.previous && S.mode.previous !== "paused" ? S.mode.previous : "assist";
const sel = h("select", {}, ["observe", "assist"].map(v => h("option", { value: v, text: v[0].toUpperCase() + v.slice(1), selected: v === (prev === "autopilot" ? "assist" : prev) })));
const n = pendingList().length;
const ok = await modal("Resume Commander?", [h("p", { text: "Resume in " + (prev === "autopilot" ? "Assist" : prev) + " mode? " + (n ? n + " approval" + (n > 1 ? "s are" : " is") + " still pending." : "Nothing is pending.") }), field("Mode", sel)], [{ t: "Cancel", v: false }, { t: "Resume", v: true, primary: true }]);
if (ok === true) setMode(sel.value);
}
async function setMode(mode) {
try { const r = await withStep(() => post("/api/mode", { mode })); S.mode = { mode: r.mode, previous: r.previous, paused_by: r.paused_by }; emit("mode", S.mode); }
catch (e) { if (e.code !== "stepup_required") bad(e, 1); renderTop(); }
}
async function stopRun() {
S.stopping = true; renderTop();
try { await post("/api/brain/stop", {}); } catch (e) { S.stopping = false; bad(e, 1); }
renderTop();
setTimeout(() => { if (S.stopping) { S.stopping = false; renderTop(); } }, 5000);
}
function wireTop() {
$("#stop").onclick = stopRun;
$("#pause").onclick = () => S.mode.mode === "paused" ? resumeDialog() : setMode("paused");
$("#mode").onchange = e => setMode(e.target.value);
$("#chatbtn").onclick = () => drawerOpen ? closeDrawer() : openDrawer();
$("#needs").onclick = () => { if (location.hash === "#/overview" || !location.hash) { const b = $("#needs-block"); if (b) b.scrollIntoView({ block: "start" }); } };
$("#scrim").onclick = closeDrawer;
for (const ev of ["metrics", "brain", "mode", "approval", "snapshot", "conn", "incident", "lock", "resync"]) on(ev, renderTop);
}

/* router */
function mkCtx() {
const offs = [];
return {
on: (n, f) => { offs.push(on(n, f)); },
every: (ms, f) => { const id = setInterval(() => { if (!document.hidden) f(); }, ms); offs.push(() => clearInterval(id)); },
use: f => { offs.push(f); },
dispose: () => { for (const f of offs.splice(0)) { try { f(); } catch (_) { } } },
};
}
const ROUTES = {};
let cur = null;
function parseHash() {
const [p, q] = location.hash.replace(/^#\/?/, "").split("?");
return { parts: (p || "").split("/").filter(Boolean).map(decodeURIComponent), q: new URLSearchParams(q || "") };
}
const go = p => { location.hash = "#/" + p; };
function route() {
if (!S.running) return;
if (cur) { cur.dispose(); cur = null; }
hideTip();
const r = parseHash(), name = r.parts[0] || localStorage.getItem("lastRoute") || "overview";
const fn = ROUTES[name], root = $("#view");
if (!fn || !r.parts[0]) { location.replace("#/" + (fn ? name : "overview")); return; }
S.page = name; hint();
root.replaceChildren();
const ctx = mkCtx(); cur = ctx;
for (const a of $("#nav").querySelectorAll("a[data-p]")) { if (a.dataset.p === name) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); }
$("#nav").classList.remove("open");
if (name !== "setup" && name !== "chat") localStorage.setItem("lastRoute", name);
if (name === "chat" && drawerOpen) closeDrawer(true);
fn(root, ctx, r);
toTop(); scrollTo(0, 0);
}
addEventListener("hashchange", route);

/* chat drawer */
let drawerOpen = false, drawerOpener = null, drawerDispose = null;
function openDrawer() {
if (parseHash().parts[0] === "chat") { const t = $("#view textarea"); if (t) t.focus(); return; }
if (drawerOpen) return;
drawerOpen = true; drawerOpener = document.activeElement;
const d = $("#drawer");
const body = h("div", { class: "chat" });
d.replaceChildren(h("div", { class: "dh" }, H2("Chat"), h("button", { class: "btn sm", onclick: () => closeDrawer(), "aria-label": "Close chat", text: "✕" })), body);
drawerDispose = mountChat(body);
d.inert = false; d.classList.add("open"); $("#scrim").hidden = false;
$("#chatbtn").setAttribute("aria-expanded", "true");
setTimeout(() => { const t = d.querySelector("textarea"); if (t) t.focus(); }, 30);
}
function closeDrawer(noFocus) {
if (!drawerOpen) return;
drawerOpen = false;
const d = $("#drawer");
d.classList.remove("open"); d.inert = true; $("#scrim").hidden = true;
$("#chatbtn").setAttribute("aria-expanded", "false");
if (drawerDispose) { drawerDispose(); drawerDispose = null; }
setTimeout(() => { if (!drawerOpen) d.replaceChildren(); }, 250);
if (!noFocus && drawerOpener && drawerOpener.isConnected) drawerOpener.focus();
}

/* keyboard */
let gPending = 0;
const GK = { o: "overview", a: "activity", p: "processes", s: "storage", v: "inventory", i: "incidents", r: "rules", t: "protected", l: "audit", ",": "settings" };
function keyHelp() {
const rows = [["g then o a p s v i r t l ,", "Overview, Activity, Processes, Storage, Inventory, Incidents, Rules, Protected, Audit log, Settings"], ["/", "Open chat and focus the input"], ["esc", "Close the drawer or dialog, clear a search"], ["j / k", "Move down or up in the focused list or table"], ["Enter", "Open the focused row"], ["t", "On a focused chart: toggle table view"], ["?", "This help"]];
modal("Keyboard shortcuts", [h("dl", { class: "kv" }, rows.map(([k, v]) => [h("dt", { class: "mono", text: k }), h("dd", { text: v })]))], [{ t: "Close", v: true, primary: true }]);
}
document.addEventListener("keydown", e => {
if (e.key === "Escape") {
if ($("#dlg").open) return;
const s = document.activeElement;
if (s && s.type === "search" && s.value) { s.value = ""; s.dispatchEvent(new Event("input")); return; }
if (drawerOpen) closeDrawer(); return;
}
if (!S.running || e.metaKey || e.ctrlKey || e.altKey) return;
const t = e.target, tag = t.tagName;
if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || t.isContentEditable || $("#dlg").open) return;
if (gPending) { clearTimeout(gPending); gPending = 0; const r = GK[e.key]; if (r) { e.preventDefault(); go(r); } return; }
if (e.key === "g") { gPending = setTimeout(() => { gPending = 0; }, 1000); return; }
if (e.key === "/") { e.preventDefault(); openDrawer(); return; }
if (e.key === "?") { keyHelp(); return; }
if (e.key === "j" || e.key === "k") {
const rows = [...$("#view").querySelectorAll("[data-row]")];
if (!rows.length) return;
const i = rows.indexOf(t.closest("[data-row]")), n = e.key === "j" ? Math.min(rows.length - 1, i + 1) : Math.max(0, i < 0 ? 0 : i - 1);
rows[n].tabIndex = 0; rows[n].focus(); e.preventDefault();
} else if (e.key === "Enter" && t.dataset && t.dataset.row !== undefined) t.click();
else if (e.key === "t" && t.tagName === "CANVAS") { }
});

/* 1 s tick: countdowns, staleness */
setInterval(() => {
if (document.hidden || !S.running) return;
for (const el of document.querySelectorAll(".exp")) { const t = el.dataset.t; if (t) setText(el, leftTxt(t)); }
const stale = S.mAt && Date.now() - S.mAt > 6000;
for (const el of document.querySelectorAll(".live")) el.classList.toggle("stale", !!stale);
if (S.privLock && new Date(S.privLock) <= nowMs()) { S.privLock = null; renderBanners(); emit("lock"); }
emit("tick");
}, 1000);

/* ------------------------------------------------------------ views: overview, metric history, processes */
const sp = s => s.split(TH);
const PRESS = { normal: ["ok", "Normal"], warn: ["warn", "Elevated"], critical: ["crit", "Critical"] };
const THS = { nominal: "ok", fair: "info", serious: "warn", critical: "crit" };
function mkTile(id, label, sparkIds, names) {
const v = h("span", { class: "v" }, h("span", { class: "vv", text: "–" }), h("span", { class: "u" }));
const bslot = h("span", {}), sub = h("div", { class: "sub", text: " " });
const el = h("button", { class: "tile", type: "button", "data-t": id, onclick: () => go("overview/metric/" + id) }, h("span", { class: "lbl" }, h("span", { text: label }), bslot), v, sub);
let chart = null;
if (sparkIds) { chart = new Chart({ series: sparkIds.map(i => HS[i]), max: MET[id].max, fmt: MET[id].fmt, label, names, xwin: 300, fill: false }); el.append(chart.cv); chart.cv.tabIndex = -1; }
let bs = "";
return { el, chart, set(val, unit, s, b) {
setText(v.firstChild, val); setText(v.lastChild, unit ? " " + unit : ""); setText(sub, s || " ");
const k = b ? b[0] + b[1] : "";
if (k !== bs) { bs = k; bslot.replaceChildren(b ? badge(b[0], b[1]) : ""); }
el.setAttribute("aria-label", label + " " + val + (unit ? " " + unit : "") + (b ? ", " + b[1] : "") + ". Open history");
if (chart) chart.touch();
} };
}
ROUTES.overview = (root, ctx, r) => {
if (r.parts[1] === "metric" && MET[r.parts[2]]) return metricView(root, ctx, r.parts[2]);
const hl = h("h1", {}), upd = h("span", { class: "cap", id: "upd" });
root.classList.add("live");
const tiles = {
cpu: mkTile("cpu", "CPU", ["cpu"]), mem: mkTile("mem", "Memory", ["mem_used"]), swap: mkTile("swap", "Swap", ["swap_used"]), disk: mkTile("disk", "Disk free", ["disk_free"]),
net: mkTile("net", "Network", ["net_down", "net_up"], ["down", "up"]), gpu: mkTile("gpu", "GPU", ["gpu"]), thermal: mkTile("thermal", "Thermal"), self: mkTile("self", "Commander", ["self_rss"]),
};
const needsBox = h("div", { class: "list-cards", s: { display: "flex", "flex-direction": "column", gap: "8px" } });
const needs = h("section", { class: "sec", id: "needs-block" }, h("h2", { id: "needs-h", text: "Needs you" }), needsBox);
const incBox = h("div", {}), actBox = h("div", {}), topBox = h("div", {});
root.append(h("div", { class: "pagehead" }, hl, h("span", { class: "grow", s: { flex: 1 } }), upd), needs,
h("div", { class: "tiles" }, Object.values(tiles).map(t => t.el)),
h("section", { class: "sec" }, h("div", { class: "sechead" }, h("h2", { id: "inc-h", text: "Open incidents" }), h("a", { href: "#/incidents", text: "all →" })), incBox),
h("section", { class: "sec" }, h("div", { class: "sechead" }, H2("Activity"), h("a", { href: "#/activity", text: "View all →" })), actBox),
h("section", { class: "sec" }, H2("Top by memory"), topBox));

const paintHead = () => {
const x = S.headline || { status: "info", text: "…" };
hl.replaceChildren(ic(STAT[x.status] ? x.status : "info", "s-" + (STAT[x.status] ? x.status : "info")), " ", x.text);
setText(upd, S.mAt ? "updated " + ago(Date.now() - S.mAt) : "");
};
const paintTiles = () => {
const m = S.m; if (!m || document.hidden) return;
const c = m.cpu, me = m.mem, sw = m.swap, d = m.disk, n = m.net;
tiles.cpu.set(pc(c.total).split(TH)[0], "%", "load " + (c.load1 ?? 0).toFixed(1) + " · user " + pc(c.user, 0) + " · sys " + pc(c.sys, 0));
const pr = PRESS[me.pressure] || PRESS.normal, [mv, mu] = sp(fb(me.used));
tiles.mem.set(mv, mu, "of " + fb(me.total) + " · wired " + fb(me.wired), pr);
const [sv, su] = sp(fb(sw.used));
tiles.swap.set(sv, su, sw.in_ps || sw.out_ps ? "in " + rate(sw.in_ps) + " · out " + rate(sw.out_ps) : sw.total ? "of " + fb(sw.total) : "not in use");
const [dv, du] = sp(fb(d.free));
tiles.disk.set(dv, du, (d.total ? Math.round((1 - d.free / d.total) * 100) : 0) + TH + "% used · " + fb(d.total));
const [nv, nu] = sp(rate(n.down_bps));
tiles.net.set("↓" + nv, nu, "↑ " + rate(n.up_bps) + " · disk r " + rate(d.read_bps) + " w " + rate(d.write_bps));
tiles.gpu.set(pc(m.gpu).split(TH)[0], "%", "");
const tn = m.thermal || "unknown";
tiles.thermal.set(tn[0].toUpperCase() + tn.slice(1), "", "", [THS[tn] || "info", tn === "nominal" ? "Normal" : tn === "unknown" ? "Unknown" : tn[0].toUpperCase() + tn.slice(1)]);
const [rv, ru] = sp(fb(m.self.commanderd_rss));
tiles.self.set(rv, ru, "cpu " + pc(m.self.cpu, 1) + " · claude: " + (BRAIN[S.brain.state] || BRAIN.unavailable)[1].toLowerCase());
};
const paintNeeds = cardList(needsBox, a => a.status === "pending" || (a._fin && Date.now() - a._fin < 60000), true);
const paintNeedsH = () => { const n = pendingList().length; setText($("#needs-h"), n ? "Needs you (" + n + ")" : "Needs you"); if (!needsBox.children.length) needsBox.replaceChildren(muted("Nothing needs you.")); needs.classList.toggle("none", !n); };
const paintInc = () => {
const l = [...S.incidents.values()].slice(0, 3);
setText($("#inc-h"), "Open incidents (" + S.incidents.size + ")");
incBox.replaceChildren(l.length ? plist(l.map(i => row(sevBadge(i.severity), h("a", { href: "#/incidents/" + enc(i.id), text: i.title }), cap(i.state), cap(i.updated ? hm(i.updated) : "")))) : muted("No incidents. Detectors are running."));
};
const paintAct = () => {
const l = S.activity.slice().sort((a, b) => new Date(b.ts) - new Date(a.ts)).slice(0, 5);
actBox.replaceChildren(l.length ? plist(l.map(it => row(h("span", { class: "cap num", text: hm(it.ts, true) }), h("span", { s: { flex: 1, "min-width": "0" }, text: it.title + (it.summary ? " → " + it.summary : "") }), sbadge(it.status)))) : muted(NOACT));
};
const paintTop = rows => {
const l = (rows || []).slice(0, 5), mx = Math.max(1, ...l.map(p => p.mem || 0));
topBox.replaceChildren(l.length ? h("div", { class: "bars" }, l.map(p => bar(p.name, p.protected ? "protected" : "", (p.mem || 0) / mx, fb(p.mem), p.name + " · pid " + p.pid + " · " + fb(p.mem) + " · cpu " + pc(p.cpu) + (p.protected ? " · protected: " + p.protected : "")))) : muted("No process data yet."));
};
const fetchTop = () => get("/api/processes?sort=mem&limit=5").then(d => paintTop(d.rows)).catch(() => {});
paintHead(); paintTiles(); paintNeedsH(); paintInc(); paintAct(); paintTop(S.snap && S.snap.top); fetchTop();
let q = 0;
const later = () => { if (!q) q = requestAnimationFrame(() => { q = 0; paintHead(); paintTiles(); paintNeeds(); paintNeedsH(); paintInc(); paintAct(); }); };
for (const e of ["metrics", "brain", "approval", "incident", "snapshot", "visible", "tick", "mode"]) ctx.on(e, e === "tick" ? paintHead : later);
ctx.on("activity", later); ctx.on("resync", () => { later(); fetchTop(); });
ctx.every(10000, fetchTop);
ctx.use(() => { for (const t of Object.values(tiles)) if (t.chart) t.chart.dispose(); if (q) cancelAnimationFrame(q); });
};

function metricView(root, ctx, id) {
const def = MET[id];
const ranges = ["5m", "1h", "24h", "7d", "30d", "90d"];
let range = "5m", panel = null, th = null;
const body = h("div", {}), stats = h("p", { class: "muted" });
const chips = h("div", { class: "chips", role: "group", "aria-label": "Range" }, ranges.map(rg => h("button", { class: "chip", type: "button", "aria-pressed": rg === range, onclick: () => { range = rg; for (const c of chips.children) c.setAttribute("aria-pressed", c.textContent === rg); run(); }, text: rg })));
root.append(h("div", { class: "pagehead" }, h("a", { href: "#/overview", text: "← Overview" }), h("h1", { text: def.label + " history" }), h("span", { class: "grow", s: { flex: 1 } }), chips), body, stats);
const run = load(body, () => get("/api/metrics?series=" + def.ids.join(",") + "&range=" + range), (r, box) => {
if (panel) panel.chart.dispose();
th = r.thresholds || {};
const m = seriesMap(r), series = def.ids.map(i => { const s = new Ser(2000), x = m[i]; if (x && x.v) s.set(x.t0, x.step || 1, x.v); return s; });
panel = chartPanel({ series, label: def.label, names: def.names, fmt: def.fmt, max: def.max, range: "last " + range, thresholds: () => {
const t = th[def.ids[0]], out = [];
if (t && t.warn_gb) out.push({ v: t.warn_gb * 1e9, label: "warn " + t.warn_gb + " GB", c: "warn" });
if (t && t.warn_pct != null) out.push({ v: t.warn_pct, label: "warn " + t.warn_pct + "%", c: "warn" });
return out;
} });
box.append(panel.el);
const vals = series[0].v.filter(v => v != null);
setText(stats, vals.length ? "min " + def.fmt(Math.min(...vals)) + " · avg " + def.fmt(vals.reduce((a, b) => a + b, 0) / vals.length) + " · max " + def.fmt(Math.max(...vals)) : "No data for this range yet.");
});
ctx.every(10000, () => { if (range === "5m") run(); });
ctx.use(() => { if (panel) panel.chart.dispose(); });
}

/* processes */
const ENERGY = { low: 0, medium: 1, high: 2 };
ROUTES.processes = (root, ctx) => {
const st = { key: "mem", dir: -1 }, rows = new Map(), open = { k: null };
let data = [], lastSse = 0, limit = +localStorage.getItem("procs") || 25, q = "";
const COLS = [{ t: "Name", key: "name" }, { t: "PID", key: "pid", num: 1 }, { t: "CPU %", key: "cpu", num: 1 }, { t: "Memory", key: "mem", num: 1 }, { t: "Disk R/W", key: "disk", num: 1, cls: "hm" }, { t: "Energy", key: "energy", cls: "hm" }];
const head = sortable(COLS, st, () => { if ([...sortSel.options].some(o => o.value === st.key)) { sortSel.value = st.key; fetchRows(); } else paint(); });
const tbody = h("tbody", {});
const live = h("span", { class: "cap" });
const sortSel = h("select", { "aria-label": "Sort", onchange: e => { st.key = e.target.value; st.dir = st.key === "name" ? 1 : -1; fetchRows(); } }, [["cpu", "CPU"], ["mem", "Memory"], ["disk", "Disk"], ["energy", "Energy"]].map(([v, t]) => h("option", { value: v, text: t, selected: v === st.key })));
const limSel = h("select", { "aria-label": "Rows", onchange: e => { limit = +e.target.value; localStorage.setItem("procs", limit); S.procsLimit = limit; hint(); fetchRows(); } }, [10, 25, 50, 100].map(n => h("option", { value: n, text: "Top " + n, selected: n === limit })));
const search = h("input", { type: "search", placeholder: "search…", "aria-label": "Search processes", oninput: e => { q = e.target.value.toLowerCase(); paint(); } });
S.procsLimit = limit;
const wrap = h("div", { class: "twrap live" }, h("table", {}, h("thead", {}, head), tbody));
const msg = h("div", {});
root.append(h("div", { class: "pagehead" }, h("h1", { text: "Processes" }), h("span", { class: "grow", s: { flex: 1 } }), h("label", { class: "row lbl" }, "Sort ", sortSel), h("label", { class: "row lbl" }, "Show ", limSel), search, live), msg, wrap);
const val = p => ({ name: (p.name || "").toLowerCase(), pid: p.pid, cpu: p.cpu, mem: p.mem, disk: (p.disk_r || 0) + (p.disk_w || 0), energy: ENERGY[p.energy] ?? -1 })[st.key];
const key = p => p.pid + "/" + p.start;
function cells(p) { return [h("td", {}, p.protected ? ic("shield", "s-info") : null, p.protected ? " " : "", h("span", { text: p.name }), p.protected ? cap("  Protected: " + p.protected) : null), h("td", { class: "num", text: p.pid }), h("td", { class: "num", text: (+p.cpu).toFixed(1) }), h("td", { class: "num", text: fb(p.mem) }), h("td", { class: "num hm", text: fb(p.disk_r).replace(TH, "") + "/" + fb(p.disk_w).replace(TH, "") + "/s" }), h("td", { class: "hm", text: p.energy || "" })]; }
function paint() {
markSort(head, st);
const l = data.filter(p => !q || (p.name || "").toLowerCase().includes(q) || String(p.pid).includes(q)).sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * st.dir; });
const seen = new Set(), out = [];
for (const p of l) {
const k = key(p); seen.add(k);
let tr = rows.get(k);
if (!tr) { tr = h("tr", { "data-row": "", tabindex: "-1", onclick: () => toggle(tr) }); rows.set(k, tr); tr.append(...cells(p)); }
else { const c = tr.children; setText(c[1], String(p.pid)); setText(c[2], (+p.cpu).toFixed(1)); setText(c[3], fb(p.mem)); setText(c[4], fb(p.disk_r).replace(TH, "") + "/" + fb(p.disk_w).replace(TH, "") + "/s"); setText(c[5], p.energy || ""); }
tr._p = p; out.push(tr);
if (open.k === k && tr._d) out.push(tr._d);
}
for (const [k, tr] of rows) if (!seen.has(k)) { rows.delete(k); if (open.k === k) open.k = null; }
tbody.replaceChildren(...out);
if (!out.length) tbody.replaceChildren(h("tr", {}, h("td", { colspan: 6, class: "wrap muted", text: data.length ? "No processes match." : "Waiting for process data…" })));
}
async function toggle(tr) {
const p = tr._p, k = key(p);
if (open.k === k) { open.k = null; if (tr._d) tr._d.remove(); return; }
if (open.k) { const o = rows.get(open.k); if (o && o._d) o._d.remove(); }
open.k = k;
const d = tr._d = h("tr", { class: "detail" }, h("td", { colspan: 6 }, h("div", { class: "skel" })));
tr.after(d);
try { const x = await get("/api/processes/" + p.pid + "?start=" + enc(p.start)); d.firstChild.replaceChildren(detail(p, x)); }
catch (e) { d.firstChild.replaceChildren(errState(e.status === 404 ? Object.assign(e, { message: "That process has already exited." }) : e)); }
}
function detail(p, x) {
const prot = x.protected || p.protected;
const kv = h("dl", { class: "kv" });
const kvr = (k, v) => { if (v != null && v !== "") kv.append(h("dt", { text: k }), h("dd", { class: k === "Path" ? "mono" : null, text: v })); };
kvr("Path", x.path); kvr("Signature", x.signature ? (x.signature.team || "") + (x.signature.valid === false ? " (invalid)" : x.signature.valid ? " (valid)" : "") : null);
kvr("Parent", (x.parent_chain || []).map(c => typeof c === "string" ? c : c.name + " (pid " + c.pid + ")").join(" › "));
kvr("Started", x.started ? hm(x.started, true) : null); kvr("Threads", x.threads); kvr("Ports", (x.ports || []).length ? x.ports.join(", ") : "none");
const acts = h("div", { class: "row", s: { "margin-top": "8px" } });
if (prot) acts.append(ic("shield", "s-info"), h("span", { text: "Protected: " + prot }));
else {
const a = x.actions || {};
if (a.quit !== "refused") acts.append(h("button", { class: "btn", onclick: () => act(p, "app_quit"), disabled: !S.protReady || null, text: a.quit === "needs_approval" ? "Request quit" : "Quit" }));
if (a.force_quit !== "refused") acts.append(h("button", { class: "btn", disabled: !S.protReady || null, onclick: async () => { if (await ask("Force quit " + p.name + "?", "Unsaved work in this process is lost. This will be proposed to policy; it may ask for approval.", "Force quit")) act(p, "app_force_quit"); }, text: "Force quit…" }));
}
return h("div", {}, kv, acts);
}
async function act(p, tool) {
try {
const r = await post("/api/actions", { tool, params: { pid: p.pid, start: p.start, name: p.name }, reason: "from Processes" });
if (r.status === "pending_approval" && r.approval) { setApproval(r.approval); toast("Approval needed: " + r.approval.title, { action: { label: "View", href: "#/overview" } }); }
else toast(tool === "app_quit" ? "Quit requested for " + p.name : "Done");
} catch (e) { toast(e.status === 404 ? "That process has already exited." : e.code === "protected" ? "Protected: refused by policy." : errMsg(e), { level: "warn" }); }
}
function fetchRows() {
return get("/api/processes?sort=" + st.key + "&limit=" + limit).then(d => { data = d.rows || []; setText(live, "● live 5 s"); msg.replaceChildren(); paint(); }).catch(e => { msg.replaceChildren(errState(e.status === 503 ? Object.assign(e, { message: "Process sampling is unavailable" }) : e, fetchRows)); });
}
fetchRows();
ctx.on("procs", d => { if (st.key !== "cpu" || document.hidden) return; lastSse = Date.now(); data = (d.rows || []).slice(0, limit); paint(); });
ctx.every(5000, () => { if (Date.now() - lastSse > 7000) fetchRows(); });
ctx.on("visible", fetchRows); ctx.on("resync", fetchRows);
ctx.use(() => { S.procsLimit = 25; });
};

/* ------------------------------------------------------------ storage, inventory */
const tierTag = t => h("span", { class: "tag", text: t });
async function actionResult(r, done) {
if (r && r.status === "pending_approval" && r.approval) { setApproval(r.approval); toast("Approval needed: " + r.approval.title, { action: { label: "Review", href: "#/overview" } }); }
else toast(done || "Done", { level: "ok" });
}
ROUTES.storage = (root, ctx) => {
const box = h("div", { class: "live col" });
root.append(h("h1", { text: "Storage" }), box);
let scanJob = null;
const run = load(box, () => get("/api/storage"), (d, b) => {
const charts2 = [];
ctx.use(() => charts2.forEach(c => c.dispose()));
for (const v of d.volumes || []) {
const used = v.total - v.free, freePct = v.total ? v.free / v.total * 100 : 0, st = freePct < 8 ? "crit" : freePct < 15 ? "warn" : "ok";
const sec = h("section", { class: "sec" }, row(H2(v.name + " volume"), h("span", { class: "num", text: fb(used) + " / " + fb(v.total) + " used · " + fb(v.free) + " free (" + freePct.toFixed(0) + TH + "%)" }), badge(st, st === "ok" ? "OK" : st === "warn" ? "Low" : "Critical")),
h("div", { class: "vol", role: "img", "aria-label": v.name + " " + Math.round(v.used_pct ?? (used / v.total * 100)) + " percent used" }, h("div", { class: "fill" + (st === "ok" ? "" : " " + st), s: { "--w": (v.used_pct ?? used / v.total * 100) + "%" } })));
if (v.trend_7d && v.trend_7d.v && v.trend_7d.v.length) {
const s = new Ser(2000); s.set(v.trend_7d.t0, v.trend_7d.step || 3600, v.trend_7d.v);
const c = new Chart({ series: [s], fmt: fb, label: "Free space, 7 days", range: "last 7 days", max: v.total }); c.cv.classList.add("trend");
charts2.push(c); sec.append(row(cap("free space, 7 days"), c.cv));
}
b.append(sec);
}
const rec = d.reclaimable || [], tot = rec.reduce((a, c) => a + (c.bytes || 0), 0), mx = Math.max(1, ...rec.map(c => c.bytes || 0));
const chosen = new Set(rec.filter(c => c.tier === "T1" && !c.blocked).map(c => c.id));
const cleanBtn = h("button", { class: "btn primary", onclick: clean, text: "Clean selected…" });
const list = plist();
const upd = () => { cleanBtn.disabled = !chosen.size || !S.protReady || S.mode.mode === "paused"; };
for (const c of rec) {
const ck = h("input", { type: "checkbox", checked: chosen.has(c.id), disabled: !!c.blocked, "aria-label": "Select " + c.name, onchange: e => { e.target.checked ? chosen.add(c.id) : chosen.delete(c.id); upd(); } });
list.append(h("div", { class: "bar cat" }, ck, h("span", { class: "n", text: c.name, title: (c.sample || []).join("\n") }), h("div", { class: "track" }, h("div", { class: "fill", s: { "--w": (c.bytes / mx * 100) + "%" } })), h("span", { class: "num", text: fb(c.bytes) }), row(tierTag(c.tier), cap(c.blocked ? "Blocked: " + c.blocked : c.regenerates ? "regenerates" : (c.items || 0) + " items"))));
}
b.append(h("section", { class: "sec" }, h("div", { class: "sechead" }, H2("Reclaimable"), h("span", { class: "muted", text: rec.length ? fb(tot) + " across " + rec.length + " categories" : "" }), cleanBtn), rec.length ? list : muted("Nothing reclaimable found." + (d.scan && d.scan.last ? " Last scan " + hm(d.scan.last) + "." : ""))));
upd();
async function clean() {
const ids = [...chosen];
try {
const p = await post("/api/storage/clean", { category_ids: ids, dry_run: true });
const pv = p.preview || {};
const ok = await modal("Clean " + ids.length + " categor" + (ids.length > 1 ? "ies" : "y") + "?", [
muted("Preview only so far. Nothing has been removed."),
h("div", { class: "twrap" }, h("table", {}, h("tbody", {}, (pv.groups || []).map(g => h("tr", {}, h("td", { text: g.id + (g.paths && g.paths[0] ? " · " + g.paths[0] : "") }), h("td", { class: "num", text: fb(g.bytes) }), h("td", {}, tierTag(g.tier))))))),
h("p", { class: "num", text: "Total " + fb(pv.total_bytes) }), (pv.refused || []).length ? h("p", { class: "s-warn", text: "Refused: " + (pv.refused || []).map(x => typeof x === "string" ? x : x.id || x.reason).join(", ") }) : null,
], [{ t: "Cancel", v: false }, { t: "Clean " + fb(pv.total_bytes), v: true, primary: true }]);
if (ok !== true) return;
const r = await post("/api/storage/clean", { category_ids: ids, dry_run: false });
actionResult(r, "Cleaning started"); setTimeout(run, 1500);
} catch (e) { bad(e, 1); }
}
const q = d.quarantine;
if (q) b.append(h("section", { class: "sec" }, H2("Quarantine"), h("p", { text: fb(q.bytes) + " in " + (q.batches || 0) + " batches · never purged automatically." }), q.notice ? h("p", { class: "s-warn", text: "Quarantine holds " + fb(q.bytes) + ". Review and purge what you no longer need." }) : null));
const path = h("input", { type: "text", value: "~/", "aria-label": "Path", class: "w200" });
const depth = h("select", { "aria-label": "Depth" }, [1, 2, 3, 4].map(n => h("option", { value: n, text: "depth " + n, selected: n === 2 })));
const minsz = h("select", { "aria-label": "Minimum size" }, [[1e8, "100 MB"], [5e8, "500 MB"], [1e9, "1 GB"], [5e9, "5 GB"]].map(([v, t]) => h("option", { value: v, text: "min " + t, selected: v === 5e8 })));
const out = h("div", {}), prog = h("span", { class: "cap" }), cancel = h("button", { class: "btn", hidden: true, text: "Cancel" }), scanBtn = h("button", { class: "btn", text: "Scan" });
scanBtn.onclick = async () => {
try { const r = await post("/api/storage/scan", { path: path.value, depth: +depth.value, min_size: +minsz.value }); scanJob = r.job; out.replaceChildren(); cancel.hidden = false; scanBtn.disabled = true; poll(); }
catch (e) { out.replaceChildren(h("p", { class: "s-crit", text: e.status === 422 ? "That path can't be scanned: " + e.message : errMsg(e) })); }
};
cancel.onclick = async () => { if (scanJob) { try { await api("DELETE", "/api/storage/scan/" + scanJob); } catch (_) { } } };
async function poll() {
if (!scanJob || !out.isConnected) return;
try {
const r = await get("/api/storage/scan/" + scanJob), items = (r.items || []).slice(0, 100), mx2 = Math.max(1, ...items.map(i => i.bytes));
setText(prog, r.state === "running" ? "● scanning " + Math.round((r.progress || 0) * 100) + "%" : r.state === "done" ? "Done" : r.state === "cancelled" ? "Cancelled" : "Failed");
out.replaceChildren(items.length ? h("div", { class: "bars" }, items.map(i => bar(i.path, "", i.bytes / mx2, fb(i.bytes), i.path))) : muted(r.state === "running" ? "Scanning in the background…" : "No items over the minimum size."));
if (r.state === "running") setTimeout(poll, 2000); else { scanJob = null; cancel.hidden = true; scanBtn.disabled = false; }
} catch (e) { out.replaceChildren(errState(e, poll)); scanBtn.disabled = false; }
}
ctx.use(() => { scanJob = null; });
b.append(h("section", { class: "sec" }, H2("Scan explorer"), row(path, depth, minsz, scanBtn, cancel, prog), h("div", { s: { "margin-top": "8px" } }, out)));
});
ctx.on("resync", run);
};

/* inventory (generic renderer: section item shapes are section specific) */
const IT = ["overview", "apps", "startup", "extensions", "network", "hardware", "security", "changes"];
const WORD = { ok: "ok", running: "ok", enabled: "ok", on: "ok", valid: "ok", signed: "ok", granted: "ok", loaded: "ok", info: "info", warn: "warn", warning: "warn", orphaned: "warn", off: "warn", missing: "warn", crit: "crit", critical: "crit", error: "crit", invalid: "crit", disabled: "info", unknown: "info" };
const DATEK = /(_at|^ts|date|seen|time|started|modified|updated|created)$/i;
function cellVal(k, v) {
if (v == null) return "–";
if (typeof v === "boolean") return v ? "yes" : "no";
if (typeof v === "number") return /bytes|size|mem|rss/i.test(k) ? fb(v) : /bps|rate/.test(k) ? rate(v) : num(v);
if (Array.isArray(v)) return v.map(x => isObj(x) ? JSON.stringify(x) : x).join(", ");
if (isObj(v)) return jstr(v, 120).replace(/\s+/g, " ");
if (typeof v === "string" && DATEK.test(k) && /^\d{4}-\d\d-\d\d/.test(v)) return hm(v);
return v;
}
function genCell(k, v) {
const w = typeof v === "string" ? WORD[v.toLowerCase()] : null;
if (w && /state|status|severity|level/i.test(k)) return h("td", {}, badge(w, v));
const t = cellVal(k, v), td = h("td", { class: typeof v === "number" ? "num" : "", text: t.length > 120 ? t.slice(0, 120) + "…" : t });
if (t.length > 40) td.title = t;
return td;
}
function genTable(items) {
const keys = [];
for (const it of items.slice(0, 40)) if (isObj(it)) for (const k of Object.keys(it)) if (!keys.includes(k) && k !== "id") keys.push(k);
const pri = ["name", "label", "title", "kind", "type", "owner", "state", "status", "version", "bundle_id", "value"];
keys.sort((a, b) => (pri.indexOf(a) < 0 ? 99 : pri.indexOf(a)) - (pri.indexOf(b) < 0 ? 99 : pri.indexOf(b)));
const cols = keys.slice(0, 7);
return h("div", { class: "twrap" }, h("table", {}, h("thead", {}, h("tr", {}, cols.map(k => h("th", { class: items.some(i => typeof i[k] === "number") ? "num" : "", text: k.replace(/_/g, " ") })))), h("tbody", {}, items.map(it => h("tr", {}, cols.map(k => genCell(k, it[k])))))));
}
ROUTES.inventory = (root, ctx, r) => {
const tab = IT.includes(r.parts[1]) ? r.parts[1] : "overview";
const tabs = h("nav", { class: "tabs", "aria-label": "Inventory sections" }, IT.map(t => h("a", { href: "#/inventory/" + t, "aria-current": t === tab ? "page" : null, text: t[0].toUpperCase() + t.slice(1) })));
const box = h("div", {}), meta = h("div", { class: "row" });
let items = [], next = null, q = "";
const search = h("input", { type: "search", placeholder: "search…", "aria-label": "Search", hidden: !["apps", "startup"].includes(tab), oninput: debounce(e => { q = e.target.value; fetchTab(); }, 300) });
root.append(h("div", { class: "pagehead" }, h("h1", { text: "Inventory" }), h("span", { class: "grow", s: { flex: 1 } }), search), tabs, meta, box);
function render(d) {
const its = d.items;
meta.replaceChildren();
if (tab !== "changes") {
meta.append(cap(d.collected_at ? "collected " + ago(nowMs() - new Date(d.collected_at)) + (d.source ? " · " + d.source : "") : ""),
h("button", { class: "btn sm", onclick: async e => { e.target.disabled = true; try { await post("/api/inventory/" + tab + "/refresh", {}); toast("Refreshing… (can take a minute)"); setTimeout(fetchTab, 3000); } catch (er) { toast(er.status === 429 ? "Refreshed less than a minute ago." : errMsg(er), { level: "warn" }); } e.target.disabled = false; }, text: "Refresh" }));
}
box.replaceChildren();
if (d.status === "unavailable") return box.append(empty("Unavailable: needs " + ((d.unavailable && d.unavailable.needs) || "a permission").replace(/_/g, " ") + ".", h("a", { href: "#/settings/permissions", text: "Open Permissions" })));
if (tab === "changes") return box.append(items.length ? plist(items.map(c => row(h("span", { class: "cap num", text: hm(c.ts) }), sevBadge(c.severity || "info"), h("span", { text: c.summary }), cap(c.section || "")))) : empty("No changes in the last 7 days."));
if (Array.isArray(its) && its.length) { box.append(isObj(its[0]) ? genTable(items) : h("ul", {}, items.map(x => h("li", { text: cellVal("", x) })))); }
else if (isObj(its)) box.append(h("dl", { class: "kv panel", s: { padding: "16px" } }, Object.entries(its).map(([k, v]) => [h("dt", { text: k.replace(/_/g, " ") }), h("dd", { text: cellVal(k, v) })])));
else box.append(empty(q ? "Nothing matches." : "Nothing listed in this section yet."));
if (next) box.append(h("button", { class: "btn", s: { "margin-top": "8px" }, onclick: () => fetchTab(true), text: "Load more" }));
}
let busy = 0;
function fetchTab(more) {
const url = tab === "changes" ? "/api/inventory/changes?" : "/api/inventory/" + tab + "?q=" + enc(q);
const cursor = more && next ? "&cursor=" + enc(next) : "";
const me = ++busy;
if (!more && !items.length) box.replaceChildren(h("div", { class: "skel" }));
return get(url + cursor).then(d => { if (me !== busy) return; items = more ? items.concat(d.items || []) : Array.isArray(d.items) ? d.items : []; next = d.next || null; render(Array.isArray(d.items) || !d.items ? { ...d, items: Array.isArray(d.items) ? items : d.items } : d); })
.catch(e => { if (me === busy) box.replaceChildren(errState(e, () => fetchTab())); });
}
fetchTab(); ctx.on("resync", () => fetchTab());
};

/* ------------------------------------------------------------ chat */
function safeUrl(u) { try { const x = new URL(u); return x.protocol === "http:" || x.protocol === "https:" ? x.href : null; } catch (_) { return null; } }
const INL = /`([^`\n]+)`|\*\*([^*\n]+)\*\*|\*([^*\n]+)\*|\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)|(https?:\/\/[^\s<>)\]]+)/g;
function link(href, label) { const u = safeUrl(href); return u ? h("a", { href: u, rel: "noopener noreferrer", target: "_blank", title: u, text: label || u }) : document.createTextNode(label || href); }
function mdInline(text, p) {
let i = 0, m; INL.lastIndex = 0;
while ((m = INL.exec(text))) {
if (m.index > i) p.append(text.slice(i, m.index));
if (m[1] != null) p.append(h("code", { text: m[1] }));
else if (m[2] != null) p.append(h("strong", { text: m[2] }));
else if (m[3] != null) p.append(h("em", { text: m[3] }));
else if (m[4] != null) p.append(link(m[5], m[4]));
else p.append(link(m[6]));
i = INL.lastIndex;
}
if (i < text.length) p.append(text.slice(i));
return p;
}
function md(src) {
const out = document.createDocumentFragment(), lines = cl(src).split("\n");
let para = [], list = null, fence = null;
const flush = () => { if (para.length) { out.append(mdInline(para.join(" "), h("p"))); para = []; } };
const endList = () => { list = null; };
for (const ln of lines) {
if (fence) { if (/^\s*```/.test(ln)) { out.append(h("pre", {}, h("code", { text: fence.join("\n") }))); fence = null; } else fence.push(ln); continue; }
if (/^\s*```/.test(ln)) { flush(); endList(); fence = []; continue; }
const li = /^\s*([-*•]|\d+[.)])\s+(.*)$/.exec(ln);
if (li) { flush(); const ord = /\d/.test(li[1]); if (!list || list.ord !== ord) { list = { ord, el: h(ord ? "ol" : "ul") }; out.append(list.el); } list.el.append(mdInline(li[2], h("li"))); continue; }
if (!ln.trim()) { flush(); endList(); continue; }
const hd = /^#{1,4}\s+(.*)$/.exec(ln);
if (hd) { flush(); endList(); out.append(h("p", {}, h("strong", { text: hd[1] }))); continue; }
endList(); para.push(ln.trim());
}
if (fence) out.append(h("pre", {}, h("code", { text: fence.join("\n") })));
flush();
return out;
}
const chatFind = id => S.chat.find(m => m.id === id);
function chatNew(d) {
const m = { id: d.id, role: d.role || "assistant", source: d.source, text: "", ts: d.ts || new Date(nowMs()).toISOString(), run_id: d.run_id, status: "done", seq: 0, at: Date.now() };
S.chat.push(m); if (S.chat.length > 200) S.chat.shift();
return m;
}
function chatMsg(d) {
let m = chatFind(d.id);
if (!m) { m = chatNew(d); m.status = d.role === "assistant" ? "streaming" : "done"; }
if (d.text != null && d.text.length >= m.text.length) m.text = d.text;
if (d.source) m.source = d.source; if (d.run_id) m.run_id = d.run_id; if (d.status) m.status = d.status;
m.at = Date.now();
emit("chat", { type: "msg", m });
}
function chatDelta(d) {
let m = chatFind(d.id);
if (!m) { m = chatNew({ id: d.id, role: "assistant" }); m.status = "streaming"; }
if (d.seq != null && d.seq <= m.seq) return;
m.seq = d.seq || m.seq + 1; m.text += d.text || ""; m.at = Date.now(); m.status = "streaming";
emit("chat", { type: "delta", m });
}
function chatDone(d) {
let m = chatFind(d.id);
if (!m) m = chatNew({ id: d.id, role: "assistant" });
m.status = d.status || "done"; m.error = d.error; m.usage = d.usage;
emit("chat", { type: "done", m });
if (m.status === "done") setText($("#sr"), "Claude replied");
}
const isStreaming = () => S.chat.some(m => m.status === "streaming" && Date.now() - (m.at || 0) < 120000);
async function loadChat(more) {
const r = await get("/api/chat?limit=50" + (more && S.chatNext ? "&before=" + enc(S.chatNext) : ""));
const items = r.items || [];
if (more) S.chat = items.concat(S.chat);
else { const ids = new Set(items.map(i => i.id)); S.chat = items.concat(S.chat.filter(m => !ids.has(m.id) && m.status === "streaming")); }
S.chatNext = r.next || null; S.chatLoaded = true;
return items.length;
}
const uuid = () => crypto.randomUUID ? crypto.randomUUID() : "c" + Date.now().toString(36) + Math.random().toString(36).slice(2);
function mountChat(box) {
const offs = [], els = new Map(), dirty = new Set();
let raf = 0, cid = null, ready = false;
const list = h("div", { class: "msgs", tabindex: "0", "aria-label": "Conversation" });
const cardsBox = h("div", { s: { display: "flex", "flex-direction": "column", gap: "8px" } });
const note = h("div", { class: "cap", s: { padding: "0 16px" } }), errLine = h("div", { class: "s-warn", s: { padding: "0 16px" }, role: "alert" });
const ta = h("textarea", { rows: 2, "aria-label": "Message to Claude", placeholder: "Ask Claude…" });
const sendBtn = h("button", { class: "btn primary", type: "button", text: "Send" });
const foot = h("span", { class: "cap" });
box.append(list, errLine, note, h("div", { class: "composer" }, h("div", { class: "r" }, ta, sendBtn), row(foot, cap("Enter sends · Shift+Enter newline · /new starts fresh"))));
const near = () => list.scrollHeight - list.scrollTop - list.clientHeight < 90;
const toolsFor = m => S.activity.filter(a => a.kind === "tool_call" && m.run_id && a.run_id === m.run_id);
function paint(m) {
let el = els.get(m.id);
if (!el) { el = h("div", { class: "msg " + (m.role === "user" ? "you" : "claude"), "data-id": m.id }, h("div", { class: "b" }), h("div", { class: "x" })); els.set(m.id, el); }
const b = el.firstChild, x = el.lastChild;
b.replaceChildren(m.role === "user" ? document.createTextNode(cl(m.text)) : md(m.text));
x.replaceChildren();
if (m.role === "user") { x.className = "x cap"; x.textContent = "you · " + cl(m.source || "web"); }
else {
x.className = "x";
const t = toolsFor(m);
if (t.length) x.append(h("details", {}, h("summary", { class: "cap", text: "Looked at " + t.length + " thing" + (t.length > 1 ? "s" : "") }), h("div", { class: "cap" }, t.map(a => h("div", { text: a.title + (a.summary ? ": " + a.summary : "") })))));
if (m.status === "stopped") x.append(cap("stopped"));
if (m.status === "failed") x.append(h("p", { class: "s-crit", text: "This turn failed: " + (m.error || "unknown error") }), h("button", { class: "btn sm", onclick: () => { const last = [...S.chat].reverse().find(q => q.role === "user"); if (last) { ta.value = last.text; send(); } }, text: "Retry" }));
}
return el;
}
const flush = () => { raf = 0; if (!ready) { dirty.clear(); return; } const nb = near(); for (const m of dirty) { const had = els.has(m.id); const el = paint(m); if (!had) list.insertBefore(el, cardsBox); } dirty.clear(); status(); if (nb) list.scrollTop = list.scrollHeight; };
const queue = m => { dirty.add(m); if (!raf) raf = requestAnimationFrame(flush); };
function rebuild() {
els.clear(); list.replaceChildren(); ready = true;
if (S.chatNext) list.append(h("button", { class: "btn sm", s: { "align-self": "center" }, onclick: async e => { e.target.disabled = true; try { const h0 = list.scrollHeight; await loadChat(true); rebuild(); list.scrollTop = list.scrollHeight - h0; } catch (er) { bad(er); } }, text: "Load older" }));
if (!S.chat.length) list.append(h("div", { class: "prompts" }, muted("Ask about this Mac. For example: why is my disk full? what is using memory?"), ["Why is my disk full?", "What is using memory?", "Is anything unusual running?"].map(p => h("button", { class: "btn", onclick: () => { ta.value = p; send(); }, text: p }))));
for (const m of S.chat) list.append(paint(m));
list.append(cardsBox); cards(); list.scrollTop = list.scrollHeight;
}
const cards = cardList(cardsBox, a => a.status === "pending", true);
function status() {
const stream = isStreaming(), paused = S.mode.mode === "paused", un = S.brain.state === "unavailable";
sendBtn.replaceChildren(stream ? ic("stop") : "", stream ? " Stop" : "Send");
sendBtn.disabled = !stream && (paused || un);
ta.disabled = paused; ta.placeholder = paused ? "Paused. Resume to chat with Claude." : "Ask Claude…";
setText(note, stream ? "◐ Claude is writing…" : un ? "Claude is unavailable (rate limit or login). Detectors still run." + (S.brain.retry_at ? " Retry at " + hm(S.brain.retry_at) + "." : "") : S.brain.state === "thinking" || S.brain.state === "acting" ? "◐ Claude is " + S.brain.state + "…" : "");
const w = S.brain.windows && S.brain.windows.five_hour;
setText(foot, w ? "5 h window " + Math.round(w.pct) + "%" : "");
}
async function send() {
if (isStreaming()) return stopRun();
const text = ta.value.trim();
if (!text || sendBtn.disabled) return;
errLine.textContent = "";
if (text === "/new") {
if (await ask("Start a new conversation?", "The next message starts fresh. History stays in Audit.", "Start new")) { try { await post("/api/chat/new", {}); S.chat = []; S.chatNext = null; ta.value = ""; rebuild(); } catch (e) { errLine.textContent = errMsg(e); } }
return;
}
cid = cid || uuid(); sendBtn.disabled = true;
try {
const r = await post("/api/chat", { text, client_id: cid });
ta.value = ""; cid = null;
if (!chatFind(r.id)) chatMsg({ id: r.id, role: "user", source: "web", text, run_id: r.run_id });
} catch (e) {
errLine.textContent = e.code === "paused" ? "Paused. Resume to chat with Claude." : e.code === "brain_unavailable" ? "Claude is unavailable" + (e.detail.retry_at ? ". Retry at " + hm(e.detail.retry_at) : "") + ". Your text is kept." : errMsg(e) + " Your text is kept.";
if (e.status !== 0) cid = null;
}
status();
}
sendBtn.onclick = send;
ta.addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); } });
offs.push(on("chat", ev => { if (ev.type === "msg" && !S.chat.includes(ev.m)) return; queue(ev.m); }));
for (const e of ["brain", "mode"]) offs.push(on(e, status));
offs.push(on("activity", a => { if (a.kind === "tool_call" && a.run_id) { const m = S.chat.find(q => q.run_id === a.run_id && q.role === "assistant"); if (m) queue(m); } }));
offs.push(on("resync", () => { loadChat().then(rebuild).catch(() => {}); }));
const t = setInterval(() => { if (isStreaming()) status(); }, 2000); offs.push(() => clearInterval(t));
if (S.chatLoaded) { rebuild(); status(); } else {
list.append(h("div", { class: "skel" }));
loadChat().then(() => { if (box.isConnected) { rebuild(); status(); } }).catch(e => { list.replaceChildren(errState(e, () => { list.replaceChildren(); loadChat().then(rebuild).catch(() => {}); })); });
}
if (S.draft) { ta.value = S.draft; S.draft = ""; }
status();
return () => { for (const f of offs) f(); if (raf) cancelAnimationFrame(raf); };
}
ROUTES.chat = (root, ctx) => {
const box = h("div", { class: "chat chatpage" });
root.append(h("div", { class: "pagehead" }, h("h1", { text: "Chat" })), box);
ctx.use(mountChat(box));
setTimeout(() => { const t = box.querySelector("textarea"); if (t && !t.disabled) t.focus({ preventScroll: true }); }, 50);
};

/* ------------------------------------------------------------ activity */
const ACTORS = [["all", "All"], ["claude", "Claude"], ["commander", "Commander"], ["you", "You"]];
ROUTES.activity = (root, ctx) => {
let items = [], next = null, actor = "all", hideTools = false, q = "";
const rows = new Map(), openIds = new Set(), box = h("div", { class: "panel tl", s: { overflow: "hidden" } });
const state = h("span", {}), run = h("span", { class: "cap" }), stopB = h("button", { class: "btn sm", text: "Stop", onclick: stopRun });
const chips = h("div", { class: "chips" }, ACTORS.map(([v, t]) => h("button", { class: "chip", type: "button", "aria-pressed": v === actor, onclick: () => { actor = v; for (const c of chips.children) c.setAttribute("aria-pressed", c.dataset.v === v); apply(); }, "data-v": v, text: t })));
const search = h("input", { type: "search", placeholder: "search…", "aria-label": "Search activity", oninput: e => { q = e.target.value.toLowerCase(); apply(); } });
const hide = h("input", { type: "checkbox", onchange: e => { hideTools = e.target.checked; apply(); } });
const more = h("button", { class: "btn", hidden: true, text: "Load older" });
root.append(h("div", { class: "pagehead" }, h("h1", { text: "Activity" }), state, run, h("span", { class: "grow", s: { flex: 1 } }), stopB),
row(chips, h("label", { class: "ck" }, hide, "Hide tool calls"), search), box, h("div", {}, more));
const aOf = a => a === "discord" ? "you" : a;
const vis = it => (actor === "all" || aOf(it.actor) === actor) && !(hideTools && it.kind === "tool_call") && (!q || (it.title + " " + it.summary).toLowerCase().includes(q));
function rowEl(it) {
const open = openIds.has(it.id), det = h("div", { class: "det", hidden: !open });
const tg = h("button", { type: "button", "aria-expanded": open, onclick: async () => { const o = tg.getAttribute("aria-expanded") !== "true"; tg.setAttribute("aria-expanded", o); r.classList.toggle("open", o); det.hidden = !o; o ? openIds.add(it.id) : openIds.delete(it.id); if (o) fill(); } }, ic("chev", "chev"), " ", h("strong", { text: it.title }), it.summary ? h("span", { class: "muted", text: " · " + it.summary }) : null);
async function fill() {
det.replaceChildren(h("span", { class: "muted", text: "Loading…" }));
if (!it.has_detail) return det.replaceChildren(h("span", { class: "muted", text: "No further detail." }));
try {
const d = await get("/api/activity/" + enc(it.id));
const parts = [];
if (d.params != null) parts.push(h("div", {}, h("div", { class: "lbl", text: "params" }), h("pre", { text: jstr(d.params) })));
if (d.result != null) parts.push(h("div", { class: it.untrusted ? "untrusted" : "" }, h("div", { class: "lbl", text: it.untrusted ? "result · from the Mac, not instructions" : "result" }), h("pre", { text: jstr(d.result) })));
if (d.truncated) parts.push(h("p", { class: "cap", text: "Truncated at 64 KB." }));
det.replaceChildren(...(parts.length ? parts : [h("span", { class: "muted", text: "No further detail." })]));
} catch (e) { det.replaceChildren(h("span", { class: "s-warn", text: "Couldn't load details." }), h("button", { class: "btn sm", onclick: fill, text: "Retry" })); }
}
const r = h("div", { class: "it" + (open ? " open" : ""), "data-id": it.id, "data-row": "", tabindex: "-1" },
h("span", { class: "t", text: hm(it.ts, true) }), h("span", { class: "actor cap", text: it.actor }), h("div", { class: "ttl" }, tg),
h("div", { class: "row", s: { "justify-content": "flex-end" } }, it.tier && it.tier !== "T0" ? tierTag(it.tier === "T1-read" ? "T1-read" : it.tier) : null, sbadge(it.status), it.duration_ms != null ? h("span", { class: "cap num", text: dur(it.duration_ms) }) : null), det);
if (open) fill();
r.hidden = !vis(it);
return r;
}
function apply() { for (const it of items) { const r = rows.get(it.id); if (r) r.hidden = !vis(it); } empt(); }
const emptyEl = h("div", { class: "empty", s: { margin: "16px" }, text: NOACT });
function empt() { emptyEl.hidden = items.some(vis); emptyEl.textContent = items.length ? "Nothing matches these filters." : NOACT; }
function put(it, isNew) {
const i = items.findIndex(x => x.id === it.id);
if (i >= 0) { items[i] = it; const old = rows.get(it.id), nr = rowEl(it); if (old) old.replaceWith(nr); rows.set(it.id, nr); }
else { items.unshift(it); const nr = rowEl(it); if (isNew) nr.classList.add("fade"); rows.set(it.id, nr); box.insertBefore(nr, box.firstChild); }
while (items.length > 600) { const o = items.pop(); const r = rows.get(o.id); if (r) r.remove(); rows.delete(o.id); }
empt();
}
function head() {
const b = S.brain, bs = BRAIN[b.state] || BRAIN.unavailable;
state.replaceChildren(badge(bs[0], bs[1]));
setText(run, b.run_id ? b.run_id : ""); stopB.disabled = !(b.state === "thinking" || b.state === "acting" || b.run_id) || !!S.stopping; stopB.hidden = false;
}
const first = h("div", {}), loadMore = async () => {
more.disabled = true;
try { const r = await get("/api/activity?limit=50" + (next ? "&before=" + enc(next) : "")); for (const it of r.items || []) { if (!items.some(x => x.id === it.id)) { items.push(it); const nr = rowEl(it); rows.set(it.id, nr); box.insertBefore(nr, emptyEl); } } next = r.next || null; more.hidden = !next; empt(); }
catch (e) { bad(e); }
more.disabled = false;
};
more.onclick = loadMore; void first;
box.append(emptyEl);
const sk = h("div", { class: "skel" }); box.prepend(sk);
get("/api/activity?limit=50").then(r => { sk.remove(); items = []; for (const it of (r.items || [])) { items.push(it); const nr = rowEl(it); rows.set(it.id, nr); box.insertBefore(nr, emptyEl); } next = r.next || null; more.hidden = !next; empt(); })
.catch(e => { sk.replaceWith(errState(e, () => go("activity"))); });
head();
ctx.on("brain", head); ctx.on("activity", it => put(it, true)); ctx.on("resync", () => route());
};

/* ------------------------------------------------------------ incidents, rules, protected, audit */
function openChatWith(text) { S.draft = text; if (parseHash().parts[0] === "chat") { const t = $("#view textarea"); if (t) { t.value = text; t.focus(); } } else openDrawer(); }
const STEPS = ["open", "triaging", "proposed", "awaiting_approval", "acting", "verifying", "resolved"];
const tryDo = async (f, ok) => { try { await f(); if (ok) toast(ok); return true; } catch (e) { bad(e); return false; } };
ROUTES.incidents = (root, ctx, r) => {
const id = r.parts[1];
if (id) return incidentDetail(root, ctx, id);
let filter = "open";
const box = h("div", {}), sel = h("select", { "aria-label": "Filter", onchange: e => { filter = e.target.value; run(); } }, [["open", "Open"], ["all", "All"], ["resolved", "Resolved"]].map(([v, t]) => h("option", { value: v, text: t })));
root.append(row(h("h1", { text: "Incidents" }), sel), box);
const run = load(box, () => get("/api/incidents?state=" + filter), d => {
const l = d.items || [];
box.append(l.length ? plist(l.map(i => row(sevBadge(i.severity), h("a", { href: "#/incidents/" + enc(i.id), text: (i.display_id || i.id) + "  " + i.title }), cap(i.state), h("span", { class: "cap mla", text: "since " + hm(i.opened || i.updated) })))) : empty("No incidents. Detectors are running."));
});
ctx.on("incident", debounce(run, 400)); ctx.on("resync", run);
};
function incidentDetail(root, ctx, id) {
const box = h("div", { class: "col" });
root.append(h("a", { href: "#/incidents", text: "← Incidents" }), box);
const run = load(box, () => get("/api/incidents/" + enc(id)), (i, b) => {
const un = S.brain.state === "unavailable", closed = ["resolved", "dismissed"].includes(i.state), p = "/api/incidents/" + enc(id);
const act = (a, body, msg) => tryDo(() => post(p + a, body), msg).then(run);
b.append(row(h("h1", { text: i.title }), sevBadge(i.severity), cap(i.display_id + " · " + i.state)),
h("div", { class: "stepper", role: "list", "aria-label": "State" }, STEPS.map(s => h("span", { role: "listitem", class: s === i.state ? "cur" : "", "aria-current": s === i.state ? "step" : null, text: s.replace("_", " ") }))),
row(closed ? h("button", { class: "btn", onclick: () => act("/reopen"), text: "Reopen" }) : [
h("button", { class: "btn primary", disabled: un || null, title: un ? "Claude is unavailable" : null, onclick: () => act("/diagnose", {}, "Diagnosis started"), text: "Diagnose with Claude" }),
h("button", { class: "btn", onclick: () => act("/snooze", { until: new Date(nowMs() + 36e5 * 4).toISOString() }, "Snoozed for 4 hours"), text: "Snooze 4 h" }), h("button", { class: "btn", onclick: () => act("/dismiss", {}, "Dismissed"), text: "Dismiss" })],
h("button", { class: "btn", onclick: () => openChatWith("About incident " + (i.display_id || id) + ": "), text: "Continue in chat" })));
if (i.proposal) {
setApproval(i.proposal);
const ids = new Set([i.proposal.approval_id, ...(i.approvals || [])]), cb = h("div", { class: "col" });
ctx.on("approval", cardList(cb, a => ids.has(a.approval_id), false)); b.append(sect("Proposed action", cb));
}
const d = i.diagnosis;
b.append(sect("Diagnosis", d && d.text ? h("div", { class: "card" }, d.status === "running" ? badge("working", "Diagnosing…") : d.status === "failed" ? badge("crit", "Diagnosis stopped") : null, md(d.text)) : muted(d && d.status === "running" ? "Diagnosing…" : "No diagnosis yet.")),
sect("Timeline", (i.events || []).length ? plist(i.events.map(e => row(cap(hm(e.ts)), e.state ? tierTag(e.state) : null, h("span", { text: e.text })))) : muted("No events yet.")));
if (i.verification && i.verification.ok != null) b.append(h("p", { class: i.verification.ok ? "s-ok" : "s-warn", text: i.verification.ok ? "Verified: the fix held." : "The fix didn't hold." }));
});
ctx.on("incident", d => { if (d.incident && d.incident.id === id) debounce(run, 500)(); }); ctx.on("resync", run);
}

/* rules & notebook */
const RT = [["automation", "Automation rules"], ["dialog", "Dialog rules"], ["proposals", "Proposals"], ["notebook", "Notebook"]];
const onoff = on2 => badge(on2 ? "ok" : "off", on2 ? "On" : "Off");
ROUTES.rules = (root, ctx, r) => {
const tab = RT.some(t => t[0] === r.parts[1]) ? r.parts[1] : "automation", box = h("div", {});
root.append(h("h1", { text: "Rules & Notebook" }), h("nav", { class: "tabs", "aria-label": "Rules sections" }, RT.map(([k, t]) => h("a", { href: "#/rules/" + k, "aria-current": k === tab ? "page" : null, text: t }))), box);
const jm = x => jstr(x || {}, 160).replace(/\s+/g, " ");
if (tab === "notebook") {
const run = load(box, () => get("/api/notebook"), (d, b) => {
const ta = h("textarea", { rows: 2, maxlength: 600, "aria-label": "New note", placeholder: "Add a note about this Mac (600 characters)" }), l = d.items || [];
b.append(l.length ? plist(l.map(n => row(h("span", { class: "grow", text: n.text }), n.reviewed === false ? tierTag("unreviewed") : null, cap(n.author + " · " + hm(n.updated)),
h("button", { class: "btn sm", onclick: async () => { if (await ask("Delete this note?", n.text, "Delete")) tryDo(() => api("DELETE", "/api/notebook/" + enc(n.id))).then(run); }, text: "Delete" })))) : empty("No notes yet. Notes help Claude understand how you use this Mac."),
row(ta, h("button", { class: "btn primary", onclick: () => { const t = ta.value.trim(); if (t) tryDo(() => post("/api/notebook", { text: t })).then(run); }, text: "Add note" })));
});
return;
}
const run = load(box, () => get("/api/rules"), d => {
const rl = (d.rules || []).filter(x => x.status !== "proposed"), pr = d.proposals || [];
if (tab === "automation") box.append(rl.length ? plist(rl.map(x => row(onoff(x.enabled !== false), h("strong", { text: x.tool }), h("span", { class: "mono muted", text: jm(x.match) }), x.source === "discord" ? tierTag("from Discord") : null, cap((x.expires ? "expires " + hm(x.expires) : "no expiry") + (x.hits != null ? " · " + x.hits + " hits" : ""))))) : empty("No rules yet. Rules start from an approval: choose Always allow…"));
else if (tab === "dialog") box.append((d.dialog_rules || []).length ? plist(d.dialog_rules.map(x => row(onoff(x.enabled !== false), h("strong", { text: x.app }), muted((x.title_re || "") + " → " + (x.press || "")), tierTag(x.mode || "ask")))) : empty("No dialog rules yet."));
else box.append(pr.length ? plist(pr.map(x => row(badge("waiting", "Proposed"), h("span", { text: x.tool }), h("span", { class: "mono muted", text: jm(x.match) }), cap(x.basis || ""), h("span", { class: "row mla" },
h("button", { class: "btn sm primary", onclick: () => tryDo(() => post("/api/rules/" + enc(x.id) + "/accept", {}), "Rule accepted").then(run), text: "Accept" }), h("button", { class: "btn sm", onclick: () => tryDo(() => post("/api/rules/" + enc(x.id) + "/reject", {})).then(run), text: "Reject" }))))) : empty("No proposals. Claude can suggest rules, but they never run until you accept them."));
});
ctx.on("resync", run);
};

/* protected */
const PSRC = { t3_project: "T3 project", t3_worktree: "T3 worktree", running_from_project: "Running from project", installed_build: "Installed build", descendant: "Descendant", runtime_dependency: "Runtime dependency", always: "Always", manual: "Manual" };
ROUTES.protected = (root, ctx) => {
const box = h("div", { class: "col" }), q = h("input", { type: "search", placeholder: "search…", "aria-label": "Search protected entries", oninput: () => run() });
root.append(row(h("h1", { text: "Protected" }), q), box);
const run = load(box, () => get("/api/protected"), d => {
const nd = q.value.toLowerCase(), es = (d.entries || []).filter(e => !nd || (e.name + e.reason + e.ref).toLowerCase().includes(nd)), sg = d.suggestions || [], rf = d.refusals || [];
const kind = h("select", { "aria-label": "Kind" }, [["bundle", "App (bundle id)"], ["path", "Path"], ["launch_label", "Launch label"]].map(([v, t]) => h("option", { value: v, text: t }))), val = h("input", { type: "text", "aria-label": "Value", placeholder: "com.example.app" });
box.append(muted((d.count ?? es.length) + " entries · refreshed " + (d.computed_at ? ago(nowMs() - new Date(d.computed_at)) : "") + ". Commander never quits, kills, suspends, renices, disables or cleans these."),
es.length ? h("div", { class: "twrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Source", "Entry", "Reason", ""].map(t => h("th", { text: t })))), h("tbody", {}, es.map(e => h("tr", {}, h("td", { text: PSRC[e.source] || e.source }), h("td", { text: e.name, title: e.ref }), h("td", { class: "wrap", text: e.reason + (e.confirmed === false ? " (unconfirmed)" : "") }), h("td", {}, e.source === "manual" && e.removable !== false ? h("button", { class: "btn sm", onclick: () => tryDo(() => api("DELETE", "/api/protected/manual/" + enc(e.id))).then(run), text: "Remove" }) : null)))))) : empty("No entries match."),
sg.length ? sect("Suggested", plist(sg.map(s => row(badge("waiting", "Suggested"), h("strong", { text: s.name }), muted(s.reason), h("span", { class: "row mla" }, ["confirm", "ignore"].map(dec => h("button", { class: "btn sm", onclick: () => tryDo(() => post("/api/protected/links/" + enc(s.id), { decision: dec })).then(run), text: dec === "confirm" ? "Confirm" : "Ignore" }))))))) : null,
sect("Add manual entry", row(kind, val, h("button", { class: "btn", text: "Add", onclick: () => tryDo(() => post("/api/protected/manual", { kind: kind.value, value: val.value.trim() })).then(run) }))),
sect("Recent refusals", rf.length ? plist(rf.map(x => row(cap(hm(x.ts)), h("span", { text: x.tool + " " + x.target + " refused: " + x.reason }), x.overridable ? h("button", { class: "btn sm mla", onclick: () => overrideDialog({ approval_id: x.approval_id, title: x.tool + " " + x.target, refusal: { reason: x.reason } }), text: "Override once…" }) : null))) : muted("No refusals.")));
});
ctx.on("protected", run); ctx.on("resync", run);
};

/* audit */
ROUTES.audit = (root, ctx) => {
const f = { q: "", decision: "", reads: false };
let items = [], next = null;
const tb = h("tbody", {}), msg = h("div", {}), more = h("button", { class: "btn", hidden: true, text: "Load older" });
const q = h("input", { type: "search", placeholder: "search…", "aria-label": "Search audit", oninput: debounce(e => { f.q = e.target.value; fetchPage(); }, 300) });
root.append(row(h("h1", { text: "Audit" }), q, h("select", { "aria-label": "Decision", onchange: e => { f.decision = e.target.value; fetchPage(); } }, [["", "all decisions"], ["approved", "approved"], ["denied", "denied"], ["refused", "refused"], ["auto", "auto"]].map(([v, t]) => h("option", { value: v, text: t }))),
h("label", { class: "ck" }, h("input", { type: "checkbox", onchange: e => { f.reads = e.target.checked; fetchPage(); } }), "Include reads")), msg,
h("div", { class: "twrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Time", "Tool", "Target", "Decision", "Result", "Undo"].map(t => h("th", { text: t })))), tb)), h("div", {}, more));
async function undo(r) {
const pwi = r.privileged ? h("input", { type: "password", name: "admin-password", autocomplete: "current-password", spellcheck: "false" }) : null, err = h("p", { class: "s-crit" }), u = "/api/audit/" + enc(r.id) + "/undo";
const ok = await modal("Undo this action?", [h("p", { text: (r.undo && r.undo.recipe) || "Reverse this action." }), cap(r.tool + " · " + r.target), pwi ? field("Admin password", pwi) : null, err], [{ t: "Cancel", v: false }, { t: "Undo", v: true, primary: true, check: async () => {
try { await (pwi ? sendPw(pwi, u, {}) : post(u, {})); return true; } catch (e) { err.textContent = e.code === "wrong_password" ? "Wrong password." : e.code === "undo_unavailable" ? "That can't be undone any more: " + e.message : errMsg(e); return false; }
} }]);
if (ok === true) { toast("Undone", { level: "ok" }); fetchPage(); }
}
function render() {
tb.replaceChildren(...(items.length ? items.map(r => {
const tr = h("tr", { "data-row": "", tabindex: "-1" }, h("td", { class: "num", text: hm(r.ts, true) }), h("td", { text: r.tool }), h("td", { text: r.target, title: r.target }),
h("td", {}, r.decision === "refused" || r.decision === "denied" ? badge("crit", r.decision) : badge("ok", (r.approved_by || r.decision) + (r.channel ? " (" + r.channel + ")" : ""))), h("td", { text: r.result ? (r.result.ok === false ? "failed" : r.result.freed_bytes ? fb(r.result.freed_bytes) : "ok") : "–" }),
h("td", {}, r.undo && r.undo.undone_at ? cap("undone " + hm(r.undo.undone_at)) : r.undo && r.undo.available ? h("button", { class: "btn sm", onclick: e => { e.stopPropagation(); undo(r); }, text: "Undo" }) : "–"));
let d = null;
tr.onclick = async () => { if (d) { d.remove(); d = null; return; } d = h("tr", { class: "detail" }, h("td", { colspan: 6 }, h("div", { class: "skel" }))); tr.after(d); try { d.firstChild.replaceChildren(h("pre", { text: jstr(await get("/api/audit/" + enc(r.id))) })); } catch (e) { d.firstChild.replaceChildren(errState(e)); } };
return tr;
}) : [h("tr", {}, h("td", { colspan: 6, class: "wrap muted", text: "Nothing logged for these filters." }))]));
more.hidden = !next;
}
async function fetchPage(more2) {
const p = new URLSearchParams({ limit: 50, reads: f.reads ? 1 : 0 });
if (f.q) p.set("q", f.q); if (f.decision) p.set("decision", f.decision); if (more2 && next) p.set("cursor", next);
try { const d = await get("/api/audit?" + p); items = more2 ? items.concat(d.items || []).slice(-500) : d.items || []; next = d.next || null; msg.replaceChildren(); render(); }
catch (e) { msg.replaceChildren(errState(e, () => fetchPage())); }
}
more.onclick = () => fetchPage(true);
fetchPage(); ctx.on("activity", debounce(() => { if (!document.hidden) fetchPage(); }, 1500)); ctx.on("resync", () => fetchPage());
};

/* ------------------------------------------------------------ settings, setup, auth, boot */
const PST = { granted: ["ok", "Granted"], missing: ["crit", "Missing"], unknown: ["off", "Unknown"], not_needed: ["off", "Not needed"] };
function permList(box, ctx) {
const run = load(box, () => get("/api/permissions"), (d, b) => {
b.append(muted("Commander needs these to see and act. Nothing here is a password."), plist((d.items || []).map(p => {
const s = PST[p.status] || PST.unknown;
return row(badge(s[0], s[1]), h("strong", { text: p.name + (p.optional ? " (optional)" : "") }), h("span", { class: "muted", text: p.holder + " · " + p.needed_for }),
h("span", { class: "row mla" }, p.status !== "granted" && p.status !== "not_needed" ? h("button", { class: "btn sm", onclick: () => post("/api/permissions/" + enc(p.id) + "/open", {}).catch(e => bad(e)), text: "Open Settings" }) : null,
h("button", { class: "btn sm", onclick: () => post("/api/permissions/" + enc(p.id) + "/check", {}).then(run).catch(e => bad(e)), text: "Re-check" })));
})), h("p", { class: "cap", s: { "margin-top": "8px" }, text: "Not asked here: your admin password. It is requested only on an approval card for a privileged action." }));
});
ctx.on("permissions", run); ctx.on("resync", run);
}
const ST = [["general", "General"], ["brain", "Brain"], ["permissions", "Permissions"], ["discord", "Discord"], ["security", "Dashboard & security"], ["about", "About"]];
const kvs = o => h("dl", { class: "kv" }, Object.entries(o).filter(([, v]) => v != null).map(([k, v]) => [h("dt", { text: k }), h("dd", { text: v })]));
const winBar = (label, w) => w ? bar(label, "resets " + hm(w.resets_at), w.pct / 100, Math.round(w.pct) + TH + "%", null, w.pct > 85 ? "crit" : w.pct > 70 ? "warn" : "") : bar(label, "not used", 0, "–");
const radios = (name, opts, cur, fn) => h("div", { class: "row", role: "radiogroup", "aria-label": name }, opts.map(([v, t]) => h("label", { class: "ck" }, h("input", { type: "radio", name, value: v, checked: v === cur, onchange: () => fn(v) }), t)));
const sect = (t, ...k) => h("section", { class: "sec" }, H2(t), ...k);
ROUTES.settings = (root, ctx, r) => {
const tab = ST.some(t => t[0] === r.parts[1]) ? r.parts[1] : "general", ss = S.session || {};
const box = h("div", { class: "col" });
root.append(h("h1", { text: "Settings" }), h("nav", { class: "tabs", "aria-label": "Settings sections" }, ST.map(([k, t]) => h("a", { href: "#/settings/" + k, "aria-current": k === tab ? "page" : null, text: t }))), box);
if (tab === "general") {
const md2 = radios("Autonomy mode", [["observe", "Observe"], ["assist", "Assist"], ["autopilot", "Autopilot"]], S.mode.mode, setMode);
ctx.on("mode", () => { for (const i of md2.querySelectorAll("input")) i.checked = i.value === S.mode.mode; });
box.append(sect("Autonomy mode", md2, cap("Autopilot can only be switched on here and asks for your passphrase."), row(h("button", { class: "btn", onclick: () => S.mode.mode === "paused" ? resumeDialog() : setMode("paused"), text: S.mode.mode === "paused" ? "Resume" : "Pause everything" }))),
sect("Theme", radios("Theme", [["dark", "Dark"], ["light", "Light"], ["system", "System"]], themePref, v => { applyTheme(v); localStorage.setItem("theme", v); saveSettings({ ui: { theme: v } }).catch(() => toast("Theme applied here. Couldn't save it to Commander.", { level: "warn" })); })),
sect("Session", kvs({ account: ss.account, channel: ss.channel, "signed in until": ss.expires_at && hm(ss.expires_at), "idle timeout": ss.idle_expires_at && hm(ss.idle_expires_at), "step-up valid until": ss.stepup_until ? hm(ss.stepup_until) : "not active" }), row(h("button", { class: "btn", onclick: async () => { try { await post("/api/logout", {}); } catch (_) { } emit("loggedout"); }, text: "Log out" }))));
} else if (tab === "brain") {
const run = load(box, () => Promise.all([get("/api/brain"), get("/api/brain/usage?range=30d").catch(() => null)]), ([b, u], bx) => {
const bs = BRAIN[b.state] || BRAIN.unavailable, w = b.windows || {}, t = u && u.today, th = b.thresholds;
bx.append(row(H2("Brain"), badge(bs[0], bs[1]), muted("Backend: " + (b.backend && b.backend.interactive)), b.login ? badge(b.login.valid ? "ok" : "crit", b.login.valid ? "Login valid" + (b.login.days_left != null ? ", " + b.login.days_left + " days left" : "") : "Login needed") : null),
sect("Plan windows", h("div", { class: "bars" }, winBar("5-hour", w.five_hour), winBar("Weekly", w.weekly)), th ? cap("Unattended work starts only below " + th.five_hour + "% (5 h) and " + th.weekly + "% (weekly).") : null),
t ? sect("Today", h("p", { text: "runs " + t.runs + " · input " + num(t.input_tokens) + " · output " + num(t.output_tokens) + " tokens · est. cost $" + (t.cost_usd_est || 0).toFixed(2) + " (API-equivalent, not a bill on a Max plan)" })) : null);
});
ctx.on("brain", debounce(run, 2000));
} else if (tab === "permissions") permList(box, ctx);
else if (tab === "discord") load(box, () => get("/api/discord"), (d, b) => b.append(row(H2("Discord"), badge(d.state === "connected" ? "ok" : d.state === "connecting" ? "working" : "crit", d.state)), kvs({ channel: d.channel, "listening to": d.owner, "last reconnect": d.last_reconnect ? hm(d.last_reconnect) : "never", "sent this hour": d.sent_this_hour + " of " + d.max_per_hour, error: d.fatal }), cap("The bot token and owner ID are never editable here.")));
else if (tab === "security") load(box, () => get("/api/security"), (d, b) => b.append(sect("Sessions", plist((d.sessions || []).map(s => row(h("strong", { text: s.ua || s.channel }), s.current ? tierTag("this one") : null, cap(s.channel + " · last seen " + hm(s.last_seen))))),
row(h("button", { class: "btn", onclick: async () => { if (await ask("Log out everywhere?", "Every session, including this one, is ended.", "Log out all")) { try { await withStep(() => post("/api/logout-all", {})); emit("loggedout"); } catch (e) { bad(e); } } }, text: "Log out all sessions" }), h("button", { class: "btn", onclick: changePass, text: "Change passphrase…" }))),
sect("Network", kvs({ "listening on": d.listen, "Tailscale Serve": d.tailscale && (d.tailscale.serve ? "on · " + d.tailscale.url : "off") }))));
else { const m = S.m || {}, sf = m.self || {}; box.append(sect("About", kvs({ version: ss.version, uptime: m.uptime_s && span(Math.round(m.uptime_s)), "commanderd memory": sf.commanderd_rss && fb(sf.commanderd_rss) + " (ceiling 40 MB)", "helper memory": sf.helper_rss && fb(sf.helper_rss) }))); }
};
async function changePass() {
const cur = h("input", { type: "password", autocomplete: "current-password" }), nw = h("input", { type: "password", autocomplete: "new-password" }), err = h("p", { class: "s-crit" });
await modal("Change passphrase", [field("Current passphrase", cur), field("New passphrase", nw, "At least 12 characters. Four random words work well."), err], [{ t: "Cancel", v: false }, { t: "Change", v: true, primary: true, check: async () => {
if (nw.value.length < 12) { err.textContent = "Use at least 12 characters."; return false; }
const c = cur.value, n = nw.value; cur.value = ""; nw.value = "";
try { await withStep(() => api("PUT", "/api/passphrase", { current: c, new: n })); toast("Passphrase changed. Other sessions were ended.", { level: "ok" }); return true; }
catch (e) { err.textContent = e.code === "invalid_credentials" || e.code === "wrong_password" ? "Current passphrase is wrong." : errMsg(e); return false; }
} }]);
}
ROUTES.setup = (root, ctx, r) => {
const step = r.parts[1] || "permissions";
const box = h("div", {});
if (step === "checks") {
root.append(h("div", { class: "pagehead" }, h("h1", { text: "Setup: checks" })), box, row(h("button", { class: "btn primary", onclick: () => go("overview"), text: "Finish" })));
load(box, () => get("/api/setup/checks"), (d, b) => b.append(plist((d.items || []).map(i => row(badge(i.status === "ok" ? "ok" : i.status === "warn" ? "warn" : i.status === "off" ? "off" : "crit", i.status), h("strong", { text: i.id.replace(/_/g, " ") }), h("span", { class: "muted", text: i.text }))))));
} else {
root.append(h("div", { class: "pagehead" }, h("h1", { text: "Setup: permissions" })), box, row(h("button", { class: "btn primary", onclick: () => go("setup/checks"), text: "Continue" })));
permList(box, ctx);
}
};

/* auth views */
function authShell(title, ...kids) { return h("form", { class: "card", autocomplete: "on" }, h("h1", { text: title }), ...kids); }
function loginForm() {
const pw = h("input", { type: "password", name: "passphrase", autocomplete: "current-password", spellcheck: "false", required: true, autofocus: true });
const err = h("p", { class: "s-crit", role: "alert" }), btn = h("button", { class: "btn primary", type: "submit", text: "Sign in" });
const f = authShell("Mac Commander", muted("Enter your passphrase."), field("Passphrase", pw), err, btn);
f.onsubmit = async e => {
e.preventDefault();
const p = pw.value; pw.value = ""; btn.disabled = true; err.textContent = "";
try { const s = await post("/api/login", { passphrase: p }); S.session = s; if (s.csrf) S.csrf = s.csrf; startApp(); return; }
catch (er) {
if (er.code === "rate_limited") { let n = er.retry_after || 30; err.textContent = "Too many attempts. Try again in " + n + " s."; const t = setInterval(() => { n--; if (n <= 0) { clearInterval(t); err.textContent = ""; } else err.textContent = "Too many attempts. Try again in " + n + " s."; }, 1000); }
else err.textContent = er.code === "invalid_credentials" ? "Wrong passphrase." : errMsg(er);
}
btn.disabled = false; pw.focus();
};
return f;
}
function setupForm() {
const code = h("input", { type: "text", name: "code", autocomplete: "off", spellcheck: "false", value: S.setupCode || "" });
const a = h("input", { type: "password", name: "new-password", autocomplete: "new-password", spellcheck: "false", required: true }), b2 = h("input", { type: "password", name: "confirm", autocomplete: "new-password", spellcheck: "false", required: true });
const meter = h("div", { class: "meter" }, h("i", {})), count = cap("0 of 12 characters"), err = h("p", { class: "s-crit", role: "alert" }), btn = h("button", { class: "btn primary", type: "submit", text: "Set passphrase" });
a.oninput = () => { const n = a.value.length; meter.firstChild.style.setProperty("--w", Math.min(100, n / 12 * 100) + "%"); count.textContent = n >= 12 ? n + " characters. Good." : n + " of 12 characters"; };
const f = authShell("Set a passphrase", muted("This protects the dashboard. Use at least 12 characters. A phrase of four or more random words works well."),
S.setupCode ? null : field("Setup code", code, "From the link printed by the installer. Run commanderd setup-link for a new one."), field("Passphrase", a), meter, count, field("Repeat passphrase", b2), err, btn);
f.onsubmit = async e => {
e.preventDefault(); err.textContent = "";
if (a.value.length < 12) { err.textContent = "Use at least 12 characters."; return; }
if (a.value !== b2.value) { err.textContent = "The two passphrases don't match."; return; }
btn.disabled = true;
const p = a.value; a.value = b2.value = "";
try { const s = await post("/api/setup", { code: (code.value || S.setupCode || "").trim(), passphrase: p }); S.setupCode = null; S.session = s; if (s.csrf) S.csrf = s.csrf; location.hash = "#/setup/permissions"; startApp(); return; }
catch (er) { err.textContent = er.code === "invalid_setup_code" ? "That setup code is expired or wrong. Run commanderd setup-link in Terminal for a new link." : er.status === 404 ? "Setup is already done. Reload to sign in." : er.status === 422 ? cl(er.message) : errMsg(er); }
btn.disabled = false;
};
return f;
}
function showAuth(s) {
$("#boot").hidden = true; $("#app").hidden = true;
const a = $("#auth"); a.hidden = false;
a.replaceChildren(s && s.setup_required ? setupForm() : loginForm());
const i = a.querySelector("input:not([hidden])"); if (i) i.focus();
}

/* boot */
let started = false;
async function startApp() {
if (started) return;
started = true;
$("#auth").hidden = true; $("#auth").replaceChildren(); $("#boot").hidden = true; $("#app").hidden = false;
S.running = true; buildNav(); wireTop(); renderTop();
const hdr = $("#view"); hdr.replaceChildren(h("div", { class: "skel" }));
try { await Promise.all([loadSnapshot(), backfill()]); }
catch (e) { started = false; if (!S.running) return; hdr.replaceChildren(errState(e, startApp)); return; }
loadSettings();
renderTop();
if (!parseHash().parts.length) location.replace("#/" + (localStorage.getItem("lastRoute") || "overview"));
route(); sseOpen();
}
let outing = false;
on("loggedout", async () => {
if (outing || !S.running) return;
outing = true; S.running = false; started = false;
sseClose(); if (cur) { cur.dispose(); cur = null; } closeDrawer(true);
S.chat = []; S.chatLoaded = false; S.approvals.clear(); S.incidents.clear(); S.csrf = ""; S.sid = null; S.boot = null;
try { const s = await loadSession(); showAuth(s); if (s.authenticated) { outing = false; startApp(); return; } } catch (_) { showAuth({}); }
outing = false;
});
async function boot() {
const m = /[#&]setup=([^&]+)/.exec(location.hash);
if (m) { S.setupCode = decodeURIComponent(m[1]); history.replaceState(null, "", location.pathname + location.search); }
applyTheme(localStorage.getItem("theme") || "dark");
try { await loadSession(); }
catch (e) { $("#boot").replaceChildren(errState(e, () => location.reload())); return; }
if (!S.session.authenticated) return showAuth(S.session);
startApp();
}
boot();
})();
