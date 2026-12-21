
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
