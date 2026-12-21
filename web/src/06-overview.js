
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
// #/approvals/<id> (notice links): open that card on the overview.
ROUTES.approvals = (root, ctx, r) => { location.replace("#/overview"); if (r.parts[1]) openAp(r.parts[1]); };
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
  const paintNeeds = cardList(needsBox, a => a.status === "pending" || (a._fin && Date.now() - a._fin < 60000) || (a.status === "refused" && cstate(a.approval_id).open), true);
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
      // The server previewed both with policy: show only what would run or ask.
      const a = x.actions || {}, pp = x.proposals || {}, ok = v => v === "allowed" || v === "needs_approval" || v === "unknown";
      if (ok(a.quit) && pp.quit) acts.append(h("button", { class: "btn", onclick: () => act(p, pp.quit, false), disabled: !S.protReady || null, text: a.quit === "needs_approval" ? "Request quit" : "Quit" }));
      if (ok(a.force_quit) && pp.force_quit) acts.append(h("button", { class: "btn", disabled: !S.protReady || null, onclick: async () => { if (await ask("Force quit " + p.name + "?", "Unsaved work in this process is lost." + (a.force_quit === "needs_approval" ? " It goes to an approval card." : ""), "Force quit")) act(p, pp.force_quit, true); }, text: "Force quit…" }));
      if (!acts.children.length) acts.append(muted(a.quit === "unavailable" ? "Actions are not running." : "Policy doesn't allow quitting this process."));
    }
    return h("div", {}, kv, acts);
  }
  async function act(p, it, confirmed) {
    try { actionResult(await post("/api/actions", { name: it.name, params: it.params, reason: "From the Processes page", confirmed }), it.name === "app_quit" ? "Quit " + p.name : "Done"); }
    catch (e) { actionErr(e); }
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
