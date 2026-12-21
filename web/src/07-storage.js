
/* ------------------------------------------------------------ storage, inventory */
const tierTag = t => h("span", { class: "tag", text: t });
// An owner click's result (dashboard.md 11.4): it ran, is running, or became a card.
function actionResult(r, done) {
  if (r && r.status === "pending_approval" && r.approval) { setApproval(r.approval); cstate(r.approval.approval_id).open = true; toast("Approval needed: " + r.approval.title, { action: { label: "Review", href: "#/overview" } }); }
  else if (r && r.status === "partial") toast("Partly done. See Audit.", { level: "warn", action: { label: "Audit", href: "#/audit" } });
  else toast(r && r.status === "running" ? "Started" : done || "Done", { level: "ok" });
}
function actionErr(e) {
  const ap = apOf(e), rf = e.detail && e.detail.refusal, rid = !ap && e.data && e.data.result && e.data.result.approval_id;
  if (ap) { setApproval(ap); cstate(ap.approval_id).open = true; }
  if (rid) openAp(rid);
  toast(e.status === 404 ? "That process has already exited." : e.code === "protected" ? (rf && rf.message || "Protected: refused by policy.") + ((ap || rid) && rf && rf.overridable ? " Override from the card." : "") : errMsg(e), { level: "warn", action: ap || rid ? { label: "View", href: "#/overview" } : null });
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
          h("p", { class: "num", text: "Total " + fb(pv.total_bytes) }), (pv.refused || []).length ? h("p", { class: "s-warn", text: "Refused: " + (pv.refused || []).map(x => typeof x === "string" ? x : x.message || x.reason_code || x.item_id || x.id || x.reason).join(", ") }) : null,
        ], [{ t: "Cancel", v: false }, { t: "Clean " + fb(pv.total_bytes), v: true, primary: true }]);
        if (ok !== true) return;
        const r = await post("/api/storage/clean", { category_ids: ids, dry_run: false, confirmed: true });
        actionResult(r, "Cleaning started"); setTimeout(run, 1500);
      } catch (e) { actionErr(e); }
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
