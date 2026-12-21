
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
  // Rows are app.RuleView: match.action, effect, expires_at, fires_total, status, provenance.
  const ruleRow = (x, prop) => {
    const p = "/api/rules/" + enc(x.id), on2 = x.enabled && x.status === "active", m = x.match || {};
    return row(prop ? badge("waiting", "Proposed") : onoff(on2), h("strong", { text: x.name || m.action }), h("span", { class: "mono muted", text: m.action + (m.params || m.target ? " " + jm(m.params || m.target) : "") }),
      x.effect ? tierTag(x.effect) : null, x.provenance && x.provenance.created_via === "discord" ? tierTag("from Discord") : null,
      x.status !== "active" && !prop ? tierTag(x.status + (x.invalid_reason ? ": " + x.invalid_reason : "")) : null,
      cap((x.expires_at ? "expires " + hm(x.expires_at) : "no expiry") + (x.fires_total ? " · " + x.fires_total + " hits" : "") + (x.last_fired_at ? " · last " + hm(x.last_fired_at) : "")),
      h("span", { class: "row mla" }, prop ? [
        h("button", { class: "btn sm primary", onclick: () => tryDo(() => post(p + "/accept", {}), "Rule accepted").then(run), text: "Accept" }),
        h("button", { class: "btn sm", onclick: () => tryDo(() => post(p + "/reject", {}), "Rule rejected").then(run), text: "Reject" })]
        : ["active", "disabled"].includes(x.status) ? h("button", { class: "btn sm", onclick: () => tryDo(() => post(p + "/enabled", { enabled: !on2 }), on2 ? "Rule turned off" : "Rule turned on").then(run), text: on2 ? "Turn off" : "Turn on" }) : null));
  };
  const run = load(box, () => get("/api/rules"), d => {
    const rl = d.rules || [], dl = d.dialog_rules || [], pr = d.proposals || [];
    if (tab === "automation") box.append(rl.length ? plist(rl.map(x => ruleRow(x))) : empty("No rules yet. Rules start from an approval: choose Always allow…"));
    else if (tab === "dialog") box.append(dl.length ? plist(dl.map(x => ruleRow(x))) : empty("No dialog rules yet."));
    else box.append(pr.length ? plist(pr.map(x => ruleRow(x, true))) : empty("No proposals. Claude can suggest rules, but they never run until you accept them."));
  });
  ctx.on("resync", run);
};

/* protected */
const PSRC = { t3_project: "T3 project", t3_worktree: "T3 worktree", running_from_project: "Running from project", installed_build: "Installed build", descendant: "Descendant", runtime_dependency: "Runtime dependency", always: "Always", manual: "Manual" };
ROUTES.protected = (root, ctx) => {
  const box = h("div", { class: "col" }), q = h("input", { type: "search", placeholder: "search…", "aria-label": "Search protected entries", oninput: () => run() });
  root.append(row(h("h1", { text: "Protected" }), q), box);
  const run = load(box, () => get("/api/protected"), d => {
    const nd = q.value.toLowerCase(), es = (d.entries || []).filter(e => !nd || [e.name, e.reason, e.ref].join(" ").toLowerCase().includes(nd)), sg = d.suggestions || [], rf = d.refusals || [];
    const kind = h("select", { "aria-label": "Kind" }, [["bundle", "App (bundle id)"], ["path", "Path"], ["launch_label", "Launch label"]].map(([v, t]) => h("option", { value: v, text: t }))), val = h("input", { type: "text", "aria-label": "Value", placeholder: "com.example.app" });
    box.append(muted((d.count ?? es.length) + " entries · refreshed " + (d.computed_at ? ago(nowMs() - new Date(d.computed_at)) : "") + ". Commander never quits, kills, suspends, renices, disables or cleans these."),
      es.length ? h("div", { class: "twrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Source", "Entry", "Reason", ""].map(t => h("th", { text: t })))), h("tbody", {}, es.map(e => h("tr", {}, h("td", { text: PSRC[e.source] || e.source }), h("td", { text: e.name, title: e.ref }), h("td", { class: "wrap", text: (e.reason || "") + (e.confirmed === false ? " (unconfirmed)" : "") }), h("td", {}, e.source === "manual" && e.removable !== false ? h("button", { class: "btn sm", onclick: () => tryDo(() => api("DELETE", "/api/protected/manual/" + enc(e.id))).then(run), text: "Remove" }) : null)))))) : empty("No entries match."),
      sg.length ? sect("Suggested", plist(sg.map(s => row(badge("waiting", "Suggested"), h("strong", { text: s.name }), muted(s.reason), h("span", { class: "row mla" }, ["confirm", "ignore"].map(dec => h("button", { class: "btn sm", onclick: () => tryDo(() => post("/api/protected/links/" + enc(s.id), { decision: dec })).then(run), text: dec === "confirm" ? "Confirm" : "Ignore" }))))))) : null,
      sect("Add manual entry", row(kind, val, h("button", { class: "btn", text: "Add", onclick: () => tryDo(() => post("/api/protected/manual", { kind: kind.value, value: val.value.trim() })).then(run) }))),
      sect("Recent refusals", rf.length ? plist(rf.map(x => row(cap(hm(x.ts)), h("span", { text: x.tool + " " + x.target + " refused: " + x.reason }), x.overridable ? h("button", { class: "btn sm mla", onclick: () => overrideDialog({ approval_id: x.approval_id, title: x.tool + " " + x.target, refusal: { message: x.reason } }), text: "Override once…" }) : null))) : muted("No refusals.")));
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
  // 5.4: no password here. A privileged undo comes back as a card with the password field.
  async function undo(r) {
    const err = h("p", { class: "s-crit" });
    let res = null;
    const ok = await modal("Undo this action?", [h("p", { text: (r.undo && r.undo.recipe) || "Reverse this action." }), cap(r.tool + " · " + r.target), r.undo && r.undo.password ? muted("This needs your admin password: you approve it on the card that opens next.") : null, err], [{ t: "Cancel", v: false }, { t: "Undo", v: true, primary: true, check: async () => {
      try { res = await post("/api/audit/" + enc(r.id) + "/undo", {}); return true; } catch (e) { err.textContent = undoErr(e); return false; }
    } }]);
    if (ok === true) { undoResult(res); fetchPage(); }
  }
  function render() {
    tb.replaceChildren(...(items.length ? items.map(r => {
      const tr = h("tr", { "data-row": "", tabindex: "-1" }, h("td", { class: "num", text: hm(r.ts, true) }), h("td", { text: r.tool }), h("td", { text: r.target, title: r.target }),
        h("td", {}, r.decision === "refused" || r.decision === "denied" ? badge("crit", r.decision) : badge("ok", (r.approved_by || r.decision) + (r.channel ? " (" + r.channel + ")" : ""))), h("td", { text: r.result ? (r.result.ok === false ? "failed" : r.result.freed_bytes ? fb(r.result.freed_bytes) : "ok") : "–" }),
        h("td", {}, r.undo && (r.undo.undone_at || r.undo.state === "used") ? cap("undone" + (r.undo.undone_at ? " " + hm(r.undo.undone_at) : "")) : r.undo && r.undo.available ? h("button", { class: "btn sm", onclick: e => { e.stopPropagation(); undo(r); }, text: "Undo" }) : r.undo && r.undo.state === "expired" ? cap("expired") : "–"));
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
