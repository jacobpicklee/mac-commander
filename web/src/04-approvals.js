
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
