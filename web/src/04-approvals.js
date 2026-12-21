/* ------------------------------------------------------------ approval card (dashboard.md 1.6, 5.1, 5.2, 5.4, 5.6; policy.md 5.3) */
const CS = new Map();
const cstate = id => { let s = CS.get(id); if (!s) CS.set(id, s = { un: new Set(), open: false, pw: false, msg: "", busy: false }); return s; };
const leftTxt = iso => {
  const s = Math.round((new Date(iso) - nowMs()) / 1000);
  return isNaN(s) ? "" : s <= 0 ? "expired" : "expires in " + span(s);
};
function expSpan(a) { const el = h("span", { class: "cap exp", text: leftTxt(a.expires) }); el.dataset.t = a.expires || ""; return el; }
const SRC = { claude: "Claude", playbook: "a playbook", rule: "a rule", you: "you" };
const VIA = { discord: "Discord", dashboard: "the dashboard", web: "the dashboard", internal: "Commander" };
const STALE = "The process changed since this was proposed. Nothing was done.";
// Item ids are "i<index>"; the sudo endpoint takes the bare indexes in X-Items.
const idxOf = ids => ids.map(i => String(i).replace(/^i/, ""));
const inDash = a => !a.approve_channels || a.approve_channels.includes("dashboard");
// policy.local_only_loopback: the password field exists only on a loopback session.
const pwHere = () => !(S.pol && S.pol.local_only_loopback) || !S.session || S.session.channel !== "tailnet";
const apOf = e => { const d = e && e.data; return d && (d.approval || (d.error && d.error.detail && d.error.detail.approval)) || null; };
const refetch = a => get("/api/approvals/" + enc(a.approval_id)).then(setApproval).catch(() => {});
function approvalError(a, e) {
  const st = cstate(a.approval_id), ap = apOf(e), c = (ap && ap.channels) || {};
  if (ap && ap.approval_id) setApproval(ap);
  switch (e.code) {
    case "already_answered": toast("Already " + (ap ? ap.status : "answered") + (c.answered_via ? " in " + (VIA[c.answered_via] || c.answered_via) : "") + (c.answered_at ? " at " + hm(c.answered_at) : "")); if (!ap) refetch(a); break;
    case "stale": toast(STALE); if (!ap) refetch(a); break;
    case "stale_card": case "expired": toast(e.code === "expired" ? "This approval expired." : "The card changed. Review it again."); if (!ap) refetch(a); break;
    case "wrong_password": { const n = e.detail && e.detail.attempts_left; st.msg = "Wrong password." + (n != null ? " " + n + " " + (n === 1 ? "try" : "tries") + " left before privileged actions lock for 15 minutes." : ""); st.pw = true; st.focus = true; break; }
    case "privileged_locked": S.privLock = e.detail && e.detail.until; st.pw = false; st.msg = ""; emit("lock"); break;
    case "not_admin": st.pw = false; st.msg = "This Mac account can't use sudo, so privileged actions are off."; break;
    case "sudo_no_password": st.pw = false; st.msg = e.message || "sudo on this Mac runs without a password, so Commander can't confirm it's you. Remove the NOPASSWD rule to use admin actions."; break;
    case "csrf": st.msg = "Your session changed. Enter the password again."; loadSession().catch(() => {}); break;
    case "paused": toast("Paused. Resume to approve.", { level: "warn" }); break;
    case "local_only": st.pw = false; st.msg = "Approve this on the Mac itself (open the dashboard at 127.0.0.1)."; break;
    case "stepup_required": st.msg = "Enter your passphrase again to continue."; break;
    default:
      if (e.status === 0 || e.status >= 500) { st.msg = (e.status === 504 ? cl(e.message) + " " : "Couldn't reach Commander. Nothing was run.") + (st.pw || e.status === 504 ? " Check Audit before retrying." : ""); st.pw = false; refetch(a); }
      else bad(e, 1);
  }
  emit("approval", S.approvals.get(a.approval_id) || a);
}
// DB-11: unticked items are denied, not left pending.
function denyRest(a, ids) {
  if (!ids) return;
  const rest = (a.items || []).filter(i => i.status === "pending" && !ids.includes(i.id)).map(i => i.id);
  if (rest.length && ids.length) post("/api/approvals/" + enc(a.approval_id), { decision: "deny", items: rest }).then(setApproval).catch(() => {});
}
async function decide(a, decision, extra) {
  const st = cstate(a.approval_id);
  st.busy = true; st.msg = ""; emit("approval", a);
  try { setApproval(await post("/api/approvals/" + enc(a.approval_id), { decision, card_rev: a.card_rev || 0, ...extra })); if (decision === "approve" && extra && extra.items) denyRest(a, extra.items); }
  catch (e) { approvalError(a, e); }
  st.busy = false; emit("approval", S.approvals.get(a.approval_id) || a);
}
// policy.md 5.3: the raw bytes, nothing else. The value is read once, encoded, and the field
// is cleared before the request leaves; the encoded copy is zeroed once fetch has copied it.
async function sendPw(input, a, ids) {
  const body = new TextEncoder().encode(input.value);
  input.value = "";
  const hd = { "Content-Type": "application/octet-stream", "X-CSRF-Token": S.csrf, "X-Card-Rev": String(a.card_rev || 0) };
  if (ids) hd["X-Items"] = idxOf(ids).join(",");
  let p;
  try { p = fetch("/api/approvals/" + enc(a.approval_id) + "/sudo", { method: "POST", body, headers: hd, credentials: "same-origin", cache: "no-store" }); }
  finally { body.fill(0); }
  let r;
  try { r = await p; } catch (_) { throw new ApiError(0, { code: "network", message: "Couldn't reach Commander. Nothing was run." }); }
  let j = null; try { j = await r.json(); } catch (_) { }
  if (!r.ok) throw new ApiError(r.status, (j && j.error) || {}, j);
  return j;
}
// The password block: not a form, no name, autocomplete off (policy.md 5.3). Enter submits.
function pwBlock(a, st, ids) {
  const id = "pw-" + st.id;
  const input = h("input", { type: "password", id, autocomplete: "off", spellcheck: "false", autocapitalize: "off", autocorrect: "off" });
  const btn = h("button", { class: "btn primary", type: "button", text: "Approve and run" });
  let tm = 0;
  const run = async () => {
    if (btn.disabled) return;
    clearTimeout(tm); btn.disabled = true; btn.textContent = "Running…";
    try { const r = await sendPw(input, a, ids); st.pw = false; st.msg = ""; setApproval(r); denyRest(a, ids); }
    catch (e) { approvalError(a, e); }
    btn.disabled = false; btn.textContent = "Approve and run";
    emit("approval", S.approvals.get(a.approval_id) || a);
  };
  input.addEventListener("keydown", e => { clearTimeout(tm); tm = setTimeout(() => { input.value = ""; }, 60000); if (e.key === "Enter") { e.preventDefault(); run(); } });
  btn.onclick = run;
  if (st.focus) { st.focus = false; setTimeout(() => input.focus(), 0); }
  return h("div", { class: "pw" }, h("label", { class: "lbl", for: id, text: "Admin password" }), input, btn,
    h("p", { class: "cap", text: "Your password goes to this Mac only. It is not stored, logged, or shown to Claude or Discord." }));
}
async function alwaysDialog(a, ids) {
  const d = (a.always_allow && a.always_allow.draft) || {}, m = d.match || {};
  const exp = h("select", {}, [["7", "7 days"], ["30", "30 days"], ["90", "90 days"]].map(([v, t], i) => h("option", { value: v, text: t, selected: i === 1 })));
  const ok = await modal("Always allow this?", [
    muted("Creates a rule so a matching request is approved automatically. It never covers privileged, local-only or protected targets."),
    h("dl", { class: "kv" }, h("dt", { text: "Action" }), h("dd", { class: "mono", text: m.action || d.tool || "" }), h("dt", { text: "Matches" }), h("dd", { class: "mono", text: jstr(m.params || m.target || m, 600) })),
    field("Expires", exp)], [{ t: "Cancel", v: false }, { t: "Approve and create rule", v: true, primary: true }]);
  if (ok !== true) return;
  const draft = { ...d, expires_at: new Date(nowMs() + (+exp.value) * 864e5).toISOString() };
  decide(a, "approve", { items: ids, always: { draft } });
}
// 5.6: one action, the dashboard passphrase (step-up), never the admin password.
async function overrideDialog(a) {
  const r = a.refusal || {};
  const pw = h("input", { type: "password", autocomplete: "current-password", spellcheck: "false" });
  const err = h("p", { class: "s-crit" });
  await modal("Override once", [
    h("p", { text: "This allows exactly this one action on a protected target: " + a.title }),
    muted((r.message || r.reason || "") + " The target stays protected afterwards."),
    field("Dashboard passphrase", pw), err], [{ t: "Cancel", v: false }, { t: "Override and run", v: true, primary: true, check: async () => {
    const p = pw.value; pw.value = "";
    try { setApproval(await post("/api/approvals/" + enc(a.approval_id), { decision: "approve", override: true, passphrase: p, card_rev: a.card_rev || 0 })); return true; }
    catch (e) { err.textContent = e.code === "invalid_credentials" ? "Wrong passphrase." : e.code === "local_only" ? "Overrides work only on this Mac." : errMsg(e); return false; }
  } }]);
}
// Undo (5.4): an act_ or aud_ id. A privileged undo comes back as a card to approve.
const undoErr = e => e.code === "undo_unavailable" ? "Can't be undone any more: " + cl(e.message) : e.code === "already_undone" ? "Already undone." : errMsg(e);
function undoResult(r) {
  if (r && r.status === "pending_approval" && r.approval) {
    setApproval(r.approval); cstate(r.approval.approval_id).open = true;
    toast("The undo needs your approval" + (r.approval.needs_password ? " and admin password" : ""), { action: { label: "Review", href: "#/overview" } });
    if (parseHash().parts[0] !== "overview") go("overview");
  } else toast(r && r.status === "running" ? "Undoing…" : "Undone", { level: "ok" });
}
// Open one card on the overview, fetching it when this page hasn't seen it.
async function openAp(id) {
  let a = S.approvals.get(id);
  if (!a) { try { a = await get("/api/approvals/" + enc(id)); } catch (e) { toast(errMsg(e), { level: "warn" }); return; } }
  cstate(id).open = true; setApproval(a);
  if (parseHash().parts[0] !== "overview") go("overview");
}
async function undoAct(id) {
  try { undoResult(await post("/api/audit/" + enc(id) + "/undo", {})); return true; } catch (e) { toast(undoErr(e), { level: "warn" }); return false; }
}
const undoable = a => (a.items || []).filter(i => i.action_id && i.undo && i.undo.available);
const resTxt = r => { if (!isObj(r)) return r == null ? "" : String(r); const b = r.reclaimed_bytes ?? r.freed_bytes ?? r.moved_to_trash_bytes; return [r.outcome, b ? fb(b) : null].filter(Boolean).join(" · ") || jstr(r, 160).replace(/\s+/g, " "); };
function itemRow(a, it, st, pending) {
  const ck = pending && inDash(a) ? h("input", { type: "checkbox", checked: !st.un.has(it.id), "aria-label": "Include " + it.label, onchange: e => { e.target.checked ? st.un.delete(it.id) : st.un.add(it.id); emit("approval", a); } }) : h("span");
  const un = it.untrusted ? Object.values(it.untrusted).filter(Boolean).join(" · ") : "";
  const stTxt = it.status && it.status !== "pending" ? it.status : it.est_bytes ? "≈ " + fb(it.est_bytes) : "";
  const out = h("div", { class: "it" }, ck, h("span", {}, h("span", { text: it.label }), un ? h("span", { class: "untr", text: " “" + un + "”" }) : null, it.approver === "dashboard" && a.approve_channels && a.approve_channels.length > 1 ? tierTag("dashboard only") : null),
    h("span", { class: "id", text: [it.identity, it.detail].filter(Boolean).join(" · ") }), h("span", { class: "num cap", text: stTxt }));
  const res = it.error ? it.error.message : it.result ? resTxt(it.result) : "";
  const u = !pending && it.action_id && it.undo && it.undo.available;
  if (res || u) out.append(h("div", { class: "res" }, res ? h("span", { class: it.error ? "s-crit" : "cap", text: res }) : null,
    u ? h("button", { class: "btn sm", onclick: () => undoAct(it.action_id), text: "Undo" + (it.undo.password ? " (password)" : ""), title: it.undo.recipe || null }) : null));
  return out;
}
function approvalCard(a, o = {}) {
  const id = a.approval_id, st = cstate(id); st.id = id.replace(/\W/g, "");
  const pending = a.status === "pending", paused = S.mode.mode === "paused", here = inDash(a), pwOK = a.needs_password && pwHere();
  const items = a.items || [], chosen = items.filter(i => !st.un.has(i.id)), ids = chosen.map(i => i.id);
  const locked = S.privLock && new Date(S.privLock) > nowMs();
  const root = h("article", { class: "apr " + a.status + (o.compact ? " compact" : ""), "data-id": id });
  const top = h("div", { class: "top" }, sbadge(a.status), h("span", { class: "t", text: a.title }),
    cap([a.tier, a.needs_password ? "needs admin password" : a.local_only ? "local only" : ""].filter(Boolean).join(" · ")), pending ? expSpan(a) : null);
  if (o.compact) {
    root.append(top, h("div", { class: "acts" },
      h("button", { class: "btn sm", onclick: () => { st.open = true; emit("approval", a); }, text: "Review" }),
      pending && here ? h("button", { class: "btn sm primary", disabled: paused || a.needs_password || st.busy || !items.length || null, onclick: () => decide(a, "approve", { items: items.map(i => i.id) }), text: "Approve all" }) : null));
    return root;
  }
  const ch = a.channels || {};
  const src = [SRC[a.source] || a.source, a.incident_id ? "incident " + (S.incidents.get(a.incident_id)?.display_id || a.incident_id.slice(0, 8)) : null,
    ch.discord === "sent" ? (here && (a.approve_channels || []).includes("discord") ? "also sent to Discord" : "shown in Discord, approve here") : null].filter(Boolean).join(" · ");
  root.append(top, h("div", { class: "cap", text: src }));
  if (a.reason) root.append(h("p", {}, h("span", { class: "lbl", text: "Reason  " }), h("span", { class: "untr", text: a.reason })));
  if (items.length) root.append(h("div", { class: "items" }, items.map(it => itemRow(a, it, st, pending))));
  if (a.privileged_ops && a.privileged_ops.length) root.append(h("div", { class: "ops" }, h("p", { class: "cap", text: "Runs as root with sudo, once, for this approval only:" }), h("ol", { class: "mono" }, a.privileged_ops.map(op => h("li", { text: JSON.stringify(op) })))));
  if ((a.protected_stops || []).length) {
    root.append(h("div", { class: "ops" }, h("p", { class: "cap", text: "Protected processes that will stop:" }), h("ul", {}, a.protected_stops.map(ps => h("li", { text: (ps.entry || ps.why) + (ps.target && ps.target.pid ? " (pid " + ps.target.pid + ")" : "") + (ps.why && ps.entry ? " · " + ps.why.replace(/_/g, " ") : "") })))),
      muted("Approving this counts as the one-time protected override for these processes."));
  }
  if (a.impact) root.append(h("div", {}, h("span", { class: "lbl", text: "Impact  " }), a.impact));
  const un = a.undo || {};
  root.append(h("div", {}, h("span", { class: "lbl", text: "Undo  " }), un.available ? (un.recipe || "Available") + (un.password ? " (needs your password again)" : "") : "Cannot be undone"));
  if (a.refusal) root.append(h("p", { class: "s-crit", text: a.refusal.message || a.refusal.reason || "Refused" }));
  if (a.status === "stale") root.append(muted(STALE));
  if (!pending && ch.answered_via) root.append(h("p", { class: "cap", text: "Answered in " + (VIA[ch.answered_via] || ch.answered_via) + (ch.answered_by ? " by " + ch.answered_by : "") + (ch.answered_at ? " at " + hm(ch.answered_at) : "") }));
  if (pending && a.approve_channels) root.append(h("p", { class: "cap", text: a.approve_channels.includes("discord") ? "Approve here or in Discord." : here ? "Approve only in the dashboard." : "Approve in " + a.approve_channels.join(", ") + "." }));
  const det = h("details", { open: st.det || null }, h("summary", { text: "Exact parameters" }));
  det.addEventListener("toggle", () => { st.det = det.open; });
  det.append(h("pre", { text: jstr(items.map(i => i.argv || i.params || i.identity), 3000) }));
  if (items.length) root.append(det);
  if (st.msg) root.append(h("p", { class: "s-warn", role: "alert", text: st.msg }));
  if (pending) {
    if (a.needs_password && locked) root.append(h("p", { class: "s-crit", text: "Privileged actions are locked until " + hm(S.privLock) + " after wrong passwords. Non-privileged items still work." }));
    else if (a.needs_password && !pwOK) root.append(h("p", { class: "s-warn", text: "Approve on the Mac itself: the admin password is accepted only on 127.0.0.1." }));
    else if (pwOK && st.pw && here) root.append(pwBlock(a, st, ids.length === items.length ? null : ids));
    const acts = h("div", { class: "acts" });
    if (here && !(a.needs_password && st.pw)) acts.append(h("button", { class: "btn primary", disabled: !ids.length || paused || st.busy || (a.needs_password && (locked || !pwOK)) || null, title: paused ? "Paused" : null,
      onclick: () => a.needs_password ? (st.pw = true, st.focus = true, emit("approval", a)) : decide(a, "approve", { items: ids }), text: (a.needs_password ? "Approve with password… " : "Approve ") + (items.length > 1 ? ids.length + " of " + items.length : "") }));
    acts.append(h("button", { class: "btn", disabled: st.busy || null, onclick: () => decide(a, "deny"), text: "Deny" }));
    if (here && !a.privileged && !a.local_only && a.always_allow && a.always_allow.offered) acts.append(h("button", { class: "btn", disabled: !ids.length || paused || null, onclick: () => alwaysDialog(a, ids), text: "Always allow…" }));
    if (a.needs_password && st.pw) acts.append(h("button", { class: "btn", type: "button", onclick: () => { st.pw = false; st.msg = ""; emit("approval", a); }, text: "Cancel" }));
    root.append(acts);
  } else if (a.status === "refused" && a.refusal && a.refusal.overridable) {
    root.append(h("div", { class: "acts" }, h("button", { class: "btn", onclick: () => overrideDialog(a), text: "Override once…" })));
  } else if (a.status === "approved" || a.status === "running") root.append(h("p", { class: "s-working", text: "Running…" }));
  else if (["done", "partial", "failed"].includes(a.status)) root.append(h("a", { href: "#/audit", text: "View in Audit" }));
  return root;
}
// A card is rebuilt only when what it shows changed, so a typed password survives other
// cards' updates.
const cardKey = (a, st, compact) => [a.status, a.card_rev, a._fin ? 1 : 0, (a.items || []).map(i => i.status + (i.undo && i.undo.available ? 1 : 0)).join(), [...st.un].join(), st.open, st.pw, st.msg, st.busy, compact, S.mode.mode, S.privLock, JSON.stringify(a.channels)].join("|");
function cardList(box, filter, compact, emptyText) {
  const render = () => {
    const list = [...S.approvals.values()].filter(filter).sort((a, b) => new Date(a.created) - new Date(b.created));
    const have = new Map([...box.children].map(c => [c.dataset.id, c]));
    const act = document.activeElement, inBox = box.contains(act), key = inBox && act.closest("[data-id]");
    const cardId = key && key.dataset.id, idx = inBox ? [...key.querySelectorAll("button,input,summary")].indexOf(act) : -1;
    let rebuilt = false;
    const want = list.map(a => {
      const st = cstate(a.approval_id), c = compact && !st.open, k = cardKey(a, st, c), old = have.get(a.approval_id);
      if (old && old._k === k) return old;
      const el = approvalCard(a, { compact: c }); el.dataset.id = a.approval_id; el._k = k;
      if (a.approval_id === cardId) rebuilt = true;
      return el;
    });
    if (want.length !== box.children.length || want.some((el, i) => box.children[i] !== el)) box.replaceChildren(...(want.length || !emptyText ? want : [muted(emptyText)]));
    if (rebuilt && idx >= 0) { const nc = box.querySelector('[data-id="' + cardId + '"]'); const f = nc && [...nc.querySelectorAll("button,input,summary")][idx]; if (f && !f.disabled) f.focus(); }
    emit("cards", list.length);
  };
  render();
  return render;
}
