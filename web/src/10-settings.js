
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
    catch (er) { err.textContent = er.code === "invalid_setup_code" ? "That setup code is expired or wrong. Run commanderd setup-link in Terminal: it opens a new link." : er.status === 404 ? "Setup is already done. Reload to sign in." : er.status === 422 ? cl(er.message) : errMsg(er); }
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
