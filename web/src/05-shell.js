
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
