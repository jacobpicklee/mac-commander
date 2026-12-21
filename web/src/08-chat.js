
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
