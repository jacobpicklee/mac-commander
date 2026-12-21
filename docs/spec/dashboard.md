# Mac Commander: Dashboard Spec

> **Status:** Draft v0.1 · 2026-12-21
> **Refines:** [SPEC.md](../SPEC.md) v0.2 §8 (Dashboard), and the web-facing parts of §7.3, §7.4 and §10. Aligned with the unified decisions U1–U36. [data.md](data.md) is canonical for stored names and id prefixes (U21).
> **Source of truth:** SPEC.md. SPEC §8.3 defers its API sketch to this document. This file adds depth and does not override it. Where it disagrees with SPEC.md, §17 says so.
> **Requirement IDs:** `DB-` (dashboard), `API-`, `SSE-`, `AUTH-`, `PERF-`. Master IDs (`WEB-`, `PRV-`, `POL-`, `BRN-`) are cited where refined.
> **Unverified items** are marked **Verify in M0** and collected in §16.

---

## 0. Scope

One Go binary serves one small web app to one person. The app is static HTML, CSS and vanilla JS embedded in `commanderd`. There is no build step and no framework. The owner asked for "a simple, minimalist, sleek website" for system metrics and seeing what is going on. That sets the priorities:

1. **Glanceable first.** The Overview answers "is the Mac OK?" in one line, then shows evidence.
2. **Honest.** Every number has a unit and a time. Every action shows its exact parameters. Nothing is hidden behind a spinner without a state.
3. **Light.** The page costs the daemon almost nothing (NFR-04) and costs the browser a few MB.
4. **Safe.** The dashboard is the only place that can approve local-only and privileged actions (POL-02, PRV-01). "Local" means any authenticated dashboard session, on loopback or through Tailscale (U5), so it gets the strictest auth in the product.

---

## 1. Design system

### 1.1 Tokens

All tokens are CSS custom properties on `:root` (dark, the default) and `:root[data-theme="light"]`. The theme setting is **Dark (default) / Light / System**. SPEC §8.2 says "dark by default", so "System" is opt-in.

| Token | Dark | Light | Use |
|---|---|---|---|
| `--bg` | `#0e0f11` | `#f7f7f5` | Page |
| `--surface` | `#15171a` | `#ffffff` | Cards, tables, sidebar |
| `--raised` | `#1c1f23` | `#f0f0ee` | Hover rows, code blocks, inputs |
| `--border` | `#2b3036` | `#d5d8dc` | Hairlines between things (decorative) |
| `--border-strong` | `#69717d` | `#7d848e` | Input and button outlines, chart axes (≥ 3:1 against its surface) |
| `--text` | `#e7e9ec` | `#16181d` | Body |
| `--muted` | `#a0a7b1` | `#565d68` | Labels, units, secondary text |
| `--faint` | `#808894` | `#656c77` | Timestamps, placeholders. Still ≥ 4.5:1 |
| `--accent` | `#6ea8fe` | `#1d5fcf` | **The one accent.** Primary button, links, focus ring, chart series 1, selected nav |
| `--on-accent` | `#0b0d10` | `#ffffff` | Text on an accent fill |
| `--ok` | `#4cc38a` | `#14783f` | Status only |
| `--warn` | `#f0b44c` | `#8a5700` | Status only |
| `--crit` | `#ff7b72` | `#c4281f` | Status only |

Contrast, computed with the WCAG formula (2026-12-21):

| Pair | Dark (bg / surface / raised) | Light (bg / surface / raised) |
|---|---|---|
| `--text` | 15.8 / 14.8 / 13.6 | 16.6 / 17.8 / 15.6 |
| `--muted` | 7.9 / 7.4 / 6.8 | 6.2 / 6.6 / 5.8 |
| `--faint` | 5.4 / 5.0 / 4.6 | 4.9 / 5.3 / 4.6 |
| `--accent` | 7.9 / 7.4 / 6.9 | 5.5 / 5.9 / 5.1 |
| `--ok`, `--warn`, `--crit` (lowest) | 7.6 | 5.2 |
| `--border-strong` (vs bg / surface) | 3.9 / 3.6 | 3.8 / 3.5 |

- **DB-01 [P0]** Every text token meets **4.5:1** and every control outline and chart mark meets **3:1** against the surface it sits on, in both themes. A script in `testdata/` recomputes the table from `app.css` and fails if a pair drops. It is run by hand before release, since there is no build step.
- **DB-02 [P0]** **Status colors are used only for status**, and **color is never the only signal.** Every status is an icon, a label and a color:

| Status | Icon | Label | Color | Used for |
|---|---|---|---|---|
| ok | ✓ | OK / Normal / Done | `--ok` | Healthy metric, resolved incident, successful action |
| warn | ▲ | Warning / Elevated | `--warn` | Warn-level detector, expiring login, pending approval needing attention |
| crit | ✕ | Critical / Failed | `--crit` | Crit detector, failed action, locked privileged actions |
| info | ● | Info | `--muted` | Neutral notice |
| working | ◐ | Thinking / Acting / Running | `--accent` | Claude or an action in progress |
| waiting | ◌ | Awaiting you / Queued | `--muted` | Needs an owner decision, or waiting its turn |
| off | – | Off / Unavailable / Paused | `--faint` | Disabled or missing |

  Icons are an inline SVG sprite (`<symbol>`s in `index.html`, about 2 KB), not Unicode text, so they look the same everywhere. The glyphs above are the shapes to draw.
- **DB-03 [P0]** Chart series use the accent and neutral grays only. A second series is `--text` at 60% with a dashed line, so it works without color. Threshold lines are drawn in the matching status color, with a text label ("warn 15%").

### 1.2 Type

System fonts only (WEB-01, no web fonts).

```css
--font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
--font-mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
```

| Role | Size / line | Weight | Notes |
|---|---|---|---|
| Tile value | 28 / 32 | 600, mono | `font-variant-numeric: tabular-nums` |
| Page title | 20 / 28 | 600 | |
| Section heading | 13 / 20 | 600 | Letter-spacing `.01em`, not uppercase |
| Body | 13 / 20 | 400 | Dense but calm. Minimum on mobile is 14 |
| Label, table header | 12 / 16 | 500, `--muted` | |
| Caption, timestamp | 11 / 16 | 400, `--faint` | |
| Numerals in tables and tiles | same as the row | mono + `tabular-nums` | Right-aligned in tables |

Numbers always carry a unit with a thin space: `12 %`, `3.1 GB`, `1.2 MB/s`. Bytes use decimal units (GB, as macOS and Finder do). Times are 24-hour, local, `HH:MM`, with a date once the item is older than today.

### 1.3 Space, shape, motion

| Property | Rule |
|---|---|
| Grid | 8 px. Tokens `--s1:4px` (allowed only inside controls), `--s2:8px`, `--s3:16px`, `--s4:24px`, `--s5:32px`, `--s6:48px` |
| Radius | `--r1:4px` controls and bars, `--r2:8px` cards and drawers, `999px` pills |
| Borders | 1 px, `--border`. **No shadows.** Overlays (drawer, dialog, tooltip) use `--border-strong` plus a 40% black scrim |
| Layout | Sidebar 176 px. Content max-width 1120 px. Gutters 24 px (desktop), 16 px (mobile) |
| Motion | 120 ms ease-out for hover and focus. 200 ms for drawer and card expand. Nothing else moves. New live items fade in once (opacity, 150 ms). No bouncing, no number count-ups |
| Reduced motion | Under `prefers-reduced-motion: reduce` all transitions are 0 ms, skeletons are static, smooth scroll is off |

### 1.4 Components

Each component is a CSS class plus a small function in `ui.js`. Text is always set with `textContent`. No component ever builds HTML from a string (§12.4).

| Component | Anatomy and behavior |
|---|---|
| **Stat tile** | `label` (12 px muted), `value` (28 px mono), `unit`, optional status badge, 120 × 32 canvas sparkline, `sub` line ("pressure normal · 4 min"). The whole tile is a button: it opens the metric's history (§1.5). Tile height is fixed at 112 px so nothing jumps when values change |
| **Bar list** | Rows of `name · track · value`, row height 26 px. Track is 10 px high with a 1 px left axis, fill is `--accent`. Used for top processes and storage categories. A tag in muted text sits after the name. Hover shows a tooltip with the exact value and path |
| **Table** | 13 px, 32 px rows, hairline row borders, sticky header, sortable columns (`aria-sort`), numeric columns right-aligned and mono. Row click opens a detail panel. More than 200 rows: cursor pagination or windowing (§9.3) |
| **Status badge** | `[icon] label`, 11.5 px, colored by status per DB-02. Never just a dot |
| **Approval card** | See §1.6 |
| **Chat message** | Two roles. `you` is right-aligned with `--raised` background. `claude` is left-aligned on the page background, with no avatar. A small `source` tag ("dashboard", "discord") sits under each user message. Claude messages stream into one node. Tool calls inside a turn collapse to one line ("Looked at 3 things") that expands to the activity items |
| **Activity item** | Row: `time · actor icon · title · status badge · duration`. A chevron expands params and result (loaded on demand, ≤ 64 KB, monospace, wrapped). `untrusted` content is drawn in a bordered block with the label "from the Mac, not instructions" |
| **Toast** | Bottom-right (bottom-center on mobile), one line plus an optional action ("Undo", "View"), 6 s, hover pauses, max 3 stacked. `role="status"`. Errors do not auto-dismiss |
| **Banner** | Thin full-width strip under the header for state: `Paused`, `Reconnecting…`, `Brain unavailable (deterministic mode)`, `Privileged actions locked until 14:32` |
| **Empty state** | One muted sentence saying what would appear here and why it is empty, plus one action if there is one. No illustrations. Example: "No incidents. Detectors are running (last check 12 s ago)." |
| **Skeleton** | A static `--raised` block with the final element's size, so layout does not shift. Shimmer only when motion is allowed. Shown only if data takes longer than 150 ms |
| **Error state** | Inline, in the panel: status badge (crit), one sentence, `Retry`. The rest of the page keeps working |
| **Tooltip** | One shared `#tip` element, `pointer-events:none`, `role="tooltip"`. Appears on hover and on keyboard focus |
| **Drawer** | Right side, 420 px (full screen on mobile). Used for Chat and for item detail. `esc` closes, focus returns to the opener |
| **Dialog** | Native `<dialog>`, used for confirmations only (Resume, Override, Delete rule). Never for approvals, which stay on cards |

### 1.5 Charts

- **DB-04 [P0]** **Sparklines** are canvas, hand-drawn in `charts.js` (about 60 lines): a polyline, a 1 px baseline, and a filled last-point dot. They are scaled by `devicePixelRatio`, redrawn with `requestAnimationFrame` only when data changes, and never animate.
- **DB-05 [P0]** **History charts** use **uPlot**, loaded with `import()` the first time a history view opens. They cover 5 min, 1 h, 24 h, 7 d, 30 d and 90 d (ring buffer for ≤ 1 h, 1-minute rollups ≤ 7 d, 15-minute rollups beyond, per OBS-02). uPlot's size counts toward the WEB-01 budget (§9.1).
- **DB-06 [P0]** **Every chart has a hover tooltip**, sparklines included: time, value with unit, and for multi-series the value of each series. A crosshair marks the point. Keyboard: a focused chart accepts `←/→` to move the cursor and `Home/End`, and the tooltip follows. The sparkline tooltip is the same `#tip` element.
- **DB-07 [P0]** **Every chart has a table view.** A "Table" toggle (key `t` when the chart is focused) swaps the canvas for a real `<table>` of `time, value` rows (downsampled to at most 120 rows), built only when opened. Canvas elements carry `role="img"` and an `aria-label` such as "CPU, last 5 minutes, now 12 percent, peak 31 percent".
- **DB-08 [P1]** Y axes always start at 0 for percentages and bytes, and are fixed to 0–100 % for percentage series, so a flat line looks flat. Missing data (sleep, daemon down) is a **gap**, never interpolated.
- **DB-09 [P1]** Charts show their latest value as text outside the canvas, so a screen reader or a failed canvas still gets the number.

### 1.6 Approval card

The most important component. It is the same on every page, and the Overview "Needs you" list, the Incident detail and the Approvals drawer all render it.

```
┌─────────────────────────────────────────────────────────────────────────┐
│ ◌ Awaiting you   Quit 3 idle apps · frees ≈ 2.4 GB        T2 · expires 27 m│
│ Claude · incident INC-0041 "Memory pressure"      also sent to Discord      │
│ Reason  These apps have had no window in front for over 4 h and no audio. │
│                                                                           │
│ ☑ Spotify     com.spotify.client     pid 612 · started 02:10 ·  1.1 GB    │
│ ☑ Slack       com.tinyspeck.slackmacgap  pid 744 · started 02:12 · 0.8 GB │
│ ☐ Figma       com.figma.Desktop      pid 801 · started 02:15 ·  0.5 GB    │
│   Impact    graceful quit, unsaved work is never discarded                │
│   Undo      Relaunch (apps reopen, window state is not restored)          │
│   ▸ Exact parameters                                                      │
│                                                                           │
│ [ Approve 2 of 3 ]  [ Deny ]  [ Always allow… ]                           │
└─────────────────────────────────────────────────────────────────────────┘
```

- **DB-10 [P0]** The card always shows: title, source (Claude, a playbook, you), tier, reason, per-item rows with identity (bundle ID or path, PID plus start time), **exact parameters** (expandable, monospace, argv as an array, never a joined shell string), impact, undo recipe or "Cannot be undone", expiry countdown, and whether it was also sent to Discord. Expiry and parameters come from the server. The client never edits them.
- **DB-11 [P0]** Items have individual checkboxes (HYG-01). The primary button names the count ("Approve 2 of 3"). With zero items checked it is disabled. Unchecked items are denied, not left pending.
- **DB-12 [P0]** Buttons are only `Approve`, `Deny`, `Always allow…`. There is no keyboard shortcut that approves. `Enter` works only on a focused button.
- **DB-13 [P0]** `Always allow…` opens a dialog with a draft rule (action, parameter constraints, expiry, POL-03). It is **hidden** on local-only and privileged cards, because those can never be automatic.
- **DB-14 [P0]** A privileged card (SPEC §7.4) adds the password block (§5.2) above the buttons, a badge "Needs admin password", and the argv list of every privileged operation. Its Discord card keeps a **Deny** button and says "Approve in the dashboard" instead of Approve (U33). The same holds for every local-only card (DB-12 still applies in the dashboard).
- **DB-23 [P0]** **Power cards (U8).** A `power` card (restart, shutdown, logout) is T2 and local-only. It lists every **protected process that will stop** (name, pid, why it is protected, e.g. "compAIny server: running from a project") and says "Approving this counts as the one-time protected override for these processes." No separate override dialog follows, but the step-up passphrase is required (§8.5) and the card shows a Discord line "Approve in the dashboard". The list comes from `approval.protected_stops[]`.
- **DB-15 [P0]** Card states, each with a distinct badge: `pending`, `approved · running`, `done` (with result and bytes), `failed`, `denied`, `expired`, `stale` ("The process changed since this was proposed. Nothing was done."), `refused` ("Protected: compAIny agent build", with "Override…" for the owner, §5.6). A card answered elsewhere (Discord) flips live over SSE and shows who answered and when. Its buttons disappear and are not left disabled.

---

## 2. Accessibility

- **DB-16 [P0]** Everything works with the keyboard alone. Tab order follows reading order. No keyboard traps (`dialog` and drawers manage focus and restore it).
- **DB-17 [P0]** `:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }` on every interactive element. Outlines are never removed.
- **DB-18 [P0]** Hit targets are at least 32 × 32 px with a pointer and 44 × 44 px under `(pointer: coarse)`.
- **DB-19 [P0]** Semantics: one `<main>`, `<nav aria-label="Sections">`, `<h1>` per page, real `<table>`, `<button>`, `<dialog>`. Nav links use `aria-current="page"`.
- **DB-20 [P0]** Live regions are used sparingly. Toasts and approval arrival use `role="status"` (polite). A new approval also moves the header "Needs you" count, which is a live region. The activity feed and chat stream are **not** live regions (too chatty). Chat announces only when a reply finishes.
- **DB-21 [P0]** Reduced motion is respected (§1.3). `prefers-contrast: more` swaps `--border` for `--border-strong`.
- **DB-22 [P1]** Zoom to 200% and text-only zoom do not break layout. Text uses `rem`, and no container has a fixed pixel height except tiles (which grow with `min-height`).

**Keyboard map** (disabled while an input has focus, except `esc`):

| Keys | Action |
|---|---|
| `g` then `o` `a` `p` `s` `v` `i` `r` `t` `l` `,` | Overview, Activity, Processes, Storage, Inventory (`v` for "view"), Incidents, Rules & Notebook, Protected (`t`), Audit log (`l`), Settings |
| `/` | Open the chat drawer and focus its input (on the Chat page, just focus) |
| `esc` | Close the drawer or dialog, clear a search |
| `j` / `k` | Move down or up in the focused list or table |
| `Enter` | Open the focused row |
| `t` | On a focused chart: toggle table view |
| `?` | Shortcut help dialog |

---

## 3. Navigation and shell

```
┌──────────────────────────────────────────────────────────────────────────┐
│ ● Mac Commander    All normal · 100 GB free · pressure normal   Needs you 1│
│                                       ◌ Idle  [Stop]   [Assist ▾]  [⏸ Pause]│
├────────┬─────────────────────────────────────────────────────────────────┤
│Overview│  banner area (Paused / Reconnecting / Brain unavailable)         │
│Activity│  page content                                                    │
│Chat    │                                                                  │
│Process │                                                                  │
│Storage │                                                                  │
│Invent. │                                                                  │
│Incid.  │                                                                  │
│Rules   │                                                                  │
│Protect.│                                                                  │
│Audit   │                                                                  │
│Settings│ ─────────                                                         │
│        │ v0.1 · Light/Dark                                                │
└────────┴─────────────────────────────────────────────────────────────────┘
```

- **Routing:** hash routes (`#/overview`, `#/incidents/inc_41`, `#/audit?tool=app_quit`). The server needs no route fallback and the CSP stays simple. The router lazy-loads `views/<name>.js` natively with `import()`.
- **Header** always shows: health headline, the "Needs you" count (links to the first pending approval), brain status pill (**Idle / Thinking / Acting / Awaiting you / Paused / Unavailable**), **Stop** (enabled only while a run is active), autonomy mode select, and **Pause**.
- **Headline** is computed on the server and sent in the snapshot and in `metrics` ticks: the worst open incident wins ("Disk low · 18 GB free"), else "All normal · 100 GB free · pressure normal".
- **Mobile (< 720 px):** the sidebar becomes a 5-item bottom bar (Overview, Activity, Chat, Needs you, More). "More" opens a sheet with the other pages. The header collapses to the headline and a status dot with a count.
- **Chat** is both a page (`#/chat`) and a drawer on every other page (`/`). They share one component and one message list.

---

## 4. Pages

Common rules for every page:
- First paint comes from `GET /api/snapshot` (and the page's own endpoint). The page then listens to SSE.
- **Loading:** skeletons after 150 ms. **Error:** an inline error state per panel, with Retry. **Stale:** if the SSE stream is down for > 5 s, a banner shows "Reconnecting…" and live values dim to `--muted` with their age ("12 s ago").
- Actions that need a policy decision never act directly. They call `POST /api/actions` (§11.4) and the card, toast or result tells the owner what the policy said.

### 4.1 Overview (`#/overview`)

```
All normal · 100 GB free · pressure normal                       updated 2 s ago
┌────────────┬────────────┬────────────┬────────────┐
│ CPU        │ MEMORY     │ SWAP       │ DISK FREE  │
│ 12 %  ▁▂▁▃▂│ ✓ Normal ▂▂│ 0 B     ▁▁▁│ 100 GB  ▔▔▔│
│ load 1.9   │ 9.8/16 GB  │            │ 78 % used  │
├────────────┼────────────┼────────────┼────────────┤
│ NETWORK    │ GPU        │ THERMAL    │ COMMANDER  │
│ ↓1.2 ↑0.1  │ 4 %     ▁▁▂│ ✓ Nominal  │ 21 MB  0.2%│
│ MB/s    ▁▂▁│            │            │ claude: idle│
└────────────┴────────────┴────────────┴────────────┘
Needs you (1)
 ◌ Quit 3 idle apps · frees ≈ 2.4 GB            [Review] [Approve all]
Open incidents (0)   No incidents. Detectors are running (last check 12 s ago).
Activity                                              ◌ Idle    [View all →]
 09:41 storage_reclaimable → 23.4 GB across 7 categories
 09:41 proposed: clean DerivedData (11.2 GB)   ✓ approved · done
Top by memory   compAIny bun ▇▇▇▇▇▇ 2.1 GB   Claude (T3) ▇▇▇▇ 1.4 GB   …
```

**Contents:** headline; 8 stat tiles (CPU, memory with pressure badge, swap, disk free, network, GPU, thermal, Commander self-footprint); Needs you (pending approvals, as compact cards, `Review` expands to the full card); open incidents (up to 3, then "all →"); last 5 activity items; top 5 processes by footprint.

| | |
|---|---|
| **Data** | `GET /api/snapshot`; `GET /api/metrics?series=cpu,mem,swap,disk_free,net_down,net_up,gpu&range=5m&step=2s` once per tile for the initial sparkline; then SSE `metrics`, `approval`, `incident`, `activity`, `brain`, `mode` |
| **Actions** | Tile click opens history (§4.1.1). `Approve all` posts `POST /api/approvals/{id}` for all items (disabled if any item is privileged or local-only, which forces `Review`). `Review` expands the card |
| **Policy gating** | `Approve all` is a convenience for T2 items only if none is privileged. Privileged and local-only cards are never one-click |
| **Empty** | No approvals: the "Needs you" block shows "Nothing needs you." (not hidden, so the layout is stable). No incidents: see wireframe |
| **Error / loading** | Tiles show skeletons. If `/api/snapshot` fails, a full-page error state with Retry and the last known time |
| **Mobile** | Tiles 2 columns. Needs you is first, above the tiles, when non-empty. Top processes collapses to 3 |

**4.1.1 Metric history (opens from a tile, route `#/overview/metric/cpu`).** A uPlot chart with range chips (5 m, 1 h, 24 h, 7 d, 30 d, 90 d), the table toggle, and min / avg / max for the range. Threshold lines come from `GET /api/settings`. Data: `GET /api/metrics?series=…&range=…`. The chart is lazy: no history request is made until the tile is opened.

### 4.2 Activity (`#/activity`)

```
Activity                    ◌ Idle    run_9f2 · 4 turns · 18 s        [Stop]
Filter: [All ▾] [Claude] [Commander] [You]   [ ] Hide tool calls   [search…]
──────────────────────────────────────────────────────────────────────────
09:41:07 ◐ claude    tool  storage_reclaimable                      running
09:41:05 ● you       chat  "why is my disk full?"            dashboard
09:40:12 ✓ commander action clean DerivedData · 11.2 GB freed         2.1 s
09:39:58 ✓ you       approval apr_88 approved                     dashboard
   ▾ params {"category_ids":["dev.xcode.derived"]} · result {"freed_bytes":…}
…                                                         [Load older]
```

**Contents:** a live timeline, newest first. Kinds: `message` (Claude or you), `tool_call` and its result (one row, collapsible), `approval`, `action`, `detector`, `system`. A header shows the brain state, the active run (id, turn count, elapsed), and Stop. Items link to their incident, approval or audit record.

| | |
|---|---|
| **Data** | `GET /api/activity?before=&limit=50&kind=&actor=&incident_id=&run_id=`; `GET /api/activity/{id}` for full params and result; SSE `activity` (new or updated items by id) and `brain` |
| **Actions** | Stop (`POST /api/brain/stop`, no policy gate, always allowed, BRN-03). Filters are client-side where loaded, server-side when paging. Row expand fetches detail. "Ask about this" opens chat with the item referenced |
| **Policy gating** | None for reading. T0 tool calls show with a "read" tier tag. `ui_windows`, `ui_tree`, `ui_screenshot` and `dialog_list` are **T1-read** (U3): free in owner-started sessions (chat, `/diagnose`), but in unattended sessions (triage, digest) they appear as an approval card (kind `t1_read`, titled e.g. "Claude wants a screenshot of Safari", with the target and reason) that the owner approves or denies. Their activity rows show a "T1-read" tag. `untrusted` payloads are labeled (SPEC §5.6) |
| **Empty** | "Nothing has happened yet. Activity appears when Commander or Claude does something." |
| **Error / loading** | Skeleton rows, then the list. A failed detail fetch shows inline "Couldn't load details" |
| **Limits** | The DOM keeps the newest 300 rows. Older rows are paged with `Load older` (50 at a time) and the oldest are dropped from the DOM past 600 |
| **Mobile** | One line per item (time, title, badge). Filters collapse into a single "Filter" button. Detail opens in the drawer |

### 4.3 Chat (`#/chat`, and the drawer)

```
┌──────────────────────────────────────────────────────────────┐
│                         why is my disk full?        you · web│
│ Your Data volume is 78% full. The biggest reclaimable items:  │
│  • DerivedData  11.2 GB   • Homebrew cache  4.1 GB …          │
│  ▸ Looked at 3 things (storage_reclaimable, …)                │
│  ┌ Clean 2 categories · frees ≈ 15 GB   [Review]             │
│                                          ◐ Claude is writing…│
├──────────────────────────────────────────────────────────────┤
│ [ Ask Claude…                                  ] [Send] /new  │
└──────────────────────────────────────────────────────────────┘
```

**Contents:** the one shared conversation (same thread as Discord). Each message shows its source (`web`, `discord`). Assistant text streams. Approval cards and incident links appear inline where Claude raised them. Input is multi-line (`Shift+Enter` newline, `Enter` sends). `/new` starts a fresh conversation after a confirm. A small footer shows the 5-hour window usage ("5 h window 34%").

| | |
|---|---|
| **Data** | `GET /api/chat?before=&limit=50` (history, from `chat_messages`); SSE `chat.message`, `chat.delta`, `chat.done`, `brain`, `approval` |
| **Actions** | Send (`POST /api/chat`), Stop (`POST /api/brain/stop`), New (`POST /api/chat/new`), copy message. Retry on failed send keeps the text in the box |
| **Policy gating** | Chat is always allowed (BRN-10), even above the unattended thresholds. When `mode=paused` the composer is disabled and says "Paused. Resume to chat with Claude." (U11: Pause blocks every new Claude run, chat included). Typed text is kept. Deny on cards still works while paused |
| **Rendering** | A 3 KB safe renderer: paragraphs, lists, `code` and fenced blocks, bold, italics, and `http(s)` links only. No raw HTML, no images. Links open with `rel="noopener noreferrer" target="_blank"` and show their full URL on hover and focus |
| **Empty** | "Ask about this Mac. For example: why is my disk full? what is using memory?" with three clickable prompts |
| **Error / loading** | `brain.state=unavailable` shows the banner "Claude is unavailable (rate limit or login). Detectors still run. Retry at 14:10". The input stays enabled but Send is disabled. A turn that fails shows "This turn failed: <reason>" with Retry |
| **Limits** | 100 messages in the DOM; older ones page in on scroll |
| **Mobile** | Full screen, input pinned above the keyboard (`100dvh`), Send button 44 px |

### 4.4 Processes (`#/processes`)

```
Processes     Sort: [Memory ▾]   Show: [Top 25 ▾]   [search…]      ● live 5 s
 Name              PID    CPU %   Memory   Disk R/W      Energy   
 ● compAIny bun   4121    3.1    2.1 GB   0.1/0 MB/s    low      🛡 compAIny
 ▲ Chrome Helper  9876   84.0    1.4 GB   0/0           high
 …
┌─ Chrome Helper · pid 9876 ───────────────────────────────────────────┐
│ /Applications/Google Chrome.app/…/Chrome Helper   team EQHXZ8M8AV     │
│ parent Chrome (pid 9801) · started 08:02 · 3 threads · ports none     │
│ CPU 84% for 6 min  ▁▂▇▇▇▇   [Quit] [Force quit…]                      │
└───────────────────────────────────────────────────────────────────────┘
```

**Contents:** top-N table (CPU, memory footprint, disk I/O, energy), sort, search. Protected rows show a 🛡-style badge "Protected: <reason>" and their action buttons are replaced by the reason. Detail panel: path, signature and team, parent chain, start time, threads, ports, a 5-minute sparkline for CPU and memory.

| | |
|---|---|
| **Data** | `GET /api/processes?sort=&limit=`; `GET /api/processes/{pid}?start=` (inspect); SSE `procs` every 5 s **only while this page is open** (the client sends `POST /api/stream/hint` with `page:"processes"`) |
| **Actions** | `Quit` → `POST /api/actions {tool:"app_quit"}`. `Force quit…` → `app_force_quit` / `process_signal` |
| **Policy gating** | Per SPEC §7.1. Quit is T1, force quit and signals are T2. A click by the owner is a **proposal**: T1 runs immediately in Assist and Autopilot. In Observe it becomes an approval card the owner can approve (U19). T2 opens an approval card (source "you") right on the row. Protected rows are refused by the server (PRO-02) and the UI does not offer the button. The PID plus start time are sent so a reused PID is never hit |
| **Empty** | Never empty. If the collector is down: error state "Process sampling is unavailable" |
| **Error / loading** | Skeleton rows. A row that vanished between click and action shows "That process has already exited" |
| **Limits** | Server caps `limit` at 100. No windowing needed |
| **Mobile** | Cards instead of columns: name, CPU and memory only. Detail in the drawer |

### 4.5 Storage (`#/storage`)

```
Storage     Data volume   337 / 460 GB used · 100 GB free (22 %)  ✓ OK
 [▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇▇░░░░░░░░]     free ▁▁▁▁▁▁▁▁▁▁ 7 d trend
Reclaimable   23.4 GB across 7 categories             [Clean selected…]
 ☑ DerivedData & dev caches   11.2 GB  ▇▇▇▇▇▇▇   T1  ✓ regenerates
 ☑ Homebrew cache (brew cleanup) 1.3 GB ▇▇      T1  also removes 3 old versions
 ☐ npm / pnpm / bun / cargo / Go  2.8 GB  ▇▇▇      T2  refused while a protected build runs
 ☐ App leftovers (uninstalled)  9.4 GB  ▇▇▇▇▇     T2  confirm item by item
 ☐ Docker / OrbStack images     6.0 GB  ▇▇▇▇      T2  prune
 ☐ Old installers (Downloads)   1.2 GB  ▇         T2  Trash
 ⓘ System Data 41 GB: explained below
Quarantine     3.2 GB in 14 batches · never purged automatically   [View] [Purge…]
Scan explorer   [~/ ▾] depth 2  min 500 MB  [Scan]   ● scanning 38 %  [Cancel]
```

**Contents:** volume usage bar, **quarantine size** (U32: quarantined startup items and root-owned leftovers are never purged automatically; above **5 GB** an insight notice appears here and on Overview: "Quarantine holds 6.1 GB. Review and purge what you no longer need." Purge is a T2 approval card, and a privileged purge needs the admin password), free-space 7-day trend (uPlot), reclaimable categories (SPEC §6.3) with size, count, tier, sample paths, local snapshots, a "System Data" explanation, and the scan explorer (sizes and names only).

| | |
|---|---|
| **Data** | `GET /api/storage` (overview, reclaimable, snapshots); `GET /api/storage/reclaimable/{id}?cursor=` (items); `POST /api/storage/scan` then `GET /api/storage/scan/{job}` (poll every 2 s while open); SSE `activity` for cleanup progress |
| **Actions** | `Clean selected…` opens a **preview** (dry run: every path group, byte total, which are T1 and which T2) then submits `POST /api/storage/clean`. Move to Trash on a single item. Scan and Cancel |
| **Policy gating** | Allowlisted T1 categories run per mode (Assist asks, Autopilot runs with Undo). **Cache tiers (U4):** the Homebrew cache (`brew cleanup`) is T1 and its card lists any old formula versions it also removes. Language and build caches (npm, pnpm, yarn, bun, pip, uv, cargo, cargo-xwin, Go) are **T2** and are shown as "Blocked: a protected build is running" (disabled, with the process named) while one runs. The category `app_leftovers` (data of uninstalled apps) is T2 and its card has one checkbox per item, none ticked by default. T2 categories always become an approval card. Cleaning more than 20 GB or touching anything in the protected set is refused or local-only (POL-02, §6.7). Paths inside a project or worktree are never offered |
| **Empty** | No reclaimable data: "Nothing reclaimable found. Last scan 09:41." |
| **Error / loading** | The first scan can take a while. Show "Scanning in the background" with progress and an estimate, and keep the previous result visible. A category that needs Full Disk Access shows "Unavailable: needs Full Disk Access" with a link to Settings → Permissions (INV-03) |
| **Limits** | Scan results paginate 100 rows at a time |
| **Mobile** | Categories stack. The explorer table becomes a list with size right-aligned |

### 4.6 Inventory (`#/inventory`)

```
Inventory   [Overview] [Apps] [Startup] [Extensions] [Network] [Hardware] [Security] [Changes]
Security      ✓ SIP on   ✓ FileVault on   ✓ Gatekeeper on   ▲ Firewall off
Startup items (41)                      [search…]  Show: [Needs a look ▾]
 Label                       Kind      Owner         First seen    State
 ▲ com.nordvpn.helper        Daemon    root          2024-03       orphaned
 ✓ com.compainy.server       Agent     you  🛡       2026-11       running
Recent changes
 09:12 + new listening port 0.0.0.0:3001 (node) · info
```

**Contents:** tabs for the sections in SPEC §6.2. Each shows `collected at`, the source, and **freshness** ("collected 3 h ago, refresh daily"). Security settings sit at the top of Overview. The **Changes** tab is the `inventory_changes` feed (INV-01). Sections that lack a permission show "Unavailable: needs <permission>".

| | |
|---|---|
| **Data** | `GET /api/inventory/{section}` (`overview`, `apps`, `startup`, `extensions`, `network`, `hardware`, `security`, `storage`); `GET /api/inventory/changes?since=&cursor=` |
| **Actions** | Refresh a section (`POST /api/inventory/{section}/refresh`, rate-limited to once per 60 s). Row actions: Disable or Enable a startup item (`startup_disable` T2 / `startup_enable` T1), Reveal in Finder (helper). "Ask Claude about this" |
| **Policy gating** | Disabling a startup item is T2. Items Commander did not create are **local-only** (POL-02). Protected startup items show no Disable button (§6.7) |
| **Empty** | Per tab, e.g. "No changes in the last 7 days." |
| **Error / loading** | A refresh in progress shows "Refreshing… (can take a minute)" on that tab only |
| **Limits** | Apps and startup tables paginate 100 rows with sort and search done server-side (`?q=&sort=&cursor=`) |
| **Mobile** | Tabs become a select. Tables become cards |

### 4.7 Incidents (`#/incidents`, `#/incidents/{id}`)

```
Incidents      [Open ▾]  (2 open · 14 resolved this month)
 ▲ Memory pressure · warn       awaiting_approval   since 09:12   [Open]
 ✕ Low disk · crit              acting               since 08:40   [Open]
──────────────────────────────────────────────────────────────────────
Memory pressure                               ▲ Warning · awaiting_approval
 open ─ triaging ─ proposed ─ [awaiting_approval] ─ acting ─ verifying ─ resolved
 09:12 detected  pressure warn for 2 min (DET: memory)
 09:13 playbook  ranked 11 idle apps; proposed quitting 3
 [ Diagnose with Claude ]  [ Snooze ▾ ] [ Dismiss ]   [ Continue in chat ]
 Proposed action  ← approval card
 Diagnosis        (streams here)
 Evidence         [memory 24 h chart] [top processes at detection time]
```

**Contents:** list (filter by state) and detail. The detail shows the DET-02 state stepper, the event timeline (`incident_events`), the playbook proposal as an approval card, the **Diagnosis** section (Claude's task-session output, streamed), evidence (a pinned chart and the process list at detection time), verification result ("Pressure normal 4 min after the action", or "Fix didn't hold", DET-04), and links to the Discord thread and the linked audit rows.

| | |
|---|---|
| **Data** | `GET /api/incidents?state=&cursor=`; `GET /api/incidents/{id}`; SSE `incident` and `activity` (filtered by `incident_id`) |
| **Actions** | `Diagnose` → `POST /api/incidents/{id}/diagnose`. `Snooze` (`{until}`), `Dismiss`, `Reopen`. `Continue in chat` pre-fills the chat with the incident reference |
| **Policy gating** | Diagnose is you starting Claude, so it is always allowed on the CLI backend, and it counts as "interactive" in the queue (§5.3 of SPEC, BRN-01). If the brain is unavailable the button is disabled with the reason. Snooze and Dismiss are not policy actions, but are written to the audit log |
| **Empty** | "No incidents. Detectors are running (last check 12 s ago)." |
| **Error / loading** | If Claude fails mid-diagnosis the Diagnosis section shows what was received plus "Diagnosis stopped: <reason>. Retry" |
| **Mobile** | The stepper becomes a vertical list. Evidence stacks below |

### 4.8 Rules & Notebook (`#/rules`)

```
Rules & Notebook   [Automation rules] [Dialog rules] [Proposals (1)] [Notebook]
 Automation rules (3)                                         [+ New rule]
  ✓ Always quit Spotify after 2 h idle          app_quit · expires never   [Edit] [Off] [Delete]
  ✓ Clean Homebrew cache when disk < 20%        storage_clean · T1 (brew cleanup)         …
 Proposals (from Claude, not active)
  ◌ "Quit Slack after 3 h idle" · seen 4 times   [Review] [Accept] [Reject]
 Notebook
  - Docker is needed on weekdays                  you · edited 2 d ago   [Edit]
  - Never quit Logic Pro                          claude · 5 d ago  ✓ you approved
```

**Contents:** four tabs. **Automation rules** (POL-03: action, parameter constraints, optional condition, expiry), **Dialog rules** (UI-03: bundle ID, title or text regex, button set, action, mode `auto` or `ask`), **Proposals** (from `rule_propose`; never active until accepted), **Notebook** (machine notes with author and time).

| | |
|---|---|
| **Data** | `GET /api/rules` (all rule kinds, with `etag`); `GET /api/notebook` |
| **Actions** | Create, edit, disable, delete rules (`PUT /api/rules` with `If-Match`). Accept or reject a proposal (`POST /api/rules/{rule_id}/accept\|reject`; a proposal is a rule with `status:"proposed"`). Notebook CRUD (`POST /api/notebook`, `PUT|DELETE /api/notebook/{id}`) |
| **Policy gating** | **Claude can propose but never activate** (POL-03). Only the dashboard (and the approval card's "Always allow…") can create active rules. A rule cannot cover a T3 action, a protected-set target, or a local-only action. The server validates this and returns `422 rule_not_allowed` with the reason. A rule with no expiry that matches T2 actions shows a warning at creation. Editing rules needs a fresh step-up if the session is older than 5 min |
| **Discord-created rules (U6)** | "Always allow…" pressed in Discord creates only an **exact-match rule that expires in 7 days**. The dashboard shows a notice (toast, a banner on this page and an Activity item) "Rule created from Discord: quit com.spotify.client · expires in 7 days" with `Keep (30 d)…`, `Edit`, `Delete`. Rows carry a "from Discord" tag and a visible expiry. Rules created in the dashboard default to a **30-day** expiry, which the owner can change |
| **Empty** | "No rules yet. Rules start from an approval: choose Always allow…" |
| **Error** | A `412 etag_mismatch` (changed elsewhere) reloads and shows "Rules changed. Review and save again." |
| **Mobile** | Rule rows become cards. Edit opens a full-screen form |

### 4.9 Protected (`#/protected`)

SPEC §6.7 and PRO-03 call this "Settings → Protected". SPEC §8.1 lists it under Rules & Notebook. See §17, note 1. This spec gives it its own page (linked from both places) because it has the most safety weight.

```
Protected set      47 entries · refreshed 18 s ago             [search…]
 Why: T3 projects and what they depend on (SPEC §6.7). Commander never quits,
 kills, suspends, renices, disables or cleans these.
 Source               Entry                          Reason
 T3 project           mac-commander                  ~/.t3/projects/mac-commander
 T3 worktree          compainy/kitty                 ~/.t3/worktrees/…
 Running from project bun (pid 4121)                 cwd in compainy
 Installed build      com.compainy.server            plist → compainy project   ✓ confirmed
 Descendant           claude (pid 5530)              child of T3 session
 Runtime dependency   Tailscale                      compAIny listens via tailscaled
 Suggested  ◌         ~/Library/…/AddOns → wow-addons   [Confirm] [Ignore]
 Always               Finder, Dock, WindowServer, loginwindow, Commander     (fixed)
 Manual               com.apple.Safari  (you, 2 d ago)                      [Remove]
Recent refusals
 09:20 Quit "bun" refused: protected (compAIny server)        [Override once…]
 [+ Add manual entry]
```

**Contents:** every member with source and reason (PRO-03), grouped by source; suggestions to confirm; manual entries; a **Recent refusals** list (last 20 policy refusals caused by protection, from the audit log) with the one-action override.

| | |
|---|---|
| **Data** | `GET /api/protected`; SSE `protected` (set changed: coalesced to at most one per 5 s) |
| **Actions** | Confirm or ignore a suggested link (`POST /api/protected/links/{id}`). Add or remove a manual entry (`POST /api/protected/manual`, `DELETE /api/protected/manual/{id}`). **Override once** (`POST /api/approvals/{id}` with `override:true`, §5.6) |
| **Policy gating** | Adding a manual protected entry is allowed freely (more protection). Removing a **system-derived** entry is not possible. The set is computed. Removing a manual entry is allowed. An override is **local-only, one action, needs a fresh step-up** (§5.6). There is no "turn protection off" |
| **Empty** | Cannot be empty (Commander and macOS essentials are always members). Without T3 installed: "No T3 projects found in ~/.t3. Only macOS essentials and Commander are protected." |
| **Error / loading** | If the set was not computed yet at startup: "Computing…" and **all** destructive buttons across the dashboard stay disabled until it exists (fail closed) |
| **Mobile** | Grouped list, one entry per card |

### 4.10 Audit (`#/audit`)

```
Audit      [search…]  Tool [all ▾]  Decision [all ▾]  By [all ▾]  Since [7 d ▾]  
 Time        Tool            Target                 Decision        Result        Undo
 09:41:30   storage_clean   DerivedData            ✓ you (web)     ✓ 11.2 GB     [Undo]
 09:12:02   app_quit        Spotify (pid 612)      ✓ you (discord) ✓ done        [Undo]
 08:55:10   app_force_quit  bun (pid 4121)         ✕ refused: protected           –
 …                                                                  [Load older]
```

**Contents:** the append-only log (POL-04): time, session, tool, parameters, decision, who approved (and channel), result, undo recipe, bytes or PIDs. Row click opens full detail (params as JSON). Privileged rows show argv and result, never a password (PRV-03). T0 reads are hidden by default (toggle "Include reads").

| | |
|---|---|
| **Data** | `GET /api/audit?q=&tool=&decision=&by=&since=&until=&reads=0&cursor=&limit=50`; `GET /api/audit/{id}`; SSE `activity` for new rows |
| **Actions** | Undo (`POST /api/audit/{id}/undo`, §5.4). **[P2]** Export CSV (`GET /api/audit.csv?…`, not built in v1; up to 10,000 rows, with CSV-injection protection: cells starting with `= + - @` are prefixed with `'`). The log cannot be edited or deleted from the dashboard |
| **Policy gating** | Undo follows PRV-04: a privileged undo needs the admin password. Undo of a Discord-approved action is allowed from the dashboard |
| **Empty** | "Nothing logged for these filters." |
| **Limits** | Cursor pagination, 50 rows per page, at most 500 rows in the DOM |
| **Mobile** | Card per row: time, tool, target, status badge. Undo stays visible |

### 4.11 Settings (`#/settings/{tab}`)

Tabs: **General · Brain · Permissions · Discord · Dashboard & security · About**.

```
Settings   [General] [Brain] [Permissions] [Discord] [Dashboard & security] [About]
Autonomy mode     ( ) Observe  (•) Assist  ( ) Autopilot       [Pause everything]
Quiet hours       23:00 – 08:00     Daily digest at 08:30     (digest uses the brain)
Thresholds        Disk warn  15 % or 25 GB   Swap warn 4 GB   Idle quit 4 h
Theme             (•) Dark  ( ) Light  ( ) System
                                                                  [Save]
```

**General** edits `[general]`, `[thresholds]`, `[policy].idle_quit_hours` and `[policy].protect_t3_projects`. `protect_t3_projects` is shown but **cannot be turned off from the dashboard** (§17, note 5). Saves use `PUT /api/settings` with `If-Match`.

**Brain** (settings and usage; BRN-09, BRN-10, BRN-06):

```
Brain       State: ◌ Idle    Backend: CLI (your Max plan)   Login ✓ valid, 11 days left
 Plan windows
  5-hour    ▇▇▇▇▇░░░░░░░  34 %   resets 14:10
  Weekly    ▇▇░░░░░░░░░░  18 %   resets Mon 09:00
  Fable weekly   not used
  Unattended work starts only below 70 % (5 h) and 85 % (weekly)
 Today       runs 7 · input 412 k · output 38 k tokens · est. cost $3.12 (API-equivalent)
 Unattended  backend off · cli caps 0/2 per hour, 0/6 today · last rate limit: 3 d ago
 Process     none running · RSS watchdog 1.5 GB · idle timeout 3 m
 Runs (30 d) [uPlot bars: runs per day]            [View runs table]
 Settings    Model [opus ▾]  Max turns [40]  Screenshots [on request ▾]  Web search [off]
```

- **Data:** `GET /api/brain` (state, windows, login health), `GET /api/brain/usage?range=30d` (daily rows and today's totals), `GET|PUT /api/settings` (`brain.*`). SSE `brain` keeps the windows and state live.
- **Cost is labeled "est. API-equivalent."** On a Max plan the CLI's cost field is not a bill (**Verify in M0** that the `result` event's cost field is present and what it means).
- `autonomous_backend` can be changed here, but switching it to `cli` shows the terms warning from SPEC §5.3 and needs step-up.

**Permissions** (SEC-02): one row per macOS permission with status, who holds it, what it unlocks, and a button.

```
Permissions     Commander needs these to see and act. Nothing here is a password.
 ✓ Accessibility        Commander.app   dialogs, UI control             [Open Settings]
 ✕ Screen Recording     Commander.app   screenshots (on request only)   [Open Settings] [Re-check]
 ▲ Full Disk Access     commanderd      scanning protected folders      [Open Settings] [Re-check]
 – Automation (System Events)  unknown until first use (macOS asks once)
 – Location (optional)  Wi-Fi name
 Not asked here: your admin password. It is requested only on an approval card for a privileged action.
```

- **Data:** `GET /api/permissions`; SSE `permissions` when a grant changes (helper pushes on its own check, every 30 s while this tab is open, else on demand).
- **Actions:** `POST /api/permissions/{id}/open` (the daemon opens the System Settings pane; browsers cannot open `x-apple.systempreferences:` links reliably). `Re-check` forces a probe.
- **Statuses:** `granted`, `missing`, `unknown` (cannot be probed without triggering a prompt), `not_needed`. A probe must never trigger a macOS consent prompt unless the owner clicked it (**Verify in M0**).

**Discord:** gateway state, channel found, owner ID check result ("listening to jacobpickle"), last reconnect, throttle (`max_per_hour`), screenshots toggle (default off), `quiet_hours`. The bot token and the owner ID are never editable here (SPEC §9.1). Data: `GET /api/discord`, `GET|PUT /api/settings`.

**Dashboard & security:** sessions list (this one marked), `Log out other sessions`, change passphrase (step-up), Tailscale Serve status and URL, the "require tailnet identity" toggle (WEB-05), listening address (read-only), last 20 sign-in events (success, failure, source). Data: `GET /api/security`.

**About:** version, build hash, uptime, database size, log path, config path, `commanderd` and `Commander.app` memory against NFR-01/02.

| | |
|---|---|
| **Empty / loading / error** | Each tab loads independently. A save error is shown next to the field that failed (`422 validation` carries `field`). Unsaved changes prompt on navigation |
| **Policy gating** | Autopilot can be switched on **only here** (U6): Discord `/mode` switches only between Observe and Assist, and the dashboard rejects no other source. Settings that widen what Commander may do (mode to Autopilot, `autonomous_backend=cli`, turning off screenshots-off, changing thresholds to extreme values) need step-up if the session's last passphrase entry is older than 5 min (§8.5). Settings that narrow it (Pause, Observe) never do |
| **Mobile** | Tabs become a select. Forms are single column |

---

## 5. Key flows

### 5.1 Approving a batch (non-privileged)

1. `approval` SSE event (`created`) arrives. The header count rises, a toast "1 approval needs you" appears, and the Overview "Needs you" block shows the card. If the owner is on another page, the header count links to it.
2. The owner opens `Review`. The card shows per-item rows, exact parameters, impact and undo (DB-10).
3. The owner unticks Figma and presses `Approve 2 of 3`. Client sends `POST /api/approvals/apr_88 {decision:"approve", items:["it_1","it_2"]}` with the CSRF header.
4. The server checks: session, CSRF, the approval is still `pending`, the mode is not Paused (Observe does not block approving, U19), none of the items is privileged without a password, and **preconditions** (PID plus start time, mtime, dialog fingerprint) still hold (SPEC §7.3 step 5). Items that fail are marked `stale` and skipped.
5. Response `200` carries the updated approval (`status:"running"`, per-item status). The card switches to **approved · running** with a live progress line.
6. The executor runs the items. `approval` events update each item (`done`, `failed`, `stale`) and `activity` events show the actions. The card ends as `done` ("2 apps quit, 1.9 GB freed, measured") with an `Undo` button when reversible (POL-05).
7. The session resumes with the approval result (SPEC §7.3 step 6). The chat shows Claude's follow-up.
8. If another channel answered first (Discord), step 3 returns `409 already_answered` with the current approval. The card flips to its final state and a toast says "Already approved in Discord at 09:41".

### 5.2 Approving a privileged action (the password field)

Applies to SPEC §7.4 actions (remove orphaned daemon, delete snapshots, stop a root process, flush DNS, `sfltool dumpbtm`, `quarantine_restore` per U9). Privileged cards are always local-only and have no `Always allow…`.

```
┌───────────────────────────────────────────────────────────────────────┐
│ ◌ Awaiting you  Remove orphaned daemon "com.nordvpn.helper"  T2 · Needs admin password │
│ Runs as root with sudo, once, for this approval only:                   │
│   1. launchctl bootout system/com.nordvpn.helper                        │
│   2. move /Library/LaunchDaemons/com.nordvpn.helper.plist  → quarantine │
│   3. move /Library/PrivilegedHelperTools/com.nordvpn.helper → quarantine│
│ Undo: quarantine_restore (needs your password again)               │
│ Admin password   [••••••••••••          ] 👁                            │
│ Your password goes to this Mac only. It is not stored, logged, or shown │
│ to Claude or Discord.                                                   │
│ [ Approve and run ]  [ Deny ]                                           │
└───────────────────────────────────────────────────────────────────────┘
```

HTML for the block (the only password field in the app besides login and step-up):

```html
<form class="pw" autocomplete="on" data-approval="apr_91">
  <input type="text" name="username" value="jacob" autocomplete="username" hidden>
  <label for="pw-apr_91">Admin password</label>
  <input id="pw-apr_91" name="admin-password" type="password"
         autocomplete="current-password" spellcheck="false" autocapitalize="off"
         inputmode="text" required>
  <button type="submit">Approve and run</button>
</form>
```

The hidden `username` is the macOS account short name from `GET /api/session` so a password manager can match the right entry. If the owner does not want a password manager to see this, it is a browser setting. The app does not try to block it.

Steps:
1. The card appears. The password block is shown only when `approval.privileged = true` **and** the session is a dashboard session on `loopback` or `tailnet` (PRV-01, U5). With `policy.local_only_loopback = true` it is shown only on a loopback session. The field never exists in the DOM for other cards. No `<input type="password">` is rendered until the owner expands the card (so password managers do not prompt on page load).
2. The owner types the password. Nothing is read until submit. The value is not mirrored into any variable, store, URL, or attribute. No `input` or `change` handler reads it.
3. On submit (`submit` event, `preventDefault`), `approvals.js` does exactly this, synchronously:
   1. `const pw = input.value;`
   2. `const body = JSON.stringify({decision:"approve", items, password: pw});`
   3. `input.value = "";` and the submit button is disabled and shows "Running…".
   4. `fetch(url, {method:"POST", body, headers, credentials:"same-origin", cache:"no-store"})`.
   `pw` and `body` are local `const`s in that function, and are never passed to any other function or logged. Nothing in the app wraps `fetch` in a way that logs bodies (§12, rule 5).
4. The server (§8, §11.4): validates session, CSRF and Origin, checks the lockout, **verifies the password with `sudo -k -S -v` before running anything** (so a wrong password never half-runs a batch, **Verify in M0**), then runs the approved argv list one by one (SPEC §7.4 step 3), then `sudo -k`, then zeroes its buffers (best effort in Go, §17 note 7).
5. Results:

| Response | UI |
|---|---|
| `200` approval `running` | Card shows progress per operation, then `done` or `failed` per item. The field is gone. |
| `401 wrong_password {attempts_left}` | Field re-appears empty and focused, message "Wrong password. N tries left before privileged actions lock for 15 minutes." Item rows stay unchanged. Nothing ran. |
| `423 privileged_locked {until}` | Password block replaced by "Privileged actions are locked until 14:32 after 3 wrong passwords. Non-privileged items still work." The countdown uses the server clock offset. A banner is shown on every page until then. The owner gets a Discord notice (PRV-02). |
| `409 stale` / `already_answered` | Card flips to its final state. |
| `5xx` or network error | "Couldn't reach Commander. Nothing was run." The field is empty, so the owner re-types. If the request may have reached the server, the card says "Check Audit before retrying" and loads `GET /api/approvals/{id}`. |
| `403 local_only` | Shows only if the approval is somehow answered from Discord. The dashboard shows "Approve in the dashboard." |

6. The password is **never** kept in `localStorage`, `sessionStorage`, cookies, IndexedDB, history state, URLs, or the DOM after submit. The password field is also cleared on `visibilitychange` to hidden, on `pagehide`, on card collapse, and 60 s after the last keystroke.

### 5.3 Stop and Pause

| | **Stop** | **Pause** |
|---|---|---|
| What it does | Ends the current Claude turn (SIGINT, BRN-03). Nothing else changes | Kill switch (POL-06). Blocks new Claude runs, new proposals executing, and unattended work. Metrics and detectors keep running |
| Where | Header button, Activity page, chat input (`Stop` replaces `Send` while streaming) | Header `⏸ Pause`, Settings → General |
| Needs confirm | No | No (always one click, always works) |
| API | `POST /api/brain/stop` | `POST /api/mode {mode:"paused"}` |
| Resume | Not needed | `POST /api/mode {mode:"assist"\|…}` from the dashboard, with a confirm dialog that shows the previous mode and the count of pending approvals |

Stop, step by step:
1. The owner clicks **Stop**. The button turns to "Stopping…" and is disabled. The client does not wait: it sends `POST /api/brain/stop`.
2. The daemon sends SIGINT and returns `202 {run_id}`. NFR-09 requires the run to end in < 2 s.
3. SSE `brain` goes to `idle` and the partial reply is marked "stopped" with the text received so far. The activity timeline gets a "stopped by you" item.
4. If the run does not end in 2 s the daemon sends SIGTERM, then SIGKILL after 3 more seconds. The UI shows "Stopped (forced)".
5. **Stop does not cancel an action that is already executing**, and it does not deny pending approvals. The card for an action in flight stays "running". (SPEC is silent on this, §17 note 4.)

Pause, step by step:
1. The owner clicks **Pause**. The client posts immediately (no confirm). The header shows a persistent banner "Paused. Nothing will run. Resume to continue." with a **Resume** button, and the mode select shows `Paused`.
2. SSE `mode` updates every open tab. A Discord notice is sent by the daemon (POL-06).
3. Approval cards stay visible but their Approve button is disabled with "Paused". Deny still works (U11). In **Observe** mode (U19) nothing runs on its own and rules never fire, but Approve **works**: the owner can still approve a card.
4. **Resume** opens a dialog: "Resume in Assist mode? 2 approvals are still pending." with a mode select (default: the mode before the pause). Confirm posts `POST /api/mode`. It can also be done from Discord (POL-06).
5. Pause by the `PAUSE` file (POL-06) shows the same banner with "Paused by file. Delete the file or resume here." The dashboard's Resume also deletes the file (**Verify in M0**, the daemon may not be allowed to remove a file the owner made).

### 5.4 Undo

1. From Audit, an Activity item, or the toast after an action, the owner clicks **Undo** on a reversible row. The button shows only if `undo.available` is true. A disabled Undo has a reason in its tooltip ("Trash was emptied").
2. A dialog shows the **recipe in plain words** and the exact items: "Put back 3 items from the Trash", "Relaunch Spotify", "Restore com.example.agent.plist and bootstrap it".
3. `Confirm` posts `POST /api/audit/{id}/undo {}`. For a **privileged** undo (PRV-04) the dialog also contains the password block from §5.2, and the same rules apply. Undoing a privileged quarantine move is the privileged-allowlist operation `quarantine_restore` (U9): the dialog lists the exact files restored and the plist bootstrapped.
4. The server runs the undo as a new audited action (`undo_of: act_id`), subject to policy and the protected set. It returns `200` with the new action.
5. The original row gets "undone at 09:50" and the Undo button goes away. The new row appears in the log and the activity timeline.
6. Failures show inline: `409 undo_unavailable` ("The file is no longer in the Trash"), `409 already_undone`.

### 5.5 Diagnose from an incident

1. In `#/incidents/inc_41` the owner clicks **Diagnose with Claude**.
2. Client: `POST /api/incidents/inc_41/diagnose {}`. Server checks the brain state:
   - `unavailable` → `503 brain_unavailable {retry_at}`; the button is replaced by the reason.
   - A run is active and `max_concurrent` is 1 → `202 {queued:true, position:1}` with "Queued behind chat". Interactive work goes ahead of background work, and this counts as interactive (BRN-01).
   - Otherwise `202 {run_id, session_id}`.
3. The incident moves to `triaging`. SSE `incident` and `brain` events update the stepper and the pill.
4. The **Diagnosis** section shows streamed Claude output and its tool calls as activity items filtered by `incident_id`. **Stop** is next to it.
5. When the run ends, the incident moves to `proposed` (if Claude or a playbook proposed an action, shown as an approval card) or stays `triaging` with only a narrative. The final text stays on the incident.
6. `Continue in chat` opens the chat drawer with the task session's summary attached and a quoted reference to the incident.

### 5.6 Overriding the protected set (local-only, one action)

1. A protected target was refused (PRO-02). The refusal appears as an approval card in state `refused` (§1.6) and in Protected → Recent refusals. The card names the reason ("Protected: compAIny agent build, pid 4121").
2. The owner clicks **Override once…**. A dialog states exactly the one action, the target, and the consequence ("This quits compAIny's server. Agents running through it will be interrupted."), and asks for the **passphrase** (step-up, §8.5), not the admin password.
3. `Confirm` posts `POST /api/approvals/{id} {decision:"approve", override:true, stepup:"…"}` (the passphrase is sent as `passphrase` in the body, handled like §5.2 step 3).
4. The server accepts it only if the request comes from an authenticated dashboard session (loopback or tailnet, U5; loopback only if `policy.local_only_loopback` is set), never from Discord or the MCP path (POL-02), the approval is `refused` for **protection** (not for T3), and the step-up is valid. It then creates a **single-use override token** bound to this approval id, this action and these exact parameters, expiring in 5 minutes.
5. The action runs once with the usual preconditions. The audit row records `override:true` and the reason. A Discord notice is sent (read-only, no buttons).
6. The override is spent. The target stays protected for every later action. There is no "unprotect" setting.
7. T3 refusals (SIP, Keychain, and so on) never show Override.

### 5.7 First-run setup

Preconditions: `commanderd` is installed and no passphrase hash exists. The installer prints a **setup link** and opens it: `http://127.0.0.1:7777/#setup=<code>`. The code is 32 random bytes, base64url, valid for 15 minutes, written to `~/Library/Application Support/MacCommander/setup-code` (mode 0600) and also printed in `~/Library/Logs/MacCommander/`. It is in the URL **fragment**, which the browser does not send anywhere (as compAIny's key link does).

1. The page loads. `GET /api/session` returns `{setup_required:true}`. The login form is replaced by **Set a passphrase**. The code is read from the fragment, then removed from the address bar with `history.replaceState`.
2. The owner enters a passphrase twice. Rule: at least 12 characters, no maximum under 256, no composition rules, a length meter only (no zxcvbn: size budget). A passphrase of 4 or more random words is suggested.
3. `POST /api/setup {code, passphrase}`. The server checks the code, that no hash exists, that the **Host is loopback** (setup is never allowed through Tailscale Serve), then stores the Argon2id hash (§8.3), creates the first session, and deletes the code file.
4. The page moves to **Permissions checklist** (`#/setup/permissions`, the same component as Settings → Permissions, with a "Continue" button). Items: Accessibility, Screen Recording, Full Disk Access, Automation, Location (optional). Each has `Open Settings` and a live status that updates over SSE as the owner grants them. Screen Recording may need an app restart; the row says so.
5. Next, a short **Checks** list with the same status badges: Claude login valid (days left), Discord connected, Tailscale Serve (URL or "off"), `Commander.app` running, protected set computed.
6. `Finish` goes to Overview. Setup never shows again. Anything left unfinished stays visible as a banner "2 permissions missing" until fixed or dismissed per item.

Failure and recovery:
- Code expired or wrong: `403 invalid_setup_code`. The page says "Run `commanderd setup-link` in Terminal for a new link."
- Passphrase forgotten: run `commanderd reset-passphrase` in Terminal as the same macOS user. It removes the hash, ends all sessions, and prints a new setup link. This needs local shell access, so it cannot be done remotely.
- The setup endpoints return `404` once a hash exists.

---

## 6. SSE

### 6.1 Transport

`GET /api/stream` returns `text/event-stream`. One stream per tab (WEB-02). It needs the session cookie. EventSource sends it automatically and cannot set headers, which is why auth uses a cookie and not a bearer token.

Headers: `Content-Type: text/event-stream`, `Cache-Control: no-store`, `X-Accel-Buffering: no`, `Connection: keep-alive` (HTTP/1.1), no `Content-Encoding`. After every event the server flushes. Writes use a per-write deadline (`http.ResponseController.SetWriteDeadline`, 10 s), so a dead client frees its goroutine.

| ID | Requirement |
|---|---|
| **SSE-01 [P0]** | **Event format.** `id: <n>` (only on replayable events), `event: <type>`, `data: <one-line JSON>`. A first line `retry: 3000`. Data never contains raw newlines. |
| **SSE-02 [P0]** | **Heartbeat.** The server sends `event: hb` with `data: {"t":<epoch_ms>}` every **15 s** when nothing else was sent. It is a real event, not a `:` comment, because the browser's EventSource does not expose comments to JavaScript, and the client needs it for its watchdog. |
| **SSE-03 [P0]** | **Replay.** Replayable events (`activity`, `chat.*`, `approval`, `incident`, `mode`, `brain`, `toast`, `protected`, `permissions`) get a monotonic `id`. The daemon keeps the last **1,000** of them or **10 minutes** in a ring buffer (about 200 KB). On reconnect with `Last-Event-ID: n`, it replays events with id > n. If `n` is older than the buffer, it sends `event: resync` and the client refetches `/api/snapshot` and the page's data. |
| **SSE-04 [P0]** | **Metrics are not replayed.** `metrics` and `procs` events carry no `id`, so a reconnect never replays a backlog of ticks. The client backfills charts from `GET /api/metrics`. |
| **SSE-05 [P0]** | **Hello.** The first event is `hello` with `{sid, boot_id, server_time, version, last_id}`. If `boot_id` differs from the last one seen, the daemon restarted: the client does a full resync and, if `version` changed, reloads the page to pick up new assets. |
| **SSE-06 [P0]** | **Backpressure.** Each client has a bounded queue (64 events). Chat deltas and metrics are coalesced before they queue (below). On overflow the server sends `resync` and closes the stream. It never blocks the collectors. |
| **SSE-07 [P0]** | **Client cap.** At most 4 concurrent streams. A fifth gets `429`, and the oldest stream is closed instead when it is from the same session. This protects the 25 MB budget and the 6-connection browser limit on HTTP/1.1. |
| **SSE-08 [P1]** | **Auth expiry.** When the session expires or is revoked, the server sends `event: auth {reason}` and closes. The client shows the login view. |

### 6.2 Event types

All payloads are JSON. Times are ISO 8601 with offset, except `t` fields (epoch seconds, with fractions for ticks).

| Event | Replayable | Rate | Payload |
|---|---|---|---|
| `hello` | no | once | `{"sid":"s_…","boot_id":"…","server_time":"…","version":"0.1.0","last_id":4201}` |
| `hb` | no | 1 per 15 s idle | `{"t":1766311267123}` |
| `metrics` | no | 1 per 2 s (visible), 1 per 15 s (hidden) | below |
| `procs` | no | 1 per 5 s, only on the Processes page | `{"t":…,"rows":[{"pid":4121,"start":"…","name":"bun","cpu":3.1,"mem":2254000000,"disk_r":0,"disk_w":0,"energy":"low","protected":"compAIny server"}]}` (top N as sent in the hint) |
| `activity` | yes | bursty | `{"item":{…}}` (full item, below). A later event with the same `item.id` replaces the earlier one (e.g. `running` → `ok`) |
| `chat.message` | yes | per message | `{"id":"msg_9","role":"user\|assistant\|system","source":"web\|discord","text":"…","ts":"…","run_id":null}` |
| `chat.delta` | yes | ≤ 20/s while streaming | `{"id":"msg_10","seq":42,"text":"…"}` (appends). Coalesced to one event per 50 ms |
| `chat.done` | yes | per reply | `{"id":"msg_10","status":"done\|stopped\|failed","error":null,"usage":{"in":1200,"out":310}}` |
| `approval` | yes | per change | `{"kind":"created\|updated","approval_id":"apr_…","approval":{…}}` (full object, §11.4) |
| `incident` | yes | per change | `{"incident":{"id":"inc_41","display_id":"INC-0041","state":"awaiting_approval","severity":"warn","title":"…","updated":"…"},"event":{"ts":"…","text":"…"}}` |
| `brain` | yes | per change | `{"state":"idle\|thinking\|acting\|awaiting_you\|paused\|unavailable","run_id":null,"queue":0,"reason":null,"retry_at":null,"windows":{"five_hour":{"pct":34,"resets_at":"…"},"weekly":{"pct":18,"resets_at":"…"}},"proc":{"rss_mb":0}}` |
| `mode` | yes | per change | `{"mode":"assist","previous":"paused","by":"web\|discord\|file\|menubar","paused_by":null}` |
| `toast` | yes | rare | `{"id":"t_7","level":"info\|ok\|warn\|crit","text":"…","action":{"label":"Undo","href":"#/audit/act_5"}}` |
| `protected` | yes | ≤ 1 per 5 s | `{"rev":42,"count":47}` (client refetches only when on the Protected page) |
| `permissions` | yes | per change | `{"id":"screen_recording","status":"granted"}` |
| `auth` | no | once | `{"reason":"expired\|revoked\|passphrase_changed"}` |
| `resync` | no | rare | `{"reason":"buffer_overflow\|too_old"}` |

`metrics` payload (about 700 bytes):

```json
{"t":1766311265.0,
 "headline":{"status":"ok","text":"All normal · 100 GB free · pressure normal"},
 "cpu":{"total":12.1,"user":8.0,"sys":4.1,"load1":1.9,"cores":[22,18,9,7,6,4,3,3,2,1]},
 "mem":{"used":9800000000,"total":17179869184,"wired":2100000000,"compressed":900000000,"pressure":"normal"},
 "swap":{"used":0,"total":0,"in_ps":0,"out_ps":0},
 "disk":{"free":100000000000,"total":460000000000,"read_bps":210000,"write_bps":52000},
 "net":{"down_bps":1200000,"up_bps":100000},
 "gpu":4.0,
 "thermal":"nominal",
 "self":{"commanderd_rss":21000000,"cpu":0.2,"helper_rss":15000000}}
```

`activity.item`:

```json
{"id":"act_2210","ts":"2026-12-21T09:41:07-08:00","kind":"tool_call",
 "actor":"claude","title":"storage_reclaimable","summary":"23.4 GB across 7 categories",
 "status":"ok","tier":"T0","duration_ms":812,
 "run_id":"run_9f2","incident_id":null,"approval_id":null,"audit_id":"aud_3301",
 "untrusted":false,"has_detail":true}
```

`tier` is `T0`, `T1-read`, `T1`, `T2` or `T3`. `kind` is one of `message`, `tool_call`, `approval`, `action`, `detector`, `system`. `actor` is one of `claude`, `commander`, `you`, `discord`. `status` is one of `running`, `ok`, `error`, `denied`, `stopped`.

### 6.3 Visible vs hidden tab (WEB-02, OBS-03)

SPEC says the stream "slows to one update every 15 s or pauses". This spec chooses both, in stages:

| Tab state | Client behavior | Server behavior |
|---|---|---|
| Visible | Normal | `metrics` every 2 s. Collectors run at the 2 s cadence while at least one visible client exists (OBS-03) |
| Hidden < 5 min | On `visibilitychange`, sends `POST /api/stream/hint {sid, visible:false}`. Keeps the stream. Does not draw canvases | Drops `metrics` to 1 per 15 s. **Discrete events (approval, incident, mode, toast, brain, chat.done) are delivered immediately**, because a hidden tab still must be able to show a notification and the tab title count. `chat.delta` and `activity` are coalesced and sent every 15 s. A hidden tab does not count as a client for the 2 s cadence |
| Hidden ≥ 5 min | Closes the `EventSource` | Stream ends. With no streams open the collectors go to the background cadence (15 s) |
| Becomes visible | Opens a new stream with the stored `Last-Event-ID`. (A new `EventSource` cannot set it, so the client passes it as `?last=<n>`, which the server treats the same). Fetches `/api/snapshot`, redraws, sends `visible:true` | Resumes 2 s ticks. Replays discrete events since `last` |

While hidden, the tab title shows "(1) Mac Commander" when approvals are pending (`document.title`), which is the only visible signal.

### 6.4 Reconnect strategy

1. Use native `EventSource`. Its built-in retry honors `retry: 3000`.
2. On `error` with `readyState === CONNECTING`, the browser is retrying. Show the "Reconnecting…" banner only after **5 s** of no events (the watchdog below), to avoid flicker.
3. On `error` with `readyState === CLOSED` (the browser gave up, for example on a `401` or a non-event-stream response), the client calls `GET /api/session`. If `authenticated:false`, show the login view. Otherwise reconnect manually with backoff: 1 s, 2 s, 4 s, 8 s, 16 s, capped at 30 s, with ±25% jitter, and reset after a stream lasts > 60 s.
4. **Watchdog:** if no event (`hb` included) arrives for **40 s** (2.5 heartbeats), the client closes and reopens the stream. This catches half-open connections through the tailnet.
5. On a successful reconnect: if `hello.boot_id` changed or a `resync` arrives, refetch `/api/snapshot` plus the open page's data. Otherwise only the replayed events apply.
6. Live values older than 6 s dim and show their age. Nothing is ever shown as current without a recent tick.
7. If **Tailscale Serve buffers** the stream (events arrive in clumps), the watchdog trips constantly. **Verify in M0** that Serve passes SSE through unbuffered. If it does not, fallback is long-poll of `GET /api/events?after=<id>` with the same payloads (P2, not built unless needed).

---

## 7. Throttling and rates (summary)

| Stream | Rate while visible | While hidden |
|---|---|---|
| `metrics` | 1 per 2 s (about 350 B/s) | 1 per 15 s |
| `procs` | 1 per 5 s, Processes page only | none |
| `activity` | ≤ 10/s (coalesced per item id, 100 ms) | batched every 15 s |
| `chat.delta` | ≤ 20/s per stream | batched every 15 s |
| `hb` | 1 per 15 s idle | same |

**PERF-SSE [P0]:** sustained steady-state rate is ≤ 1 event/s and ≤ 1 KB/s per client with nothing happening, and ≤ 40 events/s and ≤ 20 KB/s during a streaming Claude reply with tool calls. The browser applies updates in one `requestAnimationFrame` batch per frame, never per event.

---

## 8. Auth and security

Applies WEB-03, WEB-04 and WEB-05. The dashboard can approve root actions (with the owner's password) and quit apps, so it is treated as a **high-value local service**: other local processes, other websites open in the owner's browser, and other tailnet devices are all attackers.

### 8.1 Threats this section addresses

| Threat | Control |
|---|---|
| Another website in the owner's browser calls `http://127.0.0.1:7777` | SameSite=Strict cookie, Origin check, `Sec-Fetch-Site` check, CSRF token, JSON-only POSTs, no CORS headers at all |
| DNS rebinding (`evil.com` resolving to 127.0.0.1) | Host-header allowlist |
| A local process (another user app, an agent running a command) calls the API | Passphrase session. Being on loopback is not trusted. A local process cannot read the cookie or the passphrase hash |
| A local process races to set the passphrase on first run | Setup code in the URL fragment and a 0600 file, loopback Host only, 15 min expiry |
| Another tailnet device or user | Tailscale Serve is tailnet-only, plus the passphrase, plus optional identity header match (WEB-05) |
| Passphrase guessing | Argon2id, rate limit and backoff (§8.4), long passphrase required |
| XSS (from untrusted text: file names, dialog text, logs, Claude output) | `textContent` only, strict CSP, safe markdown subset, strip bidi and control characters |
| Shoulder-surfing or shared browser | Session idle timeout, Logout, step-up for dangerous settings |

### 8.2 Requirements

- **AUTH-01 [P0]** **Every** `/api/*` route except `GET /api/session`, `POST /api/login`, `GET /api/setup/status` and `POST /api/setup` requires a valid session. Static assets are served without a session (they contain no secrets) but are still subject to Host and Origin checks. `GET /healthz` returns `200 ok` with no body detail, only for loopback Host.
- **AUTH-02 [P0]** The check order for every request, fail closed:
  1. **Host** header is in the allowlist. Else `403 forbidden_host`.
  2. **Origin** header, if present, equals `scheme://Host` for the same channel (`http://127.0.0.1:7777`, `http://localhost:7777`, or `https://<machine>.<tailnet>.ts.net`). `Origin: null` is rejected. Else `403 forbidden_origin`.
  3. **`Sec-Fetch-Site`**, if present, must be `same-origin` (or `none` for a user-typed navigation to `GET` of a static page). `cross-site` and `same-site` are rejected (compAIny does the same, since apps on other ports on 127.0.0.1 count as same-site). Else `403 forbidden_site`.
  4. For unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`): `Content-Type: application/json` and the **CSRF token** header (§8.5). Else `415` or `403 csrf`.
  5. **Session** cookie → session lookup. Else `401 unauthenticated`.
  6. Per-route checks (step-up, lockout, local-only).
- **AUTH-03 [P0]** The **Host allowlist** is `127.0.0.1:7777`, `localhost:7777` and, when Tailscale Serve is on, the machine's tailnet DNS name (read from `tailscale status --json` at startup and when settings change, not on a timer). It is rebuilt when the config changes. `[::1]` is not served. `commanderd` binds `127.0.0.1` only (WEB-03).
- **AUTH-04 [P0]** No CORS: the server never sends `Access-Control-Allow-*`. `OPTIONS` returns `405`.
- **AUTH-05 [P0]** Request bodies are capped at 64 KB (chat: 32 KB; rules: 256 KB). Requests have a 15 s read timeout (SSE exempt). JSON decoding rejects unknown fields on write endpoints.

### 8.3 Passphrase and storage

- **AUTH-06 [P0]** The passphrase is hashed with **Argon2id**: `m = 12,288 KiB (12 MiB), t = 3, p = 1` (SPEC WEB-04, U16), 16-byte random salt, 32-byte output. This is one of OWASP's equivalent minimum configurations. It was chosen over a larger memory cost because **SPEC NFR-01 sets a 40 MB `GOMEMLIMIT` ceiling and a 25 MB idle target**, and a 64 MiB hash would blow through it (§17 note 3). Hashing is serialized (one at a time) and followed by `debug.FreeOSMemory()`. Expected cost is about 40–80 ms on this Mac (**Verify in M0**, measure peak RSS and time).
- **AUTH-07 [P0]** Stored as the PHC string (`$argon2id$v=19$m=12288,t=3,p=1$<salt>$<hash>`) in the Keychain (service `com.maccommander.dashboard`), per SPEC §10.1. Comparison is constant-time. If the Go Keychain binding needs cgo or forks `security`, the hash must not pass through argv (**Verify in M0**).
- **AUTH-08 [P0]** Minimum 12 characters, maximum 256. Compared as UTF-8 NFKC-normalized bytes. A pepper is not used (no place to keep it that the same attacker could not read).
- **AUTH-09 [P1]** A hash with weaker parameters than the current constants is rehashed on the next successful login.

### 8.4 Login and rate limit

`POST /api/login {passphrase}`:
- **Success:** `200`, sets the session cookie, returns the session object (including the CSRF token).
- **Failure:** `401 invalid_credentials` with a constant response time (a dummy Argon2id verify runs even if no hash exists, so timing does not leak setup state).
- **AUTH-10 [P0]** **Rate limit.** All requests arrive from `127.0.0.1` (Tailscale Serve proxies locally), so the limiter is global to the login endpoint, not per IP. Rules:
  - 5 failures in 15 min → each further attempt is delayed by an exponentially growing lock: 30 s, 1 min, 2 min … capped at 15 min. A success resets it.
  - During a lock, `POST /api/login` returns `429 rate_limited {retry_after}` **without** verifying, so a flood costs nothing and cannot be used to run the daemon out of memory.
  - At most one login verification at a time (a second concurrent request gets `429`).
  - Every failure is logged (time, channel, tailnet identity if present) and is shown in Settings → Dashboard & security. Five failures in a row raise a Discord notice.
  - A global lock means an attacker can lock the owner out of **login** for up to 15 min. This is accepted: the dashboard is never needed for Pause (Discord, `PAUSE` file and the menu-bar pill all work).
- **AUTH-11 [P0]** The admin-password lockout (PRV-02, 3 wrong in a row, 15 min) is a **separate counter** from login lockout. It only affects privileged actions.

### 8.5 Session cookie and CSRF

- **AUTH-12 [P0]** The session id is 32 random bytes (base64url). The server stores only its SHA-256 in SQLite (`web_sessions`: `id_hash`, `created`, `last_seen`, `expires`, `channel`, `ua_hint`, `stepup_until`), so a database leak does not yield sessions, and a daemon restart does not log the owner out.
- **AUTH-13 [P0]** Cookie attributes:

| Channel | Cookie | Attributes |
|---|---|---|
| Loopback (`http://127.0.0.1:7777`) | `cmdr_sid=<id>` | `HttpOnly; SameSite=Strict; Path=/` (no `Secure`, since the page is plain http) |
| Tailnet (`https://….ts.net`) | `__Host-cmdr_sid=<id>` | `HttpOnly; Secure; SameSite=Strict; Path=/` (no `Domain`, so it is host-only) |

  The server chooses by Host. Cookies are host-scoped, so loopback and tailnet sessions are independent. Whether Safari accepts `Secure` cookies on `http://127.0.0.1` is **Verify in M0**, and it is why the loopback cookie is not `Secure`.
- **AUTH-14 [P0]** **Lifetime:** idle timeout **24 h**, absolute **14 days**, both sliding only on API calls (not on SSE heartbeats). `last_seen` is written at most once a minute to avoid database churn. The tailnet channel uses idle **8 h** and absolute **7 days** (SPEC D13, decided). Both pairs are configurable in `[dashboard]` (`session_idle`, `session_max`, `tailnet_session_idle`, `tailnet_session_max`).
- **AUTH-15 [P0]** **CSRF: synchronizer token.** On login the server generates a random 32-byte CSRF token per session and returns it from `GET /api/session` and `POST /api/login`. The client keeps it in a JS variable (not storage) and sends it as `X-CSRF-Token` on every unsafe request. The server compares in constant time against the token bound to the session. This is in addition to SameSite=Strict, the Origin check, the JSON-only content type, and `Sec-Fetch-Site`. A reload fetches the token again from `GET /api/session` (which is a `GET`, and responds with `Cache-Control: no-store`).
- **AUTH-16 [P0]** **Logout:** `POST /api/logout` deletes the session row, expires the cookie, and closes that session's SSE streams (`auth` event). `POST /api/logout-all` (step-up) deletes every session. A changed passphrase also deletes every other session.
- **AUTH-17 [P0]** **Step-up:** `POST /api/stepup {passphrase}` sets `stepup_until = now + 5 min` on the session. It gates: override of the protected set, passphrase change, `autonomous_backend=cli`, mode to Autopilot, `logout-all`, rule edits when the session's last passphrase entry is older than 5 min, and exporting the audit log. A step-up failure counts toward the login rate limit.

### 8.6 Content Security Policy and headers

Sent on every response:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; font-src 'none'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; worker-src 'none'; upgrade-insecure-requests
```

`upgrade-insecure-requests` is **left out** on the loopback channel (it would break `http://127.0.0.1`) and sent on the tailnet channel only. Other headers:

```
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), payment=()
X-Frame-Options: DENY
```

- No inline `<script>`, no inline event handlers, no `style=""` attributes and no `<style>` blocks. Dynamic sizes use CSS custom properties set from JS (`el.style.setProperty("--w", "40%")`), which CSP allows, because it is CSSOM and not a parsed attribute. **Verify in M0** in Safari, Chrome and Firefox.
- uPlot sets some inline styles through CSSOM only. **Verify in M0** that it runs under `style-src 'self'` without `unsafe-inline`.
- `data:` images are needed for nothing today. It is kept out unless a chart needs it (**Verify in M0**, then drop `data:` if unused). `blob:` is for screenshots fetched with credentials.
- HSTS is not sent on loopback. On the tailnet channel `Strict-Transport-Security: max-age=31536000` is optional (P2).

### 8.7 Tailscale Serve identity (WEB-05)

Tailscale Serve proxies tailnet requests to `127.0.0.1:7777` and can add identity headers (`Tailscale-User-Login`, `Tailscale-User-Name`, and so on) for requests from tailnet users. **Verify in M0**: the exact header names, that they are set only for users (not tagged nodes), whether `X-Forwarded-Proto` or `-Host` are set, and what Funnel requests look like.

**The rule: a header is only trustworthy if the daemon knows tailscaled set it, and any local process can send the same header to `127.0.0.1:7777`.** So the header can never grant access. It can only add a restriction.

- **AUTH-18 [P1]** The daemon treats a request as **tailnet** only if its Host equals the tailnet DNS name (§8.2). For a **loopback** Host the `Tailscale-*` headers are **ignored and stripped** before any logic, and a loopback request never gets tailnet privileges.
- **AUTH-19 [P1]** With `dashboard.require_tailnet_identity = true` (default `true` when `tailscale_serve = true`), a tailnet request must carry `Tailscale-User-Login` equal to the configured owner login(s) (`dashboard.tailnet_logins`, filled in during setup from the first tailnet request that also supplied the correct passphrase). A missing or different header gets `403 forbidden_identity`. This is the extra factor from WEB-05. It is a second factor, never a replacement for the passphrase.
- **AUTH-20 [P1]** A request that carries a Funnel marker (**Verify in M0**: `Tailscale-Funnel-Request`) is refused outright `403`. Funnel must never be on (WEB-03). Settings → Dashboard & security shows a warning if `tailscale serve status` shows Funnel enabled.
- **AUTH-21 [P1]** Local-only classification (POL-02, U5) means "an authenticated dashboard session", on either channel. The tailnet channel is not "less local". The local-only list is fixed in code (`shell_exec`; `power` restart, shutdown and logout; every privileged action; deleting more than 20 GB in a day; disabling startup items Commander did not create; overriding the protected set). Config can only add to it (`policy.local_only_extra`). The optional setting **`policy.local_only_loopback`** (default `false`, shown in Settings → Dashboard & security) restricts local-only approvals, the admin-password field and the override dialog to a session on `127.0.0.1`. On a tailnet session they then show "Open this on the Mac (127.0.0.1) to approve" and the approve button is disabled. Server returns `403 local_only` with `detail.requires:"loopback"`.

---

## 9. Performance budget

### 9.1 Assets (WEB-01: ≤ 150 KB raw, ≤ 60 KB gzipped, no web fonts)

| File | Budget raw | Budget gzip | Notes |
|---|---|---|---|
| `index.html` (shell, SVG icon sprite) | 8 KB | 3 KB | |
| `app.css` | 14 KB | 3.5 KB | Both themes, all components |
| `theme.js` | 0.4 KB | 0.3 KB | Blocking, in `<head>`, avoids a theme flash |
| `app.js` + `api.js` + `sse.js` + `ui.js` + `charts.js` + `router.js` | 38 KB | 12 KB | |
| `views/*.js` (11 views) | 40 KB | 12 KB | Loaded on demand, one per page |
| `vendor/uplot.esm.js` + `uplot.css` | 50 KB | 21 KB | Loaded only on first history view. **Verify in M0** the real size of the uPlot version chosen |
| **Total** | **≈ 150 KB** | **≈ 52 KB** | Leaves about 8 KB of gzip headroom |

- **PERF-01 [P0]** A budget check in `go test` sums the embedded asset sizes (raw and gzipped) and fails above 150 KB / 60 KB. `go generate`-free: the test gzips at test time.
- **PERF-02 [P0]** **First load** on a cold cache fetches `index.html`, `app.css`, `theme.js` and `app.js` plus the one view module. Typical transfer ≤ **45 KB gzipped**. uPlot (21 KB gzip) is fetched only when a history view is opened.
- **PERF-03 [P0]** **Time to first paint** on loopback < **300 ms** (NFR-07), measured as `first-contentful-paint`. The shell (header, nav, tile skeletons) is in `index.html`, so it paints before any JS runs. `app.js` is `type="module"` (deferred). The first data requests (`/api/session`, `/api/snapshot`) start as soon as `app.js` runs, in parallel. Target data paint < **500 ms** on loopback and < **1.5 s** over the tailnet. **Verify in M0** by measuring both.
- **PERF-04 [P0]** The page makes **no third-party requests**, no analytics, no fonts, no external images.

### 9.2 Server cost

- **PERF-05 [P0]** Serving the dashboard must keep `commanderd` within NFR-01 and NFR-04. Embedded assets are gzipped **once at startup** into memory (about 52 KB) and served with `Content-Encoding: gzip` (clients that do not accept it get the raw bytes, which are also embedded). No per-request compression of API JSON above 4 KB is required except the metrics history, which is gzipped.
- **PERF-06 [P1]** `/api/snapshot` is built from in-memory state without touching SQLite, and responds in < 10 ms. History queries (`/api/metrics` beyond 1 h) read SQLite and are capped at 2,000 points per series (the server picks the rollup and downsamples).

### 9.3 DOM and memory (browser)

- **PERF-07 [P0]** **DOM limits.** Each page keeps ≤ **1,500** nodes in the steady state and ≤ **4,000** in the worst case. Long lists:

| List | Strategy | In DOM |
|---|---|---|
| Activity | Newest first, cursor paging, drop oldest past 600 | ≤ 300 shown, 600 max |
| Chat | Newest at the bottom, load older on scroll up | ≤ 100 |
| Audit | Cursor paging, 50 per page, "Load older" | ≤ 500 |
| Processes | Server caps at 100 | ≤ 100 |
| Inventory apps / startup | Server-side sort and search, paging 100 | ≤ 300 |
| Storage scan | Paging 100 | ≤ 300 |
| Chart table views | Downsampled to 120 rows, built on open | ≤ 120 |

  Rows use `content-visibility: auto; contain-intrinsic-size: auto 32px` so off-screen rows cost little. No windowing library is used: the lists are short enough that paging with `content-visibility` is simpler and smaller. If **Verify in M0** profiling shows > 16 ms frames on a 500-row Audit page on the iPhone, add a fixed-row-height windowing helper (about 60 lines).
- **PERF-08 [P0]** The client keeps at most **300 points per sparkline** (10 min at 2 s) and discards older points. Idle tab heap target < **25 MB** (**Verify in M0**).
- **PERF-09 [P0]** Rendering is incremental: a `metrics` event updates text nodes and redraws only visible canvases. No page re-render on a tick. Updates are batched in one `requestAnimationFrame`.

---

## 10. File layout and caching

### 10.1 Layout (`web/`, embedded by `internal/web` with `//go:embed`)

```
web/
├── index.html          # shell: header, nav, <main id="view">, SVG sprite, <script type=module>
├── app.css             # tokens, base, components, layout, both themes
├── theme.js            # 10 lines: apply saved theme before first paint
├── app.js              # boot: session check, router, store, keyboard map, SSE wiring
├── api.js              # fetch wrapper: CSRF header, JSON, error mapping, 401 → login view
├── sse.js              # EventSource, watchdog, backoff, visibility hint, event bus
├── store.js            # small observable state (snapshot, approvals, incidents, brain, mode)
├── ui.js               # h() element builder, badge, toast, dialog, tooltip, format (bytes, time)
├── charts.js           # canvas sparkline, uPlot wrapper, table view, tooltip glue
├── md.js               # safe markdown subset for chat (about 3 KB)
├── views/
│   ├── auth.js         # login, setup, permissions checklist, step-up dialog
│   ├── overview.js
│   ├── activity.js
│   ├── chat.js         # page and drawer
│   ├── processes.js
│   ├── storage.js
│   ├── inventory.js
│   ├── incidents.js
│   ├── rules.js
│   ├── protected.js
│   ├── audit.js
│   ├── settings.js     # General, Brain, Permissions, Discord, Security, About
│   └── approvals.js    # the approval card (shared by all pages) and the password block
└── vendor/
    ├── uplot.esm.js
    └── uplot.css       # appended into app.css if size allows, else loaded with the chart
```

- Modules are loaded natively (`type="module"`, `import()`), with no bundler and no transpile. Relative imports. `index.html` uses `<link rel="modulepreload">` for `api.js`, `sse.js`, `ui.js` to avoid a waterfall.
- **No framework.** `ui.js` has `h(tag, props, ...children)` that creates elements and sets text with `textContent`. There is no `innerHTML` anywhere (§12.4).
- Browsers: current Safari, Chrome and Firefox (ES2022, `<dialog>`, `:focus-visible`, container-friendly CSS). **Verify in M0** on the devices the owner uses (Mac Safari or Chrome, iPhone Safari via the tailnet).

### 10.2 Serving and caching

`internal/web` computes a **build hash** (SHA-256 of all embedded files, first 10 hex chars) at startup.

| Resource | URL | Headers |
|---|---|---|
| Shell | `GET /` | `Cache-Control: no-cache`, `ETag: "<hash>"` (304 when matching). The server rewrites `{{v}}` in `index.html` to the build hash at startup so it references `/a/<hash>/…` |
| Assets | `GET /a/<hash>/app.css`, `/a/<hash>/app.js`, `/a/<hash>/views/…` | `Cache-Control: public, max-age=31536000, immutable`, `Content-Type` set explicitly (`text/javascript; charset=utf-8`, `text/css`), `Vary: Accept-Encoding`, `Content-Encoding: gzip` when accepted. An unknown hash gets `404` (and the shell will have changed) |
| API | `/api/*` | `Cache-Control: no-store`. JSON, `Content-Type: application/json; charset=utf-8` |
| SSE | `/api/stream` | See §6.1 |
| Icons | inline sprite in `index.html` | none needed. A `/favicon.svg` (1 KB, `Cache-Control: max-age=86400`) is served; no `.ico` |

Relative imports inside `/a/<hash>/` resolve under the same prefix, so a new build is a new cache namespace and there is no stale-asset problem. No service worker (it adds a cache the owner cannot see, and `worker-src` is `none`). No PWA manifest in v1.

---

## 11. HTTP API

### 11.1 Conventions

- Base path `/api`. JSON in and out, UTF-8. `Content-Type: application/json` is **required** on `POST|PUT|PATCH|DELETE` with a body.
- IDs are strings with a prefix and a ULID (U1): `apr_` approval, `inc_` incident, `run_` Claude run, `dlg_` dialog, `rule_` rule, plus `it_` approval item, `act_` activity or action, `aud_` audit, `msg_` chat message, `s_` stream. Examples in this document are **shortened** (`apr_88`, `inc_41`); real ids are `<prefix>_<26-char ULID>` as in data.md §1.1, for example `apr_01JHX3K7Q2M9V5T8B4N6C1D0EA`, and the audit id `aud_` is synthesized from the audit sequence. The field is always **`approval_id`** (never `approval`, `request_id`). People see incidents as **`INC-0042`**; JSON carries both (`id: "inc_<ULID>"`, `display_id: "INC-0042"`), and the UI shows only the display id. Accessibility element refs are `e<n>`. Hash routes use the internal id (`#/incidents/inc_…`).
- Timestamps: ISO 8601 with offset (`"2026-12-21T09:41:07-08:00"`). Series: arrays of numbers with `t0` (epoch seconds) and `step` (seconds). Bytes are integers. Percentages are numbers 0–100.
- **Paging:** `?limit=` (default 50, max 200) and `?cursor=` (opaque). Responses: `{"items":[…],"next":"…"|null}`.
- **Concurrency:** documents that are edited whole (`rules`, `settings`) return an `ETag` and need `If-Match` on `PUT` (`412 etag_mismatch`).
- **Errors:** every non-2xx response has this shape, and the HTTP status is authoritative.

```json
{"error":{"code":"invalid_credentials","message":"Wrong passphrase.","field":null,"retry_after":null,"detail":{}}}
```

| Status | `code` values |
|---|---|
| 400 | `bad_request`, `bad_json` |
| 401 | `unauthenticated`, `invalid_credentials`, `wrong_password` (`detail.attempts_left`) |
| 403 | `forbidden_host`, `forbidden_origin`, `forbidden_site`, `csrf`, `forbidden_identity`, `local_only`, `stepup_required`, `invalid_setup_code`, `protected` |
| 404 | `not_found` |
| 405 | `method_not_allowed` |
| 409 | `already_answered`, `stale` (preconditions failed), `undo_unavailable`, `already_undone`, `wrong_state`, `paused`, `refused_policy` |
| 412 | `etag_mismatch` |
| 413 | `too_large` |
| 415 | `unsupported_media_type` |
| 422 | `validation` (`field`, `message`), `rule_not_allowed` |
| 423 | `privileged_locked` (`detail.until`) |
| 429 | `rate_limited` (`retry_after`) |
| 503 | `brain_unavailable` (`detail.retry_at`, `detail.reason`), `helper_unavailable`, `computing` (protected set not ready) |

Auth column below: **S** = session cookie required, **C** = CSRF header required (all unsafe methods), **U** = step-up required, **L** = local-only (dashboard session; never reachable from Discord or MCP).

### 11.2 Session and auth

| Method, path | Auth | Request | Response |
|---|---|---|---|
| `GET /api/session` | none | — | `{"authenticated":true,"setup_required":false,"csrf":"…","account":"jacob","channel":"loopback\|tailnet","expires_at":"…","idle_expires_at":"…","stepup_until":null,"server_time":"…","version":"0.1.0","boot_id":"…"}`. When unauthenticated: only `authenticated:false` and `setup_required`. Never any other data |
| `POST /api/login` | none, rate-limited (§8.4) | `{"passphrase":"…"}` | `200` + `Set-Cookie`, body as `GET /api/session`. Errors: `401 invalid_credentials`, `429 rate_limited` |
| `POST /api/logout` | S C | `{}` | `204`. Cookie cleared |
| `POST /api/logout-all` | S C U | `{}` | `204`. All sessions deleted |
| `POST /api/stepup` | S C | `{"passphrase":"…"}` | `200 {"stepup_until":"…"}`. Errors: `401 invalid_credentials`, `429` |
| `GET /api/setup/status` | none, loopback Host only | — | `{"setup_required":true,"code_valid_until":"…"}` or `404` after setup |
| `POST /api/setup` | none, loopback Host only | `{"code":"…","passphrase":"…"}` | `200`, a session as in login. `403 invalid_setup_code`, `422 validation` (length). `404` once configured |
| `PUT /api/passphrase` | S C U | `{"current":"…","new":"…"}` | `204`. All other sessions deleted |
| `GET /api/security` | S | — | `{"sessions":[{"id":"…","channel":"…","created":"…","last_seen":"…","current":true,"ua":"Safari on Mac"}],"events":[{"ts":"…","type":"login_ok\|login_fail\|stepup_fail\|admin_pw_lock","channel":"…","identity":null}],"tailscale":{"serve":true,"url":"https://…","funnel":false,"identity_required":true,"logins":["…"]},"listen":"127.0.0.1:7777"}` |

### 11.3 State and metrics (read)

| Method, path | Auth | Response |
|---|---|---|
| `GET /api/snapshot` | S | `{"server_time":"…","last_event_id":4201,"mode":"assist","brain":{…as the brain event…},"headline":{…},"metrics":{…as one metrics event…},"approvals":[{…pending only, §11.4}],"incidents":[{…open only}],"activity":[{…last 5}],"top":[{"pid":4121,"name":"bun","mem":2254000000,"cpu":3.1,"protected":"compAIny server"}],"counts":{"approvals":1,"incidents":0},"protected_ready":true,"banner":null}` |
| `GET /api/metrics?series=&range=&step=` | S | Series ids: `cpu`, `cpu_user`, `cpu_sys`, `load1`, `mem_used`, `mem_wired`, `mem_compressed`, `mem_pressure` (0 normal, 1 warn, 2 critical), `swap_used`, `swap_in`, `swap_out`, `disk_free`, `disk_read`, `disk_write`, `net_down`, `net_up`, `gpu`, `thermal` (0–3), `self_rss`, `self_cpu`. Ranges: `5m 1h 24h 7d 30d 90d`. Response: `{"range":"1h","step":15,"series":{"cpu":{"t0":1766307600,"step":15,"v":[12.1,null,…]},…},"thresholds":{"disk_free":{"warn_gb":25}},"source":"ring\|1m\|15m"}`. `null` is a gap. Max 2,000 points per series; the server picks `step`. `422` for unknown series |
| `GET /api/processes?sort=cpu\|mem\|disk\|energy&limit=` | S | `{"t":…,"rows":[{"pid":9876,"start":"…","name":"Chrome Helper","cpu":84.0,"mem":1400000000,"disk_r":0,"disk_w":0,"energy":"high","threads":12,"protected":null}]}` |
| `GET /api/processes/{pid}?start=` | S | `{"pid":…,"path":"…","signature":{"team":"…","valid":true},"parent_chain":[…],"started":"…","threads":3,"ports":[],"cpu_5m":[…],"mem_5m":[…],"protected":null,"actions":{"quit":"allowed\|needs_approval\|refused","force_quit":"…"}}`. `404` if the PID/start pair no longer exists |
| `GET /api/storage` | S | `{"volumes":[{"name":"Data","total":460000000000,"free":100000000000,"used_pct":78,"trend_7d":{"t0":…,"step":3600,"v":[…]}}],"reclaimable":[{"id":"dev.xcode.derived","name":"Xcode DerivedData","bytes":11200000000,"items":412,"tier":"T1","sample":["~/Library/Developer/Xcode/DerivedData/…"],"regenerates":true,"blocked":null}],"quarantine":{"bytes":3200000000,"batches":14,"notice":false},"snapshots":[{"date":"2026-12-20","bytes":…}],"system_data":{"bytes":41000000000,"explained":[{"name":"…","bytes":…}]},"scan":{"running":false,"last":"…"}}` |
| `GET /api/storage/reclaimable/{id}?cursor=` | S | `{"items":[{"path":"…","bytes":…,"mtime":"…"}],"next":null}` |
| `POST /api/storage/scan` | S C | `{"path":"~/","depth":2,"min_size":500000000}` → `202 {"job":"job_7"}`. `422` for paths in the sensitive denylist (SPEC §10.1) or outside home unless allowlisted |
| `GET /api/storage/scan/{job}` | S | `{"state":"running\|done\|cancelled\|failed","progress":0.38,"items":[{"path":"…","bytes":…}],"next":null}` |
| `DELETE /api/storage/scan/{job}` | S C | `204` (cancel) |
| `GET /api/inventory/{section}?q=&sort=&cursor=` | S | `{"section":"startup","collected_at":"…","stale_after":"…","status":"ok\|unavailable","unavailable":{"needs":"full_disk_access"},"items":[…section specific…],"next":null}`. `404` for an unknown section |
| `POST /api/inventory/{section}/refresh` | S C | `202`. `429` if refreshed < 60 s ago |
| `GET /api/inventory/changes?since=&cursor=` | S | `{"items":[{"id":"…","ts":"…","type":"startup_item_added","section":"startup","summary":"…","severity":"warn"}],"next":null}` |
| `GET /api/protected` | S | `{"rev":42,"computed_at":"…","count":47,"entries":[{"id":"pe_1","source":"t3_project\|t3_worktree\|running_from_project\|installed_build\|descendant\|runtime_dependency\|always\|manual","name":"mac-commander","kind":"path\|process\|bundle\|launch_label","ref":"…","reason":"…","confirmed":true,"removable":false}],"suggestions":[{"id":"ps_3","name":"…","reason":"…"}],"refusals":[{"ts":"…","tool":"app_quit","target":"bun (pid 4121)","reason":"…","approval_id":"apr_77","overridable":true}]}`. `503 computing` before the first computation |
| `GET /api/permissions` | S | `{"items":[{"id":"accessibility","name":"Accessibility","holder":"Commander.app","needed_for":"…","status":"granted\|missing\|unknown\|not_needed","optional":false,"checked_at":"…"}]}` |
| `GET /api/brain` | S | `{"state":"idle","backend":{"interactive":"cli","autonomous":"off"},"login":{"valid":true,"expires":"2027-01-01","days_left":11,"kind":"oauth\|setup_token"},"windows":{"five_hour":{"pct":34,"resets_at":"…"},"weekly":{"pct":18,"resets_at":"…"},"fable_weekly":null},"thresholds":{"five_hour":70,"weekly":85},"unattended":{"per_hour":{"used":0,"cap":2},"per_day":{"used":0,"cap":6}},"last_rate_limit":"…","proc":{"running":false,"rss_mb":0},"idle_timeout":"3m"}` |
| `GET /api/brain/usage?range=30d` | S | `{"today":{"runs":7,"input_tokens":412000,"output_tokens":38000,"cost_usd_est":3.12},"days":[{"date":"2026-12-21","runs":7,"input_tokens":…,"output_tokens":…,"cost_usd_est":…,"rate_limited":0}]}` |
| `GET /api/discord` | S | `{"state":"connected\|connecting\|fatal","fatal":null,"channel":"mac-commander","owner":"jacobpickle","last_reconnect":"…","sent_this_hour":2,"max_per_hour":6}` |

### 11.4 Approvals and actions

Approval object:

```json
{"approval_id":"apr_88","kind":"action_batch|dialog|rule_proposal|protected_override|t1_read|power",
 "status":"pending|approved|running|done|failed|denied|expired|stale|refused",
 "title":"Quit 3 idle apps · frees ≈ 2.4 GB","source":"claude|playbook|you",
 "reason":"…","tier":"T2","privileged":false,"local_only":false,
 "created":"…","expires":"…","incident_id":"inc_41","session":"run_9f2",
 "impact":"graceful quit, unsaved work is never discarded",
 "undo":{"available":true,"recipe":"Relaunch"},
 "channels":{"discord":"sent","answered_via":null,"answered_by":null,"answered_at":null},
 "items":[{"id":"it_1","label":"Spotify","identity":"com.spotify.client","detail":"pid 612 · started 02:10","est_bytes":1100000000,
           "argv":["app_quit","com.spotify.client"],"status":"pending","result":null,"error":null}],
 "refusal":null,
 "always_allow":{"offered":true,"draft":{"tool":"app_quit","match":{"bundle_id":"com.spotify.client"},"expires":null}}}
```

For `refused`, `refusal` is `{"code":"protected","reason":"Protected: compAIny agent build","overridable":true}`. For privileged approvals, each item's `argv` lists the exact operation, and `privileged_ops` shows the argv that would run under sudo.

| Method, path | Auth | Request | Response |
|---|---|---|---|
| `GET /api/approvals?status=pending\|all&cursor=` | S | — | `{"items":[approval],"next":null}` |
| `GET /api/approvals/{id}` | S | — | approval |
| `POST /api/approvals/{id}` | S C (+L for local-only, privileged and override) | `{"decision":"approve\|deny","items":["it_1","it_2"],"password":"…","override":false,"passphrase":"…","always":{"draft":{…}}}` (`items` omitted = all; `password` only for privileged; `passphrase` only with `override:true`; `always` only with `decision:"approve"`) | `200` approval (status `running` or final). Errors: `401 wrong_password`, `423 privileged_locked`, `409 already_answered` (body has the approval), `409 stale`, `409 paused`, `403 local_only`, `403 stepup_required`, `422 validation` (privileged without a password; `always` on a local-only approval) |
| `POST /api/actions` | S C | `{"tool":"app_quit","params":{"bundle_id":"…","pid":612,"start":"…"},"reason":"from Processes"}` | `200 {"status":"executed","action":{…}}` or `200 {"status":"pending_approval","approval":{…}}` or `409 {"error":{"code":"refused_policy"…}}` or `403 {"error":{"code":"protected"}}`. The server runs policy exactly as for a Claude call. A click is **not** an approval of a T2 action |
| `POST /api/storage/clean` | S C | `{"category_ids":["dev.xcode.derived"],"dry_run":true}` | `dry_run:true`: `200 {"preview":{"groups":[{"id":"…","bytes":…,"paths":[…],"tier":"T1"}],"total_bytes":…,"refused":[]}}`. Otherwise as `/api/actions` |
| `POST /api/audit/{id}/undo` | S C (+password if privileged) | `{"password":"…"}` (privileged only) | `200 {"action":{…},"undo_of":"aud_5"}`. `409 undo_unavailable`, `409 already_undone`, `401 wrong_password`, `423 privileged_locked` |

### 11.5 Incidents

| Method, path | Auth | Request | Response |
|---|---|---|---|
| `GET /api/incidents?state=open\|all\|<state>&cursor=` | S | — | `{"items":[incident],"next":null}` |
| `GET /api/incidents/{id}` | S | — | `{"id":"inc_41","display_id":"INC-0041","detector":"memory_pressure","severity":"warn","title":"…","state":"awaiting_approval","dedup_key":"…","opened":"…","updated":"…","events":[{"ts":"…","state":"proposed","text":"…"}],"proposal":{approval or null},"diagnosis":{"run_id":"run_9f2","text":"…","status":"running\|done\|failed\|none"},"evidence":{"series":["mem_used"],"top_at_detection":[…]},"verification":{"ok":null,"checked_at":null},"discord_thread":"…","approvals":["apr_88"]}` |
| `POST /api/incidents/{id}/diagnose` | S C | `{}` | `202 {"run_id":"run_9f2","queued":false,"position":0}`. `503 brain_unavailable`, `409 wrong_state` (already resolved) |
| `POST /api/incidents/{id}/snooze` | S C | `{"until":"…"}` | `200` incident. `422` if `until` is past or > 30 d |
| `POST /api/incidents/{id}/dismiss` | S C | `{"reason":"…"}` (optional) | `200` incident |
| `POST /api/incidents/{id}/reopen` | S C | `{}` | `200` incident |

### 11.6 Chat, brain control, mode

| Method, path | Auth | Request | Response |
|---|---|---|---|
| `GET /api/chat?before=&limit=` | S | — | `{"items":[{"id":"msg_9","role":"user","source":"web","text":"…","ts":"…","status":"done","run_id":null}],"next":null}` (oldest first within the page) |
| `POST /api/chat` | S C | `{"text":"…","client_id":"uuid"}` | `202 {"id":"msg_9","run_id":"run_a1"}`. `client_id` makes retries idempotent. `409 paused`. `503 brain_unavailable`. `413` over 32 KB. A message starting with `/new` is a command, not text (`POST /api/chat/new` is the explicit form) |
| `POST /api/chat/new` | S C | `{}` | `200 {"session":"…"}` (the next message starts fresh) |
| `POST /api/brain/stop` | S C | `{}` | `202 {"run_id":"run_a1"}` or `200 {"run_id":null}` if nothing was running. No policy gate |
| `POST /api/mode` | S C (+U for autopilot; Autopilot is accepted only from a dashboard session, U6) | `{"mode":"paused\|observe\|assist\|autopilot"}` | `200 {"mode":"…","previous":"…"}`. Pause never fails and needs no step-up. `403 stepup_required` for Autopilot |
| `GET /api/mode` | S | — | `{"mode":"assist","paused_by":null}` |

### 11.7 Activity, audit

| Method, path | Auth | Response |
|---|---|---|
| `GET /api/activity?before=&limit=&kind=&actor=&incident_id=&run_id=` | S | `{"items":[activity item],"next":null}` |
| `GET /api/activity/{id}` | S | `{"item":{…},"params":{…},"result":{…},"truncated":false}` (each ≤ 64 KB; `untrusted` content is returned in `untrusted` fields per SPEC §5.6) |
| `GET /api/audit?q=&tool=&decision=&by=&since=&until=&reads=0&cursor=&limit=` | S | `{"items":[{"id":"aud_3301","ts":"…","session":"run_9f2","tool":"storage_clean","target":"DerivedData","params":{…},"decision":"approved","approved_by":"you","channel":"web\|discord\|rule\|auto","result":{"ok":true,"freed_bytes":11200000000},"undo":{"available":true,"recipe":"…","undone_at":null},"privileged":false,"override":false}],"next":null}` |
| `GET /api/audit/{id}` | S | One row with full params and result |
| `GET /api/audit.csv?…` **[P2]** | S U | CSV of up to 10,000 rows, `Content-Disposition: attachment`, formula-injection safe |
| `GET /api/screenshots/{id}` | S | PNG. Short-lived `id` (30 min). Used by approval cards for dialogs. `Cache-Control: no-store` |

### 11.8 Rules, notebook, protected, settings, permissions

| Method, path | Auth | Request | Response |
|---|---|---|---|
| `GET /api/rules` | S | — | `ETag`. `{"rules":[{"id":"rule_1","tool":"app_quit","match":{"bundle_id":"com.spotify.client","idle_hours":2},"mode":"auto\|ask","expires":null,"enabled":true,"created_by":"approval apr_44","hits":12,"last_hit":"…"}],"dialog_rules":[{"id":"rule_9","app":"com.docker.docker","title_re":"Update available","buttons":["Later","Install"],"press":"Later","mode":"ask","enabled":true}],"proposals":[…]}`. Rules and dialog rules carry `status:"active\|disabled\|proposed\|expired"` and a `rule_` id. `proposals` is the subset with `status:"proposed"`, each with `basis` (\"approved 4 times\") and `proposed_at`. Discord-created rules carry `source:"discord"` and a 7-day `expires` (U6, U33) |
| `PUT /api/rules` | S C `If-Match` (+U if stale) | `{"rules":[…],"dialog_rules":[…]}` (full replace of the owner-managed rules; rules with `status:"proposed"` are not accepted here, only through accept) | `200` same shape, new `ETag`. `422 rule_not_allowed` (T3, protected target, local-only or privileged action), `422 validation` (bad regex, unbounded T2 rule), `412 etag_mismatch` |
| `POST /api/rules/{rule_id}/accept` | S C | `{"edits":{…}}` (optional) | `200` rule. `422 rule_not_allowed` |
| `POST /api/rules/{rule_id}/reject` | S C | `{}` | `204` |
| `GET /api/notebook` | S | — | `{"items":[{"id":"mem_01JHX3K7Q2M9V5T8B4N6C1D0EA","text":"Docker is needed on weekdays","author":"you\|claude","updated":"…","reviewed":true}]}` |
| `POST /api/notebook` | S C | `{"text":"…"}` | `201` item. Max 600 characters per entry, 200 entries and 32 KB in total (`422 validation` over any limit). Entries Claude writes arrive with `reviewed:false` (U18) and show an "unreviewed" tag until the owner opens or edits them (`PUT` sets `reviewed:true`) |
| `PUT /api/notebook/{id}` / `DELETE /api/notebook/{id}` | S C | `{"text":"…"}` / — | `200` / `204` |
| `POST /api/protected/links/{id}` | S C | `{"decision":"confirm\|ignore"}` | `200` entry |
| `POST /api/protected/manual` | S C | `{"kind":"bundle\|path\|launch_label","value":"…"}` | `201` entry. `422` for an invalid value |
| `DELETE /api/protected/manual/{id}` | S C | — | `204`. `403` for non-manual entries (`protected`, cannot be removed here) |
| `GET /api/settings` | S | — | `ETag`. The dashboard-editable part of `config.toml` as JSON: `{"general":{"autonomy":"assist","quiet_hours":"23:00-08:00"},"brain":{…},"dashboard":{"tailscale_serve":true,"require_tailnet_identity":true,"session_idle":"24h","session_max":"336h"},"discord":{"screenshots":false,"max_per_hour":6},"policy":{"idle_quit_hours":4,"protect_t3_projects":true,"local_only_extra":[…],"local_only_loopback":false},"thresholds":{…},"ui":{"theme":"dark"}}`. `ui.theme` from config wins over the browser's `localStorage` copy (U28) Secrets are never included |
| `PUT /api/settings` | S C `If-Match` (+U for widening changes) | A subset of the above (JSON merge patch) | `200` full settings, new `ETag`. `422 validation` with `field`. `403 stepup_required`. `403 protected` for `protect_t3_projects=false` (not changeable from the dashboard). `local_only_extra` is add-only: removing a built-in entry is impossible and the old name `local_only_actions` is rejected (`422`, U24). `general.autonomy` accepts only `observe` or `assist` and sets the mode at start (U34). The live mode is changed with `POST /api/mode` |
| `POST /api/permissions/{id}/open` | S C | `{}` | `204`. The daemon opens the System Settings pane. `404` for unknown ids |
| `POST /api/permissions/{id}/check` | S C | `{}` | `200` item. A probe never triggers a macOS prompt (**Verify in M0**) |
| `GET /api/setup/checks` | S | — | `{"items":[{"id":"claude_login","status":"ok","text":"valid, 11 days left"},{"id":"discord",…},{"id":"tailscale",…},{"id":"helper",…},{"id":"protected_set",…}]}` |

### 11.9 Stream and health

| Method, path | Auth | Request | Response |
|---|---|---|---|
| `GET /api/stream?last=` | S | `Last-Event-ID` header or `?last=` | `text/event-stream` (§6) |
| `POST /api/stream/hint` | S C | `{"sid":"s_…","visible":true,"page":"overview\|processes\|…","procs_limit":25}` | `204`. `404` for an unknown `sid`. Sent on visibility changes and page changes |
| `GET /healthz` | none, loopback Host | — | `200 ok` (plain text) |

### 11.10 Relation to SPEC §8.3

SPEC v0.2 §8.3 defers its API sketch to this document, so §11 is the authoritative API. The sketch's routes are all kept. Beyond the sketch this document adds:

`session`, `login`, `logout`, `logout-all`, `stepup`, `setup*`, `passphrase`, `security`, `actions`, `storage/clean` and `storage/scan*`, `inventory/changes` and `refresh`, `activity*`, `protected*`, `permissions*`, `brain` and `brain/usage`, `discord`, `chat/new`, `incidents/{id}/{diagnose,snooze,dismiss,reopen}`, `rules/{rule_id}/{accept,reject}`, `notebook/{id}`, `stream/hint`, `screenshots`, `audit.csv`, `healthz`. `GET|PUT /api/rules` and `GET|PUT /api/notebook` are refined (rules is one document with an ETag, notebook is per item). `GET|PUT /api/settings` gets ETag and merge patch. `POST /api/audit/{id}/undo` and `POST /api/approvals/{id}` gain the password and override fields.

---

## 12. Client implementation rules

1. **State.** `store.js` holds `snapshot`, `approvals`, `incidents`, `brain`, `mode`, `activity` (ring of 300), `chat`. SSE events mutate it, views subscribe, and views re-render only the changed node.
2. **Time.** The client estimates `server_offset` from `server_time` at `hello` and shows server times and countdowns with it, so a wrong local clock does not break expiry or lockout countdowns.
3. **Errors.** `api.js` maps the error envelope to `ApiError(code, status, message, detail)`. A `401 unauthenticated` anywhere shows the login view and keeps the user's place (`#/route`). `403 csrf` triggers one silent `GET /api/session` and one retry of the request.
4. **No `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, or string-built HTML.** A lint rule in the Go test suite greps `web/` for these and fails. All text, including Claude output, file names, dialog text, process names and log lines, is set with `textContent`. Bidirectional control characters, ANSI escapes and C0 controls are stripped from untrusted strings first. Link `href`s from model output are accepted only if `new URL(href).protocol` is `http:` or `https:`.
5. **Secrets.** The CSRF token lives only in a module variable. The passphrase and admin password never leave the function that reads them (§5.2). `api.js` has no request or response logging in any build. Nothing goes to `console.*` in production except `console.error` of error codes (never bodies).
6. **Storage.** `localStorage` holds only a cached `theme` (the config value `ui.theme` wins on load and overwrites it, U28), `lastRoute`, and collapsed-section flags. Nothing from the API is persisted.
7. **Failure to the owner.** Network failures say what did not happen ("Nothing was run"). They never leave an action in an unknown state: after any write that errors with no response, the client refetches the object before offering Retry.

---

## 13. Test plan (dashboard)

| Area | Tests |
|---|---|
| Auth | Table-driven tests for the AUTH-02 order: bad Host, `Origin: null`, cross-site, missing CSRF, wrong content type, expired session, each against read and write routes. Login rate limit and backoff with a fake clock. Setup cannot run after setup, nor through a tailnet Host |
| Privileged | Fake `sudo` shim: wrong password counts toward lockout (3 → 423), password never appears in logs, argv, audit, or any response. A heap-scan test checks the process for the password string after a run (best effort) |
| SSE | Replay from `Last-Event-ID`, `resync` on overflow, heartbeat timing, hidden-tab throttling hint, 4-stream cap, no goroutine leak after 1,000 connect-disconnect cycles |
| Budget | Embedded asset size (raw and gzip) under the PERF-01 limits. No `innerHTML` and no inline script in `web/` (§12.4). CSP header present on every response including errors and 404s |
| Contrast | The DB-01 script over both themes |
| UI | A headless-browser smoke test (run by hand, not in CI) over every page at 1280 px and 390 px, in both themes, with a mocked `/api`, saving screenshots to `testdata/ui/`. It checks keyboard order, focus visibility and the table view of one chart |
| Injection | Fixture items whose names, dialog text and logs contain `<img onerror>`, `javascript:` links, RTL overrides and 10 KB lines render as inert text |

---

## 14. Requirements index (new in this document)

`DB-01` contrast · `DB-02` status = icon + label + color · `DB-03` chart colors · `DB-04` sparklines · `DB-05` uPlot · `DB-06` chart tooltip · `DB-07` table view · `DB-08` axes and gaps · `DB-09` text value outside the canvas · `DB-10..15` approval card · `DB-16..22` accessibility · `AUTH-01..21` · `SSE-01..08` · `PERF-01..09` · `PERF-SSE`. Refined master IDs: WEB-01, WEB-02, WEB-03, WEB-04, WEB-05, POL-02, POL-05, POL-06, PRV-01..04, PRO-02, PRO-03, SEC-02, INV-03, HYG-01, BRN-03, BRN-09, BRN-10, NFR-04, NFR-07, NFR-09.

---

## 15. Open questions for the owner

None open. Closed by SPEC v0.2 and the unified decisions:

1. **Pause blocks chat** (U11). The composer shows "Paused. Resume to chat with Claude." Deny still works from every channel while paused.
2. **Session lifetimes** (D13): 24 h idle / 14 d absolute on loopback, 8 h / 7 d over Tailscale.
3. **Audit CSV export** is **P2** (not in v1). The endpoint and button are specified but not built until asked for.

---

## 16. Verify in M0

| # | Item | Why it matters |
|---|---|---|
| V1 | Tailscale Serve identity headers: names (`Tailscale-User-Login`, …), set only for tailnet users, absent for tagged nodes, Funnel marker header, and what it adds (`X-Forwarded-*`) | AUTH-18..20, cookie `Secure` choice |
| V2 | Tailscale Serve passes SSE unbuffered, and holds the connection for hours. HTTP/1.1 vs HTTP/2 to the client | §6.4 fallback, SSE-07 |
| V3 | Safari behavior for `Secure` cookies and `__Host-` on `http://127.0.0.1`, and Chrome/Firefox for `localhost` | AUTH-13 |
| V4 | CSP works without `unsafe-inline` in Safari, Chrome and Firefox, including uPlot's inline styles and `el.style.setProperty` | §8.6 |
| V5 | uPlot real size (raw, gzip) for the version chosen, and that it fits WEB-01 with the rest | §9.1 |
| V6 | Argon2id `m=12 MiB, t=3, p=1`: time and **peak RSS** on this Mac, with `GOMEMLIMIT=40MiB` | AUTH-06, NFR-01 |
| V7 | Keychain access from Go without passing the hash through argv (cgo Security.framework, or `security` with stdin) | AUTH-07 |
| V8 | `sudo -k -S -v -p ''` with the password on stdin: verifies without running a command, failure exit status, number of tries sudo allows, behavior for a non-admin account, `-k` after | §5.2, PRV-02 |
| V9 | `rate_limit_event` content: whether it gives utilization percent and reset time for the 5-hour and weekly windows (and Fable), and the `result` event's cost field on a Max plan | BRN-09, BRN-10, Brain page |
| V10 | Permission probes that never trigger a consent prompt: Accessibility (`AXIsProcessTrusted`), Screen Recording (`CGPreflightScreenCaptureAccess`), Full Disk Access (read test of a protected path), Automation (cannot be probed silently?). And the System Settings deep links on macOS 27 (`x-apple.systempreferences:com.apple.preference.security?Privacy_…`) | §4.11 Permissions |
| V11 | Whether the `PAUSE` file can be removed by `commanderd` (ownership, sandbox) | §5.3 |
| V12 | First paint and data paint on loopback and over the tailnet (PERF-03), idle tab heap (PERF-08), frame time of a 500-row Audit page on the owner's iPhone | §9 |
| V13 | `Sec-Fetch-Site` and `Origin` values the owner's browsers send on same-origin `fetch` and `EventSource`, including through Tailscale Serve | AUTH-02 |
| V14 | A password manager's reaction to the §5.2 form (save prompt, autofill), and that `autocomplete="current-password"` on a non-login form behaves in Safari | §5.2 |
| V15 | The set of browsers and versions the owner uses (ES module `import()`, `<dialog>`, `content-visibility`) | §10.1 |
| V16 | Whether Go can reliably zero the password path (see §17 note 7): count the copies made by `net/http`, `encoding/json`, and `os/exec` stdin | PRV claims |
| V17 | `tailscale status --json` DNS name format, and the Host header seen via Serve (with or without port) | AUTH-03 |

---

## 17. Notes for the spec owner

Places where SPEC.md looks wrong, ambiguous or incomplete. I did not edit SPEC.md.

1. **(Resolved in SPEC v0.2: Protected is its own panel.)** **Protected list location.** §6.7 and PRO-03 say "Settings → Protected". §8.1 puts "protected list" under Rules & Notebook, and lists no Protected page. This doc uses a standalone Protected page, linked from both. Please pick one in the master.
2. **(Resolved by U5 and SPEC v0.2.)** **"Local-only" is not defined by channel.** §7.1 says local-only actions can be "approved only in the dashboard", while §6.7 says "local-only" for overrides and PRV-01 allows "loopback or Tailscale HTTPS". So a tailnet dashboard session counts as local. If the intent was "on the Mac itself", the rule is stricter and §7.4 should say so. This doc adds a setting for it (AUTH-21) and defaults to the §7.4 reading.
3. **Argon2id memory vs NFR-01.** A conventional Argon2id (64 MiB) would put a login far above the 40 MB `GOMEMLIMIT` ceiling and the 25 MB idle target. This doc uses 12 MiB / t=3 (OWASP-equivalent), serialized, with `FreeOSMemory` after. If the owner wants stronger hashing, NFR-01 needs an exception for login.
4. **(Resolved by U10 and U11.)** **Stop, Pause and in-flight actions are unspecified.** BRN-03 and POL-06 do not say whether an already-approved executing batch continues, finishes the current item, or aborts when the owner presses Stop or Pause. This doc assumes: Stop never touches executing actions; Pause lets the current action finish and marks the rest `skipped: paused`. NFR-11 (journaled before running) makes the second safe, but it needs confirming.
5. **`protect_t3_projects = true` in `[policy]`** (§12) is a config key, yet §6.7 says protection can be overridden "only in the dashboard, one action at a time". A config flag that turns the whole thing off, editable from the dashboard or by hand in `config.toml`, contradicts that. This doc makes the dashboard unable to change it, but a hand edit of `config.toml` still can. Consider treating the key as read-only to the daemon after first run, or removing it.
6. **A dashboard click is not clearly an approval.** §7.3 describes approvals only for Claude or playbook proposals. It does not say what happens when the owner themselves clicks "Quit" on a process. This doc treats a click as a **proposal** that goes through the same policy: T1 follows the mode, T2 needs the card. If a deliberate click on a T2 action should count as approval (with a confirm), say so in §7.3.
7. **"Zeroed" password handling (§7.4 step 4).** Go copies the password at several layers (`net/http` buffers, JSON decoding into a `string`, `os/exec` stdin pipes). It can zero the buffers it owns but cannot guarantee that no copy survives until GC. The wording should be "best effort", and the stronger protections are: never log bodies, never put it in argv or env, and have the process not dump core. Also, PRV-02 ("three wrong passwords") needs the daemon to verify the password **before** running a batch (this doc uses `sudo -v`), or a wrong password could leave a half-run batch.
8. **WEB-02 is ambiguous** ("slows to one update every 15 s or pauses"). Section 6.3 defines both stages. Also OBS-03 ("when no dashboard client is connected, sampling drops") needs a definition of "connected": this doc says a visible tab, reported by `POST /api/stream/hint`.
9. **First-run setup is missing.** WEB-04 requires a passphrase but §8 and §15 do not say how it is first set, nor how it is recovered, nor what stops another local process from setting it first. This doc adds a setup code in the URL fragment (as compAIny does) and a `commanderd reset-passphrase` command. The installer and the M1 scope need to include them.
10. **Missing data model.** §12 lists no table for web sessions or sign-in events (`web_sessions`, `auth_events` here), nor for `notebook` items with author, nor the dashboard's CSRF state. Add them.
11. **uPlot against the size budget.** WEB-01 allows 150 KB total. uPlot alone is about a third of that. It still fits (§9.1), but there is little room left. Confirm in M0 (V5), or drop uPlot and draw history charts in the same canvas code as the sparklines (about 3 KB more).
12. **§14 layout** shows `web/` with only `index.html, app.css, app.js`. §10.1 here adds `views/`, small modules and `vendor/`. Please update when this is merged. `docs/SPEC.md` in §14 also becomes `docs/spec/*.md`.
13. **Cost display.** BRN-09 says "tokens and cost as the CLI's result events report them". On a Max plan this is a notional figure, not a bill. The UI labels it "est. API-equivalent" (V9). Confirm that is the wanted meaning.
14. **Minor.** §8.1's wireframe sidebar has no Protected entry. §0 says "about 45 MB total" while NFR-01/02 sum to 45 MB targets (25 + 20), which is consistent, but the sparkline and SSE client caps here are sized against the 25 MB figure only.
