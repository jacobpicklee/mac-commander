# Mac Commander: Discord bot (companion to SPEC §9)

> **Status:** Draft v0.1 · 2026-12-21
> **Refines:** SPEC v0.2 §9 (DSC-01 … DSC-13), and touches §4.2, §7.3, §6.6, §13. SPEC cites §1 (library) and §12 (Verify in M0) of this file; keep those numbers.
> **Canonical names:** data.md §3.10 (`discord_state`, `discord_seen`, `discord_threads`, `discord_cards`, `discord_identify_log`, `notification_log`, `notification_queue`) and policy.md approval states (U21).
> **Decisions applied:** U33, U1/U17 (ids), U2 (message tags), U5, U6, U7, U8, U11, U15, U19.
> **Package:** `internal/discord/`. Requirement IDs here are `DC-nn`. Each one cites the master `DSC-` ID it refines.
> **Sources checked today:** Discord's gateway, guild-resource and rate-limit docs (docs.discord.com/developers), and compAIny's `src/server/discord/*` and tests. Anything I could not check is marked **Verify in M0** and collected in §12.

---

## 0. Summary

- A hand-rolled gateway client plus a small REST client. No `discordgo` (§1).
- One channel, `#mac-commander`, tracked by **channel id**. One thread per incident. Only the application owner is heard (jacobpickle, `1284318034147803150`).
- The gateway is resumed when it can be, and re-identified when it can't. After every (re)connect, the bot fetches messages missed per channel and thread, dedupes them, and refuses to execute stale ones.
- Buttons carry `mc1:<kind>:<id>:<version>:<action>`. Only the newest card's buttons work.
- Passwords and secrets are never accepted. The bot lacks Manage Messages, so it cannot delete an owner message (DSC-13). §6.5 covers what it does instead.

---

## 1. Library choice

### 1.1 Options

| | `discordgo` (state cache off) | Hand-rolled gateway + small REST client |
|---|---|---|
| Code we write | About 0 for transport. About 400 lines of glue | About 350 (gateway) + 450 (REST, rate limiter) + tests |
| Memory | Idle cost not measured. Even with `StateEnabled=false`, every event is decoded into large generic structs (`GUILD_CREATE` carries all channels, roles, emojis and threads), and the package pulls in about 10 transitive dependencies | Decode only the fields we use (`json.RawMessage` for the rest). `GUILD_CREATE` is parsed for channel and thread ids and discarded |
| Resume and heartbeat | Done, battle-tested | We write it (~150 lines). compAIny's `gateway.ts` is 139 lines and has a test for each failure mode, which we port |
| REST rate limits | Built-in buckets. Retry policy is partly hidden | We own it (§9.4). We need exactly 14 routes |
| Interactions | Supported. Modal and component coverage trails the API; new component types arrive late | We send raw JSON, so new types work on day one |
| Catch-up, 3 s ack, per-message dedupe | Possible, but we would work around its event handlers | Designed in |
| Testing | A fake has to speak discordgo's types, or we fake the websocket | One small `Gateway` and `API` interface. A fake is trivial (§11) |

### 1.2 Decision

- **DC-01 [P0]** (refines DSC-09, decision U7) Use a **hand-rolled gateway client** on `github.com/coder/websocket` and a **hand-rolled REST client** on `net/http`. Do not use `discordgo`.
  - Reasons, in order: (1) the surface we need is small: 3 intents, about 8 gateway events, 14 REST routes. (2) We keep full control of decode cost, which matters against NFR-01 (≤ 25 MB). (3) We need exact behavior on resume, catch-up, ack timing and 429s, and we want each to be unit-testable with a fake. (4) compAIny proves this design: its gateway is 139 lines.
  - Cost: we own the rate limiter and resume. §9.4 and §11 are written for that.
- **DC-02 [P0]** The rest of `commanderd` sees only two interfaces: `discord.Gateway` (events in) and `discord.API` (REST out). Swapping in `discordgo` later would touch one package.
- **DC-03 [P1]** M0 spike S4 measures idle heap and RSS for **both** options (minimal daemon + SQLite + HTTP + each client, connected to the real gateway for 30 min with the `#mac-commander` channel present). If `discordgo` costs ≤ 1 MB more and the team prefers it, reverse DC-01. The default stays hand-rolled.
- **DC-04 [P0]** Set `ReadLimit` on the websocket to 4 MiB. The library's default is far smaller, and `GUILD_CREATE` can exceed it. **Verify in M0.**

Go types that matter:

```go
type Gateway interface {
    Run(ctx context.Context, h Handler) error // returns only on fatal close or ctx cancel
    Status() GatewayStatus                     // for the dashboard
}
type Handler interface {
    OnReady(resumed bool)                // resumed=false means "catch up now"
    OnEvent(t string, raw json.RawMessage)
}
type API interface {
    Me(ctx) (User, error)
    Application(ctx) (App, error)                       // owner
    Guild(ctx, id string) (Guild, error)
    GuildMember(ctx, guild, user string) (Member, error)
    GuildChannels(ctx, guild string) ([]Channel, error)
    ActiveThreads(ctx, guild string) ([]Channel, error)
    CreateChannel(ctx, guild string, c NewChannel) (Channel, error)
    Channel(ctx, id string) (Channel, error)
    PostMessage(ctx, ch string, m Message) (Message, error)
    EditMessage(ctx, ch, msg string, m Message) error
    StartThread(ctx, ch, msg string, name string, archiveMin int) (Channel, error)
    EditChannel(ctx, id string, patch ChannelPatch) error  // thread name, archive
    AddThreadMember(ctx, thread, user string) error
    MessagesAfter(ctx, ch, after string) ([]Message, error) // ascending, <= 100
    PutGuildCommands(ctx, app, guild string, cmds []Command) error
    Respond(ctx, ix Interaction, r InteractionResponse) error
    EditOriginal(ctx, ix Interaction, m Message) error
    Followup(ctx, ix Interaction, m Message) error
    Typing(ctx, ch string) error
    React(ctx, ch, msg, emoji string) error
}
```

---

## 2. Gateway lifecycle

### 2.1 Connection

| Item | Value |
|---|---|
| First URL | `wss://gateway.discord.gg/?v=10&encoding=json`. `GET /gateway/bot` is called once at start to read `session_start_limit` (remaining identifies) and log it |
| Resume URL | `resume_gateway_url` from READY. Use it for every resume. Using the original URL raises disconnects (Discord docs) |
| Compression | None. Payloads are small and `zlib-stream` adds a decompressor context |
| Intents | `Guilds (1<<0) | GuildMessages (1<<9) | MessageContent (1<<15)` = **33281**. No presence, no members, no DM intents. DMs still arrive as `MESSAGE_CREATE` with no `guild_id`; they are dropped on receipt (§5.2) |
| Identify `properties` | `{"os":"darwin","browser":"mac-commander","device":"mac-commander"}` |
| Presence | Not set (no activity text) |

Identify payload:

```json
{"op":2,"d":{"token":"<keychain>","intents":33281,
 "properties":{"os":"darwin","browser":"mac-commander","device":"mac-commander"}}}
```

Resume payload:

```json
{"op":6,"d":{"token":"<keychain>","session_id":"<from READY>","seq":4182}}
```

### 2.2 State machine

```
            ┌──────────────────────────────────────────────┐
            │                                              │
  start ─► CONNECTING ─Hello─► IDENTIFYING ─READY─► READY ─┤ lost
            ▲   │                 │ ▲                      │
            │   │ Hello (have     │ │ Op 9 d=false         ▼
            │   │ session)        │ │ (wait 1-5 s)      BACKOFF(n)
            │   └─► RESUMING ─RESUMED─► READY               │
            │          │ Op 9 d=false                       │
            └──────────┴────────────────────────────────────┘
        fatal close code or HTTP 401 ─► FATAL (no retry)
```

### 2.3 Rules

- **DC-05 [P0]** (refines DSC-11) **Heartbeat.** On `Hello`, wait `interval × rand()` and send the first heartbeat with the last `seq` (or `null`), then one every `interval`. Track the ACK. If a heartbeat is due and the previous one was never ACKed, the connection is a zombie: close it **with code 4000** (never 1000 or 1001, which kill the session) and try to resume.
- **DC-06 [P0]** **Resume versus identify.**
  - Keep `session_id`, `resume_gateway_url` and `seq` in memory only. A process restart always identifies fresh. Catch-up (§5.4) makes that safe.
  - Try **resume** after: a transport error, a missed ACK, Op 7 (Reconnect), Op 9 with `d:true`, and close codes 4000, 4001, 4002, 4003, 4005, 4008.
  - Do a **fresh identify** after: Op 9 with `d:false` (sleep 1–5 s first), close code 4007 (invalid seq) or 4009 (session timed out), a failed resume, or any restart.
  - `OnReady(resumed=true)` skips catch-up. The server replays the missed events. `OnReady(resumed=false)` always runs catch-up.
- **DC-07 [P0]** **Backoff.** Delay before attempt *n*: `min(2 s × 2^(n-1), 5 min)`, plus or minus 20% jitter. Reset *n* after a connection stayed `READY` for 60 s (compAIny's `STEADY_MS`). Op 7 skips the delay once. Patience for Hello and READY is 30 s, then the attempt counts as failed.
- **DC-08 [P0]** **Identify budget.** Discord allows 1,000 identifies per 24 h; exceeding it resets the bot token. Persist a ring of identify timestamps in SQLite. If ≥ 20 happened in the last hour, hold at the 5-minute delay and show a dashboard warning. A crash loop under launchd must not burn the budget.
- **DC-09 [P0]** **Send budget.** The gateway allows 120 outbound events per 60 s per connection. We send only heartbeats, identify and resume. Enforce a hard limit of 60 per minute.
- **DC-10 [P0]** **Nothing in the event loop may panic.** Every `OnEvent` runs under `recover`, logs, and continues (compAIny wraps each payload in try/catch). Events are handed to one worker goroutine through a bounded channel (cap 256) so the read loop never blocks on SQLite or Claude. If the channel is full, the oldest non-message event is dropped. Messages are never dropped; they are recovered by catch-up.

### 2.4 Close codes

| Code | Meaning | Action | Dashboard shows |
|---|---|---|---|
| 1000 / 1001 (from us, on shutdown) | Session ends | Stop | "Discord: stopped" |
| 1000 / 1001 (from Discord) | Session invalid | Fresh identify, with backoff | "Reconnecting (n)" |
| 4000 unknown, 4001 unknown opcode, 4002 decode error, 4003 not authenticated, 4005 already authenticated, 4008 rate limited | Our bug or a transient error | Resume. Log the payload type that preceded it | "Reconnecting (code)" and a warning if repeated 3× in 10 min |
| 4007 invalid seq, 4009 session timed out | Session is gone | Fresh identify | "Reconnecting" |
| **4004** authentication failed | Token is wrong or was reset | **FATAL** | Red: "Discord rejected the bot token. Make a new token in the developer portal, then run `commanderd discord set-token`." |
| **4010** invalid shard, **4011** sharding required | We never shard | **FATAL** (a bug) | Red: "Unexpected sharding error. File a bug" |
| **4012** invalid API version | We use v10 | **FATAL** | Red: "Discord no longer supports API v10. Update Commander" |
| **4013** invalid intents | A bad bitfield | **FATAL** | Red: "Discord refused the intents value." |
| **4014** disallowed intents | Message Content is off in the portal | **FATAL** | Red: "Switch on **Message Content Intent** at discord.com/developers/applications → Bot, then press Retry." |
| Anything else, or a TCP close | Network | Resume if a session exists, else identify | "Offline, retrying in N s" |

- **DC-11 [P0]** (refines DSC-11) On a FATAL, stop retrying. Keep the process, the dashboard and detectors running. The dashboard shows a **Retry** button (Settings → Discord) that re-runs the state machine once. Notifications that would have gone to Discord are held, and are shown on the dashboard.
- **DC-12 [P0]** **REST-side fatal.** HTTP 401 from any REST call is treated the same as 4004. HTTP 403 with code 50001 (missing access) on the guild means the bot was removed or kicked. Show "Bot is not in the server" with the invite URL (§3.1).
- **DC-13 [P1]** Dashboard Discord panel: `state`, `since`, `heartbeat latency`, `session age`, `last event`, `reconnects (24 h)`, `identifies (24 h) / 1000`, `held notifications`, and the last error string.

States exposed by `Status()`:

| `state` | Colour | Text |
|---|---|---|
| `connecting`, `identifying`, `resuming` | grey | "Connecting…" |
| `ready` | green | "Connected · 41 ms" |
| `backoff` | amber | "Offline · retry in 24 s" |
| `fatal` | red | The row from the table above |
| `bootstrap_failed` | red | §3 messages |
| `disabled` | grey | "No token in Keychain" |

---

## 3. Startup and bootstrap

Bootstrap runs once on every `READY` that is not a resume, and again when the owner presses **Re-check** in the dashboard. The gateway being ready does not depend on it: a bootstrap failure leaves the gateway connected but the bot mute and in state `bootstrap_failed`.

### 3.1 Steps

| # | Call | On failure |
|---|---|---|
| 1 | Read the token from the Keychain (`com.maccommander.discord-token`). Missing: state `disabled` | Dashboard: "No Discord token. Run `commanderd discord import-token`" |
| 2 | `GET /users/@me` → `bot_id` | 401: FATAL (DC-12) |
| 3 | `GET /oauth2/applications/@me` → `owner.id` → `owner_id`. If the application is team-owned (`team != null`), use `team.owner_user_id` | Retry with backoff. Never take the owner from config |
| 4 | `GET /guilds/{guild_id}` | 404 or 403/50001: "Bot isn't in server 1442980070229676104. Invite it:" and the URL below |
| 5 | `GET /guilds/{guild_id}/members/{owner_id}` | 404: "Owner jacobpickle isn't a member of the server" (a member overwrite can't be created for a non-member) |
| 6 | `GET /users/@me/guilds` (find the guild; read `permissions`), preflight only | Missing Manage Channels or View Channel: use the fallback (§3.3) |
| 7 | Find or create the channel (§3.2) | See §3.3 |
| 8 | Verify the channel is private (§3.2) | Refuse to post, warn |
| 9 | Register slash commands (§3.5) | Log and warn. Not fatal |
| 10 | Reload active threads and run catch-up (§5.4) | Retry |

Invite URL (scopes `bot` and `applications.commands`). The permission integer matches SPEC §9.1 and is built from names, not typed:

```
https://discord.com/oauth2/authorize?client_id=1584532628701450432
  &scope=bot%20applications.commands&permissions=<bits>&guild_id=1442980070229676104&disable_guild_select=true
```

Bits: ViewChannel (1<<10), ManageChannels (1<<4), SendMessages (1<<11), SendMessagesInThreads (1<<38), CreatePublicThreads (1<<35), CreatePrivateThreads (1<<36), ManageThreads (1<<34), ReadMessageHistory (1<<16), EmbedLinks (1<<14), AttachFiles (1<<15), AddReactions (1<<6) = **395137109072**. Manage Channels is there so the bot can create its own channel (U7); there is no category. Manage Messages is deliberately absent (DSC-13, DC-52).

### 3.2 Find or create `#mac-commander`

Identity is the **channel id**. The name is only a bootstrap hint.

- **DC-14 [P0]** (refines DSC-01, DSC-02) Lookup order:
  1. SQLite `discord_state.channel_id`, the id learned at bootstrap (U15: it is state, never config). If that id is in `GET /guilds/{id}/channels`, use it, whatever it is now called. **A rename by the owner changes nothing.**
  2. Otherwise, a text channel (type 0) in the list whose name is `mac-commander` (case-insensitive). If several match, prefer the one whose topic contains `[mac-commander]`; if still ambiguous, refuse and ask in the dashboard.
  3. Otherwise create it.
  4. If a stored id was in the list before and is gone now (deleted), recreate it, post a notice in the new channel ("Channel was recreated. Old threads are gone."), and reset the per-channel state (§5.4).
- **DC-15 [P0]** The channel's current name is shown in the dashboard, and refreshed on `CHANNEL_UPDATE`. A rename is logged at info level. The `discord.channel` config value (a name) is used only for steps 2 and 3. After step 2 or 3 the id is stored and the name is no longer consulted.
- **DC-15a [P0]** (U15) Config keys read by this package, exactly: `guild_id`, `channel`, `digest_time` (default `08:30`), `catchup_max_age` (default `30m`), `screenshots`, `max_per_hour` (all under `[discord]`), and `dashboard.public_url` for links in cards. There is no `alerts_channel`, `chat_channel` or `channel_id` key.
- **DC-16 [P0]** **Create body.** No category by default (the existing "Text Channels" category stays out of it, and a category's own overwrites can't leak in).

```json
{
  "name": "mac-commander",
  "type": 0,
  "topic": "[mac-commander] Private. Only the owner and the bot can see this channel.",
  "permission_overwrites": [
    {"id": "1442980070229676104", "type": 0, "allow": "0", "deny": "1024"},
    {"id": "1284318034147803150", "type": 1, "allow": "309237763136", "deny": "0"},
    {"id": "1584532628701450432", "type": 1, "allow": "309237763136", "deny": "0"}
  ]
}
```

  - The `@everyone` role id equals the guild id. `deny` 1024 is ViewChannel.
  - `allow` 309237763136 = ViewChannel, SendMessages, ReadMessageHistory, EmbedLinks, AttachFiles, AddReactions, CreatePublicThreads, SendMessagesInThreads. Every bit is one the bot holds, which is what Discord requires for allowing a bit in an overwrite.
  - The bot **needs its own member overwrite**. The `@everyone` deny removes View from everyone, including the bot's role, and the member overwrite is applied last, so it restores it.
  - The owner is also the server owner. The server owner bypasses overwrites, so the owner's entry is not what grants access today. Keep it anyway: it keeps the channel correct if ownership or the app owner changes.
- **DC-17 [P0]** **Privacy check (every start, and on `CHANNEL_UPDATE`).** Read the channel's `permission_overwrites`. It must contain the `@everyone` role entry with the ViewChannel bit in `deny`. If it doesn't (someone edited it), the state becomes `bootstrap_failed`, nothing sensitive is posted, and the dashboard says "`#mac-commander` is visible to everyone. Fix it in Discord, or press Repair." Repair is `PATCH /channels/{id}` with the overwrites above. Other roles with explicit View allows are shown as a warning, not an error.
- **DC-18 [P0]** Persist `channel_id` right after creation, before any further call, so a crash can't create a second channel.

### 3.3 Permission preflight and fallback (no Manage Roles)

What the docs say: creating a channel needs `MANAGE_CHANNELS`, and overwrites can only allow or deny bits **the bot itself holds**. Setting the Manage Roles bit inside an overwrite is admin-only. The docs do not say Manage Roles is required to set overwrites on a new channel. That matches compAIny, which creates private channels with the same pattern and a similar permission set. Our overwrites use none of the restricted bits, so **this should work without Manage Roles. Verify in M0** by doing it once on the real server.

- **DC-19 [P0]** Fallback ladder, applied on HTTP 403 / code 50013 (missing permissions) at channel creation:
  1. **Manual channel.** Do not create a public channel as a fallback. The dashboard shows: "Create a private text channel yourself. Deny @everyone View Channel. Allow the bot (role 'olivAI rodrigo') View, Send, Read History, Embed, Attach, React, Create Public Threads, Send in Threads. Then paste its id here or just name it `mac-commander`." The bot finds it by name (§3.2 step 2), then runs the privacy check.
  2. If the channel exists but the bot can't see it (the bot's overwrite is missing), `GET /guilds/{id}/channels` still lists it, but sends fail with 50001. State `bootstrap_failed`: "The bot can't see `#mac-commander`. Add the bot's role to the channel."
  3. If Manage Channels is missing from the invite, the dashboard shows the corrected invite URL (§3.1).
- **DC-20 [P0]** Never create the channel without the `@everyone` deny, even when the request would otherwise fail. A partial create is cleaned up: if the create call succeeds but the privacy check then fails, `DELETE` the new channel (the bot has Manage Channels) and show the error.

### 3.4 Threads known to the bot

- **DC-21 [P0]** (U21) Without a state cache, the bot persists `discord_threads(thread_id, parent_id, incident_id, state, name, created_at, last_active_at)` (data.md §3.10; `state` is `active`, `archived` or `deleted`). It has **no cursor column**: `discord_seen` is the only catch-up cursor (DC-33). Threads the bot creates are inserted immediately. For an unknown channel id on an owner message, call `GET /channels/{id}` once to read `parent_id`; cache the result, including a negative result ("not ours") for the process lifetime. Only `parent_id == discord_state.channel_id` is accepted.
- **DC-22 [P1]** On `GUILD_CREATE`, `THREAD_CREATE`, `THREAD_UPDATE` and `THREAD_LIST_SYNC`, parse only `id`, `parent_id`, `archived`, and `name`, and update the table. Everything else is dropped without allocating a struct.

### 3.5 Slash commands

- **DC-23 [P0]** (refines DSC-05) Register with `PUT /applications/1584532628701450432/guilds/1442980070229676104/commands` (bulk overwrite). Guild commands update instantly; global ones can take up to an hour. Compute a SHA-256 over the canonical JSON and store it; call `PUT` only when it differs (it is rate limited and counts as a "create" for the daily limit on some command routes). Run at bootstrap step 9.
- **DC-24 [P0]** Every command sets `"default_member_permissions": "0"` (hidden from everyone except admins and the server owner), `"contexts": [0]` (guild only; none in DMs) and `"integration_types": [0]`. The owner check at runtime (§6.1) is the real gate.
- If registration returns 403 / 50001, the invite lacked the `applications.commands` scope. The dashboard shows the re-invite URL. **Verify in M0.**

Definitions (option type 3 string, 4 integer, 5 boolean):

```json
[
 {"name":"status","description":"Health, mode, brain state, pending approvals","type":1,
  "default_member_permissions":"0","contexts":[0],"integration_types":[0]},
 {"name":"top","description":"Top processes","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0],
  "options":[
   {"type":3,"name":"sort","description":"Sort by","choices":[
     {"name":"cpu","value":"cpu"},{"name":"memory","value":"memory"},
     {"name":"disk","value":"disk"},{"name":"energy","value":"energy"}]},
   {"type":4,"name":"limit","description":"Rows (default 8)","min_value":1,"max_value":15}]},
 {"name":"storage","description":"Disk usage and reclaimable space","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0],
  "options":[{"type":3,"name":"view","description":"What to show","choices":[
     {"name":"overview","value":"overview"},{"name":"reclaimable","value":"reclaimable"}]}]},
 {"name":"incidents","description":"List incidents","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0],
  "options":[{"type":3,"name":"show","description":"Which","choices":[
     {"name":"open","value":"open"},{"name":"last 7 days","value":"recent"},{"name":"all open or snoozed","value":"active"}]}]},
 {"name":"diagnose","description":"Ask Claude to diagnose now (starts a task session)","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0],
  "options":[
   {"type":3,"name":"incident","description":"Incident, e.g. INC-0042","autocomplete":true},
   {"type":3,"name":"question","description":"What to look at","max_length":500}]},
 {"name":"clean","description":"Propose a cleanup. Always needs approval","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0],
  "options":[{"type":3,"name":"category","description":"Category (default: all safe ones)","autocomplete":true}]},
 {"name":"stop","description":"Stop the current Claude run","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0]},
 {"name":"pause","description":"Kill switch: block all actions and new Claude runs","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0],
  "options":[{"type":3,"name":"reason","description":"Shown on the dashboard","max_length":200}]},
 {"name":"resume","description":"Leave pause","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0]},
 {"name":"mode","description":"Switch between Observe and Assist (Autopilot is dashboard-only)","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0],
  "options":[{"type":3,"name":"level","description":"Mode","required":true,"choices":[
     {"name":"observe","value":"observe"},{"name":"assist","value":"assist"}]}]},
 {"name":"screenshot","description":"Screenshots (dashboard-only unless enabled)","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0],
  "options":[{"type":3,"name":"target","description":"What to capture","choices":[
     {"name":"display","value":"display"},{"name":"frontmost window","value":"window"}]}]},
 {"name":"new","description":"Start a fresh chat conversation","type":1,"default_member_permissions":"0","contexts":[0],"integration_types":[0]}
]
```

---

## 4. Message building blocks

Discord limits used throughout (checked in docs or well known; re-check in M0): content 2,000 characters; embed total 6,000 characters across all embeds in one message; 10 embeds per message; description 4,096; field value 1,024; 25 fields; title 256; footer 2,048; 5 action rows; 5 buttons per row; a select menu takes a whole row (25 options); button label 80; `custom_id` 100; modal title and label 45; modal text 4,000; thread name 100.

- **DC-25 [P0]** Every outbound message sets `allowed_mentions`: `{"parse":[]}` by default, and `{"users":["1284318034147803150"]}` only for critical alerts (§6.2). `@everyone` and `@here` can never fire.
- **DC-26 [P0]** All untrusted text (dialog text, file names, log lines, process names) is escaped before it enters Discord Markdown: backticks, `*`, `_`, `~`, `|`, `>` at line start, `<@`, `<#`, `@everyone`. Untrusted text appears only in a code block or a quoted `>` line, truncated to 1,000 characters, with a trailing `…`.
- **DC-27 [P0]** Outbound redaction. Before any post, scan for the secret patterns of §7.4. A match is replaced with `[redacted]`. This is the last line of defence and not a substitute for tool-side filtering (§10.1 of the master spec).

---

## 5. Routing

### 5.1 What counts as an inbound event

| Event | Used for |
|---|---|
| `MESSAGE_CREATE` | Owner chat |
| `INTERACTION_CREATE` | Slash commands, buttons, selects, modals, autocomplete |
| `THREAD_CREATE`, `THREAD_UPDATE`, `THREAD_LIST_SYNC`, `THREAD_DELETE` | Thread table |
| `CHANNEL_UPDATE`, `CHANNEL_DELETE` | Privacy check and rename tracking (§3.2) |
| `GUILD_CREATE`, `GUILD_DELETE` | Reload threads; "bot was removed" |
| `RESUMED`, `READY` | Lifecycle |

All other dispatches are discarded by reading only `t`.

### 5.2 Filter

Applied in this order, on `MESSAGE_CREATE`. Each rejection writes one structured log line `discord.ignored reason=… channel=… author=…` and nothing else. Nothing is sent back and no reaction is added (DSC-01). The log never contains message content, only its length.

| # | Reject when | Reason |
|---|---|---|
| 1 | `guild_id` is absent | `dm` |
| 2 | `guild_id` ≠ configured guild | `other_guild` |
| 3 | `author.bot == true` | `bot` (this also covers our own messages) |
| 4 | `webhook_id` is set | `webhook` |
| 5 | `type` is not 0 (default) or 19 (reply) | `system` (thread-created notices, pins, joins) |
| 6 | `author.id` ≠ `owner_id` | `not_owner` |
| 7 | `channel_id` is not the channel id and not a known thread whose parent is the channel id (§3.4) | `other_channel` |
| 8 | `id` ≤ last seen id for that channel, or in the dedupe set (§5.4) | `duplicate` |
| 9 | Empty content, no attachments (for example a sticker only) | `empty` |

- **DC-28 [P0]** (refines DSC-01) The order matters: the owner check (6) runs before the channel check (7), so a stranger's message in another channel and in this one both log `not_owner` and cost no REST call. Step 7 for an unknown channel id makes a single `GET /channels/{id}` call, and only for the owner.
- **DC-29 [P0]** Rejections at steps 1–5 are rate-limited in the log (one line per reason per minute, with a count) so a spammy webhook can't fill the log. NFR-13 caps log size anyway.

### 5.3 Dispatch

| Message arrives in | Goes to |
|---|---|
| The channel (not in a thread) | The shared **chat session** (SPEC §5.2). The text is wrapped as `<owner_message channel="discord">…</owner_message>` (U2) |
| An incident thread | That incident's **task session**, wrapped the same way. If the session is not running it is resumed with `--resume`. If the incident is `resolved` or `dismissed`, the message continues the conversation, not the incident: the reply is "INC-0042 is resolved. Replying here continues the conversation, but the incident stays resolved." |
| A thread the bot didn't create but whose parent is the channel | The chat session, wrapped the same way. Replies go to that thread |

- **DC-30 [P0]** (refines DSC-04) Attachments: plain-text attachments up to 100 KB are fetched (15 s timeout) and appended to the message, as compAIny's `read()` does. Discord turns a very long paste into a `message.txt` attachment, so this matters. Images and other files are not forwarded. The bot says so in one line ("I only read text. `photo.png` was not passed on.") once per message.
- **DC-30a [P0]** (U2) Before wrapping, the bot escapes any `<owner_message`, `</owner_message`, `<commander_event` and `</commander_event` in the owner's text and attachments, so the owner's text cannot forge a daemon event. Routing metadata (thread, incident) is kept in the daemon, never in the tag.
- **DC-31 [P0]** While Claude works on a message, the bot sends the typing indicator every 8 seconds (it lasts 10 s). Typing is best-effort and is never awaited.
- **DC-32a [P0]** (U11) While Commander is **paused**, an owner message in the channel or a thread is not sent to Claude. The bot replies once per message: "Commander is paused. Use /resume or the dashboard." Slash commands, **Deny** and **Dismiss** still work. Paused state is checked at dispatch, after the owner filter.
- **DC-32 [P0]** Processing is serialized per channel (one queue per channel and thread, as compAIny uses one queue for everything). The order of delivery to Claude is the order of message ids.

### 5.4 Catch-up and dedupe

The gateway never replays anything after a fresh identify, and a resume replays only what the session buffered. After a fresh identify, a restart, or a bootstrap, the bot reads what it missed.

- **DC-33 [P0]** (refines DSC-11) Persist `discord_seen(channel_id, last_id)` for the channel and each known thread. On `OnReady(resumed=false)`:
  1. Targets: the channel, every thread in `discord_threads` that is active, or belongs to an incident not resolved, or was active in the last 7 days. Add active threads from `GET /guilds/{id}/threads/active`.
  2. For each target, `GET /channels/{id}/messages?after=<last_id>&limit=100`. Sort ascending by id (compare as integers; they exceed 53 bits, compAIny's `compareIds` uses BigInt, and Go's `uint64` is enough). Repeat while the page is full.
  3. Feed each message through the same filter and dispatch path as live messages.
  4. A missing `last_id` means the channel is new to us. Start from the channel's own id (a channel created by the bot has no history), or, for an adopted existing channel, from its `last_message_id`. **History is never replayed on first adoption.**
- **DC-34 [P0]** **Dedupe.** Live `MESSAGE_CREATE` events keep arriving while catch-up runs, so the two paths overlap. Rules:
  - Persist `last_id` in the **same SQLite transaction** that inserts the message into `chat_messages` (`discord_message_id` is unique) and updates `discord_seen` and enqueues it for the brain. A crash between receipt and persistence gets the message again from catch-up. A crash after gets it dropped as `duplicate`. Either way it runs once.
  - Keep an in-memory set of the last 256 handled message ids for the case where ids arrive out of order.
  - A message with `id ≤ last_id` is dropped, except that catch-up processes ids it has not stored in the dedupe table.
- **DC-35 [P0]** **Stale commands are not executed.** Anything written while the bot was down is a command the owner may have forgotten. For a caught-up message older than `discord.catchup_max_age` (default `30m`, config `catchup_max_age`), the bot does not send it to Claude. It posts one note in that channel: "I was offline from 14:02 to 14:09. You wrote 2 messages meanwhile, not run: '…' (first 100 chars). Send them again if you still want them." Messages within the age window run normally. The cutoff applies only to catch-up, never to live messages.
- **DC-36 [P0]** Button and slash presses made while the bot was down are lost; Discord shows the owner "This interaction failed". Cards stay valid (they were not edited) so a second press works. Nothing is replayed.
- **DC-37 [P1]** While `bootstrap_failed` or `fatal`, held messages are not queued. After recovery, catch-up reads them (subject to DC-35).

---

## 6. Interactions

### 6.1 Order of operations

All interaction types follow one path. The 3-second limit starts when Discord creates the interaction.

```
INTERACTION_CREATE
 1. user = member.user.id (guild) or user.id         ── no REST call
 2. user != owner_id         → drop silently, log not_owner         (DSC-01)
 3. guild != configured      → drop silently, log
 4. channel not ours (§5.2 #7) → for the owner: respond ephemeral "Use this in #mac-commander." (type 4, flags 64). Log other_channel
 5. type switch: 2 command · 3 component · 4 autocomplete · 5 modal submit
 6. respond within 3 s (see below), then do the work in a goroutine
```

- **DC-38 [P0]** (refines DSC-03) Acknowledge **before** doing any work, in under 1 s as a budget (hard limit 3 s). The first response type depends on the interaction:

| Interaction | First response | Type |
|---|---|---|
| Slash command, answer is instant (`/status`) | Compute from RAM, respond directly | 4 `CHANNEL_MESSAGE_WITH_SOURCE` |
| Slash command, anything slower | Defer | 5 `DEFERRED_CHANNEL_MESSAGE` (flags 64 if the reply is private), then `PATCH …/messages/@original` |
| Button on a card | Defer the update | 6 `DEFERRED_UPDATE_MESSAGE`, then edit the card |
| Button that opens a form | Modal | 9 `MODAL`. Must be the first response |
| Select menu on a batch card | Update in place | 7 `UPDATE_MESSAGE` |
| Autocomplete | Choices (max 25) | 8 |
| Modal submit | Defer | 6 (when it came from a button on a message) or 5 |
| "Always allow…" and "Deny with reason" | Ephemeral message with controls | 4 flags 64 |

- **DC-39 [P0]** Interaction tokens last 15 minutes. After that, edits to a card use the normal channel-message edit route with the bot token, not the interaction webhook. The code path keeps the card's `channel_id`/`message_id` for this reason.
- **DC-40 [P0]** Interaction callbacks and webhook follow-ups are not subject to the bot's global rate limit (Discord docs). They still have their own per-route limits and are sent through the same limiter (§9.4).
- **DC-41 [P0]** If the ack itself fails (network error or 404 "unknown interaction" after 3 s), do not perform the action. The owner will press again. Log `discord.ack_failed`.

### 6.2 `custom_id` scheme

Format, at most 100 characters, fields separated by `:`

```
mc1:<kind>:<ref>:<ver>:<action>[:<arg>]
```

| Field | Meaning |
|---|---|
| `mc1` | Scheme version. Anything else answers "This card is from an older version" |
| `kind` | `apr` approval, `bat` batch approval, `dlg` dialog mirror, `inc` incident, `dig` digest, `rul` rule scope, `cfm` confirm |
| `ref` | The **prefixed id** exactly as stored (U1): `apr_<ULID>` (the `approval_id`), `inc_<ULID>`, `dlg_<ULID>`, `rule_<ULID>`, `run_<ULID>`. The people-facing `INC-0042` is never used in a custom_id. 30 characters each, so the longest custom_id is under 60 |
| `ver` | Card version, base-10 integer (§6.3) |
| `action` | `ok`, `no`, `always`, `sel`, `press`, `diag`, `snooze`, `dismiss`, `more`, … |
| `arg` | Optional: item index, button index, or a short token |

Examples:

```
mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:ok
mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:no
mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:always
mc1:bat:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:5:sel          (select menu, values in the payload)
mc1:dlg:dlg_01JH6X1A:2:press:1                         (button index 1 of dialog card version 2)
mc1:inc:inc_01JH6V0Z:1:diag
```

- **DC-42 [P0]** The custom_id carries **references, never decisions or parameters**. What an approval will do is read from SQLite at press time (SPEC §7.3 step 5: exactly the approved parameters). A forged or edited custom_id can at worst name an approval that exists.
- **DC-43 [P0]** Modal and select-menu custom_ids use the same format with kind `rul` or `cfm`, and `ver` equal to the card version that opened them.

### 6.3 The stale-button rule

- **DC-44 [P0]** (refines DSC-12, U21) Cards are stored in `discord_cards` (`message_id`, `channel_id`, `kind`, `ref_id`, `card_version`, `state` = `live|superseded|final`, `selection_json`). For an approval, `card_version` equals `approvals.card_rev` (one column; policy.md calls it `CardRev`). A press is **valid only if all three hold**: (a) `interaction.message.id` is the `discord_cards.message_id` of the newest row for that `ref_id` with `state='live'`, (b) the `ver` field equals that row's `card_version`, (c) the **approval's own state is actionable**: `approvals.state = 'pending'` (policy.md states: `pending`, `approved`, `denied`, `expired`, `superseded`, `cancelled`). Incident and dialog cards use the state of their own record. `discord_cards.state` is only what the card shows, derived from the approval and never the other way round.
- **DC-45 [P0]** `card_version` increments whenever the card is re-rendered with a different set of actions or parameters (for example the proposal changed, or items were removed because their preconditions failed). A re-render posts a **new message**, sets the old `discord_cards` row to `superseded` (and the approval's `approvals.state` to `superseded` when policy.md PL-22 re-proposed it) and edits it to remove the components and add a footer "Superseded by a newer card". Selection changes in a batch card do **not** bump the version; they update the existing message (type 7) and `discord_cards.selection_json`.
- **DC-46 [P0]** Replies to an invalid press, ephemeral only to the owner, one sentence, and the card is never changed by a stale press:

| Reason | Reply |
|---|---|
| Not the newest message or an old version | "This card is out of date. Use the newest card for this approval." |
| `approvals.state` is `approved` or `denied` | "Already approved at 09:41 (from the dashboard)." |
| `expired` or `cancelled` | "This approval expired at 10:11. Ask me again if you still want it." |
| Dialog gone or fingerprint changed | "That dialog is no longer on screen." |
| Not the owner | (nothing, DSC-01) |

- **DC-46a [P0]** (U11) **Deny works in every state, including paused.** The stale-button and owner checks still apply, but the paused check does not. Approve while paused is refused ("Paused. Resume first."), except that Observe mode still allows approving a card (U19).
- **DC-47 [P0]** First answer wins, across dashboard and Discord. The transition `pending → approved|denied` is the compare-and-swap on `approvals.state` described in policy.md (`UPDATE … WHERE state='pending'`); the rows-affected count decides the winner. The loser gets "Already …". After a win from the dashboard, the Discord card is edited to its final state (`discord_cards.state='final'`) and loses its buttons.

### 6.4 Modals and the secondary controls

| Control | Where it appears | What opens |
|---|---|---|
| **Deny** | Card | Denies at once. A second control, "Deny with reason…", is an optional text modal (see below), offered after the fact as a follow-up button on the edited card for 5 min |
| **Always allow…** | Approval card | An **ephemeral** confirm message (not a modal) that states the one exact-match rule that will be created and its 7-day expiry, with **Create rule** and **Cancel** buttons (U6). No scope choice from Discord |
| **What should change?** | Digest or incident, "Request changes" | A modal with one paragraph input, 4,000 max |
| **Snooze…** | Incident card | An ephemeral select: 1 h, 4 h, until tomorrow, 1 week |

Rule confirm message (ephemeral, response type 4, flags 64):

```json
{
 "type": 4,
 "data": {
  "flags": 64,
  "content": "Always allow **app_quit com.spotify.client**? Exact match only. Expires in 7 days. The dashboard will show a notice with Revoke.",
  "components": [{"type":1,"components":[
     {"type":2,"style":3,"label":"Create rule","custom_id":"mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:rule"},
     {"type":2,"style":2,"label":"Cancel","custom_id":"mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:cancel"}]}]
 }
}
```

Reason modal (response type 9):

```json
{
 "type": 9,
 "data": {
  "custom_id": "mc1:apr:apr_01JH6W8Q:3:reason",
  "title": "Why deny? (optional)",
  "components": [{"type":1,"components":[{
    "type":4,"custom_id":"text","label":"Reason shown to Claude","style":2,"required":false,"max_length":500}]}]
 }
}
```

- **DC-48 [P0]** (U6) The rule text comes from the **policy engine**, not from Discord or Claude: the card carries `rule_exact` (the action plus the exact approved parameters). Discord offers no broader scope. Broader or longer-lived rules are created in the dashboard (default 30-day expiry, editable). The "Always allow…" button is **absent** when the item is local-only, privileged, protected or T3, or when the policy engine returns no exact rule.
- **DC-49 [P0]** (U6) A rule created from Discord is an **exact-match rule with `expires_at` = now + 7 days**, and posts a dashboard notice with a Revoke button. The rule's id is `rule_<ULID>`. A rule never covers a local-only action.
- **DC-50 [P0]** `modal submit` text is untrusted. It goes to Claude inside an `untrusted` wrapper as owner feedback, and is never interpreted as a command.

### 6.5 Never accept a password or secret

The bot asks for no secrets. Only the dashboard does (PRV-01). The bot's text and cards never contain a "reply with your password" path.

- **DC-51 [P0]** Every owner message, modal text and slash-command string option is scanned **before** it is stored, logged or forwarded. Patterns (case-insensitive; keep in `internal/discord/secrets.go` with table tests):

| Pattern | Catches |
|---|---|
| `sk-ant-[A-Za-z0-9_-]{20,}`, `sk-[A-Za-z0-9]{32,}` | Anthropic, OpenAI-style keys |
| `gh[pousr]_[A-Za-z0-9]{30,}`, `github_pat_[A-Za-z0-9_]{40,}` | GitHub tokens |
| `AKIA[0-9A-Z]{16}`, `xox[abprs]-[A-Za-z0-9-]{10,}` | AWS key id, Slack tokens |
| `[MNO][A-Za-z\d_-]{23,27}\.[\w-]{6}\.[\w-]{27,}` | Discord bot tokens |
| `-----BEGIN [A-Z ]*PRIVATE KEY-----` | PEM keys |
| `eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}` | JWTs |
| `(password|passwd|passphrase|pwd|sudo password|admin password)\s*(is|:|=)\s*\S{4,}` | Spoken passwords |
| A bare token of ≥ 24 characters mixing 3 character classes, with Shannon entropy ≥ 3.8 bits/char, with no spaces in a message of ≤ 3 words | An unlabelled password or key |

- **DC-52 [P0]** On a match the bot:
  1. **Does not** forward the message to Claude, store its text in `chat_messages`, or log it. It stores a SHA-256 of the text and the matched pattern name.
  2. **Tries to delete** it: `DELETE /channels/{id}/messages/{mid}`. This works only if the bot has Manage Messages. **The invite deliberately does not include Manage Messages** (DSC-13), so expect HTTP 403 / code 50013. The warning is the designed behavior.
  3. Replies in the same channel: "That looked like a password or a secret, so I did not pass it on. I could not delete it; delete it yourself, and rotate the secret if it was real. I never take passwords here. If an action needs your admin password, approve it in the dashboard." (If the delete worked: "I deleted it.")
  4. Writes an audit record `discord.secret_detected` with the pattern name and no content.
  5. Raises a dashboard notice.
- **DC-53 [P1]** If a secret is detected, the next request is not blocked, but the bot adds a footer to the next reply reminding that the secret is still visible in Discord history if the delete failed.
- **DC-54 [P0]** Cards for privileged actions say: "Needs your admin password. Approve in the dashboard." with a link button to `https://<tailscale-host>/approvals/<id>` (if Tailscale Serve is on) and never any other control (§7.5).

---

## 7. Message formats

### 7.1 Chat replies

- **DC-55 [P0]** (refines DSC-04) **Streaming by editing one message.** Claude's stream-json text deltas are buffered. The first non-empty delta posts the message. After that, **at most one `PATCH` every 1.5 s**, sent only if the buffer changed. A trailing flush always sends the final text when the turn ends, even if the interval has not elapsed. One edit stream per channel. Discord's message-edit bucket allows more (about 5 per 5 s in practice), so 1.5 s keeps clear of it (**Verify in M0** by watching `X-RateLimit-Remaining`).
- **DC-56 [P0]** **Splitting at 2,000.** Target at most **1,900** characters per message (headroom for a closing code fence and the part marker). When the buffer would exceed that, finalize the current message and start a new one. Split points, in order: a blank line, a newline, a space, then a hard cut after 1/3 of the window, as compAIny's `pieces()` does. Port its logic: it closes an open fence at the end of a piece (` ``` `) and reopens it at the start of the next, with the same language tag. A single message never contains an unclosed fence.
- **DC-57 [P0]** While streaming, a message in progress ends with a thin cursor `▍`, removed on the final edit. If a code fence is open mid-stream, the text is shown with an implied closing fence for that edit only.
- **DC-58 [P0]** **Markdown conversion** (port `toDiscord()`): Discord has no tables, so a Markdown table becomes a code block; headings level 4–6 become bold; task-list items use ☐ and ☑. A reply over 9,000 characters is cut with "-# More on the dashboard." (as compAIny does, with its website replaced by the dashboard link).
- **DC-59 [P0]** `-#` small text is used for footers (model, duration, tokens), one line, only on the final message of a turn, and only in incident threads.
- **DC-60 [P1]** Channel replies show tool activity as a single italic line edited in place ("Checking disk… Reading logs…"), and removed (the same message becomes the answer) when text arrives. Tool results are never mirrored to Discord; they are on the dashboard Activity feed.
- **DC-61 [P0]** The bot's replies set `allowed_mentions.parse = []` (DC-25) and are posted as plain messages, never as replies to the owner's message, except when answering into a thread, where `message_reference` is not used either.

Example (an edit during streaming):

```http
PATCH /channels/1442990000000000001/messages/1442990000000000777
{"content":"Your Data volume is 78% full: 337 GB used, 100 GB free.\n\nThe largest recoverable pieces:\n```\nXcode DerivedData   11.2 GB\nHomebrew cache       4.1 GB\nTrash                3.0 GB\n```▍","allowed_mentions":{"parse":[]}}
```

### 7.2 Alerts

Severity mapping (DSC-02, DSC-08):

| Severity | Where | Mention | Counts against budget | Quiet hours |
|---|---|---|---|---|
| `critical` | Channel message + new incident thread | **Yes** (`<@1284318034147803150>` in `content`) | No (exempt, but deduped) | Passes |
| `warn` | Channel message + new incident thread | No | Yes | Held, goes into the morning digest |
| `info` | Dashboard and the daily digest only | n/a | n/a | n/a |

- **DC-62 [P0]** Alert embed layout. One embed, colour by severity: critical `0xE5484D`, warn `0xF5A623`, resolved `0x30A46C`, info `0x8B8D98`.

```json
{
 "content": "<@1284318034147803150> Disk almost full",
 "allowed_mentions": {"users": ["1284318034147803150"]},
 "embeds": [{
  "title": "INC-0042 · Low disk space",
  "description": "Data volume has **9.6 GB free** (2.1%). It was 100 GB a week ago.",
  "color": 15039821,
  "fields": [
   {"name": "Severity", "value": "Critical", "inline": true},
   {"name": "Since", "value": "<t:1766303520:R>", "inline": true},
   {"name": "Mode", "value": "Assist", "inline": true},
   {"name": "Proposed", "value": "Clean 7 safe categories, frees ≈ 23.4 GB. Waiting for you in the thread."}
  ],
  "footer": {"text": "Dashboard: http://127.0.0.1:7777/incidents/inc_01JH6V0Z"},
  "timestamp": "2026-12-21T09:12:00Z"
 }],
 "components": [{"type":1,"components":[
  {"type":2,"style":1,"label":"Diagnose","custom_id":"mc1:inc:inc_01JH6V0Z:1:diag"},
  {"type":2,"style":2,"label":"Snooze…","custom_id":"mc1:inc:inc_01JH6V0Z:1:snooze"},
  {"type":2,"style":2,"label":"Dismiss","custom_id":"mc1:inc:inc_01JH6V0Z:1:dismiss"}]}]
}
```

- **DC-63 [P0]** `content` contains the mention and a six-word summary so a phone notification is readable. A warn alert has no mention and the same embed. The footer's dashboard link is shown only when Tailscale Serve is on or the owner set `dashboard.public_url`; the loopback address is not useful from a phone and is omitted.
- **DC-64 [P0]** The alert message is **edited in place** as the incident changes state (DET-02): the "Proposed" field, the colour (green on `resolved`, with "Resolved: freed 23.4 GB, verified 09:24"), and the buttons (removed once the incident leaves `open`). State changes never create a new alert message and never mention.
- **DC-65 [P0]** The **Diagnose** button counts as the owner starting Claude (SPEC §5.3). It edits the card to "Diagnosing…" and starts the incident's task session (BRN-01 applies; if the queue is full the card says "Queued, 1 run ahead"). The result posts into the incident thread.

### 7.3 Incident threads

- **DC-66 [P0]** (refines DSC-02) The alert message **is the thread starter**: `POST /channels/{channel}/messages/{alert_msg}/threads` creates a public thread whose id equals the message id. Because the parent channel is private, only members who can see the channel can see the thread.

```json
{"name": "INC-0042 · Low disk (9.6 GB free)", "auto_archive_duration": 10080}
```

  - Name format: `INC-<n:04d> · <title> (<short fact>)`, truncated to 100 characters. The `INC-` number is a per-install counter assigned by the incident store (U1/U17: internal id `inc_<ULID>`).
  - Immediately `PUT /channels/{thread}/thread-members/{owner_id}` so the thread appears in the owner's thread list and unread badges work. **Verify in M0** whether phone push notifications follow without a mention.
  - Archive after 7 days of inactivity (`auto_archive_duration` 10080). A new post by the bot in an archived thread unarchives it.
- **DC-67 [P0]** Thread contents, in order: a "Triage" message (the deterministic playbook result, DET-03), approvals (§7.4), each state transition as one short line (`awaiting_approval → acting`), then the outcome ("Resolved, verified 09:24. Freed 23.4 GB.").
- **DC-68 [P0]** On `resolved` or `dismissed`: edit the starter embed, then rename the thread **once** to `✓ INC-0042 · Low disk` and archive it. Thread renames are limited to two per 10 minutes, so the bot renames at most once per incident, at closure. A reopen ("fix didn't hold", DET-04) unarchives the thread and renames it back once.
- **DC-69 [P1]** Duplicate suppression: if an incident with the same dedup key (DET-01) exists, no new thread is created. The bot edits the existing starter message ("Recurred 09:48") and posts one line in the thread, without a mention unless severity rose to critical.

### 7.4 Approval cards

- **DC-70 [P0]** (refines DSC-03) One card per approval, posted in the incident thread if the approval belongs to an incident, otherwise in `#mac-commander`. The card contains exactly the fields of SPEC §7.3 step 4.

```json
{
 "embeds": [{
  "title": "Approval · Quit 3 idle apps",
  "description": "Frees ≈ 3.1 GB of memory. Reversible: yes (relaunch).",
  "color": 16098851,
  "fields": [
   {"name": "Action", "value": "`app_quit` × 3", "inline": true},
   {"name": "Tier", "value": "T1", "inline": true},
   {"name": "Expires", "value": "<t:1766305320:R>", "inline": true},
   {"name": "Exact parameters", "value": "```\ncom.spotify.client\ncom.tinyspeck.slackmacgap\ncom.apple.Music\n```"},
   {"name": "Why", "value": "Not frontmost for 6 h, no windows, no audio, no unsaved documents."},
   {"name": "Impact", "value": "Frees ≈ 3.1 GB. Nothing is closed that has unsaved work."}
  ],
  "footer": {"text": "apr_01JH6W8Q3K2M9T4V7XN5B0CDEF · v3"}
 }],
 "components": [{"type":1,"components":[
  {"type":2,"style":3,"label":"Approve","custom_id":"mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:ok"},
  {"type":2,"style":4,"label":"Deny","custom_id":"mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:no"},
  {"type":2,"style":2,"label":"Always allow…","custom_id":"mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:always"}]}]
}
```

  - "Exact parameters" is built from the stored approval record and is never rendered from model text. Long parameter lists are truncated at 1,000 characters with "+12 more on the dashboard"; the **item count is always exact**.
  - **Approve** is disabled (and the card says why) if the card shows only part of the parameters (truncated) and the action is above T1: the owner must open the dashboard to see all of them. Rationale: the approval must be of what is on screen.
- **DC-71 [P0]** **Batch cards** (HYG-01, "Quit 4 idle apps"): one embed with a numbered list in the description, and a **multi-select** with one option per item, pre-selected.

```json
{
 "components": [
  {"type":1,"components":[{
    "type":3,"custom_id":"mc1:bat:apr_01JH6W8Q:5:sel","placeholder":"Items to approve","min_values":0,"max_values":4,
    "options":[
      {"label":"Spotify · 1.2 GB","value":"0","default":true,"description":"idle 6 h"},
      {"label":"Slack · 0.9 GB","value":"1","default":true,"description":"idle 5 h"},
      {"label":"Music · 0.6 GB","value":"2","default":true},
      {"label":"Preview · 0.4 GB","value":"3","default":true}]}]},
  {"type":1,"components":[
    {"type":2,"style":3,"label":"Approve selected (4)","custom_id":"mc1:bat:apr_01JH6W8Q:5:ok"},
    {"type":2,"style":4,"label":"Deny all","custom_id":"mc1:bat:apr_01JH6W8Q:5:no"},
    {"type":2,"style":2,"label":"Always allow…","custom_id":"mc1:bat:apr_01JH6W8Q:5:always"}]}
 ]
}
```

  - A select change is saved server-side as the set of selected item indexes and the card is updated (type 7): the button label shows the count, "Approve selected (2)", and unselected items are struck through (`~~Preview~~`) in the description.
  - **Approve selected** reads the saved set from SQLite, not from anything the select sent. With 0 selected it is disabled.
  - Maximum 25 items per card (select limit). More than 25 items split into several cards, each its own approval.
  - Approving a subset is recorded as a **partial approval**: only the chosen items run, the others are marked `not_selected` in the audit log, and the card final state lists both.
- **DC-72 [P0]** **Local-only and privileged variants** (POL-02, §7.4 of the master spec). The card has **no Approve and no Always allow** (U5). It says "Approve in the dashboard", and has an **Open dashboard** link button and a **Deny** button (denying is always safe and works from every channel, U11).

```json
{
 "embeds": [{
  "title": "Needs approval on the Mac · Remove NordVPN helper",
  "description": "**Approve in the dashboard.** This action needs your admin password, and passwords are never entered through Discord.",
  "color": 9276813,
  "fields": [
   {"name": "Action", "value": "Stop and quarantine `com.nordvpn.macos.helper`", "inline": true},
   {"name": "Tier", "value": "T2 · privileged", "inline": true},
   {"name": "Argv", "value": "```\nlaunchctl bootout system/com.nordvpn.macos.helper\n```"}
  ],
  "footer": {"text": "apr_01JH6W9A… · v1"}
 }],
 "components": [{"type":1,"components":[
  {"type":2,"style":5,"label":"Open dashboard","url":"https://mac.tail1234.ts.net/approvals/apr_01JH6W9A"},
  {"type":2,"style":4,"label":"Deny","custom_id":"mc1:apr:apr_01JH6W9A:1:no"}]}]
}
```

  - Link buttons (style 5) carry a URL, not a custom_id. If Tailscale Serve is off, the URL button is omitted and the text says "Open the dashboard on the Mac".
  - The variant applies to the **local-only list of U5**, which is defined in code (config can only add to it, `policy.local_only_extra`): `shell_exec`; `power` restart, shutdown and logout (U8); every privileged action; deleting more than 20 GB in a day; disabling startup items Commander didn't create; overriding the protected set. "Local" means any authenticated dashboard session, on loopback or through Tailscale (`policy.local_only_loopback = true` narrows it to loopback). The list is read from the policy engine's `LocalOnly(action)` result. **The Discord layer never decides this.** Defence in depth: the handler for `mc1:apr:*:ok` calls the policy engine again with `channel=discord`, and a local-only action returns "Approve in the dashboard" even if someone crafted the custom_id.
  - **Power cards** (U8) use this variant. The card lists the protected processes that will stop, and says approving it in the dashboard counts as the one-time protected override.
- **DC-73 [P0]** **Expiry** (default 30 min, SPEC §7.3). A timer in the daemon, not in Discord, expires the card: it sets `approvals.state='expired'` (the policy engine does this), then edits the message to remove components, set colour grey and the footer "Expired 10:11". The Claude session is told "Approval apr_… expired" through the normal resume message.
- **DC-74 [P0]** **Final states**: the card is edited (components removed) to one of: "Approved · quit 3 apps · freed 3.0 GB" (green), "Denied" (grey, with reason if given), "Approved in the dashboard" (when the dashboard won), "Expired", "Superseded". For a Discord-approved action, the dashboard also shows a notice with Undo (SPEC §10.1).
- **DC-75 [P1]** Approvals older than 5 minutes that have not been answered are not re-sent. There is no nag, except that critical-incident approvals post one reminder with a mention at the half-way point of expiry.

### 7.5 Dialog-mirror cards (DSC-06, SPEC §6.6)

- **DC-76 [P1]** A new unrecognized dialog posts a card with the dialog's own buttons mirrored. The card is built from the dialog record (app, title, text, buttons, fingerprint). All dialog text is untrusted (DC-26).

```json
{
 "embeds": [{
  "title": "Dialog · Docker Desktop",
  "description": "> Docker Desktop 4.61 is ready to install.\n> Restart to finish the update.",
  "color": 16098851,
  "fields": [{"name":"Window","value":"`Software Update`","inline":true},
             {"name":"Fingerprint","value":"`a41f9c0e`","inline":true}],
  "footer": {"text": "dlg_01JH6X1A… · v2 · screenshot not sent (dashboard only)"}
 }],
 "components": [{"type":1,"components":[
  {"type":2,"style":1,"label":"Restart","custom_id":"mc1:dlg:dlg_01JH6X1A:2:press:0"},
  {"type":2,"style":2,"label":"Later","custom_id":"mc1:dlg:dlg_01JH6X1A:2:press:1"},
  {"type":2,"style":2,"label":"Skip This Version","custom_id":"mc1:dlg:dlg_01JH6X1A:2:press:2"}]}]
}
```

- **DC-77 [P1]** On a press, the daemon (in this order): checks the stale rule (DC-44); reads the stored dialog record; asks Commander.app whether the same dialog is still present and its **fingerprint equals the stored one** (SPEC §6.6 step 3); checks that the button at index *n* still has the stored label; then presses it by accessibility action. The custom_id carries the **button index only**, never the label, and the label is not trusted from the interaction payload.
- **DC-78 [P1]** Outcomes edit the card: "Pressed **Later**" or "Dialog changed, nothing pressed". After a successful press, a follow-up ephemeral offers the rule: "Always press Later on Docker Desktop update dialogs?" with a **Make a rule** button (opens the scope select of DC-48). Rules from a protected app are not offered (§6.7).
- **DC-79 [P1]** Buttons whose label matches a destructive pattern (`Don't Save`, `Delete`, `Erase`, `Remove`, `Discard`, `Quit Anyway`, `Force Quit`) use the Danger style and require a confirmation step: an ephemeral "Press **Don't Save** in Pages? Unsaved work will be lost." with **Yes, press it** and **Cancel**. They are never part of a rule (SPEC §6.6).
- **DC-80 [P1]** Dialogs with more than 10 buttons show the first 10 and "More buttons are on the dashboard" (one action row holds 5 buttons; two rows are enough in practice). Secure-input, SecurityAgent, password and TCC dialogs post an informational card with **no buttons**: "This is a system password prompt. Handle it on the Mac."
- **DC-81 [P1]** Screenshots in dialog cards appear only if `discord.screenshots = true` (DSC-10). The footer states "screenshot not sent" otherwise. When enabled, the image is an `attachment://dialog.png` embed image, downscaled (UI-01), and `Delete after` is not offered by Discord, so the setting's help text says images stay on Discord's CDN.
- **DC-82 [P1]** If the dialog closes by itself (dismissed on the Mac) the card is edited to "Closed on the Mac at 09:41" and loses its buttons.

### 7.6 Daily digest (DSC-07)

- **DC-83 [P1]** Posted in `#mac-commander` (not a thread) at `discord.digest_time` (default `08:30`, config `digest_time`), after quiet hours end. One embed, no mention:

```json
{
 "embeds": [{
  "title": "Daily digest · Mon 21 Dec",
  "color": 9144461,
  "description": "**Health:** normal · 100 GB free · pressure normal\n**Last 24 h:** 2 incidents resolved, 1 open.",
  "fields": [
   {"name": "Done", "value": "• Cleaned DerivedData, freed 11.2 GB (approved 09:41)\n• Quit 3 idle apps"},
   {"name": "Pending", "value": "• INC-0043 Backups: last backup 4 days ago [thread]"},
   {"name": "Held back overnight", "value": "• 02:14 warn Swap > 4 GB (cleared 02:31)\n• 04:50 info New listening port 5432"},
   {"name": "Suggestions", "value": "• Quit-after-2h rule for Spotify (used 4×)\n• 3 apps unused for 90+ days, 6.1 GB"}
  ],
  "footer": {"text": "Claude run: 1 · claude opus · Max window 21%"}
 }],
 "components": [{"type":1,"components":[
  {"type":2,"style":1,"label":"Diagnose pending","custom_id":"mc1:dig:dig_20261221:1:diag"},
  {"type":2,"style":2,"label":"Open dashboard","url":"https://mac.tail1234.ts.net/"}]}]
}
```

- **DC-84 [P1]** When `autonomous_backend = off`, the digest text is built deterministically from SQLite (no Claude run), and the **Diagnose pending** button starts a Claude run, which counts as owner-initiated. When it is `api` or `cli`, one run writes the "Suggestions" field. The digest never blocks on Claude: after 60 s it posts the deterministic version.
- **DC-85 [P1]** The "Held back" section **is** the held-back digest for quiet hours (§8.3), so there is one morning message, not two.

---

## 8. Slash commands

All responses are ephemeral unless noted, so the channel keeps only conversation and cards. Owner and channel checks come first (DC-38). Every command is audit-logged with its options. Unless stated, commands work in the channel and in any incident thread.

| Command | Options | Response |
|---|---|---|
| `/status` | none | Embed: headline ("All normal · 100 GB free · pressure normal"); fields: Mode, Brain (`Idle/Thinking/Acting/Awaiting you`), CPU %, Memory pressure, Swap, Disk free, Open incidents (count and links), Pending approvals (count and links), Discord (latency), Claude plan windows (5 h and weekly %). Built from RAM, answered with type 4 in < 100 ms |
| `/top` | `sort`: cpu (default), memory, disk, energy · `limit`: 1–15, default 8 | A code block table: `PID · NAME · CPU% · MEM · DISK`. Protected processes carry a `*` and a footer "* protected". Process names are untrusted (DC-26) |
| `/storage` | `view`: overview (default), reclaimable | **overview:** volume usage bar, free space, local snapshots count and size. **reclaimable:** categories from `storage_reclaimable` with size, tier and a **Propose cleanup** button (same as `/clean`). Never scans from Discord synchronously; if the data is older than 1 h it replies with the cached figure and "Scanning in the background" |
| `/incidents` | `show`: open (default), recent (7 days), active | Embed list, newest first, max 10, each line: id, severity, title, state, link to the thread (`<#threadId>`) |
| `/diagnose` | `incident`: autocomplete over open and recent incidents · `question`: free text (max 500, secret-scanned) | Deferred (type 5). Starts a **task** session for that incident, or a chat-session diagnosis when no incident is given. Replies "Started. I'll post in <#thread>." Counts as owner-initiated. Queues if `brain.max_concurrent` is busy |
| `/clean` | `category`: autocomplete from `storage_reclaimable` categories (id and label) | Deferred. **Never deletes.** Runs the deterministic cleanup playbook and posts an **approval card** (§7.4) in the channel (public, so it persists), and replies ephemeral "Proposal posted". T2 categories carry their full cost on the card |
| `/stop` | none | Immediately stops the active run (BRN-03; U10: interrupt request, then SIGINT, then SIGKILL; an action already running finishes, nothing queued after it runs), type 4: "Stopped." and what was stopped. Works even when paused. Target < 2 s (NFR-09) |
| `/pause` | `reason` (optional) | Engages the kill switch (POL-06), type 4 (public so it is visible): "Paused. No actions and no new Claude runs, chat included. Deny and /stop still work." (U11) |
| `/resume` | none | Ephemeral message with **Resume** and **Cancel** buttons (`mc1:cfm:pause:<ver>:resume`). On confirm, returns to the mode that was active before the pause. Accidentally resuming is more costly than accidentally pausing, so it needs two taps |
| `/mode` | `level`: **observe**, **assist** only | Switches between Observe and Assist and replies "Mode is now Assist". Autopilot is not offered and is dashboard-only (U6, DSC-05), so a compromised Discord account cannot escalate. In Observe, nothing runs on its own and rules never fire, but you can still approve a card (U19) |
| `/screenshot` | `target`: display (default), window | **Gated** (DSC-10). If `discord.screenshots = false`: "Screenshots are dashboard-only. They are not sent to Discord because Discord stores attachments on its CDN. Turn on `discord.screenshots` in Settings to allow it." If `true`: an ephemeral confirm ("Send a screenshot of your display to Discord?") then the image as an ephemeral attachment, downscaled (UI-01). Screen-locked and secure-input states reply "Not available now" |
| `/new` | none | Starts a fresh chat session (SPEC §5.2). Posts a divider "New conversation started 09:12" in the channel. Does not delete history. In a thread, replies that `/new` only applies to the channel chat |

- **DC-86 [P0]** `/stop`, `/pause` and `/status` are **never queued behind** a slow handler. They run on a dedicated goroutine and touch only in-memory state.
- **DC-87 [P0]** Autocomplete handlers read from RAM or SQLite only and answer in < 1 s. They return no more than 25 choices, with `value` ≤ 100 characters.
- **DC-88 [P0]** A command used in a channel other than ours gets the ephemeral redirect (§6.1 step 4). A non-owner gets nothing (DSC-01).

---

## 9. Throttling and rate limits

### 9.1 Notification budget (DSC-08)

A **notification** is an unsolicited bot post that the owner did not trigger: alert messages, incident-state mentions, digests, warnings about Commander's own health. These are **not** notifications and are never throttled: replies to the owner's messages and commands, approval cards for an action the owner is already looking at, edits of existing messages, and Stop/Pause confirmations.

- **DC-89 [P0]** Budget: `discord.max_per_hour` (default **6**), a sliding window on `notification_log(at, key, severity, counted)`. At the cap, a warn is **held**, not dropped. Critical alerts bypass the cap and the quiet hours, are deduplicated, and are themselves capped at 12 per hour as a safety valve; beyond 12 they are held and the cap overflow notice (below) is sent once with a mention.
- **DC-90 [P0]** **Dedupe.** The key is `<detector dedup key>:<severity>` (DET-01). The same key is not re-notified for 6 hours unless severity rose or the incident was reopened (DET-04). A suppressed repeat is written to the existing thread as one line, without a mention, and counted.
- **DC-91 [P0]** **Quiet hours** (default 23:00–08:00 in the Mac's local time zone; the window may wrap midnight). In quiet hours only `critical` posts. Everything else is stored in `notification_queue(id, at, severity, key, text, incident_id)`. A DST change is handled by evaluating the local clock at each check.
- **DC-92 [P0]** **Held-back digest.** When quiet hours end, or when the hourly window has room, the queue is flushed as **one** message (or folded into the daily digest if it is due within 30 min): items grouped by key, with counts and resolved items marked. After a flush, new warns post normally. Items older than 24 h are summarized by count only.
- **DC-93 [P0]** **Overflow notice.** The first held notification in an hour posts one line, without a mention: "I'm holding further alerts this hour (6 sent). 3 are on the dashboard." It is sent at most once per hour and is not counted.
- **DC-94 [P1]** Critical alerts during an outage: if Discord is down or the gateway is `fatal`, critical alerts are retried every 60 s for 1 h, and shown on the dashboard at once with "Not delivered to Discord".

### 9.2 REST limiter

- **DC-95 [P0]** One limiter in front of every REST call (including interaction webhooks), keyed by **route key = HTTP method + route template + major parameter** (`channel_id`, `guild_id` or webhook id). Per key it holds the `X-RateLimit-Bucket` hash, `Remaining`, and `Reset-After` from the last response. Requests with the same bucket share state even when their route templates differ. Calls on one key are sent one at a time, in order.
- **DC-96 [P0]** **Before sending**: if `Remaining == 0` and the reset time is in the future, sleep until reset (plus 50 ms) or return a queueing error if the call's context deadline is sooner. **A global gate** also keeps the bot at ≤ 40 requests per second, below Discord's 50/s global limit.
- **DC-97 [P0]** **On 429.** Read `retry_after` (float seconds) from the JSON body, falling back to the `Retry-After` header. Use `X-RateLimit-Global` and `X-RateLimit-Scope` to decide the gate:

| `global` / scope | Action |
|---|---|
| `global: true` or scope `global` | Close the global gate for `retry_after`. All routes wait |
| scope `user` | Close the gate for that bucket only |
| scope `shared` | Close that bucket only. These do not count toward the invalid-request ban |

  Then retry the same request, at most **3 times** per call, adding 100 ms of jitter. After the third, return the error to the caller, which treats it as retryable at its own level (the streaming editor skips the edit, the notifier re-queues).
- **DC-98 [P0]** **Invalid-request ceiling.** Discord blocks an IP after 10,000 requests in 10 minutes that returned 401, 403 or 429 (shared-scope 429s excepted). The limiter counts them in a sliding window; at 500 in 10 minutes it stops sending (except gateway) for 5 minutes and raises a dashboard error. Callers never retry a 401 or 403. A 404 on a message or thread is final ("it was deleted", as compAIny handles `gone`).
- **DC-99 [P0]** **5xx and network errors**: retry up to 3 times with 500 ms, 1 s, 2 s (plus jitter) for idempotent calls (`GET`, `PUT`, `PATCH`, `DELETE`). **`POST` that creates something** (message, thread, channel) is retried only on a network error before any response, and only after checking whether the object exists (messages: list after the last known id; the thread: by name). This avoids double posts.
- **DC-100 [P1]** **Per-purpose pacing** on top of Discord's limits: message edits for streaming are paced at 1.5 s (DC-55); typing at 8 s; thread renames at most once per incident close (DC-68); `PUT` of commands only on hash change (DC-23).
- **DC-101 [P1]** The limiter exposes counters (`discord_rest_total`, `_429_total`, `_queued_seconds`) to the dashboard's Discord panel.

---

## 10. Memory, CPU and footprint

- **DC-102 [P0]** Idle target for the Discord package: ≤ 2 MB of heap above the daemon baseline (the gateway, one websocket buffer, and the REST client). No message history is kept in RAM. Cards live in SQLite. The in-memory dedupe set is 256 ids.
- **DC-103 [P0]** One `http.Transport` with `MaxIdleConnsPerHost=2` and a 30 s idle timeout. One websocket. No per-request goroutine pools.
- **DC-104 [P0]** JSON decode uses small structs and `json.RawMessage` for unused parts. `GUILD_CREATE` is processed with a streaming decoder, reading only `channels`, `threads` and `id`, then released (the buffer returns to the pool).
- **DC-105 [P1]** Streaming edits allocate one buffer per active turn. A turn's buffer is cleared at the final edit.

---

## 11. Testing

Mirror compAIny's approach: a **fake world** speaking the same interfaces (`Gateway`, `API`), plus a **real websocket test server** for the gateway state machine. Time is injected (`Clock`) so backoff, heartbeat and the 1.5 s edit pacing are tested without sleeping.

### 11.1 Fakes

| Fake | What it does |
|---|---|
| `fakeGatewayServer` | A local `httptest` websocket server. Sends Hello (small `heartbeat_interval`), ACKs or ignores heartbeats on command, sends READY with `session_id` and `resume_gateway_url` pointing at itself, can close with any code, can send Op 7 and Op 9. Records every opcode it receives (as `gateway.test.ts` does) |
| `fakeAPI` | In-memory guild: channels, threads, messages (monotonic snowflakes), overwrites. Records every call. Can be set `offline`, can return a scripted 429 with `retry_after`, 403/50013, 404 and 5xx. Implements `MessagesAfter` with Discord's semantics (ascending, 100 per page) |
| `fakeBrain` | Records messages tagged by source; replays scripted deltas for streaming tests |
| `fakeClock` | `Advance(d)` fires timers deterministically |

### 11.2 Required test cases

| Area | Cases |
|---|---|
| Gateway | Resumes after a transport drop (sends op 6 with last seq, uses `resume_gateway_url`) · fresh identify after Op 9 `d:false` (waits 1–5 s) · Op 7 resumes at once · missed heartbeat ACK closes with 4000 and resumes · each fatal code (4004, 4010–4014) stops retrying and sets `fatal` with the right text · backoff 2, 4, … 300 s with jitter bounds, reset after 60 s steady · identify ring blocks the 21st identify in an hour · a panicking handler does not end the connection · malformed JSON is skipped (compAIny: "comes back after every kind of interruption", "gives up when trying again is no use") |
| Owner filter | Table test over every row of §5.2, including DM, other guild, bot, our own message, webhook, system message type, non-owner in the channel, non-owner in a thread, owner in another channel, owner in a thread of another channel. Only the owner in the channel or its own thread reaches `fakeBrain`. Non-owner interactions get no response and no REST call. Log lines are emitted and contain no content |
| Routing | Channel message goes to chat; thread message goes to that incident's session; an unknown thread triggers one `GET /channels/{id}` and is cached, including as a negative; a resolved incident's thread reply gets the "stays resolved" note |
| Catch-up | After a fresh identify: messages written while offline are processed once, in id order, across two pages (100 + 5) · a live `MESSAGE_CREATE` for a message also in the catch-up page runs once · a crash between receipt and persistence (simulate by killing the bot after fetch) runs it once after restart · first adoption of a channel with history replays nothing · messages older than `catchup_max_age` are not forwarded and produce one note · a resume does not trigger catch-up (compAIny: "what happened while the line was down is told later, once, and missed messages are read") |
| Stale buttons | Old message id → "out of date" and no state change · right message, old version → same · answered, expired, superseded → each its own text · double press: only the first wins and only one action runs · dashboard-wins race: Discord press afterward gets "Already approved" · ack always sent before the action starts · select change in a batch does not bump the version and Approve selected uses the saved set, not the payload |
| Channel bootstrap | Creates with the exact overwrites of DC-16 when missing · finds an existing channel by id after a rename and does not create another · finds by name when no id is stored · deleted channel is recreated with a notice · missing owner membership → `bootstrap_failed` · 403/50013 on create → fallback text, no public channel is created · privacy check fails when `@everyone` View is allowed, and Repair fixes it · create succeeds but privacy fails → channel deleted · crash after create but before persistence does not duplicate (DC-18) |
| 429 and limits | 429 with `retry_after: 1.5` waits 1.5 s and retries once · `global:true` pauses other routes · shared scope does not feed the invalid-request counter · three consecutive 429s return the error · 401 on REST sets `fatal` and is not retried · edit pacing: 20 deltas in 2 s produce at most 2 edits and the last edit carries the final text · POST that failed on a network error checks for the message before retrying (no double post) |
| Formatting | Port `text.test.ts`: tables to code blocks, 2,000-char splits with a fence closed and reopened, no unclosed fence in any piece, 9,000 cut note · allowed_mentions is `{parse:[]}` everywhere except critical · escaping of `@everyone`, backticks and `<@id>` in untrusted text · `custom_id` ≤ 100 characters for the longest ids |
| Cards | Golden JSON files for: approval, batch, local-only, privileged, dialog (with a destructive button), alert (critical and warn), digest. Embed total ≤ 6,000 and field limits enforced by a validator in the test helper |
| Secrets | Table of strings that must trip DC-51 and strings that must not (commit hashes, UUIDs, long paths). On a trip: not forwarded, not stored, not logged, delete attempted, 403 handled, notice posted |
| Notifications | 7th warn in an hour is held and one overflow notice sent · duplicate key suppressed for 6 h and posted as a thread line · quiet hours (including wrap and DST) hold warns and pass critical · flush at 08:00 produces one message · critical cap of 12 |
| Commands | Each command's golden response · `/mode autopilot` is rejected even if the payload is forged · `/resume` needs the confirm tap · `/screenshot` is refused when the setting is off · commands registered only on hash change |

- **DC-106 [P0]** The Discord package has a race-detector run (`go test -race`) in CI. The stale-button and dashboard-versus-Discord races are tested with parallel goroutines and the SQLite `UPDATE … WHERE state='pending'` winner.
- **DC-107 [P1]** One **live smoke test**, run by hand and never in CI, behind `COMMANDER_DISCORD_LIVE=1`: connect, bootstrap in a throwaway guild, post one card, press it. Use a separate test guild and token, not "jacob test".

---

## 12. Verify in M0

| # | Item | How |
|---|---|---|
| V1 | Creating a channel with the three overwrites of DC-16 works **without Manage Roles** | Create in "jacob test", read it back, then rename and delete the test channel |
| V2 | `GET /users/@me/guilds` returns `permissions` for a bot token (used for the preflight in §3.1 step 6) | One call. If not, rely on trying the operation |
| V3 | The bot's invite included the `applications.commands` scope. Guild command `PUT` succeeds | One bulk-overwrite call with `/status` |
| V4 | Bot has **no Manage Messages**, so it cannot delete the owner's message (DC-52). Decide whether to add it | `DELETE` of an owner test message in the channel |
| V5 | A public thread started from a message in a private channel is invisible to others, and `PUT thread-members/{owner}` works with the bot's current permissions | Manual check with a second account if one exists, else read the thread's visibility rules |
| V6 | Phone push behaviour for a thread post without a mention, and for a thread the owner was added to | Owner checks the phone |
| V7 | Whether a modal can hold a select menu in the current API (Label component). Plan A in this document does not need it | Docs check plus one test modal |
| V8 | Message-edit rate: the observed `X-RateLimit-Limit` and `Remaining` for `PATCH /channels/{id}/messages/{id}` | Log headers for a 60 s streaming test. The 1.5 s pacing in DC-55 may be relaxed or tightened |
| V9 | `coder/websocket` `ReadLimit` and memory under `GUILD_CREATE` | S4 spike |
| V10 | Idle RSS of hand-rolled client versus `discordgo` (DC-03) | S4 spike |
| V11 | `GET /oauth2/applications/@me` shape for the current app (`owner.id`, `team` null) | One call. Also `flags` has the Message Content intent bit |
| V12 | Close-code resumability table in §2.4. The docs page says closing with 1000/1001 kills the session and any other code allows resume, but does not label each code | Check "Opcodes and Status Codes" |
| V13 | `GUILD_CREATE` size in this server, and which events a `Guilds` + `GuildMessages` intent set delivers for threads the bot is not in | Log event types and sizes for an hour |
| V14 | `auto_archive_duration` 10080 is accepted for threads in this server (older docs tied 3-day and 7-day to boost level) | Create one thread |
| V15 | Whether an interaction press in an archived thread's card works, and whether the bot can post in a thread the owner archived | Manual |
| V16 | Embed `<t:…:R>` timestamps render in the phone notification preview (cosmetic) | Look |

---

## Notes for the spec owner

Settled by SPEC v0.2 and the unified decisions, so removed from this list: library choice (U7), Manage Messages and the category wording (U7, DSC-13), missing config keys (U15), autonomy escalation from Discord (U6, DSC-05), and incident ids (U1/U17). Also settled in round 2: Deny stays on local-only cards and Discord-made rules are revoked in the dashboard (U33).

- **N1. DSC-11** says "reconnect with backoff" and never mentions resume. This document adds resume, a 60 s steady-reset, jitter, and an identify budget (Discord resets the token above 1,000 identifies per 24 h). compAIny always re-identifies.
- **N2. DSC-04** keeps "at most one edit every 1.5 s". The 1,900-character split target and the trailing flush are additions here.
- **N3. DSC-01** says non-owner interactions are ignored silently. Discord shows such a user "The application did not respond". Acceptable, since the channel is private.
- **N4. DSC-11 age cutoff** is `catchup_max_age` (30m): older caught-up messages are shown, not run (DC-35). Matches v0.2.
