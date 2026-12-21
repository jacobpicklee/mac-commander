# Mac Commander: Data, Configuration, Files and Secrets

> **Status:** Draft v0.2 · 2026-12-21 · companion to [SPEC.md](../SPEC.md) v0.2 (§11 NFRs, §12 Data & configuration, §10.1 secrets), aligned with the unified decisions U1–U36 (`decisions.md`).
> **Role:** the single source of truth for everything `commanderd` persists: SQLite schema, `config.toml` keys, files on disk, Keychain items and id formats. If another companion doc disagrees with this one about a stored field, a key name or a path, fix that doc.
> **Code:** `internal/store` (open, pragmas, migrations, prune jobs), `internal/config` (load, validate, hot reload), `migrations/*.sql` (embedded).
> **Not here:** what the values mean. Policy, brain, observe, discord and dashboard docs own behavior. This doc owns shape, limits and lifetime.

---

## 1. Conventions

### 1.1 Ids

An id is `<prefix>_<ULID>`: 26 characters of Crockford base32, uppercase, with a 48-bit millisecond timestamp first, so ids sort by creation time. The generator is monotonic within one millisecond. Input is upper-cased before lookup. Nothing parses the timestamp for logic. Stored as `TEXT`, with a `CHECK` on prefix and length in every table that owns one (§3).

| Prefix | Entity | Table (owner) | Length |
|---|---|---|---|
| `apr_` | Approval (one card, one or more items) | `approvals` (policy) | 30 |
| `inc_` | Incident. People see `INC-0042` | `incidents` (observe) | 30 |
| `run_` | One Claude process or API loop | `brain_runs` (brain) | 30 |
| `dlg_` | Dialog, assigned by the helper | `dialogs` (helper) | 30 |
| `rule_` | Rule, automation or dialog | `rules` (policy) | 31 |
| `mem_` | Notebook entry | `notebook` (brain) | 30 |
| `qtn_` | Quarantine batch | `quarantine` (policy, tools) | 30 |
| `qst_` | `ask_user` question | `questions` (tools) | 30 |
| `act_` | Executor journal row | `journal` (policy) | 30 |
| `prp_` | Proposal. Not a table: a correlation id on `approvals.proposal_id` | (policy) | 30 |
| `aud_` | Audit entry. **Synthesized, not stored**: timestamp part = `audit.at`, the 80-bit part = `audit.seq` | `audit` (policy) | 30 |

Ids that are deliberately not ULIDs:

| Id | Format | Why |
|---|---|---|
| Brain session | UUID v4, lowercase, 36 chars | `claude --session-id` and `--resume` require a UUID |
| Discord ids (channel, thread, message, guild) | `INTEGER` (signed 64-bit) | Snowflakes are below 2^63 and must compare as numbers (discord.md DC-33). The HTTP API renders them as strings, because JSON numbers lose bits above 2^53 |
| Series, path dictionary, storage item, journal-less rows | `INTEGER PRIMARY KEY` | Internal, never shown, never in a URL |
| Element refs `e<n>`, window ids `w<n>`, crash ids `cr_…` | Not persisted | Short-lived (tools.md §1.8) |

- **Display ids.** `INC-0042` is `incidents.number`, formatted `INC-%04d`. The counter lives in `counters` (`incident.number`) and is never reused, even after old incidents are pruned. `inc_<ULID>` is the key in every URL, custom_id, MCP argument and foreign key. The API accepts either form and answers with both.
- **Short display.** A UI may show the last 6 characters of an approval id. It never sends them back as a key.
- **Id in `custom_id`.** `mc1:apr:apr_<26>:3:ok` is under Discord's 100-character limit for every prefix above.

### 1.2 Timestamps and units

| Kind | Column type and name | Notes |
|---|---|---|
| Instant | `INTEGER`, unix **milliseconds**, UTC. Suffix `_at` | `unixepoch('subsec')` is never used; the Go side supplies `now` from one injected clock (testable, POL-01) |
| Process start | `INTEGER` microseconds, suffix `_us` | Identity is `(pid, start_us)` (OB-05) |
| Duration | `INTEGER`, suffix `_ms` or `_s` | |
| Size | `INTEGER` bytes, suffix `_bytes` (`_kib` only in rollups) | |
| Percent, rates | `INTEGER` scaled (percent × 100) | Never `REAL` |
| Money | `INTEGER` micro-USD, suffix `_microusd` | Estimated only; Max-plan runs are not billed |
| Hash | `BLOB`, 32 bytes, with `CHECK (length(x) = 32)` | SHA-256. Hex only at API boundaries |
| Local day | Not stored | "Today" is computed in the Mac's local zone at query time |

**One exception.** `metrics_1m.ts` is a unix **minute** and `metrics_15m.ts` and `proc_top_15m.ts` are unix **quarter-hours** (seconds ÷ 60 or ÷ 900), as observe.md §2.2 defines. They fit in 4 bytes and make 46 000 rows a day cheap. A `CHECK (ts < 100000000)` rejects a millisecond value that was passed by mistake. The HTTP API converts every instant to RFC 3339 UTC (`…Z`) at the boundary (tools.md §1.8).

### 1.3 Booleans, enums, JSON, text

- **Booleans** are `INTEGER NOT NULL CHECK (x IN (0,1))`, named as a state (`pinned`, `reviewed`, `unattended`). Inside JSON they are JSON booleans.
- **Enums** are `TEXT` with `CHECK (x IN (...))`. Adding a value is a migration. No integer codes except in the rollup tables.
- **JSON columns** are `TEXT`, named `*_json`, with `CHECK (json_valid(x))`, compact, keys in canonical order when hashed. SQL filters only on generated columns or on columns of their own. Nothing queries into JSON on a hot path.
- **Untrusted text** (dialog titles and text, file names, log lines, window titles, app names) is stored NFC-normalized, with C0 and C1 control characters and bidi overrides removed at write time, and capped (`title` 300, `text` 1,000, path 1,024). It is rendered only through `textContent` or the `untrusted` field (SPEC §5.6).
- **Paths.** Operational tables (`quarantine_items`, `storage_items`, `journal`) store absolute realpaths, because the executor re-checks them. `audit`, `chat_messages` and anything sent to Claude or Discord write the home folder as `~` (policy.md §9.3).
- **Never in any table:** a password, a token, an API key, file contents, screenshot pixels, clipboard text, process arguments or environment, serial numbers, hardware or platform UUIDs, MAC addresses, Wi-Fi names (§7.3, IV-05, OB-09).

### 1.4 STRICT tables policy

1. **Every table is `STRICT`.** Column types are `INTEGER`, `TEXT` or `BLOB`. `REAL` and `ANY` are not used. No virtual tables, no FTS (memory).
2. **No `AUTOINCREMENT`.** Rowid reuse after deletes is harmless for the integer-keyed tables, because nothing outside the DB holds those keys.
3. **`WITHOUT ROWID`** only for key-value and time-series tables whose primary key is the access path (`settings`, `counters`, `metrics_*`, `proc_top_15m`, `discord_seen`).
4. **Foreign keys are on.** Child rows that are meaningless without the parent use `ON DELETE CASCADE`. Soft links (an approval that points at an incident) use `ON DELETE SET NULL`. Cross-store references with no row to point at (`audit.session_id`, `discord_cards.ref_id`) are plain columns.
5. **Names:** plural `snake_case` tables, `*_at` instants, `*_json`, `*_bytes`, `*_hash` or `digest` for BLOB hashes. Indexes are `<table>_<columns>`.
6. **`NOT NULL` by default.** A nullable column has a documented reason.
7. **Triggers** only where the database itself must refuse a change: `audit` (append-only) and `api_messages` (append-only). Everything else is enforced in Go.
8. The bundled SQLite must be **3.38 or newer** (STRICT 3.37, generated columns 3.31, built-in JSON 3.38). `PRAGMA sqlite_version` is checked at open; an older library stops the daemon (§9, item 1).

---

## 2. SQLite setup

### 2.1 Driver

**`github.com/mattn/go-sqlite3` (cgo)**, decided in U30. SPEC names no driver.

- `commanderd` already needs cgo for the IOKit and libproc collectors (observe.md OB-01, helper.md §7.1 "Go executable (arm64, cgo)"), so a pure-Go driver removes no toolchain requirement.
- The memory ceiling is 40 MB (NFR-01), and SQLite in C is expected to have the lowest overhead.
- The cost: the page cache and SQLite heap are C memory, outside `GOMEMLIMIT`. §2.3 caps them with `cache_size` and `hard_heap_limit`.
- Fallbacks if M0 spike S4 shows a problem: `modernc.org/sqlite` (pure Go), then `github.com/ncruces/go-sqlite3` (WASM). The schema and queries are driver-neutral (`database/sql`, no driver-specific functions), so a switch needs no migration.

### 2.2 Connections

| Connection | Count | Mode | Used by |
|---|---|---|---|
| **Writer** | 1 | read-write, `_txlock=immediate`, `SetMaxOpenConns(1)` | Everything that writes: the 1-minute flusher, incidents, approvals, journal, audit, chat, prune jobs, backups |
| **Readers** | 2 | `PRAGMA query_only = ON` | Dashboard history queries, Discord autocomplete, MCP read tools, exports |

- One writer means no `SQLITE_BUSY` between our own goroutines. All write transactions are short (a flush is under 200 rows; a prune batch is 5,000 rows or fewer) and never span a network call, a child process, or a wait for the owner.
- A request that needs a reader while both are busy waits (max 2 s) and then fails with a 503; the sampler never reads from SQLite.
- **No cross-connection shared cache** (`cache=shared` is deprecated).
- The in-memory state (rings, protected set, snapshot) answers `/api/snapshot` without touching SQLite (dashboard.md PERF-06).

### 2.3 Pragmas

Set on every connection at open unless noted. "Once" means the value is stored in the file, and is set when the file is created.

| Pragma | Value | Why |
|---|---|---|
| `page_size` | `4096` (once, before the first table) | Matches APFS. Small pages keep the cache granular |
| `auto_vacuum` | `INCREMENTAL` (once, before the first table) | Prunes free pages without a full `VACUUM` (§2.6) |
| `application_id` | `0x4D434D44` (once) | Lets `file(1)` and the opener refuse a foreign database |
| `journal_mode` | `WAL` (once, persistent) | NFR-10. Readers never block the writer |
| `synchronous` | `FULL` on the writer, `NORMAL` on readers (irrelevant) | One writer, a few commits a minute. The cost is small, and it makes the executor journal and approval CAS durable across power loss, not only across a process crash (NFR-11). The policy doc's "journal connection only" collapses to the single writer |
| `wal_autocheckpoint` | `1000` pages (4 MiB) | The WAL is the largest transient file |
| `journal_size_limit` | `4194304` (4 MiB) | Truncates the WAL after a checkpoint |
| `busy_timeout` | `5000` ms | The only contention left is the backup and `VACUUM INTO` |
| `foreign_keys` | `ON` | Not persistent: must be set on every connection |
| `cache_size` | writer `-2048` (2 MiB), each reader `-512` (0.5 MiB) | U29: 2 MiB for the writer plus 1 MiB for the two readers. Total cap 3 MiB (§8.2) |
| `mmap_size` | `0` | Mapped pages count towards the process's resident size and are not governed by `GOMEMLIMIT`. Try `16777216` in M0 only if scans are slow (§9, item 4) |
| `temp_store` | `FILE` (default) | Keeps sort and index temp data off the heap |
| `hard_heap_limit` | `8388608` (8 MiB, per process) | A guard on all SQLite allocation, cache included. Exceeding it returns `SQLITE_NOMEM` instead of growing the daemon past the ceiling |
| `soft_heap_limit` | `6291456` (6 MiB) | SQLite sheds cache before it reaches the hard limit |
| `secure_delete` | `FAST` | Redaction (policy.md §9.2) overwrites freed content when it is cheap |
| `trusted_schema` | `OFF` | Generated columns and triggers cannot call unsafe functions |
| `analysis_limit` | `400`, then `PRAGMA optimize` at close and nightly | Keeps planner stats current at no real cost |
| `user_version` | The migration number (§2.4) | |

The database file, `-wal` and `-shm` are created `0600` (`umask(0077)` around open) in a `0700` directory (§6).

### 2.4 Migrations

- Files are `migrations/NNNN_name.sql`, numbered from `0001`, embedded with `//go:embed`. `PRAGMA user_version` holds the number of the last one applied. There is no separate migrations table.
- At start: read `user_version`. If it is **greater** than the newest embedded file, refuse to start ("database is newer than this build"). If it is lower, apply each missing file in order.
- Each file runs in **one transaction** (`BEGIN IMMEDIATE`, SQLite DDL is transactional) and ends by setting `user_version`. A failure rolls the file back and the daemon stays down with a clear log line and a dashboard-less Discord warning if the bot can start. launchd's `ThrottleInterval` keeps it from spinning.
- Forward only. A migration that changes data first copies the database with `VACUUM INTO backups/pre-v<from>-to-v<to>.db` (the newest 2 are kept).
- Files are immutable once released. CI keeps `migrations.sum` (SHA-256 per file) and fails if a released file changes. A fix is a new file.
- A column is dropped in two releases: stop writing it, then rebuild the table in a later migration. The rebuild uses the standard create-copy-drop-rename sequence with `PRAGMA foreign_keys = OFF` inside the migration only.
- Database creation is migration `0001`. The "once" pragmas of §2.3 run before it, on the empty file.
- Tests run every migration on an empty database, and the full chain from a fixture of each released version, then compare `sqlite_master` to a golden schema dump.

### 2.5 Integrity and backup

| What | When | How | Cost bound |
|---|---|---|---|
| `PRAGMA quick_check(10)` | Every start | Background goroutine after the dashboard is up | Target under 1 s at 150 MB (§9, item 6) |
| `PRAGMA integrity_check` | Weekly | Same job as the weekly backup | Background QoS; skipped under memory pressure |
| Audit chain verification | Start, then daily (policy.md §9.2) | Streaming over `audit` in `seq` order, keeping one hash | Target 100k rows in under 2 s; no row buffering |
| Pre-migration copy | Before a data-changing migration | `VACUUM INTO` | One copy, keep 2 |
| Weekly backup | Sunday 03:30 local, background QoS | `VACUUM INTO backups/commander-YYYYMMDD.db` into a new file, then drop the rebuildable tables from the copy (`metrics_*`, `proc_top_15m`, `inventory_snapshots.body`, `storage_items`, `storage_size_cache`) and `VACUUM` the copy | Keep 4 (`db.backup_keep`). About 40% of the live size |
| Corruption | `quick_check` fails | Move the file to `commander.db.corrupt-<ts>`, restore the newest backup, open the dashboard banner and send one Discord notice, and append an audit record. Rollups are lost; audit, rules, notebook, approvals and settings come back | |

A restore is `commanderd db restore <file>` with the daemon stopped. A failed integrity check is not retried silently.

### 2.6 Vacuum and WAL

- **Nightly** (after the prune jobs): `PRAGMA wal_checkpoint(TRUNCATE)`, then `PRAGMA incremental_vacuum(2000)` (up to 8 MiB returned to the filesystem per night).
- **Never automatic:** a full `VACUUM`. It needs free disk equal to the database and holds the write lock. `commanderd db vacuum` runs it by hand; the dashboard's About tab suggests it when free pages exceed 25% of the file and 20 MiB.
- A checkpoint that cannot finish because a reader holds an old snapshot is retried 3 times at 1 s, then skipped until the next minute flush. Readers are short-lived, so this is rare. SSE handlers never hold a read transaction open.
- The weekly backup and any `VACUUM` never overlap with the prune window (one maintenance goroutine, one job at a time).

---

## 3. Schema

### 3.0 Tables at a glance

Class: **A** append-only (never `UPDATE`d except where noted), **M** mutable, **K** key-value or configuration-like. "Pruned" means a job in §4 deletes old rows. SPEC §12 lists 14 tables; the rest are needed by the companion docs. The mapping from SPEC's names is in §3.13.

| Table | Class | Pruned | Retention (default) | Owner doc |
|---|---|---|---|---|
| `settings`, `counters` | K | no | — | data |
| `series` | K | no | — | observe |
| `metrics_1m` | A | yes | 7 days | observe |
| `metrics_15m` | A | yes | 90 days | observe |
| `proc_top_15m` | A | yes | 30 days | observe |
| `path_dict` | M | yes | while referenced | observe |
| `inventory_snapshots` | A | yes | bodies 30 days (latest kept), rows 1 year | observe |
| `inventory_changes` | A | yes | 1 year | observe |
| `leftovers` | M | yes | gone items 90 days | observe |
| `app_activity` | M | no | — | observe |
| `storage_scans`, `storage_items` | M, A | yes | newest 10 completed scans per kind | observe |
| `storage_size_cache` | M | yes | 30 days | observe |
| `incidents`, `incident_events` | M, A | yes | 1 year after closing | observe |
| `approvals`, `approval_items` | M | yes | 1 year; payload columns cleared at 90 days | policy |
| `journal` | M | yes | 1 year; payload columns cleared at 90 days | policy |
| `audit` | **A, enforced by trigger** | yes | 1 year; T0 payloads compacted at 30 days | policy |
| `quarantine`, `quarantine_items` | M | **no** (files stay until the owner purges) | — | policy |
| `questions` | M | yes | 30 days | tools |
| `protected_entries`, `protected_overrides` | M | yes (overrides only) | overrides 30 days | observe, policy |
| `rules`, `rule_versions` | M, A | no | — (expired rules stay, inactive) | policy |
| `notebook`, `notebook_history` | M, A | history only | history 90 days | brain |
| `dialogs` | M | yes | 30 days | helper |
| `brain_sessions`, `brain_runs` | M | yes | 1 year | brain |
| `api_messages` | **A, enforced by trigger** | yes | with its session (30 days; 7 with a screenshot) | brain (M7) |
| `chat_messages` | A | yes | 90 days | brain, dashboard, discord |
| `discord_state`, `discord_seen`, `discord_threads` | K, K, M | threads | threads 90 days after archive | discord |
| `discord_cards` | M | yes | with its approval, incident or dialog | discord |
| `discord_identify_log`, `notification_log`, `notification_queue` | A | yes | 7 days, 90 days, 24 hours | discord |
| `web_sessions`, `auth_events` | M, A | yes | expiry; 90 days | dashboard |

### 3.1 Settings and counters

```sql
CREATE TABLE settings (                 -- runtime state that is not in config.toml (§3.1 keys below)
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL CHECK (json_valid(value)),
  updated_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE counters (                 -- monotonic counters that must survive pruning
  name  TEXT PRIMARY KEY,               -- 'incident.number'
  value INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
```

`settings` keys (the only ones the code may write; unknown keys are refused):

| Key | Value | Written by |
|---|---|---|
| `mode` | `"observe"\|"assist"\|"autopilot"`. The runtime autonomy mode. It persists across restarts, Autopilot included. `general.autonomy` (observe or assist, U34) only seeds it when no stored mode exists (§5.6) | dashboard (any mode), Discord `/mode` (observe and assist only). Never written back to `config.toml` |
| `paused` | `{"since":ms,"by":"dashboard","prev_mode":"assist"}` or absent. Survives restart (policy.md §8.1) | any channel |
| `brain.chat_session_id` | UUID of the current chat session | brain |
| `brain.usage` | `{five_hour:{pct,resets_at,read_at,source},weekly:{…},model_weekly:{…},overage:bool}` | brain (§4.1 of brain.md) |
| `brain.last_rate_limit` | `{at,type,resets_at}` | brain |
| `brain.degraded` | `{cause,since,retry_at}` or absent | brain |
| `brain.login` | `{kind:"stored"\|"setup_token",checked_at,expires_at,token_saved_at}`. No email, no org (brain.md §4.5) | brain |
| `priv.sudo` | `{fails:n,locked_until:ms}`. PRV-02, survives restart (policy.md PL-36) | executor |
| `auth.login` | `{streak:n,locked_until:ms}`. AUTH-10 | web |
| `dashboard.passphrase` | `{set_at:ms}`. Only metadata. The hash is in the Keychain (§7) | web |
| `security.baseline` | The stored security-settings baseline for the regression detector (SPEC §6.4) | observe |
| `helper.signing_req` | The `codesign -dr -` requirement strings of both bundles, compared at each upgrade (helper.md OPS-05) | install, daemon |
| `config.widening_hash` | SHA-256 of the canonical widening-keys subset, §5.6 | config |
| `digest.last` | `{date:"YYYY-MM-DD",sent_at:ms,mode:"claude"\|"deterministic"}` | discord |
| `setup` | `{completed_at:ms,dismissed:[ids]}` | web |
| `db.maintenance` | `{last_prune_at,last_backup_at,last_integrity_at,last_audit_verify_at,audit_verified_through_seq}` | store |
| `install.tailscale` | What `tailscale serve` entries the installer added, so uninstall removes only those | install |

### 3.2 Metrics (observe.md §2)

```sql
CREATE TABLE series (
  id    INTEGER PRIMARY KEY,
  name  TEXT NOT NULL UNIQUE,            -- 'cpu.total', 'mem.pressure', 'net.en0.rx'
  unit  TEXT NOT NULL,                   -- 'pct100','kib','bytes','count','state'
  scale INTEGER NOT NULL DEFAULT 1,      -- stored = real * scale
  tier  INTEGER NOT NULL CHECK (tier IN (1,2))   -- 1 = 1m and 15m rows, 2 = 15m rows only
) STRICT;

CREATE TABLE metrics_1m (                -- ts = unix minute (§1.2)
  series INTEGER NOT NULL REFERENCES series(id),
  ts     INTEGER NOT NULL CHECK (ts < 100000000),
  n      INTEGER NOT NULL,
  avg    INTEGER NOT NULL, min INTEGER NOT NULL, max INTEGER NOT NULL, last INTEGER NOT NULL,
  PRIMARY KEY (series, ts)
) STRICT, WITHOUT ROWID;

CREATE TABLE metrics_15m (               -- ts = unix quarter-hour
  series INTEGER NOT NULL REFERENCES series(id),
  ts     INTEGER NOT NULL CHECK (ts < 100000000),
  n      INTEGER NOT NULL,
  avg    INTEGER NOT NULL, min INTEGER NOT NULL, max INTEGER NOT NULL, last INTEGER NOT NULL,
  p95    INTEGER NOT NULL,               -- 95th percentile of the 1-minute averages (approximate)
  PRIMARY KEY (series, ts)
) STRICT, WITHOUT ROWID;

CREATE TABLE path_dict (                 -- interned executable paths for proc_top_15m
  id   INTEGER PRIMARY KEY,
  path TEXT NOT NULL UNIQUE CHECK (length(path) <= 1024)
) STRICT;

CREATE TABLE proc_top_15m (              -- top 10 per kind, every 15 minutes: the only persisted per-process history
  ts               INTEGER NOT NULL CHECK (ts < 100000000),
  kind             INTEGER NOT NULL CHECK (kind IN (0,1,2,3)),     -- 0 cpu, 1 memory, 2 io, 3 energy
  rank             INTEGER NOT NULL CHECK (rank BETWEEN 1 AND 25),
  comm             TEXT NOT NULL,
  path_id          INTEGER REFERENCES path_dict(id),
  uid              INTEGER NOT NULL,
  cpu_avg          INTEGER NOT NULL,                               -- percent × 100 of one core
  footprint_max_kib INTEGER NOT NULL,
  io_bytes         INTEGER NOT NULL, energy_mj INTEGER NOT NULL,
  PRIMARY KEY (ts, kind, rank)
) STRICT, WITHOUT ROWID;
```

The flusher writes one transaction a minute: about 46 `metrics_1m` rows, plus 64 `metrics_15m` rows every fifteenth minute. Deletes go series by series (§4), because the primary key is `(series, ts)`.

### 3.3 Inventory, leftovers, storage (observe.md §3, §4, §7)

```sql
CREATE TABLE inventory_snapshots (
  id        INTEGER PRIMARY KEY,
  section   TEXT NOT NULL,               -- hardware, displays, peripherals, os, updates, security, apps, brew, startup, extensions, network, ports, storage, timemachine, crashes
  ts        INTEGER NOT NULL,
  hash      BLOB NOT NULL CHECK (length(hash) = 32),    -- SHA-256 of the canonical body, volatile fields removed (IV-01)
  status    TEXT NOT NULL CHECK (status IN ('ok','stale','unavailable')),
  missing   TEXT,                        -- reason when unavailable: 'needs Full Disk Access', …
  heartbeat INTEGER NOT NULL DEFAULT 0 CHECK (heartbeat IN (0,1)),   -- 1 = unchanged since the previous row; body NULL
  body      TEXT CHECK (body IS NULL OR json_valid(body)),           -- canonical JSON; NULL after 30 days except the newest per section
  UNIQUE (section, ts)
) STRICT;
CREATE INDEX inventory_snapshots_section_ts ON inventory_snapshots (section, ts DESC);

CREATE TABLE inventory_changes (
  id          INTEGER PRIMARY KEY,
  section     TEXT NOT NULL,
  ts          INTEGER NOT NULL,
  kind        TEXT NOT NULL CHECK (kind IN ('added','removed','changed')),
  key         TEXT NOT NULL,             -- entity key: bundle id, launchd label, 'tcp:8080:node'
  before_json TEXT CHECK (before_json IS NULL OR json_valid(before_json)),
  after_json  TEXT CHECK (after_json  IS NULL OR json_valid(after_json)),
  fields_json TEXT CHECK (fields_json IS NULL OR json_valid(fields_json)),   -- names of changed fields
  security    INTEGER NOT NULL DEFAULT 0 CHECK (security IN (0,1)),          -- e.g. team ID changed on the same bundle id (IV-06)
  snapshot_id INTEGER REFERENCES inventory_snapshots(id) ON DELETE SET NULL
) STRICT;
CREATE INDEX inventory_changes_ts ON inventory_changes (ts);
CREATE INDEX inventory_changes_section_key ON inventory_changes (section, key, ts);

CREATE TABLE leftovers (                 -- orphan detector results (observe.md §4), one row per owner group
  id           TEXT PRIMARY KEY,         -- stable: kind + owner id + path hash
  kind         TEXT NOT NULL CHECK (kind IN ('startup','support','cache','container','group','game_data','game_library','dev_cache')),
  owner        TEXT NOT NULL, owner_name TEXT,
  paths_json   TEXT NOT NULL CHECK (json_valid(paths_json)),
  bytes        INTEGER NOT NULL DEFAULT 0,
  confidence   TEXT NOT NULL CHECK (confidence IN ('HIGH','MEDIUM','LOW')),
  score        INTEGER NOT NULL,
  evidence_json TEXT NOT NULL CHECK (json_valid(evidence_json)),
  regenerable  INTEGER NOT NULL CHECK (regenerable IN (0,1)),
  user_data    INTEGER NOT NULL CHECK (user_data IN (0,1)),
  privileged   INTEGER NOT NULL CHECK (privileged IN (0,1)),
  state        TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','gone','dismissed')),
  first_seen_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, dismissed_at INTEGER
) STRICT;
CREATE INDEX leftovers_state_conf ON leftovers (state, confidence, bytes DESC);

CREATE TABLE app_activity (              -- hygiene idle clock; written every 5 min so a restart does not reset it (observe.md §9)
  bundle_id         TEXT PRIMARY KEY,
  last_frontmost_at INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE storage_scans (
  id          INTEGER PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('reclaimable','explorer','leftovers','system_data')),
  root        TEXT,                      -- explorer scans: the folder
  state       TEXT NOT NULL CHECK (state IN ('running','paused','complete','cancelled','failed')),
  started_at  INTEGER NOT NULL, finished_at INTEGER,
  budget_s    INTEGER NOT NULL,
  cursor_json TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),   -- resume point (tools.md storage_scan cursor)
  free_before_bytes INTEGER, free_after_bytes INTEGER,                       -- STO-03: measured gain
  error       TEXT
) STRICT;
CREATE INDEX storage_scans_kind_started ON storage_scans (kind, started_at DESC);

CREATE TABLE storage_items (             -- streamed in batches of 200 (STO-06); top-level entries only, no tree
  id        INTEGER PRIMARY KEY,
  scan_id   INTEGER NOT NULL REFERENCES storage_scans(id) ON DELETE CASCADE,
  category  TEXT NOT NULL,               -- category_id from observe.md §7.1, or 'explorer'
  path      TEXT NOT NULL CHECK (length(path) <= 1024),
  bytes     INTEGER NOT NULL, files INTEGER NOT NULL DEFAULT 0,
  mtime_ms  INTEGER,
  clean_tier TEXT CHECK (clean_tier IN ('T1','T2')),
  protected INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0,1)),
  denied    TEXT                         -- 'sensitive_path' when size only
) STRICT;
CREATE INDEX storage_items_scan_cat ON storage_items (scan_id, category, bytes DESC);

CREATE TABLE storage_size_cache (        -- STO-07: (path, size, dir mtime, scanned_at); also bundle sizes
  path       TEXT PRIMARY KEY CHECK (length(path) <= 1024),
  bytes      INTEGER NOT NULL,
  dir_mtime_ms INTEGER NOT NULL,
  scanned_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
```

### 3.4 Incidents (observe.md §5)

```sql
CREATE TABLE incidents (
  id          TEXT PRIMARY KEY CHECK (id GLOB 'inc_*' AND length(id) = 30),
  number      INTEGER NOT NULL UNIQUE,   -- INC-0042
  kind        TEXT NOT NULL,             -- detector id: low_disk, memory_pressure, runaway_cpu, …
  dedup_key   TEXT NOT NULL UNIQUE,      -- 'low_disk:disk3', 'cpu:/usr/bin/foo'; one row per key, episodes inside it
  severity    TEXT NOT NULL CHECK (severity IN ('info','warn','crit')),
  state       TEXT NOT NULL CHECK (state IN ('open','triaging','proposed','awaiting_approval','acting','verifying','resolved','dismissed','snoozed')),
  title       TEXT NOT NULL,
  episode     INTEGER NOT NULL DEFAULT 1,            -- reopen after cooldown or "fix didn't hold" raises it
  version     INTEGER NOT NULL DEFAULT 1,            -- compare-and-swap for incident_update (tools.md)
  opened_at   INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
  resolved_at INTEGER,                   -- set on entering resolved or dismissed
  snoozed_until INTEGER,                 -- default +4 h
  muted_until INTEGER,                   -- cooldown after dismiss, default +4 h (observe.md §5.1)
  close_reason TEXT CHECK (close_reason IN ('self_cleared','fixed','dismissed','report_only','expired')),
  evidence_json  TEXT CHECK (evidence_json  IS NULL OR json_valid(evidence_json)),
  playbook_json  TEXT CHECK (playbook_json  IS NULL OR json_valid(playbook_json)),    -- the proposal summary and Excluded protected items
  diagnosis_json TEXT CHECK (diagnosis_json IS NULL OR json_valid(diagnosis_json)),   -- Claude's incident_update; display only
  verify_json    TEXT CHECK (verify_json    IS NULL OR json_valid(verify_json)),
  session_id  TEXT                       -- the task session (brain_sessions.id); no FK, see brain_sessions.incident_id
) STRICT;
CREATE INDEX incidents_state_updated ON incidents (state, updated_at DESC);
CREATE INDEX incidents_kind_opened   ON incidents (kind, opened_at DESC);

CREATE TABLE incident_events (           -- every transition, note, link (DET-02); append-only
  id          INTEGER PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  at          INTEGER NOT NULL,
  episode     INTEGER NOT NULL,
  actor       TEXT NOT NULL CHECK (actor IN ('detector','playbook','policy','user','executor','verifier','timer','claude')),
  type        TEXT NOT NULL CHECK (type IN ('opened','state','severity','note','diagnosis','approval','verify','snooze','mute','reopen','suppressed_repeat')),
  from_state  TEXT, to_state TEXT,
  data_json   TEXT CHECK (data_json IS NULL OR json_valid(data_json))
) STRICT;
CREATE INDEX incident_events_incident ON incident_events (incident_id, id);
```

### 3.5 Approvals, executor journal, audit (policy.md §4, §9)

**Approval state machine.** Approval (`approvals.state`, the aggregate): `pending → approved | denied | expired | superseded | cancelled`. Only `pending` can change, and the change is a compare-and-swap. Item (`approval_items.state`): `pending → approved | denied`, then for approved items `queued → running → done | failed | interrupted`, with side exits `held` (paused or screen locked, returns to `queued`), `stale` (a precondition failed), `not_run` (an earlier step failed). `approvals.done_at` is set when every item is terminal. Discord's card states map as `live` (approval `pending`), `final` (any other), `superseded`.

```sql
CREATE TABLE approvals (
  id          TEXT PRIMARY KEY CHECK (id GLOB 'apr_*' AND length(id) = 30),
  proposal_id TEXT,                      -- prp_… correlation only
  kind        TEXT NOT NULL DEFAULT 'action' CHECK (kind IN ('action','t1_read','override')),
  state       TEXT NOT NULL CHECK (state IN ('pending','approved','denied','expired','superseded','cancelled')),
  title       TEXT NOT NULL,             -- built by the daemon from typed fields, never from model text
  rationale   TEXT,                      -- Claude's text; shown as model output, never parsed
  proposer    TEXT NOT NULL CHECK (proposer IN ('claude','playbook','rule','owner')),
  proposer_ref TEXT,                     -- playbook id, or rule_… id
  session_id  TEXT, run_id TEXT,
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  origin_channel TEXT CHECK (origin_channel IN ('dashboard','discord','menubar','pausefile','internal')),
  unattended  INTEGER NOT NULL DEFAULT 0 CHECK (unattended IN (0,1)),
  card_rev    INTEGER NOT NULL DEFAULT 1,            -- bumped on every re-render; Discord calls it card_version (DC-44)
  version     INTEGER NOT NULL DEFAULT 1,            -- compare-and-swap counter
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,                      -- created_at + policy.approval_ttl
  answered_at INTEGER, answered_via TEXT CHECK (answered_via IN ('dashboard','discord','internal')),
  done_at     INTEGER
) STRICT;
CREATE INDEX approvals_state_expires ON approvals (state, expires_at);
CREATE INDEX approvals_incident      ON approvals (incident_id);
CREATE INDEX approvals_created       ON approvals (created_at DESC);

CREATE TABLE approval_items (
  approval_id TEXT NOT NULL REFERENCES approvals(id) ON DELETE CASCADE,
  idx         INTEGER NOT NULL,
  action      TEXT NOT NULL,             -- catalog name: app_quit, storage_clean, priv.daemon_remove
  action_json TEXT CHECK (action_json IS NULL OR json_valid(action_json)),   -- exact Action; NULL after 90 days
  action_hash BLOB NOT NULL CHECK (length(action_hash) = 32),
  tier        TEXT NOT NULL CHECK (tier IN ('T0','T1','T1-read','T2')),      -- T3 never reaches a card
  local_only  INTEGER NOT NULL DEFAULT 0 CHECK (local_only IN (0,1)),
  privileged  INTEGER NOT NULL DEFAULT 0 CHECK (privileged IN (0,1)),
  decision_json TEXT NOT NULL CHECK (json_valid(decision_json)),             -- Decide() output at proposal time
  preconds_json TEXT CHECK (preconds_json IS NULL OR json_valid(preconds_json)),
  impact_bytes INTEGER NOT NULL DEFAULT 0,
  state       TEXT NOT NULL CHECK (state IN ('pending','approved','denied','queued','held','running','done','failed','stale','interrupted','not_run')),
  answer_json TEXT CHECK (answer_json IS NULL OR json_valid(answer_json)),   -- verdict, channel, actor, card_rev, at. Never a password
  version     INTEGER NOT NULL DEFAULT 1,
  updated_at  INTEGER NOT NULL,
  PRIMARY KEY (approval_id, idx)
) STRICT, WITHOUT ROWID;
```

First-answer-wins (policy.md §4.2) is a single `UPDATE approval_items SET state = ?, answer_json = ?, version = version + 1 WHERE approval_id = ? AND idx = ? AND state = 'pending' AND (SELECT card_rev FROM approvals WHERE id = ?) = ? AND (SELECT expires_at FROM approvals WHERE id = ?) > ?`, in the same transaction as the `journal` insert. Rows affected 0 means re-read and classify.

```sql
CREATE TABLE journal (                   -- the executor journal (NFR-11). One row per item that was approved or auto-allowed
  id          TEXT PRIMARY KEY CHECK (id GLOB 'act_*' AND length(id) = 30),
  approval_id TEXT REFERENCES approvals(id) ON DELETE CASCADE,   -- NULL for rule, Autopilot and owner-direct actions
  item_idx    INTEGER,
  action      TEXT NOT NULL,
  action_json TEXT CHECK (action_json IS NULL OR json_valid(action_json)),   -- verified against action_hash before running; NULL after 90 days
  action_hash BLOB NOT NULL CHECK (length(action_hash) = 32),
  preconds_json TEXT CHECK (preconds_json IS NULL OR json_valid(preconds_json)),
  state       TEXT NOT NULL CHECK (state IN ('approved','started','done','failed','stale','interrupted','not_run')),
  step        INTEGER NOT NULL DEFAULT 0,        -- multi-step actions: privileged batches
  approver    TEXT NOT NULL CHECK (approver IN ('dashboard','discord','rule','autopilot','owner','playbook')),
  rule_id     TEXT,                              -- when approver = 'rule'
  run_id      TEXT,
  automatic   INTEGER NOT NULL DEFAULT 0 CHECK (automatic IN (0,1)),   -- rule or Autopilot: counts towards the daily auto limit
  is_kill     INTEGER NOT NULL DEFAULT 0 CHECK (is_kill IN (0,1)),     -- force quit or signal: counts towards the hourly limit
  impact_bytes INTEGER NOT NULL DEFAULT 0,       -- feeds the rolling 24 h byte budget (PL-10)
  dry_run     INTEGER NOT NULL DEFAULT 0 CHECK (dry_run IN (0,1)),
  created_at  INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER,
  result_json TEXT CHECK (result_json IS NULL OR json_valid(result_json)),
  undo_json   TEXT CHECK (undo_json IS NULL OR json_valid(undo_json)),       -- UndoRecipe; kept while valid
  undo_state  TEXT NOT NULL DEFAULT 'none' CHECK (undo_state IN ('none','available','used','expired')),
  undo_valid_until INTEGER,
  UNIQUE (approval_id, item_idx)
) STRICT;
CREATE INDEX journal_open     ON journal (state) WHERE state IN ('approved','started');     -- crash recovery
CREATE INDEX journal_finished ON journal (finished_at);                                       -- 1 h / 24 h counters
CREATE INDEX journal_undo     ON journal (undo_valid_until) WHERE undo_state = 'available';
CREATE INDEX journal_run      ON journal (run_id);
```

Counters for policy.md §2.3 come from `journal` only: actions per run (`run_id`), automatic actions per day (`automatic`, `finished_at`), rule fires per day (`rule_id`), kills per hour (`is_kill`), and bytes per rolling 24 h (`impact_bytes` where `approver <> 'dashboard'`).

```sql
CREATE TABLE audit (                     -- POL-04. Append-only. Hash-chained (policy.md §9.2). Public id: aud_ + ULID(at, seq), see §1.1
  seq         INTEGER PRIMARY KEY,
  at          INTEGER NOT NULL,
  kind        TEXT NOT NULL CHECK (kind IN ('tool_call','decision','approval_answer','exec_start','exec_result','undo','rule_change',
                'mode_change','pause','resume','protected_override','sudo_auth','discord_ignored','t3_block','secret_blocked',
                'incident_change','config_change','redaction','prune_checkpoint')),
  tier        TEXT CHECK (tier IN ('T0','T1','T1-read','T2','T3')),
  session_id  TEXT, run_id TEXT,
  proposer    TEXT,                      -- claude | playbook:<id> | rule:<id> | owner | system
  channel     TEXT CHECK (channel IN ('dashboard','discord','menubar','pausefile','internal')),
  action      TEXT,
  action_hash BLOB CHECK (action_hash IS NULL OR length(action_hash) = 32),
  approval_id TEXT, item INTEGER, journal_id TEXT,
  outcome     TEXT,                      -- allowed | pending | refused | done | failed | stale | …  (filterable, never redacted)
  reason      TEXT,                      -- policy reason code
  params      TEXT CHECK (params   IS NULL OR json_valid(params)),     -- canonical, redacted, home as ~
  decision    TEXT CHECK (decision IS NULL OR json_valid(decision)),
  answer      TEXT CHECK (answer   IS NULL OR json_valid(answer)),     -- channel, actor, verdict. No password, ever
  result      TEXT CHECK (result   IS NULL OR json_valid(result)),     -- status, exit code, bytes, pids, stdout head 4 KiB + tail 1 KiB + sha256; shell_exec: full output up to 1 MiB for 30 days
  undo        TEXT CHECK (undo     IS NULL OR json_valid(undo)),
  compacted   INTEGER NOT NULL DEFAULT 0 CHECK (compacted IN (0,1)),
  slots       INTEGER NOT NULL CHECK (slots BETWEEN 0 AND 31),         -- bit i set = payload i existed at write time: 0 params, 1 decision, 2 answer, 3 result, 4 undo
  digests     BLOB NOT NULL CHECK (length(digests) % 32 = 0 AND length(digests) <= 160),   -- one 32-byte SHA-256 per set bit, in bit order
  prev_hash   BLOB NOT NULL CHECK (length(prev_hash) = 32),
  hash        BLOB NOT NULL CHECK (length(hash) = 32)                  -- SHA-256(prev_hash ‖ seq ‖ at ‖ kind ‖ action_hash ‖ slots ‖ digests)
) STRICT;
CREATE INDEX audit_at        ON audit (at);
CREATE INDEX audit_action_at ON audit (action, at);
CREATE INDEX audit_approval  ON audit (approval_id) WHERE approval_id IS NOT NULL;

-- Redaction and compaction may only clear a payload column or shorten it. Nothing else changes.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
WHEN NEW.seq IS NOT OLD.seq OR NEW.at IS NOT OLD.at OR NEW.kind IS NOT OLD.kind OR NEW.tier IS NOT OLD.tier
  OR NEW.session_id IS NOT OLD.session_id OR NEW.run_id IS NOT OLD.run_id OR NEW.proposer IS NOT OLD.proposer
  OR NEW.channel IS NOT OLD.channel OR NEW.action IS NOT OLD.action OR NEW.action_hash IS NOT OLD.action_hash
  OR NEW.approval_id IS NOT OLD.approval_id OR NEW.item IS NOT OLD.item OR NEW.journal_id IS NOT OLD.journal_id
  OR NEW.outcome IS NOT OLD.outcome OR NEW.reason IS NOT OLD.reason
  OR NEW.slots IS NOT OLD.slots OR NEW.digests IS NOT OLD.digests OR NEW.prev_hash IS NOT OLD.prev_hash OR NEW.hash IS NOT OLD.hash
  OR NEW.compacted < OLD.compacted
  OR (NEW.params   IS NOT NULL AND (OLD.params   IS NULL OR length(NEW.params)   > length(OLD.params)))
  OR (NEW.decision IS NOT NULL AND (OLD.decision IS NULL OR length(NEW.decision) > length(OLD.decision)))
  OR (NEW.answer   IS NOT NULL AND (OLD.answer   IS NULL OR length(NEW.answer)   > length(OLD.answer)))
  OR (NEW.result   IS NOT NULL AND (OLD.result   IS NULL OR length(NEW.result)   > length(OLD.result)))
  OR (NEW.undo     IS NOT NULL AND (OLD.undo     IS NULL OR length(NEW.undo)     > length(OLD.undo)))
BEGIN SELECT RAISE(ABORT, 'audit is append-only; redaction may only clear or shorten payload columns'); END;

-- Rows are deleted only up to the newest prune_checkpoint (policy.md §9.2).
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
WHEN OLD.seq > COALESCE((SELECT json_extract(result, '$.pruned_through_seq') FROM audit
                          WHERE kind = 'prune_checkpoint' ORDER BY seq DESC LIMIT 1), 0)
BEGIN SELECT RAISE(ABORT, 'audit rows are deleted only through a prune_checkpoint'); END;
```

Notes on `audit`:
- Policy.md §9.2 keeps the five payloads in a separate `audit_fields(seq, name, value, digest)` table. This doc folds them into the row: a separate row per payload would add roughly 60 bytes of row and index overhead each. The chain, the redaction rule and the checkpoint rule are unchanged. Settled in U21.
- The chain hash covers `slots` and `digests`, not the payload text. A redacted or shortened payload still verifies. Verification recomputes each stored payload's digest only where the payload is present and `compacted = 0`.
- A `prune_checkpoint` row has `result = {"pruned_through_seq":N,"pruned_hash":"<hex>"}`. Its own payload is never compacted.
- `sudo_auth` rows hold only `ok|bad|timeout|not_admin` in `outcome`, and the counter in `result`.
- `aud_<ULID>` is computed, not stored: the ULID's time field is `at` and its random field is `seq`, so it sorts like the chain and costs no column or index. Lookup decodes `seq` from the last 16 characters.
- Audit is the only table written for **every** tool call, including T0 and refusals (TL-17).

### 3.6 Quarantine, questions, protected set

```sql
CREATE TABLE quarantine (                -- one batch of moved files. Kept until the owner purges the files (policy.md §5.2)
  id          TEXT PRIMARY KEY CHECK (id GLOB 'qtn_*' AND length(id) = 30),
  kind        TEXT NOT NULL CHECK (kind IN ('user_startup','privileged')),
  dir_name    TEXT NOT NULL,             -- on-disk folder: q_<UTC yyyymmddThhmmssZ>_<4 hex>
  root        TEXT NOT NULL,             -- the absolute parent folder (§6): user or root-owned quarantine
  approval_id TEXT, journal_id TEXT,
  reason      TEXT NOT NULL,
  manifest_path TEXT,                    -- user-owned JSON mirror (privileged batches)
  created_at  INTEGER NOT NULL,
  purged_at   INTEGER
) STRICT;
CREATE INDEX quarantine_created ON quarantine (created_at DESC);

CREATE TABLE quarantine_items (
  id          INTEGER PRIMARY KEY,
  quarantine_id TEXT NOT NULL REFERENCES quarantine(id) ON DELETE CASCADE,
  original_path    TEXT NOT NULL,
  quarantined_path TEXT NOT NULL,
  dev INTEGER, inode INTEGER, size_bytes INTEGER, mtime_ms INTEGER, uid INTEGER,
  mode        TEXT,                      -- '0700'
  sha256      BLOB CHECK (sha256 IS NULL OR length(sha256) = 32),     -- only for files readable without root
  team_id     TEXT,
  launchd_json TEXT CHECK (launchd_json IS NULL OR json_valid(launchd_json)),   -- {"domain","label","was_loaded"}
  state       TEXT NOT NULL DEFAULT 'held' CHECK (state IN ('held','restored','purged')),
  restored_at INTEGER,
  UNIQUE (quarantine_id, original_path)
) STRICT;
CREATE INDEX quarantine_items_orig ON quarantine_items (original_path);   -- "did Commander create this startup item?" (POL-02)

CREATE TABLE questions (                 -- ask_user. An answer is a chat message, never an approval (policy.md §10.1)
  id          TEXT PRIMARY KEY CHECK (id GLOB 'qst_*' AND length(id) = 30),
  session_id  TEXT NOT NULL, run_id TEXT, incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  text        TEXT NOT NULL,
  options_json TEXT NOT NULL CHECK (json_valid(options_json)),
  state       TEXT NOT NULL CHECK (state IN ('asked','answered','expired','cancelled')),
  answer_option TEXT, answer_text TEXT,
  created_at  INTEGER NOT NULL, expires_at INTEGER NOT NULL, answered_at INTEGER, answered_via TEXT
) STRICT;
CREATE INDEX questions_state ON questions (state, expires_at);

CREATE TABLE protected_entries (         -- durable members and the owner's decisions (observe.md §8, PRO-03). Processes are never stored
  id          INTEGER PRIMARY KEY,
  origin      TEXT NOT NULL CHECK (origin IN ('computed','manual','suggested')),
  kind        TEXT NOT NULL CHECK (kind IN ('project','worktree','t3','launch_label','binary','bundle','path','dependency','always','toolchain')),
  key         TEXT NOT NULL,             -- realpath, bundle id, launchd label or binary hash
  strength    TEXT NOT NULL CHECK (strength IN ('rule','strong','dependency','suggested','manual')),
  decision    TEXT NOT NULL DEFAULT 'none' CHECK (decision IN ('none','confirmed','ignored')),   -- confirm or ignore a suggested link
  reason      TEXT NOT NULL,
  evidence_json TEXT CHECK (evidence_json IS NULL OR json_valid(evidence_json)),
  since_at    INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
  created_by  TEXT,                      -- 'dashboard' for manual rows
  UNIQUE (kind, key, origin)
) STRICT;

CREATE TABLE protected_overrides (       -- one-time override: one action hash, 10 minutes, dashboard only (U8, policy.md §1)
  id          INTEGER PRIMARY KEY,
  approval_id TEXT, action_hash BLOB NOT NULL CHECK (length(action_hash) = 32),
  created_at  INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  consumed_at INTEGER                    -- set by the executor when it runs; never reusable
) STRICT;
CREATE INDEX protected_overrides_hash ON protected_overrides (action_hash, expires_at);
```

`protected_entries` is written only when the computed set changes (coalesced to one transaction per 5 s) and `last_seen_at` is refreshed at most every 10 minutes. After a restart the daemon loads it as the last known set and refuses destructive actions until the first recompute finishes (dashboard.md §4.9 fail-closed).

### 3.7 Rules and notebook

```sql
CREATE TABLE rules (                     -- policy.md §6.1. Automation rules and dialog rules share one table
  id          TEXT PRIMARY KEY CHECK (id GLOB 'rule_*' AND length(id) = 31),
  version     INTEGER NOT NULL DEFAULT 1,
  name        TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('proposed','active','disabled','rejected','expired','invalid')),
  effect      TEXT NOT NULL CHECK (effect IN ('auto','ask','deny')),
  body_json   TEXT NOT NULL CHECK (json_valid(body_json)),       -- trigger, match, when, limits, notify (policy.md §6.1)
  action      TEXT GENERATED ALWAYS AS (json_extract(body_json, '$.match.action')) VIRTUAL,
  source      TEXT NOT NULL CHECK (source IN ('approval','settings','claude_proposal')),
  created_via TEXT NOT NULL CHECK (created_via IN ('dashboard','discord','claude','installer')),
  approval_id TEXT, session_id TEXT,
  created_at  INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  accepted_at INTEGER,                   -- set only by an owner Accept in the dashboard (POL-03)
  expires_at  INTEGER,                   -- Discord-made: created_at + 7 days (U6). Dashboard default: + policy.rule_default_expiry
  fires_total INTEGER NOT NULL DEFAULT 0, last_fired_at INTEGER,
  invalid_reason TEXT
) STRICT;
CREATE INDEX rules_status_action ON rules (status, action);
CREATE INDEX rules_expires       ON rules (expires_at) WHERE status = 'active' AND expires_at IS NOT NULL;
CREATE VIEW dialog_rules AS SELECT * FROM rules WHERE action = 'dialog_respond';   -- SPEC §12 names this table

CREATE TABLE rule_versions (             -- every edit; "edits create a new version, history is kept" (policy.md §6.1)
  rule_id     TEXT NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
  version     INTEGER NOT NULL,
  body_json   TEXT NOT NULL CHECK (json_valid(body_json)),
  status      TEXT NOT NULL, effect TEXT NOT NULL,
  changed_at  INTEGER NOT NULL, changed_by TEXT NOT NULL,         -- 'dashboard','discord','claude','system'
  PRIMARY KEY (rule_id, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE notebook (                  -- machine notebook (brain.md §7). At most 200 entries and 32 KB; 10 pinned
  id          TEXT PRIMARY KEY CHECK (id GLOB 'mem_*' AND length(id) = 30),
  text        TEXT NOT NULL CHECK (length(text) BETWEEN 1 AND 600),
  author      TEXT NOT NULL CHECK (author IN ('owner','claude')),
  pinned      INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0,1)),       -- owner only
  reviewed    INTEGER NOT NULL CHECK (reviewed IN (0,1)),               -- U18: Claude's entries start 0 until the owner keeps or edits them
  tainted     INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0,1)),      -- the writing run had read untrusted content (policy.md §10.1)
  source_session TEXT, source_run TEXT,
  created_at  INTEGER NOT NULL, updated_at INTEGER NOT NULL
) STRICT;
CREATE INDEX notebook_reviewed ON notebook (reviewed, updated_at DESC);

CREATE TABLE notebook_history (          -- previous texts, for undo of memory_write (policy.md §7: 90 days)
  id          INTEGER PRIMARY KEY,
  entry_id    TEXT NOT NULL,             -- no FK: the entry may be deleted
  text        TEXT NOT NULL, author TEXT NOT NULL,
  op          TEXT NOT NULL CHECK (op IN ('update','delete')),
  changed_at  INTEGER NOT NULL, run_id TEXT
) STRICT;
CREATE INDEX notebook_history_entry ON notebook_history (entry_id, changed_at DESC);
```

`rules.status = 'proposed'` is the Proposals tab (Claude's `rule_propose`, stored disabled, `source = 'claude_proposal'`). Only the dashboard sets `active`. A load-time validation failure sets `invalid` with `invalid_reason` (policy.md §6.4). Rules never fire while a row is not `active` or is past `expires_at`; the expiry job (§4) also sets `expired`.

### 3.8 Dialogs (helper.md §3)

```sql
CREATE TABLE dialogs (
  id          TEXT PRIMARY KEY CHECK (id GLOB 'dlg_*' AND length(id) = 30),
  bundle_id   TEXT NOT NULL, app_name TEXT,
  kind        TEXT NOT NULL CHECK (kind IN ('sheet','system','save_panel','alert','modal','panel')),
  confidence  TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
  title       TEXT, text TEXT,                       -- untrusted; capped (§1.3)
  buttons_json TEXT NOT NULL CHECK (json_valid(buttons_json)),   -- titles, default and cancel flags, risk per button
  has_secure_field INTEGER NOT NULL DEFAULT 0 CHECK (has_secure_field IN (0,1)),
  unsaved_prompt   INTEGER NOT NULL DEFAULT 0 CHECK (unsaved_prompt IN (0,1)),
  fingerprint TEXT NOT NULL,                         -- strict sha256 (helper.md §3.3)
  family      TEXT NOT NULL,                         -- loose hash for dialog rules
  state       TEXT NOT NULL CHECK (state IN ('open','awaiting_approval','responded','closed')),
  first_seen_at INTEGER NOT NULL, closed_at INTEGER,
  close_reason TEXT CHECK (close_reason IN ('destroyed','responded','app_exited','superseded')),
  pressed_button TEXT, approval_id TEXT, rule_id TEXT
) STRICT;
CREATE INDEX dialogs_state       ON dialogs (state, first_seen_at DESC);
CREATE INDEX dialogs_fingerprint ON dialogs (fingerprint);
CREATE INDEX dialogs_first_seen  ON dialogs (first_seen_at);
```

### 3.9 Brain: sessions, runs, usage, chat (brain.md §3, §4, §9)

```sql
CREATE TABLE brain_sessions (            -- the conversation, separate from the process
  id          TEXT PRIMARY KEY CHECK (length(id) = 36),        -- UUID v4
  kind        TEXT NOT NULL CHECK (kind IN ('chat','incident','digest')),
  state       TEXT NOT NULL CHECK (state IN ('active','dormant','closed','pruned')),
  backend     TEXT NOT NULL CHECK (backend IN ('cli','api')),
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  owner_started INTEGER NOT NULL CHECK (owner_started IN (0,1)),  -- decides T1-read handling and queue priority (U3)
  login_mode  TEXT NOT NULL CHECK (login_mode IN ('stored','setup_token')),
  cwd_kind    TEXT NOT NULL CHECK (cwd_kind IN ('chat','task')),
  created_at  INTEGER NOT NULL, last_used_at INTEGER NOT NULL, closed_at INTEGER,
  close_reason TEXT CHECK (close_reason IN ('new','refusal','resume_target_not_found','digest_done','pruned','recycle_limit')),
  had_screenshot INTEGER NOT NULL DEFAULT 0 CHECK (had_screenshot IN (0,1)),   -- 7-day transcript retention (BR-06)
  transcript_path TEXT,                  -- recorded only after checking the folder is a Commander cwd (§3.8 of brain.md)
  cum_usage_json TEXT CHECK (cum_usage_json IS NULL OR json_valid(cum_usage_json))   -- latest cumulative modelUsage; turns are differences
) STRICT;
CREATE INDEX brain_sessions_kind_state ON brain_sessions (kind, state, last_used_at DESC);
CREATE INDEX brain_sessions_incident   ON brain_sessions (incident_id);

CREATE TABLE brain_runs (                -- one Claude process (or one API loop). Usage per run (SPEC §12 "brain_runs (usage)")
  id          TEXT PRIMARY KEY CHECK (id GLOB 'run_*' AND length(id) = 30),
  session_id  TEXT NOT NULL REFERENCES brain_sessions(id) ON DELETE CASCADE,
  backend     TEXT NOT NULL CHECK (backend IN ('cli','api')),
  trigger     TEXT NOT NULL CHECK (trigger IN ('owner_message','diagnose','thread_reply','approval_result','ask_answer','continue','auto_triage','digest','probe')),
  priority    INTEGER NOT NULL CHECK (priority IN (1,2)),     -- P1 interactive, P2 background
  unattended  INTEGER NOT NULL CHECK (unattended IN (0,1)),
  model       TEXT, effort TEXT,
  state       TEXT NOT NULL CHECK (state IN ('queued','spawning','initializing','ready','running','stopping','draining','exited','crashed','refused')),
  started_at  INTEGER NOT NULL, ended_at INTEGER,
  end_reason  TEXT CHECK (end_reason IN ('idle','recycle','pause','stop','crash','exit','preempt','refused','wall_clock','rss_hard')),
  turns       INTEGER NOT NULL DEFAULT 0,
  input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens INTEGER NOT NULL DEFAULT 0, cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  cost_microusd INTEGER NOT NULL DEFAULT 0,       -- CLI: notional "API-equivalent". API backend: real charge
  tool_calls  INTEGER NOT NULL DEFAULT 0, action_calls INTEGER NOT NULL DEFAULT 0,
  rss_peak_kib INTEGER, maxrss_kib INTEGER,
  terminal_reason TEXT, error_class TEXT,         -- 'rate_limited','auth_failed','account','not_plan','crash_loop'
  mcp_token_sha256 BLOB CHECK (mcp_token_sha256 IS NULL OR length(mcp_token_sha256) = 32)   -- NULL once the process exits (token revoked)
) STRICT;
CREATE INDEX brain_runs_session ON brain_runs (session_id, started_at);
CREATE INDEX brain_runs_started ON brain_runs (started_at);
CREATE INDEX brain_runs_unattended ON brain_runs (started_at) WHERE unattended = 1 AND trigger <> 'probe';   -- cli_autonomous_caps

CREATE TABLE api_messages (              -- M7 only. The API backend's history; append-only, never edited (Opus checks history is unchanged)
  id          INTEGER PRIMARY KEY,
  session_id  TEXT NOT NULL REFERENCES brain_sessions(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  role        TEXT NOT NULL CHECK (role IN ('user','assistant')),
  content_json TEXT NOT NULL CHECK (json_valid(content_json)),
  model       TEXT, stop_reason TEXT, usage_json TEXT CHECK (usage_json IS NULL OR json_valid(usage_json)),
  created_at  INTEGER NOT NULL,
  UNIQUE (session_id, seq)
) STRICT;
CREATE TRIGGER api_messages_no_update BEFORE UPDATE ON api_messages
BEGIN SELECT RAISE(ABORT, 'api_messages is append-only'); END;

CREATE TABLE chat_messages (             -- a copy for display. The CLI transcript is what Claude sees (SPEC §12)
  id          INTEGER PRIMARY KEY,
  session_id  TEXT NOT NULL,             -- chat or task session; no FK so rows can outlive a pruned session
  run_id      TEXT, incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  role        TEXT NOT NULL CHECK (role IN ('owner','claude','event')),     -- 'event' = a commander_event shown in the thread (U2)
  source      TEXT NOT NULL CHECK (source IN ('dashboard','discord','daemon')),
  text        TEXT NOT NULL,             -- markdown-light; escaped on output
  discord_message_id INTEGER UNIQUE,     -- NULL for dashboard rows; the dedupe key for catch-up (DC-34)
  created_at  INTEGER NOT NULL
) STRICT;
CREATE INDEX chat_messages_session ON chat_messages (session_id, id);
CREATE INDEX chat_messages_created ON chat_messages (created_at);
```

Plan windows, the last rate limit and the degraded cause are in `settings` (§3.1), because they are one value each and are read on every gate check. Per-day usage for `/api/brain/usage` is `SUM` over `brain_runs` grouped by local day; 365 days is under 6,000 rows.

### 3.10 Discord (discord.md §3.2, §3.4, §5.4, §6.3, §9)

```sql
CREATE TABLE discord_state (             -- one row. The channel id is learned at bootstrap and is state, never config (U15)
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  guild_id    INTEGER,                   -- to detect that config.guild_id changed
  channel_id  INTEGER,                   -- written right after creation, before any other call (DC-18)
  channel_name TEXT,                     -- last seen name, display only
  bootstrap   TEXT NOT NULL DEFAULT 'disabled' CHECK (bootstrap IN ('disabled','ok','bootstrap_failed','fatal')),
  commands_hash BLOB CHECK (commands_hash IS NULL OR length(commands_hash) = 32),   -- slash-command set; PUT only when it differs (DC-23)
  updated_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE discord_seen (              -- catch-up cursor per channel and per thread (DSC-11, DC-33)
  channel_id  INTEGER PRIMARY KEY,       -- the channel or a thread id
  last_id     INTEGER NOT NULL,          -- last message id handled; updated in the same transaction as the chat_messages insert
  updated_at  INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE discord_threads (
  thread_id   INTEGER PRIMARY KEY,
  parent_id   INTEGER NOT NULL,          -- must equal discord_state.channel_id to be accepted (DC-21)
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  state       TEXT NOT NULL CHECK (state IN ('active','archived','deleted')),
  name        TEXT,
  created_at  INTEGER NOT NULL, last_active_at INTEGER NOT NULL
) STRICT;
CREATE INDEX discord_threads_incident ON discord_threads (incident_id);

CREATE TABLE discord_cards (             -- card ↔ approval, incident, dialog or question (DC-44, DC-45)
  message_id  INTEGER PRIMARY KEY,
  channel_id  INTEGER NOT NULL,          -- channel or thread the message is in
  kind        TEXT NOT NULL CHECK (kind IN ('approval','incident','dialog','question','digest')),
  ref_id      TEXT NOT NULL,             -- apr_…, inc_…, dlg_…, qst_…
  card_version INTEGER NOT NULL,         -- equals approvals.card_rev when the card was rendered
  state       TEXT NOT NULL CHECK (state IN ('live','superseded','final')),
  selection_json TEXT CHECK (selection_json IS NULL OR json_valid(selection_json)),   -- batch card: the saved selected item set (DC-47 area)
  posted_at   INTEGER NOT NULL, edited_at INTEGER
) STRICT;
CREATE INDEX discord_cards_ref ON discord_cards (kind, ref_id, card_version DESC);

CREATE TABLE discord_identify_log (      -- ring of identify timestamps: 1,000 per 24 h is Discord's limit (DC-08)
  at INTEGER PRIMARY KEY
) STRICT;

CREATE TABLE notification_log (          -- sliding window for max_per_hour and duplicate suppression (DC-89, DC-90)
  id          INTEGER PRIMARY KEY,
  at          INTEGER NOT NULL,
  key         TEXT NOT NULL,             -- '<detector dedup key>:<severity>'
  severity    TEXT NOT NULL CHECK (severity IN ('info','warn','crit')),
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  counted     INTEGER NOT NULL DEFAULT 1 CHECK (counted IN (0,1))
) STRICT;
CREATE INDEX notification_log_at  ON notification_log (at);
CREATE INDEX notification_log_key ON notification_log (key, at);

CREATE TABLE notification_queue (        -- held during quiet hours or over the cap (DC-91, DC-92)
  id          INTEGER PRIMARY KEY,
  at          INTEGER NOT NULL,
  severity    TEXT NOT NULL CHECK (severity IN ('info','warn','crit')),
  key         TEXT NOT NULL,
  text        TEXT NOT NULL,
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL
) STRICT;
```

`discord_threads.last_seen_id` in discord.md DC-21 is dropped: `discord_seen` already holds one cursor per thread, so two cursors would drift.

### 3.11 Dashboard sign-in (dashboard.md §8)

```sql
CREATE TABLE web_sessions (              -- AUTH-12: only the SHA-256 of the session id is stored
  id_hash     BLOB PRIMARY KEY CHECK (length(id_hash) = 32),
  csrf_token  TEXT NOT NULL,             -- random 32 bytes, base64url; returned by GET /api/session so a reload can fetch it again
  channel     TEXT NOT NULL CHECK (channel IN ('loopback','tailnet')),
  ua_hint     TEXT CHECK (length(ua_hint) <= 80),
  created_at  INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,         -- written at most once a minute
  expires_at  INTEGER NOT NULL,          -- absolute: created_at + session_max (or tailnet_session_max)
  stepup_until INTEGER                   -- +5 min after POST /api/stepup
) STRICT, WITHOUT ROWID;
CREATE INDEX web_sessions_expires ON web_sessions (expires_at);

CREATE TABLE auth_events (               -- last 20 shown in Settings; failures feed the Discord notice at 5 in a row
  id          INTEGER PRIMARY KEY,
  at          INTEGER NOT NULL,
  kind        TEXT NOT NULL CHECK (kind IN ('login_ok','login_fail','locked','stepup_ok','stepup_fail','logout','logout_all','setup_done','passphrase_changed','passphrase_reset')),
  channel     TEXT CHECK (channel IN ('loopback','tailnet')),
  identity    TEXT,                      -- Tailscale login header, if present. Display only; never an authorization input
  ua_hint     TEXT CHECK (length(ua_hint) <= 80)
) STRICT;
CREATE INDEX auth_events_at ON auth_events (at DESC);
```

**Passphrase hash.** It is stored as a PHC string in the **Keychain** (§7), as SPEC §10.1 and dashboard.md AUTH-07 require, not in this database. The string carries its own parameters: `$argon2id$v=19$m=12288,t=3,p=1$<salt>$<hash>` (U16: 12 MiB, 3 passes, 1 lane; 16-byte salt, 32-byte output). `settings['dashboard.passphrase']` holds only `set_at`. A hash with weaker parameters than the build's constants is re-hashed on the next good login (AUTH-09).

**Login rate limit (AUTH-10).** The counter is `settings['auth.login']` (`streak`, `locked_until`), so a restart does not clear it. The failures themselves are `auth_events` rows. The admin-password lockout (PRV-02) is a separate counter, `settings['priv.sudo']`.

### 3.12 What is deliberately not stored

| Not stored | Because |
|---|---|
| The sudo password, session cookies, the passphrase | §7. Memory only, or a hash |
| Per-process history beyond `proc_top_15m` | OB-09, observe.md §2.3. Rings live in RAM for 1 hour |
| Process, window and element tables | They are live state; `protected_entries` keeps only durable members |
| Raw samples | RAM rings only (OBS-02) |
| A separate activity table | `GET /api/activity` is a read over `audit`, `chat_messages`, `incident_events` and `brain_runs` |
| Detector hysteresis state | RAM. An incident row is the durable result. A restart re-evaluates within one tick |
| Message text that tripped the secret scanner | Only a SHA-256 and the pattern name, as an `audit` row of kind `secret_blocked` (discord.md DC-51) |
| Screenshots | A 0600 file for 10 minutes (§6). The CLI transcript keeps the pixels for 7 days (BR-06) |

### 3.13 SPEC §12 table names, mapped

| SPEC §12 | This schema |
|---|---|
| `metrics_1m`, `metrics_15m` | same, plus `series`, `proc_top_15m`, `path_dict` |
| `inventory_snapshots`, `inventory_changes` | same, plus `leftovers`, `app_activity` |
| `incidents`, `incident_events` | same |
| `approvals` | `approvals` and `approval_items` |
| `actions` (audit + undo) | **`journal`** (what ran, and its undo recipe) and **`audit`** (the hash-chained log). Undo state lives in `journal.undo_*` |
| `rules`, `dialog_rules` | `rules` plus the view `dialog_rules` |
| `notebook` | `notebook`, `notebook_history` |
| `chat_messages` | same |
| `brain_runs` (usage) | `brain_runs`, `brain_sessions`, `api_messages` (M7) |
| `settings` | `settings`, `counters` |
| (not listed) | `quarantine`, `quarantine_items`, `questions`, `protected_entries`, `protected_overrides`, `dialogs`, `storage_scans`, `storage_items`, `storage_size_cache`, `discord_*`, `notification_*`, `web_sessions`, `auth_events` |

---

## 4. Retention and pruning jobs

SPEC §12: *1-minute rollups 7 days · 15-minute rollups 90 days · incidents and audit 1 year · chat copy 90 days · task transcripts 30 days.* Observe.md adds 30 days for `proc_top_15m`. The remaining rows are not in SPEC; they are set here so the 150 MB budget (NFR-10, U29) holds. Every number is a `[retention]` key (§5.5).

### 4.1 Rules for every job

- One maintenance goroutine runs the jobs one at a time, on a thread at background QoS, in the **maintenance window**: 03:15 local time, or 5 minutes after the first wake of the day if the Mac slept through it.
- A job deletes in **batches of at most 5,000 rows** per transaction, sleeps 20 ms between batches, and stops after **30 s** of wall time (3 min for the whole window). Deletes are by cutoff, so the next night resumes by itself.
- A job is skipped and retried an hour later (up to 6 times) while memory pressure is above normal or thermal state is `serious` or worse.
- The weekly backup (§2.5) and any `VACUUM` never run at the same time as a prune job.
- Jobs that remove audit data append an audit record first (kind `prune_checkpoint`, or `redaction`).
- After the window: `wal_checkpoint(TRUNCATE)`, `incremental_vacuum(2000)`, `PRAGMA optimize` (§2.6).

### 4.2 Jobs

| Job | What it does | Cadence | Cost bound |
|---|---|---|---|
| `metrics_1m` | `DELETE … WHERE series = ? AND ts < ?`, once per series (the key is `(series, ts)`) | Nightly | About 46 × 1,440 = 66 k rows per night, as 14 batches |
| `metrics_15m` | Same, per series | Nightly | About 64 × 96 = 6 k rows |
| `proc_top_15m` | `DELETE … WHERE ts < ?` (range on the key prefix) | Nightly | About 3.8 k rows |
| `path_dict` | Delete ids no row in `proc_top_15m` uses | Monthly | One scan of `proc_top_15m` (115 k rows) |
| `audit_compact` | For `kind IN ('tool_call','decision')` and `tier = 'T0'` older than `retention.audit_t0_full`: clear the five payload columns, set `compacted = 1`. For `shell_exec` records: shorten `result` to head 4 KiB + tail 1 KiB + sha256. Digests stay, so the chain still verifies | Nightly | One day of rows (about 100 to 400), 1,000 per batch |
| `audit_prune` | Append a `prune_checkpoint` (hash of the last row to delete), then delete `seq <= N` for rows older than `retention.audit` | Nightly | One day of rows. Batches of 5,000 |
| `approvals_clear` | Set `action_json`, `preconds_json` (items) and `action_json`, `preconds_json`, `result_json` (journal) to NULL after `retention.payload_clear`. Journal `undo_json` is kept while `undo_state = 'available'`; at `undo_valid_until` the state becomes `expired` and the recipe is cleared | Nightly | One day of rows |
| `approvals_prune` | Delete approvals in a terminal state older than `retention.approvals` (items and journal cascade), journal rows with no approval older than the same cutoff, and `discord_cards` older than it | Nightly | One day of rows |
| `incidents_prune` | Delete `resolved` or `dismissed` incidents with `resolved_at` older than `retention.incidents` (events cascade) | Nightly | A few rows |
| `chat_prune` | `DELETE FROM chat_messages WHERE created_at < ?` | Nightly | One day of rows |
| `inventory_bodies` | Set `body = NULL` on snapshots older than `retention.inventory_bodies`, except the newest per section | Nightly | A few dozen rows, each up to 100 KB |
| `inventory_prune` | Delete snapshots and changes older than `retention.inventory` | Weekly | Small |
| `storage_prune` | Keep the newest `retention.storage_scans_keep` completed scans per kind (items cascade). Delete `storage_size_cache` older than 30 days and `leftovers` that are `gone` or `dismissed` for over 90 days | Nightly | One scan's rows, about 2,000 |
| `small_tables` | `dialogs` and `questions` older than 30 days. `protected_overrides` older than 30 days. `notebook_history` older than 90 days | Nightly | Tens of rows |
| `brain_prune` | Delete `brain_sessions` in `closed` or `pruned` state older than 1 year (runs and `api_messages` cascade). Set `api_messages` and `state = 'pruned'` for sessions past the transcript retention | Nightly | A few rows |
| `transcripts` | Delete the CLI's files for pruned sessions (§6). Only paths recorded in `brain_sessions.transcript_path`, never anything else under `~/.claude/projects/` (BR-06). Each deletion is an audit record | Nightly | Tens of files |
| `discord_prune` | `notification_log` older than 90 days. `notification_queue` older than 24 h is posted once as a count and deleted (DC-92). `discord_identify_log` older than 7 days. `discord_threads` archived or deleted for over 90 days, with their `discord_seen` row | Nightly | Tens of rows |
| `auth_prune` | Delete `web_sessions` past `expires_at` or past idle expiry; `auth_events` older than 90 days | Hourly; nightly | Tens of rows |
| `rules_expire` | `status = 'active' AND expires_at < now` becomes `expired` and gets a `rule_versions` row | Every 5 min | Index scan, usually 0 rows |
| `sweep_tmp` | Delete helper blobs in `tmp/` older than 10 minutes, dead `brain/run/<run_id>/` folders, and `brain/tmp/` leftovers | At start, then hourly | Directory listing |
| `maintenance` | Checkpoint, `incremental_vacuum`, `optimize` | Nightly, after the jobs | Bounded by the WAL (4 MiB) |
| `backup` | `integrity_check`, then the weekly backup (§2.5) | Weekly | One copy, background QoS |

**Not pruned automatically:** `settings`, `counters`, `series`, `rules`, `rule_versions`, `notebook`, `app_activity`, `protected_entries`, `discord_state`, and `quarantine` with its items. The quarantined **files** are the owner's data. Undo for a quarantine move expires at 90 days (policy.md §7), the rows and files stay until the owner purges them in the dashboard. Quarantine is never purged automatically (U32); the dashboard raises an insight above 5 GB (`thresholds.quarantine_gb`).

### 4.3 Size guard

`db.size_warn_mb` (default 120) is checked in the maintenance window. Above it the About tab shows a warning and the daemon writes one `self` info incident. Above 150 MB (NFR-10) the daemon shortens `retention.audit_t0_full` to 7 days for that night's run only and reports the largest tables. It never deletes audit rows early, never prunes below the floors in §5.5, and never prunes approvals, incidents or rules to make room.

---

## 5. Config schema (`config.toml`)

### 5.1 Loading rules

- The file is `~/Library/Application Support/MacCommander/config.toml`, mode `0600`. It is optional. Missing keys take the defaults below.
- **Types:** durations are strings (`"3m"`, `"24h"`, `"30d"`; Go durations plus `d`). Sizes are strings (`"20GB"`). Times are `"HH:MM"` in the Mac's local zone.
- **Validation** is one pure function over the whole parsed file. An unknown key is a warning, not an error. A bad value at **start** falls back to that key's default and shows a dashboard banner naming the key. A bad value at **reload** rejects the whole file and keeps the old config.
- **Reload:** the daemon watches the folder (kqueue), waits 500 ms for the editor to finish, validates, and swaps one immutable struct. Each key has a reload class. **hot**: applies within 2 s. **spawn**: applies to the next Claude process. **restart**: needs a `commanderd` restart. Every applied change appends an audit record (kind `config_change`) with the key names and, for non-list keys, old and new values.
- **Writers:** a person with an editor, and the dashboard's `PUT /api/settings`. The dashboard replaces only the changed keys in place, keeps comments, writes a temp file and renames it, and keeps the previous file as `config.toml.prev`. It never writes secrets, because there are none in this file.
- **Source of truth for runtime state** (current mode, pause, counters) is the `settings` table (§3.1), not this file.
- Owner column: the doc that defines the key's meaning. "data" means this doc introduced the key (the other docs name a value but no key).

### 5.2 `[general]`, `[brain]`

| Key | Type | Default | Valid range | Reload | Owner |
|---|---|---|---|---|---|
| `general.autonomy` | enum | `"assist"` | `observe`, `assist` | Seed only (§5.6) | SPEC §12, U34 |
| `general.quiet_hours` | string | `"23:00-08:00"` | `HH:MM-HH:MM`, may wrap midnight; `"off"` | hot | SPEC DSC-08 |
| `brain.interactive_backend` | enum | `"cli"` | `cli`, `api` (`api` needs M7 and a key) | hot | SPEC §5 |
| `brain.autonomous_backend` | enum | `"off"` | `off`, `api`, `cli` | hot, widening | SPEC §5.3, D1 |
| `brain.model` | string | `"opus"` | CLI alias or full model id. Also the model of any route whose own `model` is not set | spawn | SPEC §12 |
| `brain.max_concurrent` | int | `1` | 1 to 2 | hot | SPEC BRN-01 |
| `brain.idle_timeout` | duration | `"3m"` | `10s` to `60m` | hot | SPEC §5.2 |
| `brain.max_turns` | int | `40` | 1 to 200 | spawn | SPEC BRN-02 |
| `brain.cli_autonomous_caps.per_hour` | int | `2` | 0 to 12 | hot, widening | SPEC §5.3 |
| `brain.cli_autonomous_caps.per_day` | int | `6` | 0 to 48 | hot, widening | SPEC §5.3 |
| `brain.web_search` | bool | `false` | | spawn, widening | SPEC D7 |
| `brain.screenshots` | enum | `"on_request"` | `never`, `on_request`, `dialogs` | hot | SPEC §12, helper SHOT-06 |
| `brain.login_mode` | enum | `"stored"` | `stored`, `setup_token` | spawn | brain §1.4 |
| `brain.claude_path` | string | `""` | Absolute path, or empty to find `claude` on the child's PATH | restart | brain §8.1 |
| `brain.gate.five_hour_pct` | int | `70` | 1 to 100 | hot, widening | SPEC BRN-10 |
| `brain.gate.weekly_pct` | int | `85` | 1 to 100 | hot, widening | SPEC BRN-10 |
| `brain.transcript_retention` | duration | `"30d"` | `1d` to `365d` | hot | SPEC BRN-08 |
| `brain.transcript_retention_screenshots` | duration | `"7d"` | `1d` to `transcript_retention` | hot | brain BR-06 |
| `brain.limits.turn_timeout` | duration | `"10m"` | `1m` to `60m` | spawn | SPEC BRN-02 |
| `brain.limits.process_max_age` | duration | `"60m"` | `5m` to `6h` | spawn | brain §3.6 |
| `brain.limits.rss_soft_mb` | int | `1536` | 512 to 4096 | hot | SPEC BRN-02 |
| `brain.limits.rss_hard_mb` | int | `2048` | `rss_soft_mb` to 8192 | hot | brain §3.6 |
| `brain.limits.tool_calls_per_run` | int | `150` | 10 to 1000 | spawn | tools §1.9 |
| `brain.limits.action_proposals_per_run` | int | `20` | 1 to 100 | spawn | tools §1.9 |
| `brain.limits.open_proposals_per_run` | int | `5` | 1 to 10 | spawn | U22 |
| `brain.limits.batch_items` | int | `25` | 1 to 50 | spawn | tools §1.9 |
| `brain.limits.shell_readonly_per_run` | int | `40` | 1 to 200 | spawn | tools §1.9 |
| `brain.limits.screenshots_per_run` | int | `10` | 0 to 50 | spawn | tools §1.9 |
| `brain.limits.notify_per_run` | int | `3` | 0 to 20 | spawn | tools §1.9 |
| `brain.limits.memory_writes_per_run` | int | `10` | 0 to 50 | spawn | brain §7.2 |
| `brain.routes.chat.model` / `.effort` / `.max_turns` | string / enum / int | `"opus"` / `"high"` / `40` | effort: `low`, `medium`, `high`, `xhigh`, `max` | spawn | brain §3.7 |
| `brain.routes.incident.model` / `.effort` / `.max_turns` | same | `"opus"` / `"high"` / `40` | same | spawn | brain §3.7 |
| `brain.routes.digest.model` / `.effort` / `.max_turns` | same | `"opus"` / `"medium"` / `20` | same | spawn | brain §3.7 |
| `brain.routes.<route>.api_model` | string | `""` (use `brain.api.model`) | API model id | spawn | data (brain §9.3 says "per route", no key) |
| `brain.api.model` | string | `"claude-opus-5-5"` | API model id | spawn | SPEC §5.4 |
| `brain.api.monthly_usd` | int | `20` | 0 to 10000. `0` blocks unattended API runs | hot | brain §9.4 |

The `[brain.routes.*]` tables are one block per route (`chat`, `incident`, `digest`). Effort is always passed explicitly.

### 5.3 `[dashboard]`, `[discord]`, `[ui]`

| Key | Type | Default | Valid range | Reload | Owner |
|---|---|---|---|---|---|
| `dashboard.listen` | string | `"127.0.0.1:7777"` | IPv4 loopback address, port 1024 to 65535. Anything else is refused at load (WEB-03) | restart | SPEC WEB-03 |
| `dashboard.tailscale_serve` | bool | `true` | | hot (runs `tailscale serve`) | SPEC D2 |
| `dashboard.public_url` | string | `""` | Empty, or an `http(s)://host[:port]` with no userinfo, query or fragment. Empty means the Tailscale Serve URL (U15) | hot | SPEC §12, discord |
| `dashboard.require_tailnet_identity` | bool | `true` if `tailscale_serve`, else `false` | | hot, widening when set to `false` | dashboard AUTH-19 |
| `dashboard.tailnet_logins` | string[] | `[]` | At most 5. Filled at setup | hot, widening | dashboard AUTH-19 |
| `dashboard.session_idle` | duration | `"24h"` | `5m` to `30d` | hot | SPEC D13 |
| `dashboard.session_max` | duration | `"336h"` (14 d) | `session_idle` to `90d` | hot | SPEC D13 |
| `dashboard.tailnet_session_idle` | duration | `"8h"` | `5m` to `30d` | hot | SPEC D13 |
| `dashboard.tailnet_session_max` | duration | `"168h"` (7 d) | idle to `90d` | hot | SPEC D13 |
| `discord.guild_id` | string | `"1442980070229676104"` | A 17 to 20 digit snowflake, or `""` (Discord off) | restart | SPEC §9.1 |
| `discord.channel` | string | `"mac-commander"` | `^[a-z0-9_-]{1,100}$`. A name only: used to find or create the channel when no id is stored (U15) | hot | SPEC §12, discord DC-15 |
| `discord.digest_time` | string | `"08:30"` | `HH:MM`, or `"off"` | hot | SPEC DSC-07 |
| `discord.catchup_max_age` | duration | `"30m"` | `1m` to `24h` | hot | SPEC DSC-11 |
| `discord.screenshots` | bool | `false` | | hot, widening | SPEC DSC-10 |
| `discord.max_per_hour` | int | `6` | 1 to 60. Critical alerts bypass it up to 12 an hour (DC-89) | hot | SPEC DSC-08 |
| `ui.theme` | enum | `"dark"` | `dark`, `light`, `system` | hot | dashboard §4.11 |

There is no `discord.channel_id`, `alerts_channel` or `chat_channel` (U15). The channel id is in `discord_state`.

### 5.4 `[policy]`, `[executor]`, `[helper]`, `[storage]`

| Key | Type | Default | Valid range | Reload | Owner |
|---|---|---|---|---|---|
| `policy.protect_t3_projects` | bool | `true` | Dashboard shows it, cannot change it. `false` is honored only after a restart, writes an audit record and shows a permanent banner | restart | SPEC §6.7; dashboard note 5 |
| `policy.protected_extra` | string[] | `[]` | At most 200 bundle ids, absolute paths or launchd labels. Adds protection only | hot | SPEC §12 |
| `policy.idle_quit_hours` | int | `4` | 1 to 168 | hot | SPEC §6.5 |
| `policy.local_only_extra` | string[] | `[]` | Names that exist in the action catalog. **Adds to the code list; cannot remove from it** (U5) | hot | SPEC POL-02 |
| `policy.local_only_loopback` | bool | `false` | `true` limits local-only approvals, the password field and the override dialog to a session on `127.0.0.1` | hot, widening when set to `false` | U5, dashboard AUTH-21 |
| `policy.approval_ttl` | duration | `"30m"` | `1m` to `24h`. Applies to new cards | hot | policy PL-20 |
| `policy.rule_default_expiry` | duration | `"30d"` | `1d` to `365d`. Default for rules made in the dashboard (U6). Discord-made rules are fixed at 7 days (§5.7) | hot | U6 |
| `policy.sensitive_paths_extra` | string[] | `[]` | At most 100 absolute or `~` globs. **Adds to the code denylist** (U14) | hot | tools §1.11 |
| `policy.screenshot_exclude_extra` | string[] | `[]` | Bundle ids to mask out of display captures. Adds to the built-in password-manager list | hot | tools `ui_screenshot` |
| `policy.limits.items_per_proposal` | int | `50` | 1 to 50 | hot | policy §2.3 |
| `policy.limits.actions_per_run` | int | `20` | 1 to 100 | hot | policy §2.3 |
| `policy.limits.pending_items_per_run` | int | `10` | 1 to 50 | hot | policy §2.3 |
| `policy.limits.auto_actions_per_day` | int | `50` | 0 to 500 | hot, widening | policy §2.3 |
| `policy.limits.rule_fires_per_day` | int | `10` | 1 to 100. A rule's own `limits.max_per_day` overrides it | hot | policy §2.3 |
| `policy.limits.auto_kills_per_hour` | int | `5` | 0 to 30 | hot, widening | policy §2.3 |
| `policy.limits.bytes_per_day_without_dashboard` | size | `"20GB"` | `0` to `20GB`. Cannot be raised past 20 GB (POL-02) | hot | policy §2.3 |
| `executor.dry_run` | bool | `false` | Settable from the dashboard (local-only) or by hand | hot, widening when set to `false` | policy POL-07 |
| `helper.menubar` | bool | `true` | | restart (helper) | helper SAFE-14 |
| `helper.debug` | bool | `false` | Turns on `info` and `debug` in the unified log | restart (helper) | helper §8.6 |
| `helper.ax_enhance` | string[] | `[]` | Bundle ids for which the helper sets `AXManualAccessibility` | hot | helper DW-05 |
| `helper.screenshot_max_px` | int | `1280` | 320 to 1280 (the helper's own hard cap is 2560, U27) | hot | SPEC UI-01, helper SHOT-03 |
| `storage.old_installer_days` | int | `60` | 7 to 3650 | hot | observe §7.1 |
| `storage.large_file_min_gb` | int | `1` | 1 to 1000 | hot | SPEC §6.3 |
| `storage.large_file_idle_days` | int | `180` | 30 to 3650 | hot | SPEC §6.3 |
| `storage.unused_app_days` | int | `90` | 30 to 3650 | hot | SPEC HYG-03 |

### 5.5 `[thresholds]`, `[retention]`, `[db]`

All `[thresholds]` keys are **hot** (observe.md DT-01) and owned by observe.md; key names are assigned here, because DT-01 says "under `[thresholds]`" without naming them. A trigger must be stricter than its clear value, and `crit` stricter than `warn`; a file that breaks that is rejected.

| Detector (observe §5.2) | Keys and defaults |
|---|---|
| 1 Low disk | `disk_free_warn_pct = 15`, `disk_free_warn_gb = 25`, `disk_free_crit_pct = 5`, `disk_free_crit_gb = 10`, `disk_free_clear_pct = 18`, `disk_free_clear_gb = 30`, `disk_free_crit_clear_pct = 7`, `disk_free_crit_clear_gb = 15` (the first three SPEC keys are `disk_free_warn_pct`, `disk_free_warn_gb`, `swap_warn_gb`) |
| 2 Memory pressure | `mem_pressure_warn_for = "2m"`, `mem_pressure_clear_for = "5m"` |
| 3 Swap | `swap_warn_gb = 4`, `swap_warn_for = "5m"`, `swap_growth_gb = 1`, `swap_growth_window = "10m"`, `swap_clear_gb = 3` |
| 4 Runaway CPU | `cpu_info_pct = 80`, `cpu_info_for = "5m"`, `cpu_warn_pct = 200`, `cpu_warn_for = "10m"`, `cpu_clear_pct = 50`, `cpu_allowlist = ["rustc","cc*","clang","ld","swift-frontend","go","compile","link","cargo","bun","mds_stores","mediaanalysisd","photoanalysisd","backupd","softwareupdated"]` |
| 4b Unattributed CPU | `cpu_unattributed_pct = 30`, `cpu_unattributed_clear_pct = 15`, `cpu_unattributed_for = "5m"` |
| 5 Memory leak | `leak_footprint_gb = 4`, `leak_footprint_for = "2m"`, `leak_growth_gb = 1`, `leak_growth_window = "30m"` |
| 6 App not responding | `anr_timeouts = 3`, `anr_window = "30s"` |
| 7 Crash loop | `crash_loop_reports = 3`, `crash_loop_window = "10m"`, `crash_loop_clear = "30m"` |
| 9 Port, 10 Thermal | `port_stable_for = "60s"`, `thermal_serious_for = "30s"` |
| 13 Backups, 14 Updates, 15 Brain | `backup_stale_days = 3`, `update_pending_days = 14`, `login_warn_days = 7` |
| 16 Self | `self_commanderd_mb = 40`, `self_helper_mb = 35`, `self_cpu_pct = 0.5` |
| 17 Orphans | `orphan_reclaim_gb = 1` |
| Quarantine size (insight, U32) | `quarantine_gb = 5` (1 to 500) |
| All | `incident_cooldown = "4h"`, `snooze_default = "4h"` |

`[retention]` (new here; floors protect the audit trail, so config can lengthen audit retention but not shorten it):

| Key | Default | Valid range |
|---|---|---|
| `retention.metrics_1m` | `"7d"` | `1d` to `30d` |
| `retention.metrics_15m` | `"90d"` | `7d` to `730d` |
| `retention.proc_top` | `"30d"` | `1d` to `365d` |
| `retention.audit` | `"365d"` | **`365d`** to `3650d` |
| `retention.audit_t0_full` | `"30d"` | `7d` to `365d` |
| `retention.incidents` | `"365d"` | `30d` to `3650d` |
| `retention.approvals` | `"365d"` | `30d` to `3650d` |
| `retention.payload_clear` | `"90d"` | `7d` to `365d` |
| `retention.chat` | `"90d"` | `7d` to `730d` |
| `retention.inventory_bodies` | `"30d"` | `7d` to `365d` |
| `retention.inventory` | `"365d"` | `30d` to `3650d` |
| `retention.storage_scans_keep` | `10` | 3 to 50 |

`[db]`: `db.size_warn_mb = 120` (40 to 500, hot), `db.backup_weekly = true`, `db.backup_keep = 4` (0 to 12, hot).

### 5.6 Widening keys and hand edits

Anything that can edit `config.toml` runs as the owner, so a fooled local process could widen Commander's powers by editing it. To keep U6 and the dashboard step-up meaningful:

- The keys marked **widening** above (and `general.autonomy`) form the *widening subset*. The daemon stores a SHA-256 of that subset's canonical form in `settings['config.widening_hash']` every time it writes the file itself.
- If, at load or reload, the subset's hash differs and the daemon did not write it, the daemon applies the **narrower** of the file value and the last confirmed value for each widening key, shows a dashboard banner ("config.toml was edited by hand: confirm these widening changes"), and the owner confirms in the dashboard (with step-up). A narrowing edit needs no confirmation.
- `general.autonomy` (U34) is read only when `settings['mode']` is absent (in practice the first start) and seeds it. It accepts only `observe` or `assist`; `autopilot` and `paused` in the file are rejected with a warning and `assist` is used. Autopilot can be turned on only from the dashboard (U6); once set, the stored mode persists across restarts, Autopilot included. Pause is runtime state (`settings['paused']`, the `PAUSE` file). Dashboard mode switches never write back to `config.toml`; later edits to `general.autonomy` have no effect while a stored mode exists.

### 5.7 Deliberately not configurable

These are code constants. A key that tried to change one would be a way around the safety model.

| Fixed | Value | Source |
|---|---|---|
| The local-only base list | `shell_exec`; `power` restart, shutdown and logout; every privileged action; deleting over 20 GB in a day; disabling startup items Commander did not create; overriding the protected set. Config adds (`local_only_extra`), never removes | U5, POL-02 |
| Tiers per action, the T3 denylist, the privileged allowlist and its argv templates | In the action catalog | policy PL-02, PL-30 |
| Sensitive-path base denylist | `~/.ssh`, Keychains, password-manager data, browser profiles, Mail, Messages, Photos, `.env*`, `~/.claude*`, Commander's own folder, and the rest of tools.md §1.11 | U14, SPEC §10.1 |
| Always-protected members; `~/.t3/**` and `~/.compainy/**` | Finder, Dock, WindowServer, loginwindow, SystemUIServer, Commander itself | U12, SPEC §6.7 |
| The helper's hard-deny bundle list | | helper §4.2 |
| Discord: the owner id (read from the application at start), the intents, the invite permission bits, `Public Bot` off, the one channel and its privacy overwrites, the 12 per hour critical cap, rule expiry for "Always allow" from Discord (7 days, exact match) | | SPEC §9.1, U6, U7, DC-16 |
| Autopilot only from the dashboard; `/mode` switches only Observe and Assist | | U6 |
| Pause blocks every new run; Deny works in every state | | U11 |
| Admin-password lockout: 3 wrong in a row, 15 minutes; `sudo -k -S`; zeroing; 5-minute batch cap | | SPEC PRV-02, PL-33 to PL-36 |
| Argon2id parameters `m = 12 MiB, t = 3, p = 1`, 16-byte salt, 32-byte output | | U16 |
| Dashboard binds loopback only; Funnel refused; cookie names and attributes; CSP; body-size caps | | WEB-03, AUTH-13, AUTH-18 to AUTH-20 |
| The MCP endpoint binds `127.0.0.1` on a kernel-chosen port; one bearer token per run; revoked first at exit | | brain §5.2, BR-05 |
| The child's environment allowlist, the CLI flags (`--tools ""`, `--strict-mcp-config`, `--permission-mode dontAsk`, …) and the plan check | | brain BR-01, §1.1 |
| Stop sequence (interrupt, SIGINT after 2 s, SIGKILL 3 s later) and the 6 s drain | | U10, brain §3.5 |
| Sampling cadences (2 s, 5 s, 15 s, 30 s, 60 s, 5 min), ring sizes, the 1-hour ring; the self-cost guard doubles intervals on its own | | observe §1.4, OB-07 |
| Journal-before-run, the audit hash chain and its triggers, `synchronous = FULL` on the writer | | NFR-11, policy §9 |
| Id formats, the `PAUSE` file path, the helper socket path and modes, directory modes | | §1.1, §6 |
| Log rotation (5 × 5 MB, helper 3 × 2 MB) | | NFR-13, helper §8.6 |
| Element-ref lifetime (30 s), approval custom_id format | | SPEC §6.6, discord §6.2 |

---

## 6. Files on disk

`AS` means `~/Library/Application Support/MacCommander`. "Uninstall" and "purge" are `make uninstall` and `make purge` (helper.md §8.4); purge adds to uninstall. Nothing here needs sudo except the root-owned quarantine. `commanderd` marks `AS/tmp/`, `AS/brain/run/` and `AS/brain/tmp/` as excluded from Time Machine (`NSURLIsExcludedFromBackupKey`, U35). The database, its backups, the config and the anchors file are **not** excluded.

| Path | Owner · mode | Contents | Lifecycle | Uninstall | Purge |
|---|---|---|---|---|---|
| `AS/` | user · `0700` | Everything below. Created by the installer, or by whichever process starts first | Permanent | keeps | removes |
| `AS/config.toml` | user · `0600` | §5 keys. No secrets | Hand-edited, or rewritten atomically by the dashboard | keeps | removes |
| `AS/config.toml.prev` | user · `0600` | The file before the last dashboard save | Replaced on each save | keeps | removes |
| `AS/commander.db`, `-wal`, `-shm` | user · `0600` | The database (§3). WAL at most 4 MiB | Permanent. Pruned and vacuumed nightly (§4) | keeps | removes |
| `AS/backups/` (included in Time Machine, U35) | user · `0700` | `commander-YYYYMMDD.db` (weekly, 4 kept), `pre-v<N>-to-v<M>.db` (2 kept) | Created at the first backup | keeps | removes |
| `AS/helper.sock` | user · `0600` (socket) | Unix socket the helper listens on (helper.md §2.1) | Created at helper start, unlinked at stop | removes | removes |
| `AS/tmp/` | user · `0700` | Screenshot and blob files, each `0600`, each with a 10-minute expiry | The daemon deletes after reading; the helper sweeps files older than 10 min. **Excluded from Time Machine** | removes | removes |
| `AS/audit-anchors.log` | user · `0600` | One line `seq hash` at midnight (policy.md §9.2). About 100 bytes a day. Moved out of the Logs folder by U26 | Append-only. Included in Time Machine | **keeps** | removes |
| `AS/PAUSE` | user · `0644` | Empty. Its existence means paused (POL-06). Deleting it does not resume | Written by the installer during uninstall, by the pill, or by hand | removes | removes |
| `AS/setup-code` | user · `0600` | One 32-byte setup code, base64url, valid 15 min (dashboard §5.7) | Deleted on use or at expiry | removes | removes |
| `AS/quarantine/user/q_<utc>_<4 hex>/` | user · `0700` | Disabled user LaunchAgent plists and login-item records. Mirrors `quarantine.dir_name` | Until the owner purges them in the dashboard. Never auto-deleted | **keeps, lists** | removes, after asking |
| `AS/quarantine/privileged/q_<…>.json` | user · `0600` | Manifest mirror of a root quarantine batch (policy.md §5.2) | Same | **keeps, lists** | removes, after asking |
| `AS/brain/prompts/commander-system.md` | user · `0644` | The system prompt (brain.md App. A) | Replaced on upgrade | keeps | removes |
| `AS/brain/chat/`, `AS/brain/task/` | user · `0700` | Empty working folders. They exist so the CLI's transcripts land under two known names | Permanent | keeps | removes |
| `AS/brain/tmp/` | user · `0700` | `CLAUDE_CODE_TMPDIR`. Emptied at each spawn | Transient. **Excluded from Time Machine** | keeps | removes |
| `AS/brain/run/<run_id>/` | user · `0700` | **One folder for each Claude run.** `mcp.json` (holds the run's bearer token) and `settings.json`, both `0600` | Created at spawn. Deleted when the process exits. Swept when the daemon starts (U35). **Excluded from Time Machine** | removes | removes |
| `AS/claude/` | user · `0700` | The CLI's own config folder in setup-token mode (`CLAUDE_CONFIG_DIR`) | Created on first use of that mode. Holds its own `projects/` transcripts | keeps | removes |
| `~/.claude/projects/<enc(AS/brain/chat)>/`, `…/<enc(AS/brain/task)>/` | user · the CLI's | The CLI's transcripts for Commander sessions: everything Claude saw, and the original bytes of screenshots | Pruned by the `transcripts` job (30 days, 7 with a screenshot). Only recorded paths | keeps | removes the two folders |
| `~/Library/Logs/MacCommander/commanderd.log` | user · `0600` | JSON lines. Ids, kinds and timings; never dialog text, file names or secrets (helper OPS-06) | Rotated in process at 5 MB, 5 files (NFR-13) | removes | removes |
| `~/Library/Logs/MacCommander/helper.log` | user · `0600` | Same, from the helper | 2 MB, 3 files | removes | removes |
| `~/Library/Logs/MacCommander/launchd-commanderd.log`, `launchd-helper.log` | user · `0644` | Crash and panic output only. Normally empty | Each daemon truncates its own at start if over 1 MB | removes | removes |
| `~/Library/LaunchAgents/com.maccommander.commanderd.plist`, `com.maccommander.helper.plist` | user · `0644` | The two LaunchAgents (helper.md §8.1). Absolute paths filled in at install | Written by `install.sh` | removes | removes |
| `~/Applications/MacCommander/Commander.app`, `commanderd.app` | user · `0755` | The signed bundles | Replaced together on upgrade | removes | removes |
| `/Library/Application Support/MacCommander/quarantine/` and `q_<…>/` | **root:wheel · `0755`** | Moved root-owned items, mirroring original paths, original owner and mode kept (policy.md §5.2) | Created by a privileged batch. Never auto-deleted | **keeps.** The uninstaller prints the one `sudo rm -rf` line | same |
| `~/token` | user | The Discord bot token, **input only** | Read once by `commanderd discord import-token`, then deleted (SPEC §9.1) | n/a | n/a |
| `~/Library/Logs/DiagnosticReports/Commander-*.ips`, `commanderd-*.ips` | user · system | Crash reports. The crash watcher reads them | System-managed | keeps | keeps |

Also outside the folders: TCC grants (reset by `tccutil` at uninstall where it works), the self-signed signing certificate in the login keychain (removed only by `--purge-signing`, because losing it resets every grant), and the `tailscale serve` entries the installer recorded in `settings['install.tailscale']`.

---

## 7. Keychain items

### 7.1 Items Commander owns

Service names start with `com.maccommander.` (SPEC §12). Every item is a generic password in the **login keychain**, not synced (`kSecAttrSynchronizable = false`). The account is the fixed string `default`: the services already separate the items, and a macOS user name would add a personal identifier for no benefit.

| Service | Account | Holds | Required | Written by | Read by |
|---|---|---|---|---|---|
| `com.maccommander.discord-token` | `default` | The Discord bot token | For Discord | `commanderd discord import-token`: reads `~/token`, stores it, then deletes the file | `commanderd`, at gateway start and for REST calls. Kept in memory as a byte slice for the process lifetime; never logged, never in the audit log |
| `com.maccommander.dashboard` | `default` | The passphrase hash as a PHC string: `$argon2id$v=19$m=12288,t=3,p=1$…` (U16) | Yes | `commanderd` at setup, change and re-hash | `commanderd`, at login and step-up only |
| `com.maccommander.claude-oauth-token` | `default` | `CLAUDE_CODE_OAUTH_TOKEN` from `claude setup-token` | Only in setup-token mode | The Settings → Brain page | `commanderd`, at spawn. It goes to the child **only** as that one environment variable (brain.md §1.2). The day it was saved is in `settings['brain.login']` |
| `com.maccommander.anthropic-api-key` | `default` | An Anthropic API key | Only for the API backend (M7), when `ant auth login` is not used | Settings → Brain | `commanderd`, passed with `option.WithAPIKey`. **Never** an environment variable, never given to the CLI child (BR-02) |

**Access rules**
- Each item is created by `commanderd.app`, so its access-control list trusts that code signature (the stable self-signed certificate, SEC-01) and nothing else. The helper never reads a secret and has no entry in any ACL. The `security` command-line tool, other apps and the `claude` child would trigger a prompt, and the daemon's own T3 rule `T3_SELF` forbids Claude from asking for it.
- Secrets never go through argv. The Go binding is Security.framework through cgo, or `security` with the value on stdin (dashboard V7; **verify in M0**).
- A secret is held as `[]byte` and zeroed when replaced. It is never put in an `error`, a log field, an audit field, SSE, Discord, or a prompt (TL-18).
- Deleting an item: `commanderd secrets delete <name>`, and `make purge --purge-secrets` removes every service that starts with `com.maccommander.`.
- A rebuilt `commanderd.app` signed with the same certificate keeps access. A new certificate loses it; the daemon then reports "secret unreadable" rather than prompting, and the owner re-enters it (**verify in M0**).

### 7.2 Secrets that do not exist (by design)

| Candidate | Decision |
|---|---|
| **A session signing key** | None. Session ids are random and stored as SHA-256 in `web_sessions`; the CSRF token is stored in the session row. There is nothing to sign |
| **The MCP per-run token** | Not in the Keychain. It is 32 random bytes made at spawn, held in memory, written to `AS/brain/run/<run_id>/mcp.json` (`0600`) for the life of the process, and stored only as a SHA-256 in `brain_runs.mcp_token_sha256`, cleared at exit. It is revoked first when the process ends (BR-05) |
| **The setup code** | A `0600` file for 15 minutes (§6), not a Keychain item |
| **Tailscale credentials, the `tailnet_logins` list** | Not secrets. The list is config |

### 7.3 Never stored anywhere

- **The admin (sudo) password.** It exists in a fixed-size heap buffer (`secret.Buffer`) from the HTTP handler until the batch ends (at most 5 minutes), is written to `sudo -S` stdin, and is zeroed. It is not in the database, the Keychain, a file, a log, the audit log (which records only `ok|bad|timeout|not_admin` and a counter), SSE, Discord, a process argument, an environment variable, or any prompt (SPEC §7.4, PL-33).
- The passphrase itself, only its hash. Raw session ids, only their hash. The Discord interaction tokens beyond their 15-minute use.
- Claude Code's own login. It is the CLI's item in the Keychain, shared with compAIny and T3. Commander never reads it (T3_SECRETS); it asks `claude auth status` instead and stores neither email nor organization.
- Any `ant` profile (`~/.config/anthropic`): it is hidden from the child (brain.md §1.4) and never read.
- File contents, clipboard contents, screenshot pixels outside the 10-minute blob file and the CLI transcript, serial numbers, hardware or platform UUIDs, MAC addresses, Wi-Fi names, process arguments and environment, launch-item `EnvironmentVariables`, dialog field values, and message text that tripped the secret scanner (only its hash).

---

## 8. Memory and size budget

### 8.1 Database size after 1 year, default retention

Assumptions: 100 audit records a day (about 40 Claude tool calls, 10 actions at 4 records each, 20 others); 40 chat messages a day at 1.2 KB; 5 approvals a day with 2 items each. The audit estimate uses 900 bytes for a full record and 370 bytes for a compacted one (with its two indexes). Observe.md's metrics figures are used as given (25 bytes a row, "verify in M1").

| Table group | Basis | Size |
|---|---|---|
| `metrics_1m` | 46 series × 1,440 × 7 days = 464 k rows | 12 MB |
| `metrics_15m` | 64 × 96 × 90 = 553 k rows | 14 MB |
| `proc_top_15m`, `path_dict` | 115 k rows × 43 bytes | 5 MB |
| `audit` | 30 days × 100 × 900 B + 335 days × 100 × 370 B = 2.7 + 12.4 MB | 15 MB |
| `chat_messages` | 90 days × 40 × 1.2 KB | 4 MB |
| `approvals`, `approval_items`, `journal`, `discord_cards` | About 22 KB a day for 90 days, then about 3 KB a day to day 365 | 4 MB |
| `incidents`, `incident_events` | About 2 a day × 2.5 KB | 2 MB |
| `inventory_snapshots`, `inventory_changes` | Bodies: apps 80 KB, brew 25 KB, startup 15 KB, the rest about 35 KB, kept 30 days when changed; hash rows 14 sections × 365 × 100 B; changes 10 a day × 300 B | 6 MB |
| `storage_scans`, `storage_items`, `storage_size_cache`, `leftovers` | 10 scans × 2,000 rows × 160 B, plus caches | 4 MB |
| `brain_sessions`, `brain_runs` | 15 runs a day × 350 B | 2 MB |
| Everything else (`rules`, `notebook`, `dialogs`, `discord_*`, `web_sessions`, `auth_events`, `quarantine*`, `settings`) | | 2 MB |
| Free pages and B-tree slack | About 10% | 7 MB |
| **Total, typical** | | **about 77 MB** |

**Against NFR-10 (150 MB, U29).** The typical total is about half the limit. At a heavy 400 audit records a day the audit table is about 60 MB and the total about 125 MB, which still fits. The limit is reached at about 500 records a day. The size guard (§4.3) warns at 120 MB and reports the largest tables. Policy.md's note that logging every T0 call "likely exceeds 100 MB" is covered by this headroom. **Verify in M0 and M1** with real counts (§9, item 3).

**Disk, not memory.** Live database up to 150 MB, WAL 4 MiB, and backups: 4 weekly "essential" copies (about 40% of the live size) plus 2 full-size pre-migration copies. That is about 280 MB at the typical size and up to about 540 MB at the ceiling, all under `AS/`. Time Machine copies the database and backups (U35).

### 8.2 Memory

| Item | Steady state | Hard cap | How it is capped |
|---|---|---|---|
| Writer page cache | 1 to 2 MiB resident | 2 MiB | `cache_size = -2048` |
| Two reader caches | 0.3 to 0.5 MiB each, grown only while a dashboard history query runs | 0.5 MiB each | `cache_size = -512` |
| SQLite heap (statements, schema, sorter) | About 0.5 MiB | **8 MiB for everything SQLite allocates, caches included** | `hard_heap_limit`, with `soft_heap_limit` at 6 MiB |
| **Page cache, all three connections** | **about 2 to 3 MiB** | **3 MiB** | Above |
| WAL and `-shm` | Not resident. File cache only | 4 MiB file, 32 KiB `-shm` | `journal_size_limit`, checkpoint |
| Go-side row buffers | A flush is about 46 rows; a prune batch deletes without reading rows into Go; a dashboard query is capped at 2,000 points per series (PERF-06) | Under 1 MiB | Batch limits (§4.1) |

Total SQLite and store cost: **about 3 to 4 MiB of the 25 MB idle target (NFR-01)**, 8 MiB at the hard cap. U29 sets 2 MiB for the writer plus 1 MiB for the readers. With a C driver the cache is outside `GOMEMLIMIT`, which is why the cap is set inside SQLite.

---

## 9. Verify in M0

| # | Item | How |
|---|---|---|
| 1 | The bundled SQLite is 3.38 or newer. `STRICT`, generated columns, `json_valid`, `RETURNING`, `hard_heap_limit` and `VACUUM INTO` all work. `PRAGMA compile_options` shows JSON built in | Open the driver; run migration `0001` on an empty file |
| 2 | **Driver check (spike S4).** `mattn` (U30) against the memory targets; measure `modernc` and `ncruces` only if it misses. Idle heap, RSS and `phys_footprint` with this workload: a 60 MB database, 1-minute flush, one dashboard history query (2,000 points × 3 series), 30 minutes of idle after warm-up. Also build time and binary size. Check that a C driver's cache really stays under 3 MiB | S4 |
| 3 | Real audit growth: count records a day during a week of normal use (reads, actions, refusals), and measure bytes per full and per compacted record. Real size of `commander.db` after 7 days of rollups (observe.md M0 item 9, estimate 31 MB) | S5, then M1 |
| 4 | `mmap_size` 0 against 16 MiB: effect on resident size, `phys_footprint` and query latency | S4 |
| 5 | `synchronous = FULL` on the single writer: commit latency of an approval CAS plus journal insert, and whether `PRAGMA fullfsync` is needed for power-loss safety on APFS (policy.md M0 item 11) | S4 |
| 6 | `quick_check` time, and audit-chain verification time, on a synthetic year of data (100k audit rows, 1.2 M metric rows) | Generated fixture |
| 7 | The audit triggers: a redaction update and a compaction update pass, every other update fails, a delete passes only up to the newest checkpoint | Unit test in CI |
| 8 | A synthetic year through every prune job: batch time, WAL growth, and the p99 of a concurrent dashboard query (must stay under 50 ms), total window under 3 min | Generated fixture |
| 9 | `auto_vacuum = INCREMENTAL` set on a fresh file before the first table, and `incremental_vacuum(2000)` returns pages after a prune. Checkpoint does not starve while an SSE handler is open | S4 |
| 10 | Keychain from Go: no secret in argv, ACL limited to `commanderd.app`, access survives a rebuild signed with the same certificate and fails cleanly with a different one. The `~/token` import-and-delete flow | S2 |
| 11 | `VACUUM INTO` of a 75 MB database: time, peak RSS (must stay under the heap limit), and file mode of the copy (`0600`) | S4 |
| 12 | Generated column plus partial indexes on a STRICT table (`rules.action`, `journal_open`) are accepted and used by the planner (`EXPLAIN QUERY PLAN`) | CI |
| 13 | A failing migration rolls back fully, including DDL, and leaves `user_version` unchanged | CI |
| 14 | ULID generation is monotonic across a burst of 10,000 ids in one millisecond, and an `aud_` id round-trips `(at, seq)` | CI |

---

## 10. Notes for the spec owner

### 10.1 Resolved by decisions.md

These conflicts were settled in the decision log. data.md now follows them.

| Conflict (docs involved) | Decision |
|---|---|
| SPEC §12 `actions` and `dialog_rules` vs policy `audit`, `audit_fields`, `journal`; tools `act_`, `aud_`, `und_`; policy `answer` vs `answer_json` | U21: `journal` (`act_`), `audit` with folded payload columns, derived audit ids, `_json` column names. No `audit_fields`, no `und_` |
| Dialog rules and `rp_` proposals vs one rules table | U21: `rules` rows; a proposal has `status = 'proposed'` and a `rule_` id |
| Notebook ids `n_` (brain), `nb_` (dashboard), `mem_` (tools) | U21: `mem_` |
| Quarantine `q_<utc>_<hex>` vs `qtn_` | U21: `qtn_<ULID>` id, `q_<utc>_<hex>` folder name |
| policy approval states vs Discord card states; `last_seen_id` vs `discord_seen` | U21: policy's states on `approvals`; `discord_cards.state` derived; `discord_seen` the only cursor |
| Per-run limits (brain 5, policy 10 and 50, tools 3 and 25) | U22: `open_proposals_per_run = 5`, `batch_items = 25`. Policy's 10 and 50 stay as server caps |
| Notebook size 600 characters vs 2 KB; `approved` vs `reviewed` | U23: 600 characters, 200 entries, 32 KB; field `reviewed` |
| `sensitive_paths`, `screenshot_exclude`, `local_only_actions` as config | U24: `_extra` add-only keys; base lists in code |
| `shell_exec` audit output (SPEC, tools, policy) | U25: 1 MiB for 30 days, then 4 KiB head, 1 KiB tail and sha256 |
| `audit-anchors.log` in a folder `uninstall` removes | U26: `AS/audit-anchors.log` (§6) |
| Screenshot `max_px` 1280 vs 2560, `max_bytes` | U27: tool 320 to 1280, 400,000 bytes; helper hard caps 2560 and 1 MB |
| Passphrase hash location; theme in `localStorage` vs config | U28: Keychain; config wins |
| NFR-10 size and the 2 MB page cache | U29: 150 MB; 2 MiB writer plus 1 MiB readers (§8) |
| SQLite driver | U30: `mattn/go-sqlite3` (§2.1) |
| Quarantine growth | U32: never auto-purged; insight above 5 GB (`thresholds.quarantine_gb`) |
| `general.autonomy` with `autopilot` | U34: `observe` or `assist` only, seeds the stored mode once (§5.6) |
| Run folders after a crash; Time Machine | U35: swept at start; run, tmp and `AS/tmp` excluded; database and backups included (§6) |
| Keychain account name | Coordinator: `default` |

### 10.2 Still open

| # | Where | Quoted text | Issue and what data.md assumes |
|---|---|---|---|
| 1 | dashboard.md §5.7 | The setup code is printed "into `~/Library/Logs/MacCommander/`" | Logs rotate and outlive the 15-minute code. data.md writes the code only to `AS/setup-code` and the terminal, never to a log |
| 2 | SPEC §12 retention line | "1-minute rollups 7 days · 15-minute rollups 90 days · incidents and audit 1 year · chat copy 90 days · task transcripts 30 days" | Misses inventory, storage scans, approvals, journal, runs, dialogs, Discord and auth tables. SPEC should point to §4 |
| 3 | dashboard.md note 5 "no switch" vs `policy.protect_t3_projects` in config | The key exists in config | data.md: restart-only, writes an audit record and shows a banner; the dashboard cannot change it (`403 protected`) |
| 4 | policy.md `CardRev` vs discord.md `card_version` | Two names for one counter | data.md: column `approvals.card_rev`. One of the docs should rename |
| 5 | brain.md §3.6 `run_approval_limit` (5) | "Pending approvals per run \| 5" | U22 gives one open-proposal limit (5). data.md has no separate approvals key; brain.md should use `open_proposals_per_run` |
| 6 | dashboard and brain JSON show dollars | Cost fields as decimals | data.md stores micro-USD integers (no REAL). Convert at the API edge |
| 7 | observe.md metrics timestamps | `ts` in unix minutes and quarter hours | The one exception to unix-ms. data.md guards it with `CHECK (ts < 100000000)`. Other docs should state the unit beside each field |
