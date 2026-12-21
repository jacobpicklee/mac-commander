-- 0002_inventory: generated from docs/spec/data.md §§3.3. Edit data.md first.


-- ### 3.3 Inventory, leftovers, storage (observe.md §3, §4, §7)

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
