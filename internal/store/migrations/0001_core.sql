-- 0001_core: generated from docs/spec/data.md §§3.1, 3.2. Edit data.md first.


-- ### 3.1 Settings and counters

CREATE TABLE settings (                 -- runtime state that is not in config.toml (§3.1 keys below)
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL CHECK (json_valid(value)),
  updated_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE counters (                 -- monotonic counters that must survive pruning
  name  TEXT PRIMARY KEY,               -- 'incident.number'
  value INTEGER NOT NULL
) STRICT, WITHOUT ROWID;


-- ### 3.2 Metrics (observe.md §2)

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
