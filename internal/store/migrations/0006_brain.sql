-- 0006_brain: generated from docs/spec/data.md §§3.9. Edit data.md first.


-- ### 3.9 Brain: sessions, runs, usage, chat (brain.md §3, §4, §9)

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
