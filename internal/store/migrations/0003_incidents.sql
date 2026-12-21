-- 0003_incidents: generated from docs/spec/data.md §§3.4. Edit data.md first.


-- ### 3.4 Incidents (observe.md §5)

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
