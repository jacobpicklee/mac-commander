-- 0004_policy: generated from docs/spec/data.md §§3.5, 3.6, 3.7. Edit data.md first.


-- ### 3.5 Approvals, executor journal, audit (policy.md §4, §9)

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


-- ### 3.6 Quarantine, questions, protected set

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


-- ### 3.7 Rules and notebook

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
