-- 0005_dialogs: generated from docs/spec/data.md §§3.8. Edit data.md first.


-- ### 3.8 Dialogs (helper.md §3)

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
