-- 0008_web: generated from docs/spec/data.md §§3.11. Edit data.md first.


-- ### 3.11 Dashboard sign-in (dashboard.md §8)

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
