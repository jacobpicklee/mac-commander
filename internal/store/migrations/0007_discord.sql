-- 0007_discord: generated from docs/spec/data.md §§3.10. Edit data.md first.


-- ### 3.10 Discord (discord.md §3.2, §3.4, §5.4, §6.3, §9)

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
