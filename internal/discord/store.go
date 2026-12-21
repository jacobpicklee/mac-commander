package discord

import (
	"context"
	"database/sql"
	"strconv"
	"time"
)

// SQLite access for the discord_* tables (data.md §3.10). All writes go through DB.W.

func i64(id string) int64 { n, _ := strconv.ParseInt(id, 10, 64); return n }
func sid(n int64) string  { return strconv.FormatInt(n, 10) }

type storedState struct {
	guildID, channelID, channelName string
	hash                            []byte
}

func (b *Bot) loadState(ctx context.Context) (storedState, bool) {
	var s storedState
	var g, c sql.NullInt64
	var name sql.NullString
	err := b.d.DB.R.QueryRowContext(ctx,
		`SELECT guild_id, channel_id, channel_name, commands_hash FROM discord_state WHERE id = 1`).
		Scan(&g, &c, &name, &s.hash)
	if err != nil {
		return s, false
	}
	if g.Valid {
		s.guildID = sid(g.Int64)
	}
	if c.Valid {
		s.channelID = sid(c.Int64)
	}
	s.channelName = name.String
	return s, true
}

// saveState upserts the single discord_state row. A nil hash keeps the stored one.
func (b *Bot) saveState(ctx context.Context, guild, channel, name, boot string, hash []byte) error {
	var ch any
	if channel != "" {
		ch = i64(channel)
	}
	_, err := b.d.DB.W.ExecContext(ctx, `
INSERT INTO discord_state (id, guild_id, channel_id, channel_name, bootstrap, commands_hash, updated_at)
VALUES (1, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET guild_id = excluded.guild_id, channel_id = excluded.channel_id,
  channel_name = excluded.channel_name, bootstrap = excluded.bootstrap,
  commands_hash = COALESCE(excluded.commands_hash, commands_hash), updated_at = excluded.updated_at`,
		i64(guild), ch, name, boot, hash, b.d.Now().UnixMilli())
	return err
}

// setBootstrap changes only the bootstrap column.
func (b *Bot) setBootstrap(ctx context.Context, boot string) {
	_, _ = b.d.DB.W.ExecContext(ctx,
		`UPDATE discord_state SET bootstrap = ?, updated_at = ? WHERE id = 1`, boot, b.d.Now().UnixMilli())
}

func (b *Bot) lastSeen(ctx context.Context, ch string) (string, bool) {
	b.curMu.Lock()
	if v, ok := b.cursors[ch]; ok {
		b.curMu.Unlock()
		return v, true
	}
	b.curMu.Unlock()
	var n int64
	if err := b.d.DB.R.QueryRowContext(ctx, `SELECT last_id FROM discord_seen WHERE channel_id = ?`, i64(ch)).Scan(&n); err != nil {
		return "", false
	}
	id := sid(n)
	b.curMu.Lock()
	b.cursors[ch] = id
	b.curMu.Unlock()
	return id, true
}

// markSeen advances the cursor for ch to id (never backwards).
func (b *Bot) markSeen(ctx context.Context, ch, id string) {
	b.curMu.Lock()
	if cur, ok := b.cursors[ch]; ok && !idLess(cur, id) {
		b.curMu.Unlock()
		return
	}
	b.cursors[ch] = id
	b.curMu.Unlock()
	_, err := b.d.DB.W.ExecContext(ctx, `
INSERT INTO discord_seen (channel_id, last_id, updated_at) VALUES (?, ?, ?)
ON CONFLICT(channel_id) DO UPDATE SET last_id = MAX(last_id, excluded.last_id), updated_at = excluded.updated_at`,
		i64(ch), i64(id), b.d.Now().UnixMilli())
	if err != nil {
		b.log.Warn("discord.seen_write_failed", "err", err)
	}
}

func (b *Bot) resetCursors(ctx context.Context) {
	b.curMu.Lock()
	b.cursors = map[string]string{}
	b.curMu.Unlock()
	_, _ = b.d.DB.W.ExecContext(ctx, `DELETE FROM discord_seen`)
}

// upsertThread records a thread whose parent is our channel.
func (b *Bot) upsertThread(ctx context.Context, id, parent, name, state, incident string) {
	now := b.d.Now().UnixMilli()
	exec := func(inc any) error {
		_, err := b.d.DB.W.ExecContext(ctx, `
INSERT INTO discord_threads (thread_id, parent_id, incident_id, state, name, created_at, last_active_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(thread_id) DO UPDATE SET state = excluded.state, name = COALESCE(excluded.name, name),
  incident_id = COALESCE(excluded.incident_id, incident_id), last_active_at = excluded.last_active_at`,
			i64(id), i64(parent), inc, state, nullStr(name), now, now)
		return err
	}
	var inc any
	if incident != "" {
		inc = incident
	}
	if err := exec(inc); err != nil && inc != nil {
		_ = exec(nil) // the incident row may not exist yet (foreign key)
	}
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// threadIDs returns the threads to catch up: active ones, ones of unresolved incidents, and
// ones active in the last 7 days (DC-33).
func (b *Bot) threadIDs(ctx context.Context) []string {
	rows, err := b.d.DB.R.QueryContext(ctx, `
SELECT t.thread_id FROM discord_threads t LEFT JOIN incidents i ON i.id = t.incident_id
WHERE t.state != 'deleted' AND (t.state = 'active' OR t.last_active_at > ? OR (i.id IS NOT NULL AND i.state NOT IN ('resolved','dismissed')))`,
		b.d.Now().Add(-7*24*time.Hour).UnixMilli())
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var n int64
		if rows.Scan(&n) == nil {
			ids = append(ids, sid(n))
		}
	}
	return ids
}

// threadForIncident finds the thread (= alert message) of an incident.
func (b *Bot) threadForIncident(ctx context.Context, incident string) (string, bool) {
	var n int64
	err := b.d.DB.R.QueryRowContext(ctx, `SELECT thread_id FROM discord_threads WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1`, incident).Scan(&n)
	if err != nil {
		return "", false
	}
	return sid(n), true
}

// sqlIdentifyLog is the ring of identify timestamps (DC-08).
type sqlIdentifyLog struct{ b *Bot }

func (l sqlIdentifyLog) Count(since time.Time) int {
	var n int
	_ = l.b.d.DB.R.QueryRow(`SELECT count(*) FROM discord_identify_log WHERE at > ?`, since.UnixMilli()).Scan(&n)
	return n
}

func (l sqlIdentifyLog) Add(at time.Time) {
	_, _ = l.b.d.DB.W.Exec(`INSERT OR IGNORE INTO discord_identify_log (at) VALUES (?)`, at.UnixMilli())
	_, _ = l.b.d.DB.W.Exec(`DELETE FROM discord_identify_log WHERE at < ?`, at.Add(-24*time.Hour).UnixMilli())
}

// memIdentifyLog is the in-memory version used in tests.
type memIdentifyLog struct{ at []time.Time }

func (l *memIdentifyLog) Count(since time.Time) int {
	n := 0
	for _, t := range l.at {
		if t.After(since) {
			n++
		}
	}
	return n
}
func (l *memIdentifyLog) Add(at time.Time) { l.at = append(l.at, at) }
