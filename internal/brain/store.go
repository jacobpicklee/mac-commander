package brain

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

const settingChatSession = "brain.chat_session_id"

// newUUID makes a lowercase UUID v4 (data.md §1.1: brain sessions are UUIDs).
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (m *Manager) loadChatSession(ctx context.Context) (string, error) {
	v, ok, err := m.d.DB.Setting(ctx, settingChatSession)
	if err != nil {
		return "", err
	}
	if ok {
		var s string
		if json.Unmarshal([]byte(v), &s) == nil && len(s) == 36 {
			m.mu.Lock()
			m.sessionID = s
			m.mu.Unlock()
			return s, nil
		}
	}
	return m.rotateChatSession(ctx, "")
}

// rotateChatSession closes the old session (if any) with reason and stores a new UUID.
func (m *Manager) rotateChatSession(ctx context.Context, closeReason string) (string, error) {
	now := m.d.Now().UnixMilli()
	m.mu.Lock()
	old := m.sessionID
	m.mu.Unlock()
	if old != "" && closeReason != "" {
		m.forgetEvents(ctx, old)
		_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_sessions SET state = 'closed', closed_at = ?, close_reason = ? WHERE id = ?`,
			now, closeReason, old)
	}
	sid := newUUID()
	b, _ := json.Marshal(sid)
	if err := m.d.DB.SetSetting(ctx, settingChatSession, string(b), now); err != nil {
		return "", err
	}
	m.mu.Lock()
	m.sessionID = sid
	m.mu.Unlock()
	return sid, nil
}

// ensureSession creates the brain_sessions row if needed and reports whether the
// session already has a transcript to resume (a run that finished a turn).
func (m *Manager) ensureSession(ctx context.Context, sid string) (resume bool, cum usageTotals, err error) {
	now := m.d.Now().UnixMilli()
	var state string
	var cumJSON sql.NullString
	err = m.d.DB.R.QueryRowContext(ctx, `SELECT state, cum_usage_json FROM brain_sessions WHERE id = ?`, sid).Scan(&state, &cumJSON)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = m.d.DB.W.ExecContext(ctx, `INSERT INTO brain_sessions(id, kind, state, backend, owner_started, login_mode, cwd_kind, created_at, last_used_at)
			VALUES(?, 'chat', 'active', 'cli', 1, ?, 'chat', ?, ?)`, sid, m.d.Cfg.Brain.LoginMode, now, now)
		return false, cum, err
	}
	if err != nil {
		return false, cum, err
	}
	if cumJSON.Valid {
		_ = json.Unmarshal([]byte(cumJSON.String), &cum)
	}
	var turns int
	_ = m.d.DB.R.QueryRowContext(ctx, `SELECT coalesce(sum(turns),0) FROM brain_runs WHERE session_id = ?`, sid).Scan(&turns)
	_, err = m.d.DB.W.ExecContext(ctx, `UPDATE brain_sessions SET state = 'active', last_used_at = ? WHERE id = ?`, now, sid)
	return turns > 0, cum, err
}

func (m *Manager) setSessionState(ctx context.Context, sid, state string) {
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_sessions SET state = ?, last_used_at = ? WHERE id = ? AND state <> 'closed'`,
		state, m.d.Now().UnixMilli(), sid)
}

func (m *Manager) saveSessionUsage(ctx context.Context, sid string, cum usageTotals) {
	b, _ := json.Marshal(cum)
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_sessions SET cum_usage_json = ?, last_used_at = ? WHERE id = ?`,
		string(b), m.d.Now().UnixMilli(), sid)
}

func (m *Manager) insertRun(ctx context.Context, p *proc, model, effort string) error {
	_, err := m.d.DB.W.ExecContext(ctx, `INSERT INTO brain_runs(id, session_id, backend, trigger, priority, unattended, model, effort,
		state, started_at, mcp_token_sha256) VALUES(?, ?, 'cli', ?, 1, 0, ?, ?, ?, ?, ?)`,
		p.runID, p.sessionID, p.trigger, model, effort, stSpawning, p.started.UnixMilli(), p.tokenHash[:])
	return err
}

func (m *Manager) runState(ctx context.Context, p *proc, state string) {
	p.state = state
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_runs SET state = ? WHERE id = ?`, state, p.runID)
}

func (m *Manager) runUsage(ctx context.Context, p *proc) {
	u := p.cum.sub(p.cumBase)
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_runs SET turns = ?, input_tokens = ?, output_tokens = ?, cache_read_tokens = ?,
		cache_write_tokens = ?, cost_microusd = ?, tool_calls = ?, rss_peak_kib = ? WHERE id = ?`,
		p.turns, max(u.In, 0), max(u.Out, 0), max(u.CacheRead, 0), max(u.CacheWrite, 0), max(u.CostMicro, 0),
		p.rs.Calls(), int64(p.rssPeak/1024), p.runID)
}

func (m *Manager) closeRun(ctx context.Context, p *proc, state, endReason, terminal, errClass string, maxRSSk int64) {
	var mr any
	if maxRSSk > 0 {
		mr = maxRSSk
	}
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_runs SET state = ?, ended_at = ?, end_reason = ?, terminal_reason = coalesce(?, terminal_reason),
		error_class = coalesce(?, error_class), maxrss_kib = ?, mcp_token_sha256 = NULL WHERE id = ?`,
		state, m.d.Now().UnixMilli(), nzs(endReason), nzs(terminal), nzs(errClass), mr, p.runID)
}

func (m *Manager) setRunTerminal(ctx context.Context, p *proc, terminal, errClass string) {
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_runs SET terminal_reason = coalesce(?, terminal_reason), error_class = coalesce(?, error_class) WHERE id = ?`,
		nzs(terminal), nzs(errClass), p.runID)
}

// recoverStale closes run rows left open by a previous daemon and makes their sessions
// dormant (the processes and tokens died with it).
func (m *Manager) recoverStale(ctx context.Context) {
	now := m.d.Now().UnixMilli()
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_runs SET state = 'crashed', ended_at = ?, end_reason = 'crash', mcp_token_sha256 = NULL
		WHERE state NOT IN ('exited','crashed','refused')`, now)
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE brain_sessions SET state = 'dormant' WHERE state = 'active'`)
}

func (m *Manager) insertChat(ctx context.Context, sid, runID, role, source, text string) (int64, error) {
	res, err := m.d.DB.W.ExecContext(ctx, `INSERT INTO chat_messages(session_id, run_id, role, source, text, created_at) VALUES(?,?,?,?,?,?)`,
		sid, nzs(runID), role, source, text, m.d.Now().UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (m *Manager) updateChat(ctx context.Context, id int64, text string) {
	_, _ = m.d.DB.W.ExecContext(ctx, `UPDATE chat_messages SET text = ? WHERE id = ?`, text, id)
}

func nzs(s string) any {
	if s == "" {
		return nil
	}
	return s
}
