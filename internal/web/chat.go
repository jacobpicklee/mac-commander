package web

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"maccommander/internal/app"
)

// ---- chat ----

func msgRef(id int64) string { return "msg_" + strconv.FormatInt(id, 10) }

func parseMsgRef(v string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimPrefix(v, "msg_"), 10, 64)
	return n, err == nil && n >= 0
}

func (s *Server) handleChatList(w http.ResponseWriter, r *http.Request, _ *session) {
	q := r.URL.Query()
	var before int64
	for _, v := range []string{q.Get("before"), q.Get("cursor")} {
		if v != "" {
			n, ok := parseMsgRef(v)
			if !ok {
				writeErrField(w, 422, "validation", "Bad cursor.", "before")
				return
			}
			before = n
			break
		}
	}
	limit := pageLimit(q.Get("limit"))
	rows, err := s.d.DB.R.QueryContext(r.Context(), `SELECT id, role, source, text, run_id, created_at FROM chat_messages
		WHERE incident_id IS NULL AND (? = 0 OR id < ?) ORDER BY id DESC LIMIT ?`, before, before, limit+1)
	if err != nil {
		internalErr(w, s.log, "chat list", err)
		return
	}
	defer rows.Close()
	type msg struct {
		ID     string  `json:"id"`
		Role   string  `json:"role"`
		Source string  `json:"source"`
		Text   string  `json:"text"`
		TS     string  `json:"ts"`
		Status string  `json:"status"`
		RunID  *string `json:"run_id"`
	}
	items := make([]msg, 0, limit)
	var oldest int64
	more := false
	for rows.Next() {
		var id, at int64
		var role, source, text string
		var run sql.NullString
		if err := rows.Scan(&id, &role, &source, &text, &run, &at); err != nil {
			internalErr(w, s.log, "chat list", err)
			return
		}
		if len(items) >= limit {
			more = true
			break
		}
		m := msg{ID: msgRef(id), Text: text, TS: isoMs(at), Status: "done"}
		switch role {
		case "owner":
			m.Role = "user"
		case "claude":
			m.Role = "assistant"
		default:
			m.Role = "system"
		}
		if source == "dashboard" {
			m.Source = "web"
		} else {
			m.Source = source
		}
		if run.Valid {
			m.RunID = &run.String
		}
		oldest = id
		items = append(items, m)
	}
	if err := rows.Err(); err != nil {
		internalErr(w, s.log, "chat list", err)
		return
	}
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 { // oldest first within the page
		items[i], items[j] = items[j], items[i]
	}
	var next any
	if more {
		next = msgRef(oldest)
	}
	writeJSON(w, 200, map[string]any{"items": items, "next": next})
}

// brainErr maps the brain's sentinel errors.
func (s *Server) brainErr(w http.ResponseWriter, what string, err error) {
	switch {
	case errors.Is(err, app.ErrPaused):
		writeErr(w, 409, "paused", "Commander is paused. Resume first.")
	case errors.Is(err, app.ErrUnavailable):
		b := s.d.State.Brain()
		writeDetailErr(w, 503, "brain_unavailable", "The brain is not available right now.",
			map[string]any{"retry_at": b.RetryAt, "reason": b.Reason})
	default:
		internalErr(w, s.log, what, err)
	}
}

func (s *Server) rememberChat(clientID, runID string) {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	if len(s.chatFIFO) >= 64 {
		delete(s.chatSeen, s.chatFIFO[0])
		s.chatFIFO = s.chatFIFO[1:]
	}
	s.chatSeen[clientID] = runID
	s.chatFIFO = append(s.chatFIFO, clientID)
}

func (s *Server) handleChatSend(w http.ResponseWriter, r *http.Request, _ *session) {
	var b struct {
		Text     string `json:"text"`
		ClientID string `json:"client_id"`
	}
	if !readJSON(w, r, chatMax+2<<10, &b) {
		return
	}
	if len(b.Text) > chatMax {
		writeErr(w, 413, "too_large", "Messages are limited to 32 KB.")
		return
	}
	text := strings.TrimSpace(b.Text)
	if text == "" {
		writeErrField(w, 422, "validation", "Write something first.", "text")
		return
	}
	if len(b.ClientID) > 64 {
		writeErrField(w, 422, "validation", "client_id is too long.", "client_id")
		return
	}
	if text == "/new" {
		s.handleChatNew(w, r, nil)
		return
	}
	if b.ClientID != "" {
		s.chatMu.Lock()
		run, dup := s.chatSeen[b.ClientID]
		s.chatMu.Unlock()
		if dup { // a retry of a message already queued
			writeJSON(w, 202, map[string]any{"id": nil, "run_id": nilIfEmpty(run), "client_id": b.ClientID, "duplicate": true})
			return
		}
	}
	if s.brain == nil {
		s.brainErr(w, "chat", app.ErrUnavailable)
		return
	}
	// The brain stores the chat_messages row and publishes chat.message; the web layer does neither.
	run, err := s.brain.Send(r.Context(), app.OwnerMessage{Channel: "dashboard", Text: text})
	if err != nil {
		s.brainErr(w, "chat send", err)
		return
	}
	if b.ClientID != "" {
		s.rememberChat(b.ClientID, run)
	}
	writeJSON(w, 202, map[string]any{"id": nil, "run_id": nilIfEmpty(run), "client_id": nilIfEmpty(b.ClientID)})
}

func nilIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func (s *Server) handleChatNew(w http.ResponseWriter, r *http.Request, _ *session) {
	if s.brain == nil {
		s.brainErr(w, "chat new", app.ErrUnavailable)
		return
	}
	if err := s.brain.NewSession(r.Context()); err != nil {
		s.brainErr(w, "chat new", err)
		return
	}
	writeJSON(w, 200, map[string]any{"session": nil, "ok": true})
}

func (s *Server) handleBrainStop(w http.ResponseWriter, r *http.Request, _ *session) {
	if s.brain == nil {
		s.brainErr(w, "brain stop", app.ErrUnavailable)
		return
	}
	run := s.d.State.Brain().RunID
	if err := s.brain.Stop(r.Context(), "dashboard"); err != nil {
		s.brainErr(w, "brain stop", err)
		return
	}
	if run == nil {
		writeJSON(w, 200, map[string]any{"run_id": nil})
		return
	}
	writeJSON(w, 202, map[string]any{"run_id": *run})
}

// ---- mode ----

type modeDoc struct {
	Mode     string  `json:"mode"`
	Previous string  `json:"previous,omitempty"`
	By       string  `json:"by,omitempty"`
	PausedBy *string `json:"paused_by"`
}

func (s *Server) modeDoc() modeDoc {
	m := s.d.State.Mode()
	return modeDoc{m.Mode, m.Previous, m.By, m.PausedBy}
}

func (s *Server) handleModeGet(w http.ResponseWriter, r *http.Request, _ *session) {
	writeJSON(w, 200, s.modeDoc())
}

func (s *Server) handleModeSet(w http.ResponseWriter, r *http.Request, se *session) {
	var b struct {
		Mode string `json:"mode"`
	}
	if !readJSON(w, r, 1<<10, &b) {
		return
	}
	ctx := r.Context()
	switch b.Mode {
	case app.ModePaused:
		if err := app.Pause(ctx, s.d, "dashboard"); err != nil {
			internalErr(w, s.log, "pause", err)
			return
		}
	case app.ModeObserve, app.ModeAssist, app.ModeAutopilot:
		if b.Mode == app.ModeAutopilot && !se.steppedUp(s.d.Now()) {
			writeErr(w, 403, "stepup_required", "Enter your passphrase again to turn on Autopilot.")
			return
		}
		if err := app.SetMode(ctx, s.d, b.Mode, "dashboard"); err != nil {
			internalErr(w, s.log, "set mode", err)
			return
		}
		if app.Paused(s.d) { // choosing a mode while paused means: resume into it
			if err := app.Resume(ctx, s.d, "dashboard"); err != nil {
				internalErr(w, s.log, "resume", err)
				return
			}
		}
	default:
		writeErrField(w, 422, "validation", "mode must be paused, observe, assist or autopilot.", "mode")
		return
	}
	writeJSON(w, 200, s.modeDoc())
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request, _ *session) {
	if err := app.Pause(r.Context(), s.d, "dashboard"); err != nil {
		internalErr(w, s.log, "pause", err)
		return
	}
	writeJSON(w, 200, s.modeDoc())
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request, _ *session) {
	if err := app.Resume(r.Context(), s.d, "dashboard"); err != nil {
		internalErr(w, s.log, "resume", err)
		return
	}
	writeJSON(w, 200, s.modeDoc())
}
