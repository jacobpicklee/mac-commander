package brain

// Daemon facts for Claude: <commander_event> delivery (policy.md §4.7, tools.md TL-04,
// PL-24). The brain manager implements app.EventSink.
//
// What reaches Claude is exactly one element per event:
//
//	<commander_event kind="approval_resolved">{...JSON...}</commander_event>
//
// Only this file writes that tag. Everything inside is JSON; untrusted strings are
// sanitized and the reserved tags (and their lookalikes) are escaped, so no name, log line
// or owner_text can close the element or open another.
//
// Delivery (policy.md §4.7):
//
//	the chat session, process alive         one new user turn once the current turn ends
//	the chat session, process reaped        the process is resumed with the event
//	a session nobody is attending           stored; prepended to the next owner-started turn
//	while paused (or degraded)              stored; delivered after Resume
//
// Events are kept in settings under brain.events.<session id>: a JSON list of at most 50,
// oldest dropped first, each at most maxEventBytes. A stored event is what the brain
// delivers from, so a crash between the executor's call and the turn loses nothing.
//
// A turn made of events has no owner message. Its replies carry turn_id "evt_…", a null
// reply_to and an "event" object {"kinds":[…],"via":"dashboard|discord"}. They go to the
// dashboard like every chat message. via is the channel the owner answered from (the
// body's decided_via or channel field); the Discord replier may post a reply of such a
// turn when via is "discord" and must ignore it otherwise.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"maccommander/internal/app"
	"maccommander/internal/tools"
)

const (
	maxStoredEvents = 50
	maxEventBytes   = 16 << 10
	settingEvents   = "brain.events." // + session id
)

// ErrNoSession is returned for an event whose session is unknown or closed.
var ErrNoSession = errors.New("brain: no such open session")

var _ app.EventSink = (*Manager)(nil)

var kindRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// storedEvent is one delivered-or-waiting event.
type storedEvent struct {
	Kind string `json:"kind"`
	Via  string `json:"via,omitempty"`
	At   int64  `json:"at"` // unix ms
	Text string `json:"text"`
}

// eventText renders one event: the element, and the channel the owner answered from.
func eventText(kind string, body any, home string) (text, via string, err error) {
	if !kindRe.MatchString(kind) {
		return "", "", fmt.Errorf("brain: bad event kind %q", safeWord(kind))
	}
	var raw []byte
	switch b := body.(type) {
	case nil:
		raw = []byte("{}")
	case json.RawMessage:
		raw = b
	case []byte:
		raw = b
	default:
		if raw, err = json.Marshal(body); err != nil {
			return "", "", fmt.Errorf("brain: event body: %w", err)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", "", fmt.Errorf("brain: event body is not JSON: %w", err)
	}
	if m, ok := v.(map[string]any); ok {
		for _, k := range []string{"decided_via", "via", "channel"} {
			if s, _ := m[k].(string); s == "dashboard" || s == "discord" {
				via = s
				break
			}
		}
	}
	sanitizeUntrusted(v, home)
	out, err := encodeJSON(v)
	if err != nil {
		return "", "", err
	}
	if len(out) > maxEventBytes {
		// Too large to carry: keep the scalar fields (ids, states, times) and say so.
		small := map[string]any{"truncated": true}
		if m, ok := v.(map[string]any); ok {
			for k, x := range m {
				switch x.(type) {
				case string, json.Number, bool:
					small[k] = x
				}
			}
		}
		if out, err = encodeJSON(small); err != nil || len(out) > maxEventBytes {
			out = []byte(`{"truncated":true}`)
		}
	}
	out = tools.EscapeReserved(out) // PL-24
	return `<commander_event kind="` + kind + `">` + string(out) + `</commander_event>`, via, nil
}

func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// sanitizeUntrusted cleans every string under an "untrusted" key, at any depth: control
// characters, ANSI, bidi and zero-width characters out, the home folder as "~", a length cut.
func sanitizeUntrusted(v any, home string) {
	var walk func(v any, under bool) any
	walk = func(v any, under bool) any {
		switch t := v.(type) {
		case string:
			if under {
				return tools.SanitizeString(t, home, tools.MaxUntrustedChars)
			}
		case []any:
			for i := range t {
				t[i] = walk(t[i], under)
			}
		case map[string]any:
			for k, x := range t {
				t[k] = walk(x, under || k == "untrusted")
			}
		}
		return v
	}
	walk(v, false)
}

// ---- DeliverEvent --------------------------------------------------------------------

// DeliverEvent tells a Claude session about a daemon fact (app.EventSink). It returns once
// the event is stored; the chat session is woken to run it unless paused.
func (m *Manager) DeliverEvent(ctx context.Context, sessionID, kind string, body any) error {
	text, via, err := eventText(kind, body, m.d.Paths.Home)
	if err != nil {
		return err
	}
	if sessionID == "" {
		return ErrNoSession
	}
	chat := sessionID == m.ChatSessionID()
	if !chat {
		var state string
		err := m.d.DB.R.QueryRowContext(ctx, `SELECT state FROM brain_sessions WHERE id = ?`, sessionID).Scan(&state)
		if err != nil || state == "closed" || state == "pruned" {
			return ErrNoSession
		}
	}
	ev := storedEvent{Kind: kind, Via: via, At: m.d.Now().UnixMilli(), Text: text}
	if err := m.appendEvents(ctx, sessionID, ev); err != nil {
		return err
	}
	if chat && !app.Paused(m.d) {
		select {
		case m.evWake <- struct{}{}:
		default:
		}
	}
	return nil
}

// ---- storage -------------------------------------------------------------------------

func (m *Manager) readEventsLocked(ctx context.Context, sid string) []storedEvent {
	v, ok, err := m.d.DB.Setting(ctx, settingEvents+sid)
	if err != nil || !ok {
		return nil
	}
	var evs []storedEvent
	if json.Unmarshal([]byte(v), &evs) != nil {
		return nil
	}
	return evs
}

func (m *Manager) writeEventsLocked(ctx context.Context, sid string, evs []storedEvent) error {
	if len(evs) == 0 {
		_, err := m.d.DB.W.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, settingEvents+sid)
		return err
	}
	b, err := json.Marshal(evs)
	if err != nil {
		return err
	}
	return m.d.DB.SetSetting(ctx, settingEvents+sid, string(b), m.d.Now().UnixMilli())
}

// appendEvents adds events for sid, dropping the oldest beyond maxStoredEvents.
func (m *Manager) appendEvents(ctx context.Context, sid string, add ...storedEvent) error {
	m.evMu.Lock()
	defer m.evMu.Unlock()
	evs := append(m.readEventsLocked(ctx, sid), add...)
	if len(evs) > maxStoredEvents {
		evs = evs[len(evs)-maxStoredEvents:]
	}
	if err := m.writeEventsLocked(ctx, sid, evs); err != nil {
		return err
	}
	if sid == m.ChatSessionID() {
		m.chatEvN = len(evs)
	}
	return nil
}

// takeEvents removes and returns the stored events of sid, oldest first.
func (m *Manager) takeEvents(ctx context.Context, sid string) []storedEvent {
	m.evMu.Lock()
	defer m.evMu.Unlock()
	evs := m.readEventsLocked(ctx, sid)
	if len(evs) == 0 {
		return nil
	}
	if err := m.writeEventsLocked(ctx, sid, nil); err != nil {
		m.d.Log.Error("brain: clearing stored events", "err", err)
		return nil
	}
	if sid == m.ChatSessionID() {
		m.chatEvN = 0
	}
	return evs
}

// forgetEvents deletes the events of a session that is going away.
func (m *Manager) forgetEvents(ctx context.Context, sid string) {
	if sid == "" {
		return
	}
	m.evMu.Lock()
	defer m.evMu.Unlock()
	_ = m.writeEventsLocked(ctx, sid, nil)
	m.chatEvN = 0
}

func (m *Manager) storedChatEvents() int {
	m.evMu.Lock()
	defer m.evMu.Unlock()
	return m.chatEvN
}

// StoredEvents is how many events wait for sid (tests, status).
func (m *Manager) StoredEvents(ctx context.Context, sid string) int {
	m.evMu.Lock()
	defer m.evMu.Unlock()
	return len(m.readEventsLocked(ctx, sid))
}

func eventTexts(evs []storedEvent) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.Text
	}
	return out
}

// ---- the loop's side -----------------------------------------------------------------

// newEventTurn makes the turn that delivers evs (no owner message).
func (m *Manager) newEventTurn(evs []storedEvent) turnReq {
	t := turnReq{isEvent: true, turnID: "evt_" + strings.ReplaceAll(newUUID(), "-", "")[:16], channel: "dashboard", at: m.d.Now()}
	m.mergeEvents(&t, evs)
	return t
}

func (m *Manager) mergeEvents(t *turnReq, evs []storedEvent) {
	for _, e := range evs {
		t.events = append(t.events, e.Text)
		t.evKinds = append(t.evKinds, e.Kind)
		if e.Via != "" {
			t.via = e.Via // the latest answer decides the routing hint
			t.channel = e.Via
		}
	}
	if n := len(t.events); n > maxStoredEvents {
		t.events, t.evKinds = t.events[n-maxStoredEvents:], t.evKinds[len(t.evKinds)-maxStoredEvents:]
	}
}

// flushEvents moves the stored events of the chat session into a turn when nothing stops
// them: not paused, not degraded, and no owner message waiting (that one carries them).
// It does not pump.
func (m *Manager) flushEvents(ctx context.Context) {
	if m.paused || m.storedChatEvents() == 0 || m.currentDegraded() != nil {
		return
	}
	for _, t := range m.pending {
		if !t.isEvent {
			return
		}
	}
	m.mu.Lock()
	sid := m.sessionID
	m.mu.Unlock()
	evs := m.takeEvents(ctx, sid)
	if len(evs) == 0 {
		return
	}
	if n := len(m.pending); n > 0 && m.pending[n-1].isEvent {
		m.mergeEvents(&m.pending[n-1], evs)
		return
	}
	m.pending = append(m.pending, m.newEventTurn(evs))
}

// restoreEventTurn puts an unstarted event turn's events back in the store.
func (m *Manager) restoreEventTurn(ctx context.Context, t turnReq) {
	sid := m.ChatSessionID()
	evs := make([]storedEvent, len(t.events))
	now := m.d.Now().UnixMilli()
	for i, text := range t.events {
		k := ""
		if i < len(t.evKinds) {
			k = t.evKinds[i]
		}
		evs[i] = storedEvent{Kind: k, Via: t.via, At: now, Text: text}
	}
	if err := m.appendEvents(ctx, sid, evs...); err != nil {
		m.d.Log.Error("brain: storing events", "err", err)
	}
}

// turnText is the text written to the CLI for turn t: stored events, then the owner's
// message (if any).
func turnText(t turnReq, carried []storedEvent) string {
	parts := append(eventTexts(carried), t.events...)
	if !t.isEvent {
		parts = append(parts, ownerEnvelope(t.channel, t.text, t.at))
	}
	return strings.Join(parts, "\n")
}
