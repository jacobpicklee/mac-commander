package web

// Server-sent events (dashboard.md §6).
//
// CLIENT CONTRACT (for the frontend):
//
//	GET /api/stream?visible=1&page=overview&last=<id>
//	    visible  "0" opens the stream as hidden (default "1": a new tab is visible).
//	    page     the current page name; only "processes" receives `procs` events.
//	    last     same as the Last-Event-ID header (a new EventSource cannot set headers).
//
// The first lines are `retry: 3000`, then `event: hello` {sid, boot_id, server_time,
// version, last_id}. `sid` identifies the stream for the hint call below.
//
// VIEWER COUNT / VISIBILITY (§6.3): a stream counts as a viewer (d.State.AddViewer, which
// puts the collectors on the 2 s cadence) only while the client says it is visible. On every
// visibilitychange or page change the client sends
//
//	POST /api/stream/hint   {"sid":"s_...","visible":true|false,"page":"processes","procs_limit":25}
//	-> 204 (404 for an unknown sid). Fields other than sid are optional.
//
// A hidden stream gets `metrics` at most once per 15 s and holds `chat.delta` and `activity`
// for up to 15 s (then sends them in order); discrete events (approval, incident, mode, brain,
// toast, chat.done, ...) still arrive at once. Becoming visible flushes everything held.
//
// Events: hello, hb (every 15 s idle), metrics, procs, and the bus's replayable events with
// `id:`. `resync {reason:"buffer_overflow"|"too_old"}` means refetch /api/snapshot;
// `auth {reason}` means the session ended (the stream then closes).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/ids"
)

const (
	queueSize     = 64
	hbEvery       = 15 * time.Second
	recheckEvery  = 30 * time.Second // SSE-08: independent of events, never reset by them
	hiddenEvery   = 15 * time.Second
	visibleHold   = 100 * time.Millisecond // coalescing window for chat.delta and activity
	writeDeadline = 10 * time.Second
	maxHeld       = 64
)

type stream struct {
	sid     string
	sess    [32]byte
	channel string
	born    time.Time

	visible atomic.Bool
	procs   atomic.Bool // page == "processes"
	wake    chan struct{}
	kick    chan string

	vmu     sync.Mutex
	release func() // viewer release while visible
	viewer  func() func()
}

func (st *stream) setVisible(v bool) {
	st.vmu.Lock()
	switch {
	case v && st.release == nil:
		st.release = st.viewer()
	case !v && st.release != nil:
		st.release()
		st.release = nil
	}
	st.vmu.Unlock()
	st.visible.Store(v)
	select {
	case st.wake <- struct{}{}:
	default:
	}
}

func (st *stream) close() { st.setVisible(false) }

func (st *stream) kickNB(reason string) {
	select {
	case st.kick <- reason:
	default:
	}
}

func (s *Server) addStream(st *stream) bool {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	if len(s.streams) >= maxStreams {
		var oldest *stream
		for _, x := range s.streams {
			if x.sess == st.sess && (oldest == nil || x.born.Before(oldest.born)) {
				oldest = x
			}
		}
		if oldest == nil {
			return false
		}
		delete(s.streams, oldest.sid)
		oldest.kickNB("replaced")
	}
	s.streams[st.sid] = st
	return true
}

func (s *Server) removeStream(st *stream) {
	s.streamsMu.Lock()
	if s.streams[st.sid] == st {
		delete(s.streams, st.sid)
	}
	s.streamsMu.Unlock()
}

// kickStreams ends the streams of one session (or all when sess is nil) with an auth event.
func (s *Server) kickStreams(sess *[32]byte, reason string) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	for _, st := range s.streams {
		if sess == nil || st.sess == *sess {
			st.kickNB(reason)
		}
	}
}

// kickOthers ends every stream except those of keep.
func (s *Server) kickOthers(keep *[32]byte, reason string) {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	for _, st := range s.streams {
		if st.sess != *keep {
			st.kickNB(reason)
		}
	}
}

// ---- framing ----

func appendEvent(b *bytes.Buffer, id uint64, typ string, data []byte) {
	if id > 0 {
		b.WriteString("id: ")
		b.WriteString(strconv.FormatUint(id, 10))
		b.WriteByte('\n')
	}
	b.WriteString("event: ")
	b.WriteString(typ)
	b.WriteString("\ndata: ")
	if bytes.IndexByte(data, '\n') >= 0 || bytes.IndexByte(data, '\r') >= 0 {
		data = bytes.Map(func(r rune) rune {
			if r == '\n' || r == '\r' {
				return ' '
			}
			return r
		}, data)
	}
	b.Write(data)
	b.WriteString("\n\n")
}

// ---- handler ----

type streamWriter struct {
	w   http.ResponseWriter
	rc  *http.ResponseController
	buf bytes.Buffer
}

func (sw *streamWriter) flush() error {
	if sw.buf.Len() == 0 {
		return nil
	}
	_ = sw.rc.SetWriteDeadline(time.Now().Add(writeDeadline))
	_, err := sw.w.Write(sw.buf.Bytes())
	sw.buf.Reset()
	if err != nil {
		return err
	}
	return sw.rc.Flush()
}

func (sw *streamWriter) event(id uint64, typ string, data []byte) error {
	appendEvent(&sw.buf, id, typ, data)
	return sw.flush()
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request, se *session) {
	q := r.URL.Query()
	lastID, _ := strconv.ParseUint(r.Header.Get("Last-Event-ID"), 10, 64)
	if lastID == 0 {
		lastID, _ = strconv.ParseUint(q.Get("last"), 10, 64)
	}
	st := &stream{
		sid: ids.New(ids.Stream), sess: se.idHash, channel: se.channel, born: s.d.Now(),
		wake: make(chan struct{}, 1), kick: make(chan string, 1), viewer: s.d.State.AddViewer,
	}
	st.procs.Store(q.Get("page") == "processes")
	if !s.addStream(st) {
		w.Header().Set("Retry-After", "5")
		writeErr(w, 429, "rate_limited", "Too many open streams.")
		return
	}
	defer s.removeStream(st)
	defer st.close()
	st.setVisible(q.Get("visible") != "0")

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{}) // the server's 15 s read timeout must not cut a stream
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	b := s.d.Bus
	sub, backlog, complete := b.Subscribe(queueSize, lastID, func(typ string) bool { return typ != "procs" || st.procs.Load() })
	defer b.Unsubscribe(sub)

	sw := &streamWriter{w: w, rc: rc}
	sw.buf.Grow(2048)
	sw.buf.WriteString("retry: 3000\n\n")
	hello, _ := json.Marshal(map[string]any{"sid": st.sid, "boot_id": s.d.BootID,
		"server_time": s.d.Now().Format(time.RFC3339), "version": app.Version, "last_id": b.LastID()})
	appendEvent(&sw.buf, 0, "hello", hello)
	if !complete {
		appendEvent(&sw.buf, 0, "resync", []byte(`{"reason":"too_old"}`))
	}
	for _, ev := range backlog {
		appendEvent(&sw.buf, ev.ID, ev.Type, ev.Data)
	}
	if sw.flush() != nil {
		return
	}
	s.pump(r.Context(), st, sub, sw)
}

// pump is the stream's loop. It runs on the request goroutine.
func (s *Server) pump(ctx context.Context, st *stream, sub *bus.Sub, sw *streamWriter) {
	hb := time.NewTimer(hbEvery)
	defer hb.Stop()
	// The session is rechecked on its own ticker: events (a visible tab gets metrics every
	// 2 s) reset the heartbeat timer, so tying the check to it would never run.
	chk := time.NewTicker(s.recheckEvery)
	defer chk.Stop()
	due := time.NewTimer(time.Hour)
	if !due.Stop() {
		<-due.C
	}
	defer due.Stop()

	var (
		pendM, pendP *bus.Event // newest metrics / procs, not yet sent
		held         []bus.Event
		heldSince    time.Time
		lastMetrics  time.Time
		failed       bool
		sentAny      bool
	)
	send := func(ev bus.Event) {
		if failed {
			return
		}
		sentAny = true
		if sw.event(ev.ID, ev.Type, ev.Data) != nil {
			failed = true
		}
	}
	flushHeld := func() {
		for _, ev := range held {
			send(ev)
		}
		held = held[:0]
	}
	hold := func(ev bus.Event, now time.Time) {
		if len(held) == 0 {
			heldSince = now
		}
		held = holdMerge(held, ev)
		if len(held) >= maxHeld {
			flushHeld()
		}
	}
	// settle sends whatever is due and arms the timer for what is not.
	settle := func(now time.Time) {
		vis := st.visible.Load()
		var next time.Time
		wake := func(t time.Time) {
			if next.IsZero() || t.Before(next) {
				next = t
			}
		}
		if vis {
			if pendM != nil {
				send(*pendM)
				lastMetrics, pendM = now, nil
			}
			if pendP != nil {
				if st.procs.Load() {
					send(*pendP)
				}
				pendP = nil
			}
			if len(held) > 0 {
				if now.Sub(heldSince) >= visibleHold {
					flushHeld()
				} else {
					wake(heldSince.Add(visibleHold))
				}
			}
		} else {
			pendP = nil
			if pendM != nil {
				if now.Sub(lastMetrics) >= hiddenEvery {
					send(*pendM)
					lastMetrics, pendM = now, nil
				} else {
					wake(lastMetrics.Add(hiddenEvery))
				}
			}
			if len(held) > 0 {
				if now.Sub(heldSince) >= hiddenEvery {
					flushHeld()
				} else {
					wake(heldSince.Add(hiddenEvery))
				}
			}
		}
		if !due.Stop() {
			select {
			case <-due.C:
			default:
			}
		}
		if !next.IsZero() {
			due.Reset(max(next.Sub(now), time.Millisecond))
		}
		if sentAny { // the heartbeat only fills silence
			sentAny = false
			if !hb.Stop() {
				select {
				case <-hb.C:
				default:
				}
			}
			hb.Reset(hbEvery)
		}
	}
	handle := func(ev bus.Event, now time.Time) {
		switch ev.Type {
		case "metrics":
			e := ev
			pendM = &e
		case "procs":
			e := ev
			pendP = &e
		case "chat.delta", "activity":
			hold(ev, now)
		default:
			flushHeld() // keep ids in order
			send(ev)
		}
	}
	end := func(typ, data string) { _ = sw.event(0, typ, []byte(data)) }

	for !failed {
		select {
		case <-ctx.Done():
			return
		case reason := <-st.kick:
			if reason != "replaced" {
				end("auth", `{"reason":"`+reason+`"}`)
			}
			return
		case <-st.wake:
			now := time.Now()
			if st.visible.Load() {
				flushHeld()
			}
			settle(now)
		case <-due.C:
			settle(time.Now())
		case ev, ok := <-sub.C:
			if !ok {
				if sub.Overflowed() {
					end("resync", `{"reason":"buffer_overflow"}`)
				}
				return
			}
			now := time.Now()
			handle(ev, now)
			for n := len(sub.C); n > 0; n-- { // drain what is queued so a burst coalesces
				handle(<-sub.C, now)
			}
			settle(now)
		case <-chk.C:
			if _, err := s.lookup(ctx, st.sess, st.channel, false); err != nil {
				if ctx.Err() != nil {
					return
				}
				if !errors.Is(err, errNoSession) {
					s.log.Warn("web: stream session recheck", "err", err)
					continue
				}
				reason := "revoked"
				if errors.Is(err, errExpired) {
					reason = "expired"
				}
				end("auth", `{"reason":"`+reason+`"}`)
				return
			}
		case <-hb.C:
			if sw.event(0, "hb", []byte(`{"t":`+strconv.FormatInt(time.Now().UnixMilli(), 10)+`}`)) != nil {
				return
			}
			hb.Reset(hbEvery)
		}
	}
}

// holdMerge appends ev to held. A chat.delta directly after a delta of the same message is
// merged into it (text appended); an activity update replaces the earlier one for its item.
func holdMerge(held []bus.Event, ev bus.Event) []bus.Event {
	switch ev.Type {
	case "chat.delta":
		if n := len(held); n > 0 && held[n-1].Type == "chat.delta" {
			var a, b map[string]any
			if json.Unmarshal(held[n-1].Data, &a) == nil && json.Unmarshal(ev.Data, &b) == nil &&
				a["id"] != nil && a["id"] == b["id"] {
				at, _ := a["text"].(string)
				bt, _ := b["text"].(string)
				b["text"] = at + bt
				if data, err := json.Marshal(b); err == nil {
					held[n-1] = bus.Event{ID: ev.ID, Type: ev.Type, Data: data, At: ev.At}
					return held
				}
			}
		}
	case "activity":
		var cur struct {
			Item struct {
				ID string `json:"id"`
			} `json:"item"`
		}
		if json.Unmarshal(ev.Data, &cur) == nil && cur.Item.ID != "" {
			for i := range held {
				var old struct {
					Item struct {
						ID string `json:"id"`
					} `json:"item"`
				}
				if held[i].Type == "activity" && json.Unmarshal(held[i].Data, &old) == nil && old.Item.ID == cur.Item.ID {
					held = append(held[:i], held[i+1:]...)
					break
				}
			}
		}
	}
	return append(held, ev)
}

// handleHint is POST /api/stream/hint.
func (s *Server) handleHint(w http.ResponseWriter, r *http.Request, se *session) {
	var b struct {
		SID        string  `json:"sid"`
		Visible    *bool   `json:"visible"`
		Page       *string `json:"page"`
		ProcsLimit *int    `json:"procs_limit"`
	}
	if !readJSON(w, r, 1<<10, &b) {
		return
	}
	s.streamsMu.Lock()
	st := s.streams[b.SID]
	s.streamsMu.Unlock()
	if st == nil || st.sess != se.idHash {
		writeErr(w, 404, "not_found", "Unknown stream.")
		return
	}
	if b.Page != nil {
		st.procs.Store(*b.Page == "processes")
	}
	if b.Visible != nil {
		st.setVisible(*b.Visible)
	}
	w.WriteHeader(204)
}
