package discord

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"maccommander/internal/bus"
)

// Chat replies (discord.md §7.1). The brain publishes chat.message / chat.delta / chat.done on
// the bus; the replier posts the replies of turns this bot started, editing one message at
// most every 1.5 s and splitting at 1,900 characters.
//
// Replies are routed by turn, not by run: every turn of one claude process shares the run
// id, and dashboard turns run in the same process. The router names each turn it starts
// (app.OwnerMessage.TurnID) and registers it before Send, so no event of the turn can
// arrive first. Each reply event carries "turn_id"; the replier posts only events of its own
// turns and forgets a turn when that turn's chat.done arrives.

const (
	editEvery   = 1500 * time.Millisecond
	typingEvery = 8 * time.Second
	pendingTTL  = 30 * time.Minute
	maxPending  = 16
)

type pendingTurn struct {
	channel string
	at      time.Time
}

type stream struct {
	channel string
	turnID  string
	system  bool // a daemon note that ends the turn (queued message stopped or failed)
	text    string
	msgs    []string // Discord message ids, one per piece
	sent    []string // content last sent per piece
	lastOut time.Time
	dirty   bool
}

// replier owns the reply streams in one goroutine (run). Only the turn table is shared
// with the router, under mu.
type replier struct {
	b       *Bot
	kick    chan string // channel to send the typing indicator to now
	mu      sync.Mutex
	turns   map[string]*pendingTurn // turn id -> where to reply (guarded by mu)
	streams map[string]*stream      // chat message id -> stream
	flush   *time.Timer
	wg      sync.WaitGroup // detached typing calls; the token must outlive them
}

func newReplier(b *Bot) *replier {
	return &replier{b: b, kick: make(chan string, maxPending),
		turns: map[string]*pendingTurn{}, streams: map[string]*stream{}}
}

// register tells the replier that turn turnID was started from channel. The router calls
// it before Send, so the turn is known before any of its events.
func (r *replier) register(turnID, channel string) {
	if turnID == "" {
		return
	}
	now := r.b.d.Now()
	r.mu.Lock()
	r.expireLocked(now)
	if len(r.turns) >= maxPending { // drop the oldest: the bound matters more than the choice
		oldest := ""
		for k, p := range r.turns {
			if oldest == "" || p.at.Before(r.turns[oldest].at) {
				oldest = k
			}
		}
		delete(r.turns, oldest)
	}
	r.turns[turnID] = &pendingTurn{channel: channel, at: now}
	r.mu.Unlock()
	select {
	case r.kick <- channel:
	default:
	}
}

// unregister forgets a turn (Send failed, or the turn is over).
func (r *replier) unregister(turnID string) {
	r.mu.Lock()
	delete(r.turns, turnID)
	r.mu.Unlock()
}

// evRef is the "event" object on replies to a turn made of daemon events (brain events.go).
type evRef struct {
	Via string `json:"via"`
}

// lookupOrAdopt is lookup, plus: a reply to a daemon-event turn ("evt_…", such as an
// approval result) whose approval was answered in Discord is posted in #mac-commander, so
// Claude's follow-up lands where the owner answered (policy.md §4.7).
func (r *replier) lookupOrAdopt(turnID string, ev *evRef) (pendingTurn, bool) {
	if p, ok := r.lookup(turnID); ok {
		return p, true
	}
	if ev == nil || ev.Via != "discord" || !strings.HasPrefix(turnID, "evt_") {
		return pendingTurn{}, false
	}
	ch := r.b.channel()
	if ch == "" {
		return pendingTurn{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.turns) >= maxPending {
		return pendingTurn{}, false
	}
	p := &pendingTurn{channel: ch, at: time.Now()}
	r.turns[turnID] = p
	return *p, true
}

func (r *replier) lookup(turnID string) (pendingTurn, bool) {
	if turnID == "" {
		return pendingTurn{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.turns[turnID]
	if !ok {
		return pendingTurn{}, false
	}
	return *p, true
}

func (r *replier) run(ctx context.Context) {
	r.flush = time.NewTimer(time.Hour)
	r.flush.Stop()
	typing := time.NewTicker(typingEvery)
	defer typing.Stop()
	defer r.flush.Stop()
	defer r.wg.Wait()
	for ctx.Err() == nil {
		sub, _, _ := r.b.d.Bus.Subscribe(256, 0, func(t string) bool {
			return t == "chat.message" || t == "chat.delta" || t == "chat.done"
		})
		r.loop(ctx, sub, typing.C)
		r.b.d.Bus.Unsubscribe(sub)
	}
}

func (r *replier) loop(ctx context.Context, sub *bus.Sub, typing <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-sub.C:
			if !ok { // fell behind: resubscribe; open streams finish on the next events
				return
			}
			r.onEvent(ctx, ev)
		case ch := <-r.kick:
			r.typingNow(ctx, ch)
		case <-r.flush.C:
			r.flushDirty(ctx)
		case <-typing:
			r.onTyping(ctx)
		}
	}
}

func (r *replier) expireLocked(now time.Time) {
	for k, p := range r.turns {
		if now.Sub(p.at) > pendingTTL {
			delete(r.turns, k)
		}
	}
}

func (r *replier) onEvent(ctx context.Context, ev bus.Event) {
	switch ev.Type {
	case "chat.message":
		var m struct {
			ID     string `json:"id"`
			Role   string `json:"role"`
			Text   string `json:"text"`
			TurnID string `json:"turn_id"`
			Event  *evRef `json:"event"`
		}
		if json.Unmarshal(ev.Data, &m) != nil || (m.Role != "assistant" && m.Role != "system") {
			return
		}
		if s, ok := r.streams[m.ID]; ok { // the final text of a reply that streamed
			if m.Text != "" && m.Text != s.text {
				s.text = m.Text
				s.dirty = true
				r.maybeFlush(ctx, s)
			}
			return
		}
		p, ok := r.lookupOrAdopt(m.TurnID, m.Event)
		if !ok {
			return // another channel's turn, or a note that answers no turn
		}
		s := &stream{channel: p.channel, turnID: m.TurnID, system: m.Role == "system", text: m.Text, dirty: true}
		r.streams[m.ID] = s
		r.flushStream(ctx, s, false)
	case "chat.delta":
		var d struct {
			ID     string `json:"id"`
			Text   string `json:"text"`
			TurnID string `json:"turn_id"`
			Event  *evRef `json:"event"`
		}
		if json.Unmarshal(ev.Data, &d) != nil {
			return
		}
		s, ok := r.streams[d.ID]
		if !ok {
			p, mine := r.lookupOrAdopt(d.TurnID, d.Event)
			if !mine {
				return
			}
			s = &stream{channel: p.channel, turnID: d.TurnID}
			r.streams[d.ID] = s
		}
		s.text += d.Text
		s.dirty = true
		r.maybeFlush(ctx, s)
	case "chat.done":
		var d struct {
			ID     string  `json:"id"`
			Status string  `json:"status"`
			Error  *string `json:"error"`
			TurnID string  `json:"turn_id"`
		}
		if json.Unmarshal(ev.Data, &d) != nil {
			return
		}
		if s, ok := r.streams[d.ID]; ok {
			errText := ""
			if d.Error != nil {
				errText = *d.Error
			}
			r.finish(ctx, d.ID, s, d.Status, errText)
		}
		if d.TurnID != "" {
			r.unregister(d.TurnID) // the turn is over, with or without a reply
		}
	}
}

func (r *replier) finish(ctx context.Context, id string, s *stream, status, errText string) {
	if !s.system { // a daemon note already says what happened
		switch status {
		case "stopped":
			s.text = strings.TrimRight(s.text, "\n ") + "\n\n-# Stopped."
		case "failed":
			s.text = strings.TrimRight(s.text, "\n ") + "\n\n-# That reply failed."
		}
	}
	_ = errText // never echoed: it can hold paths or provider text
	s.dirty = true
	r.flushStream(ctx, s, true)
	delete(r.streams, id)
	r.unregister(s.turnID)
}

// maybeFlush edits now when 1.5 s have passed, otherwise arms the timer.
func (r *replier) maybeFlush(ctx context.Context, s *stream) {
	wait := editEvery - r.b.d.Now().Sub(s.lastOut)
	if wait <= 0 {
		r.flushStream(ctx, s, false)
		return
	}
	r.flush.Reset(wait)
}

func (r *replier) flushDirty(ctx context.Context) {
	var rearm time.Duration
	now := r.b.d.Now()
	for _, s := range r.streams {
		if !s.dirty {
			continue
		}
		if wait := editEvery - now.Sub(s.lastOut); wait > 0 {
			if rearm == 0 || wait < rearm {
				rearm = wait
			}
			continue
		}
		r.flushStream(ctx, s, false)
	}
	if rearm > 0 {
		r.flush.Reset(rearm)
	}
}

// flushStream sends what changed. Pieces before the last are final; the last carries the
// cursor, and an implied closing fence, until the turn ends.
func (r *replier) flushStream(ctx context.Context, s *stream, final bool) {
	s.dirty = false
	s.lastOut = r.b.d.Now()
	if strings.TrimSpace(s.text) == "" {
		return
	}
	pieces := splitDiscord(toDiscord(s.text), pieceMax)
	for i, p := range pieces {
		content := p
		if i == len(pieces)-1 && !final {
			content = closeFence(content) + cursor
		}
		if i < len(s.sent) {
			if s.sent[i] == content {
				continue
			}
			err := r.b.rest.EditMessage(ctx, s.channel, s.msgs[i], r.out(content))
			if err != nil {
				r.b.log.Warn("discord.edit_failed", "err", sanitizeErr(err))
				s.dirty = true // try again on the next tick
				if IsStatus(err, 404) {
					s.dirty = false
				}
				continue
			}
			s.sent[i] = content
			continue
		}
		msg, err := r.b.post(ctx, s.channel, r.out(content))
		if err != nil {
			r.b.log.Warn("discord.reply_post_failed", "err", sanitizeErr(err))
			s.dirty = true
			return
		}
		s.msgs = append(s.msgs, msg.ID)
		s.sent = append(s.sent, content)
	}
	if s.dirty && !final {
		r.flush.Reset(editEvery)
	}
}

func (r *replier) out(content string) OutMessage {
	content = redactOutbound(content)
	return OutMessage{Content: &content, AllowedMentions: noMentions()}
}

func (r *replier) onTyping(ctx context.Context) {
	r.mu.Lock()
	r.expireLocked(r.b.d.Now())
	seen := map[string]bool{}
	var chans []string
	for _, p := range r.turns {
		if !seen[p.channel] {
			seen[p.channel] = true
			chans = append(chans, p.channel)
		}
	}
	r.mu.Unlock()
	for _, ch := range chans {
		r.typingNow(ctx, ch)
	}
}

// typingNow sends the typing indicator, best effort and never awaited (DC-31).
func (r *replier) typingNow(ctx context.Context, ch string) {
	if !r.b.typing.CompareAndSwap(false, true) {
		return
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer r.b.typing.Store(false)
		tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_ = r.b.rest.Typing(tctx, ch)
	}()
}
