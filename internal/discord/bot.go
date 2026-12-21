// Package discord is the Discord bot (docs/spec/discord.md): a small hand-rolled gateway and
// REST client, a private #mac-commander channel, owner-only chat, slash commands, catch-up
// after a disconnect, and rate-limited alerts.
package discord

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/secrets"
	"maccommander/internal/state"
)

// Bot is the Discord component. Run blocks until ctx ends.
type Bot struct {
	d     app.Deps
	brain app.Brain
	log   *slog.Logger

	// Test overrides.
	restBase, gatewayURL string
	token                []byte
	hc                   *http.Client
	attachmentHost       string
	forceEnabled         bool

	rest *REST
	gw   *gateway

	mu                               sync.RWMutex
	botID, appID, ownerID, ownerName string
	guildID, channelID, channelName  string
	ready                            bool // bootstrap succeeded: the bot may speak and listen
	bootFailed                       string
	gwState                          string
	gwDetail                         string
	fatal                            string
	lastReconnect                    time.Time
	threads                          map[string]bool // thread id -> belongs to our channel

	curMu   sync.Mutex
	cursors map[string]string

	msgMu    sync.Mutex // guards catching and pending
	catching bool
	pending  []Message
	procMu   sync.Mutex // one message is processed at a time (DC-32)
	dedupe   [256]string
	dedupeAt int
	ign      ignoreLog

	evq     *eventQueue
	bootCh  chan struct{}
	retryCh chan struct{}
	ixSem   chan struct{}
	rep     *replier
	nt      *notifier
	am      *approvalMgr
	typing  atomic.Bool
	ixWG    sync.WaitGroup // interaction handlers
	failure atomic.Pointer[FatalError]
}

// New builds the bot. It makes no network calls; Run does.
func New(d app.Deps, brain app.Brain) (*Bot, error) {
	b := &Bot{
		d: d, brain: brain,
		log:     d.Log.With("c", "discord"),
		threads: map[string]bool{},
		cursors: map[string]string{},
		evq:     newEventQueue(256),
		bootCh:  make(chan struct{}, 1),
		retryCh: make(chan struct{}, 1),
		ixSem:   make(chan struct{}, 8),
	}
	b.rep = newReplier(b)
	b.nt = newNotifier(b)
	b.am = newApprovalMgr(b)
	return b, nil
}

func (b *Bot) enabled() bool {
	return (os.Getenv("MC_DISCORD_ENABLE") == "1" || b.forceEnabled) && b.d.Cfg.Discord.GuildID != ""
}

// Retry restarts the connection after a fatal stop (the dashboard's Retry button).
func (b *Bot) Retry() {
	select {
	case b.retryCh <- struct{}{}:
	default:
	}
}

func (b *Bot) setDisabled(detail string) {
	b.mu.Lock()
	b.gwState, b.gwDetail = "disabled", detail
	b.mu.Unlock()
	b.publishStatus()
}

// Run connects and serves until ctx is done. A fatal gateway or auth error stops retrying and
// is shown on the dashboard; the daemon keeps running (DC-11).
func (b *Bot) Run(ctx context.Context) error {
	if !b.enabled() {
		why := "Discord is off"
		if b.d.Cfg.Discord.GuildID == "" {
			why = "Discord is off: discord.guild_id is empty"
		} else {
			why = "Discord is off: set MC_DISCORD_ENABLE=1 to turn it on"
		}
		b.setDisabled(why)
		<-ctx.Done()
		return nil
	}
	b.guildID = b.d.Cfg.Discord.GuildID
	tok := b.token
	if tok == nil {
		var err error
		tok, err = secrets.Get(ctx, secrets.DiscordToken)
		if err != nil {
			if err == secrets.ErrNotFound {
				b.setDisabled("No token in Keychain. Run `commanderd discord import-token`.")
			} else {
				b.setDisabled("Could not read the Discord token from the Keychain.")
			}
			<-ctx.Done()
			return nil
		}
	}
	defer secrets.Zero(tok)
	for ctx.Err() == nil {
		b.failure.Store(nil)
		b.runSession(ctx, tok)
		if ctx.Err() != nil {
			return nil
		}
		f := b.failure.Load()
		if f == nil {
			continue // the gateway returned without a fatal error: start over
		}
		b.log.Error("discord.fatal", "code", f.Code)
		b.mu.Lock()
		b.fatal, b.gwState, b.ready = f.Text, "fatal", false
		b.mu.Unlock()
		b.setBootstrap(ctx, "fatal")
		b.publishStatus()
		select {
		case <-ctx.Done():
			return nil
		case <-b.retryCh:
			b.mu.Lock()
			b.fatal = ""
			b.mu.Unlock()
		}
	}
	return nil
}

func (b *Bot) runSession(ctx context.Context, tok []byte) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	b.rest = newREST(b.restBase, tok, b.hc)
	b.rest.onUnauthorized = func() { // HTTP 401 is treated like close code 4004 (DC-12)
		t, _ := fatalText(4004)
		b.failure.Store(&FatalError{Code: 401, Text: t})
		cancel()
	}
	b.mu.Lock()
	b.gw = newGateway(b.gatewayURL, tok, b, sqlIdentifyLog{b}, b.log)
	b.mu.Unlock()
	var wg sync.WaitGroup
	spawn := func(f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(sctx) }()
	}
	spawn(b.worker)
	spawn(b.bootLoop)
	spawn(b.rep.run)
	spawn(b.nt.run)
	spawn(b.am.run)

	err := b.gw.Run(sctx)
	if fe, ok := err.(*FatalError); ok {
		b.failure.Store(fe)
	}
	cancel()
	wg.Wait()
	b.ixWG.Wait()
}

// ---- gwEvents ----------------------------------------------------------------------------

func (b *Bot) onState(st, detail string) {
	b.mu.Lock()
	b.gwState, b.gwDetail = st, detail
	if st == "backoff" || st == "connecting" {
		b.ready = false
	}
	b.mu.Unlock()
	b.publishStatus()
}

func (b *Bot) onReady(resumed bool, r readyInfo) {
	b.mu.Lock()
	b.lastReconnect = b.d.Now()
	if !resumed {
		b.botID = r.User.ID
		if r.App.ID != "" {
			b.appID = r.App.ID
		}
	}
	b.mu.Unlock()
	if resumed {
		b.mu.Lock()
		b.ready = b.bootFailed == "" && b.channelID != ""
		b.mu.Unlock()
		b.publishStatus()
		return
	}
	select {
	case b.bootCh <- struct{}{}:
	default:
	}
}

var wantedEvents = map[string]bool{
	"MESSAGE_CREATE": true, "INTERACTION_CREATE": true,
	"THREAD_CREATE": true, "THREAD_UPDATE": true, "THREAD_LIST_SYNC": true, "THREAD_DELETE": true,
	"CHANNEL_UPDATE": true, "CHANNEL_DELETE": true, "GUILD_CREATE": true, "GUILD_DELETE": true,
}

func (b *Bot) onDispatch(t string, raw json.RawMessage) {
	if !wantedEvents[t] {
		return
	}
	b.evq.push(t, raw)
}

// ---- event worker ------------------------------------------------------------------------

func (b *Bot) worker(ctx context.Context) {
	for {
		ev, ok := b.evq.pop(ctx)
		if !ok {
			return
		}
		b.handleEvent(ctx, ev)
	}
}

func (b *Bot) handleEvent(ctx context.Context, ev qEvent) {
	defer func() { // nothing in the event loop may panic (DC-10)
		if r := recover(); r != nil {
			b.log.Error("discord.event_panic", "type", ev.t, "panic", fmt.Sprint(r))
		}
	}()
	switch ev.t {
	case "MESSAGE_CREATE":
		var m Message
		if json.Unmarshal(ev.raw, &m) != nil {
			return
		}
		b.handleMessage(ctx, m, false)
	case "INTERACTION_CREATE":
		var ix Interaction
		if json.Unmarshal(ev.raw, &ix) != nil {
			return
		}
		select {
		case b.ixSem <- struct{}{}:
			b.ixWG.Add(1)
			go func() {
				defer b.ixWG.Done()
				defer func() { <-b.ixSem }()
				defer func() {
					if r := recover(); r != nil {
						b.log.Error("discord.interaction_panic", "panic", fmt.Sprint(r))
					}
				}()
				b.handleInteraction(ctx, &ix)
			}()
		default:
			b.log.Warn("discord.interaction_dropped", "reason", "busy")
		}
	case "THREAD_CREATE", "THREAD_UPDATE":
		var c Channel
		if json.Unmarshal(ev.raw, &c) == nil {
			b.noteThread(ctx, c)
		}
	case "THREAD_DELETE":
		var c Channel
		if json.Unmarshal(ev.raw, &c) == nil && c.ID != "" {
			b.mu.Lock()
			delete(b.threads, c.ID)
			b.mu.Unlock()
			_, _ = b.d.DB.W.ExecContext(ctx, `UPDATE discord_threads SET state = 'deleted' WHERE thread_id = ?`, i64(c.ID))
		}
	case "THREAD_LIST_SYNC":
		var s struct {
			Threads []Channel `json:"threads"`
		}
		if json.Unmarshal(ev.raw, &s) == nil {
			for _, c := range s.Threads {
				b.noteThread(ctx, c)
			}
		}
	case "GUILD_CREATE":
		var g struct {
			ID      string    `json:"id"`
			Threads []Channel `json:"threads"`
		}
		if json.Unmarshal(ev.raw, &g) == nil && g.ID == b.guild() {
			for _, c := range g.Threads {
				b.noteThread(ctx, c)
			}
		}
	case "GUILD_DELETE":
		var g struct {
			ID          string `json:"id"`
			Unavailable bool   `json:"unavailable"`
		}
		if json.Unmarshal(ev.raw, &g) == nil && g.ID == b.guild() && !g.Unavailable {
			b.setBootFailed("The bot was removed from the server.")
		}
	case "CHANNEL_UPDATE":
		var c Channel
		if json.Unmarshal(ev.raw, &c) == nil && c.ID == b.channel() {
			b.onChannelUpdate(c)
		}
	case "CHANNEL_DELETE":
		var c Channel
		if json.Unmarshal(ev.raw, &c) == nil && c.ID == b.channel() {
			b.setBootFailed("#" + c.Name + " was deleted. Recreating it.")
			select {
			case b.bootCh <- struct{}{}:
			default:
			}
		}
	}
}

func (b *Bot) guild() string   { b.mu.RLock(); defer b.mu.RUnlock(); return b.guildID }
func (b *Bot) channel() string { b.mu.RLock(); defer b.mu.RUnlock(); return b.channelID }
func (b *Bot) owner() string   { b.mu.RLock(); defer b.mu.RUnlock(); return b.ownerID }

func (b *Bot) onChannelUpdate(c Channel) {
	if c.Name != "" {
		b.mu.Lock()
		if b.channelName != c.Name {
			b.log.Info("discord.channel_renamed")
			b.channelName = c.Name
		}
		b.mu.Unlock()
	}
	if len(c.Overwrites) > 0 && !privateTo(c.Overwrites, b.guild()) {
		b.setBootFailed("#" + c.Name + " is visible to everyone. Fix it in Discord.")
		return
	}
	b.publishStatus()
}

func (b *Bot) setBootFailed(msg string) {
	b.mu.Lock()
	b.ready, b.bootFailed = false, msg
	b.mu.Unlock()
	b.setBootstrap(context.Background(), "bootstrap_failed")
	b.publishStatus()
}

func (b *Bot) noteThread(ctx context.Context, c Channel) {
	if c.ID == "" || c.ParentID != b.channel() || c.ParentID == "" {
		return
	}
	st := "active"
	if c.Meta != nil && c.Meta.Archived {
		st = "archived"
	}
	b.mu.Lock()
	b.threads[c.ID] = true
	b.mu.Unlock()
	b.upsertThread(ctx, c.ID, c.ParentID, c.Name, st, "")
}

// ---- status ------------------------------------------------------------------------------

func (b *Bot) publishStatus() {
	b.mu.RLock()
	st := state.DiscordStatus{
		Channel: b.channelName, ChannelID: b.channelID, Owner: b.ownerName,
		MaxPerHour: b.d.Cfg.Discord.MaxPerHour, Detail: b.gwDetail,
	}
	if !b.lastReconnect.IsZero() {
		st.LastReconnect = b.lastReconnect.UTC().Format(time.RFC3339)
	}
	switch b.gwState {
	case "disabled":
		st.State = "disabled"
	case "fatal":
		st.State, st.Fatal, st.Detail = "fatal", b.fatal, b.fatal
	case "ready":
		switch {
		case b.bootFailed != "":
			st.State, st.Detail = "bootstrap_failed", b.bootFailed
		case b.ready:
			st.State = "ready"
			if b.gw != nil {
				st.Detail = fmt.Sprintf("Connected, %d ms", b.gw.latency.Load())
			}
		default:
			st.State = "connecting"
		}
	case "backoff":
		st.State = "backoff"
	default:
		st.State = "connecting"
	}
	b.mu.RUnlock()
	st.SentThisHour = b.nt.sentThisHour()
	b.d.State.SetDiscord(st)
}

// ---- event queue (DC-10) -----------------------------------------------------------------

type qEvent struct {
	t   string
	raw json.RawMessage
}

// eventQueue hands events from the read loop to one worker. When it is full the oldest
// non-message event is dropped; messages are never dropped.
type eventQueue struct {
	mu  sync.Mutex
	q   []qEvent
	cap int
	sig chan struct{}
}

func newEventQueue(cap int) *eventQueue {
	return &eventQueue{q: make([]qEvent, 0, cap), cap: cap, sig: make(chan struct{}, 1)}
}

func (e *eventQueue) push(t string, raw json.RawMessage) {
	e.mu.Lock()
	if len(e.q) >= e.cap {
		for i, x := range e.q {
			if x.t != "MESSAGE_CREATE" && x.t != "INTERACTION_CREATE" {
				e.q = append(e.q[:i], e.q[i+1:]...)
				break
			}
		}
	}
	e.q = append(e.q, qEvent{t, raw})
	e.mu.Unlock()
	select {
	case e.sig <- struct{}{}:
	default:
	}
}

func (e *eventQueue) pop(ctx context.Context) (qEvent, bool) {
	for {
		e.mu.Lock()
		if len(e.q) > 0 {
			ev := e.q[0]
			e.q[0] = qEvent{}
			e.q = e.q[1:]
			e.mu.Unlock()
			return ev, true
		}
		e.q = e.q[:0]
		e.mu.Unlock()
		select {
		case <-ctx.Done():
			return qEvent{}, false
		case <-e.sig:
		}
	}
}

// ---- ignore log (DC-29) ------------------------------------------------------------------

// ignoreLog writes one line per reason per minute with a count, so a spammy source cannot
// fill the log. It never sees message content.
type ignoreLog struct {
	mu   sync.Mutex
	last map[string]time.Time
	n    map[string]int
}

func (l *ignoreLog) note(log *slog.Logger, reason, channel, author string, length int) {
	l.mu.Lock()
	if l.last == nil {
		l.last, l.n = map[string]time.Time{}, map[string]int{}
	}
	l.n[reason]++
	now := time.Now()
	if t, ok := l.last[reason]; ok && now.Sub(t) < time.Minute {
		l.mu.Unlock()
		return
	}
	l.last[reason] = now
	n := l.n[reason]
	l.n[reason] = 0
	l.mu.Unlock()
	log.Info("discord.ignored", "reason", reason, "channel", channel, "author", author, "len", length, "count", n)
}

// ---- helpers -----------------------------------------------------------------------------

func inviteURL(app, guild string) string {
	return fmt.Sprintf("https://discord.com/oauth2/authorize?client_id=%s&scope=bot%%20applications.commands&permissions=%d&guild_id=%s&disable_guild_select=true",
		app, uint64(inviteBits), guild)
}

func privateTo(ow []Overwrite, guild string) bool {
	for _, o := range ow {
		if o.ID == guild && o.Type == 0 {
			deny, allow := idNum(o.Deny), idNum(o.Allow)
			return deny&permViewChannel != 0 && allow&permViewChannel == 0
		}
	}
	return false
}

func (b *Bot) post(ctx context.Context, ch string, m OutMessage) (Message, error) {
	if m.Content != nil {
		c := redactOutbound(*m.Content)
		m.Content = &c
	}
	if m.AllowedMentions == nil {
		m.AllowedMentions = noMentions()
	}
	return b.rest.PostMessage(ctx, ch, m)
}

func (b *Bot) say(ctx context.Context, ch, s string) {
	if _, err := b.post(ctx, ch, text(s)); err != nil {
		b.log.Warn("discord.post_failed", "err", sanitizeErr(err))
	}
}

func hasPrefixFold(s, p string) bool {
	return len(s) >= len(p) && strings.EqualFold(s[:len(p)], p)
}
