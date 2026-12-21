package discord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const defaultGatewayURL = "wss://gateway.discord.gg/?v=10&encoding=json"

// Gateway opcodes.
const (
	opDispatch       = 0
	opHeartbeat      = 1
	opIdentify       = 2
	opResume         = 6
	opReconnect      = 7
	opInvalidSession = 9
	opHello          = 10
	opHeartbeatACK   = 11
)

// FatalError is a close code that retrying cannot fix (discord.md §2.4).
type FatalError struct {
	Code int
	Text string
}

func (e *FatalError) Error() string {
	return fmt.Sprintf("discord gateway fatal %d: %s", e.Code, e.Text)
}

func fatalText(code int) (string, bool) {
	switch code {
	case 4004:
		return "Discord rejected the bot token. Make a new token in the developer portal, then run `commanderd discord import-token`.", true
	case 4010, 4011:
		return "Unexpected sharding error. File a bug.", true
	case 4012:
		return "Discord no longer supports API v10. Update Commander.", true
	case 4013:
		return "Discord refused the intents value.", true
	case 4014:
		return "Switch on Message Content Intent at discord.com/developers/applications > Bot, then press Retry.", true
	}
	return "", false
}

// gwEvents receives what the gateway learns. Calls come from the gateway goroutine and must
// not block.
type gwEvents interface {
	onReady(resumed bool, r readyInfo)
	onDispatch(t string, raw json.RawMessage)
	onState(state, detail string)
}

type readyInfo struct {
	SessionID string `json:"session_id"`
	ResumeURL string `json:"resume_gateway_url"`
	User      User   `json:"user"`
	App       struct {
		ID string `json:"id"`
	} `json:"application"`
}

// identifyLog is the ring of identify timestamps (DC-08).
type identifyLog interface {
	Count(since time.Time) int
	Add(at time.Time)
}

type gateway struct {
	url   string
	token []byte
	log   *slog.Logger
	ev    gwEvents
	ids   identifyLog

	// timing; tests shorten these
	backoffBase  time.Duration
	backoffMax   time.Duration
	steady       time.Duration
	helloWait    time.Duration
	invalidMin   time.Duration
	invalidMax   time.Duration
	rnd          func() float64 // [0,1)
	identifyHold int            // identifies per hour that trigger the hold (20)

	// session state: memory only (DC-06)
	mu        sync.Mutex
	sessionID string
	resumeURL string
	seq       int64
	haveSeq   bool

	latency atomic.Int64 // last heartbeat round trip, ms
	sends   [60]time.Time
	sendIdx int
	sendMu  sync.Mutex
}

func newGateway(url string, token []byte, ev gwEvents, ids identifyLog, log *slog.Logger) *gateway {
	if url == "" {
		url = defaultGatewayURL
	}
	return &gateway{
		url: url, token: token, ev: ev, ids: ids, log: log,
		backoffBase: 2 * time.Second, backoffMax: 5 * time.Minute, steady: 60 * time.Second,
		helloWait: 30 * time.Second, invalidMin: time.Second, invalidMax: 5 * time.Second,
		rnd: rand.Float64, identifyHold: 20,
	}
}

type endKind int

const (
	endResume endKind = iota
	endIdentify
	endFatal
	endCtx
)

type sessionEnd struct {
	kind     endKind
	code     int
	err      error
	now      bool          // skip the backoff once (Op 7)
	wait     time.Duration // extra wait before the next attempt (Op 9 d=false)
	readyFor time.Duration
	fatal    *FatalError
}

// Run keeps one connection alive until ctx ends (nil) or a fatal close code (*FatalError).
func (g *gateway) Run(ctx context.Context) error {
	n := 0
	for ctx.Err() == nil {
		end := g.session(ctx)
		switch end.kind {
		case endCtx:
			return nil
		case endFatal:
			return end.fatal
		case endIdentify:
			g.clearSession()
		}
		if end.readyFor >= g.steady {
			n = 0
		}
		if end.wait > 0 {
			g.ev.onState("backoff", "reconnecting")
			if !sleepCtx(ctx, end.wait) {
				return nil
			}
		}
		if end.now && end.wait == 0 {
			continue
		}
		n++
		d := g.delay(n)
		g.log.Info("discord.gateway.retry", "attempt", n, "in", d.Round(time.Millisecond), "code", end.code)
		g.ev.onState("backoff", fmt.Sprintf("retrying in %d s", int(d.Seconds()+0.5)))
		if !sleepCtx(ctx, d) {
			return nil
		}
	}
	return nil
}

// delay is min(base * 2^(n-1), max) with +-20% jitter (DC-07).
func (g *gateway) delay(n int) time.Duration {
	d := g.backoffBase
	for i := 1; i < n && d < g.backoffMax; i++ {
		d *= 2
	}
	if d > g.backoffMax {
		d = g.backoffMax
	}
	f := 0.8 + 0.4*g.rnd()
	return time.Duration(float64(d) * f)
}

func (g *gateway) clearSession() {
	g.mu.Lock()
	g.sessionID, g.resumeURL, g.seq, g.haveSeq = "", "", 0, false
	g.mu.Unlock()
}

func (g *gateway) hasSession() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sessionID != ""
}

func withParams(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	q.Set("v", "10")
	q.Set("encoding", "json")
	u.RawQuery = q.Encode()
	return u.String()
}

type frame struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d"`
	S  *int64          `json:"s"`
	T  string          `json:"t"`
}

func (g *gateway) session(ctx context.Context) (end sessionEnd) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	g.mu.Lock()
	resuming := g.sessionID != ""
	u := g.url
	if resuming && g.resumeURL != "" {
		u = g.resumeURL
	}
	g.mu.Unlock()

	if !resuming && g.ids != nil && g.identifyHold > 0 && g.ids.Count(time.Now().Add(-time.Hour)) >= g.identifyHold {
		g.log.Warn("discord.identify_budget_hold")
		g.ev.onState("backoff", "holding: many identifies in the last hour")
		if !sleepCtx(ctx, g.backoffMax) {
			return sessionEnd{kind: endCtx}
		}
	}

	if resuming {
		g.ev.onState("resuming", "")
	} else {
		g.ev.onState("connecting", "")
	}
	dctx, dcancel := context.WithTimeout(sctx, g.helloWait)
	c, _, err := websocket.Dial(dctx, withParams(u), nil)
	dcancel()
	if err != nil {
		if ctx.Err() != nil {
			return sessionEnd{kind: endCtx}
		}
		g.log.Warn("discord.gateway.dial_failed", "err", sanitizeErr(err))
		return sessionEnd{kind: g.afterError(), err: err}
	}
	c.SetReadLimit(4 << 20) // GUILD_CREATE can be large (DC-04)
	defer func() {
		if ctx.Err() != nil { // shutdown: end the session cleanly
			_ = c.Close(websocket.StatusNormalClosure, "")
		}
		c.CloseNow()
	}()

	// Hello
	hctx, hcancel := context.WithTimeout(sctx, g.helloWait)
	_, data, err := c.Read(hctx)
	hcancel()
	if err != nil {
		return g.classify(ctx, err, 0, false, 0)
	}
	var hello frame
	var hd struct {
		Interval float64 `json:"heartbeat_interval"`
	}
	if json.Unmarshal(data, &hello) != nil || hello.Op != opHello || json.Unmarshal(hello.D, &hd) != nil || hd.Interval <= 0 {
		g.log.Warn("discord.gateway.bad_hello")
		return sessionEnd{kind: g.afterError()}
	}
	interval := time.Duration(hd.Interval * float64(time.Millisecond))

	var acked atomic.Bool
	var hbSent atomic.Int64
	var zombie atomic.Bool
	acked.Store(true)
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		g.heartbeat(sctx, c, interval, &acked, &hbSent, &zombie, cancel)
	}()
	defer func() { cancel(); <-hbDone }()

	// Identify or resume
	if resuming {
		g.mu.Lock()
		d := map[string]any{"token": string(g.token), "session_id": g.sessionID, "seq": g.seq}
		g.mu.Unlock()
		if err := g.send(sctx, c, opResume, d); err != nil {
			return g.classify(ctx, err, 0, zombie.Load(), 0)
		}
	} else {
		g.ev.onState("identifying", "")
		d := map[string]any{"token": string(g.token), "intents": intents,
			"properties": map[string]string{"os": "darwin", "browser": "mac-commander", "device": "mac-commander"}}
		if g.ids != nil {
			g.ids.Add(time.Now())
		}
		if err := g.send(sctx, c, opIdentify, d); err != nil {
			return g.classify(ctx, err, 0, zombie.Load(), 0)
		}
	}

	var readyAt time.Time
	readyFor := func() time.Duration {
		if readyAt.IsZero() {
			return 0
		}
		return time.Since(readyAt)
	}
	// Patience for READY is helloWait; the read below is bounded by it until we are ready.
	for {
		rctx := sctx
		var rcancel context.CancelFunc
		if readyAt.IsZero() {
			rctx, rcancel = context.WithTimeout(sctx, g.helloWait)
		}
		_, data, err := c.Read(rctx)
		if rcancel != nil {
			rcancel()
		}
		if err != nil {
			return g.classify(ctx, err, 0, zombie.Load(), readyFor())
		}
		var f frame
		if err := json.Unmarshal(data, &f); err != nil {
			g.log.Warn("discord.gateway.bad_frame", "len", len(data)) // malformed JSON is skipped
			continue
		}
		switch f.Op {
		case opDispatch:
			if f.S != nil {
				g.mu.Lock()
				g.seq, g.haveSeq = *f.S, true
				g.mu.Unlock()
			}
			switch f.T {
			case "READY":
				var r readyInfo
				if err := json.Unmarshal(f.D, &r); err != nil {
					g.log.Warn("discord.gateway.bad_ready")
					return sessionEnd{kind: endIdentify}
				}
				g.mu.Lock()
				g.sessionID, g.resumeURL = r.SessionID, r.ResumeURL
				g.mu.Unlock()
				readyAt = time.Now()
				g.ev.onState("ready", "")
				g.ev.onReady(false, r)
			case "RESUMED":
				readyAt = time.Now()
				g.ev.onState("ready", "")
				g.ev.onReady(true, readyInfo{})
			default:
				g.ev.onDispatch(f.T, f.D)
			}
		case opHeartbeat:
			_ = g.sendHeartbeat(sctx, c)
		case opHeartbeatACK:
			if t := hbSent.Load(); t > 0 {
				g.latency.Store(time.Now().UnixMilli() - t)
			}
			acked.Store(true)
		case opReconnect:
			return sessionEnd{kind: endResume, now: true, readyFor: readyFor()}
		case opInvalidSession:
			var resumable bool
			_ = json.Unmarshal(f.D, &resumable)
			if resumable {
				return sessionEnd{kind: endResume, readyFor: readyFor()}
			}
			w := g.invalidMin + time.Duration(g.rnd()*float64(g.invalidMax-g.invalidMin))
			return sessionEnd{kind: endIdentify, wait: w, now: true, readyFor: readyFor()}
		}
	}
}

// afterError: resume if we hold a session, else identify.
func (g *gateway) afterError() endKind {
	if g.hasSession() {
		return endResume
	}
	return endIdentify
}

func (g *gateway) classify(ctx context.Context, err error, _ int, zombie bool, ready time.Duration) sessionEnd {
	if ctx.Err() != nil {
		return sessionEnd{kind: endCtx}
	}
	code := int(websocket.CloseStatus(err))
	if zombie {
		return sessionEnd{kind: endResume, code: 4000, readyFor: ready}
	}
	if text, ok := fatalText(code); ok {
		return sessionEnd{kind: endFatal, code: code, fatal: &FatalError{Code: code, Text: text}}
	}
	switch code {
	case 4007, 4009, 1000, 1001:
		return sessionEnd{kind: endIdentify, code: code, readyFor: ready}
	case 4000, 4001, 4002, 4003, 4005, 4008:
		return sessionEnd{kind: endResume, code: code, readyFor: ready}
	}
	g.log.Warn("discord.gateway.lost", "code", code, "err", sanitizeErr(err))
	return sessionEnd{kind: g.afterError(), code: code, err: err, readyFor: ready}
}

func (g *gateway) heartbeat(ctx context.Context, c *websocket.Conn, interval time.Duration, acked *atomic.Bool, sent *atomic.Int64, zombie *atomic.Bool, cancel context.CancelFunc) {
	t := time.NewTimer(time.Duration(float64(interval) * g.rnd()))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !acked.Load() { // the last heartbeat was never ACKed: a zombie connection (DC-05)
			g.log.Warn("discord.gateway.zombie")
			zombie.Store(true)
			_ = c.Close(4000, "zombie") // never 1000/1001: those end the session
			cancel()
			return
		}
		acked.Store(false)
		sent.Store(time.Now().UnixMilli())
		_ = g.sendHeartbeat(ctx, c)
		t.Reset(interval)
	}
}

func (g *gateway) sendHeartbeat(ctx context.Context, c *websocket.Conn) error {
	g.mu.Lock()
	var d any
	if g.haveSeq {
		d = g.seq
	}
	g.mu.Unlock()
	return g.send(ctx, c, opHeartbeat, d)
}

// send writes one gateway frame under a hard budget of 60 per minute (DC-09).
func (g *gateway) send(ctx context.Context, c *websocket.Conn, op int, d any) error {
	g.sendMu.Lock()
	now := time.Now()
	if old := g.sends[g.sendIdx]; !old.IsZero() && now.Sub(old) < time.Minute {
		g.sendMu.Unlock()
		return errors.New("gateway send budget exhausted")
	}
	g.sends[g.sendIdx] = now
	g.sendIdx = (g.sendIdx + 1) % len(g.sends)
	g.sendMu.Unlock()
	b, err := json.Marshal(map[string]any{"op": op, "d": d})
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = c.Write(wctx, websocket.MessageText, b)
	if op == opIdentify || op == opResume {
		for i := range b { // the frame holds the token
			b[i] = 0
		}
	}
	return err
}

// sanitizeErr keeps error text short and free of URLs.
func sanitizeErr(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
