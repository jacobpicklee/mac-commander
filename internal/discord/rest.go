package discord

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultRESTBase = "https://discord.com/api/v10"

// APIError is a non-2xx REST answer. It never carries a URL, so interaction tokens and the
// bot token cannot leak through it.
type APIError struct {
	Method, Route string
	Status        int
	Code          int // Discord's JSON error code, 0 if none
	Message       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("discord %s %s: HTTP %d code %d %s", e.Method, e.Route, e.Status, e.Code, e.Message)
}

// IsStatus reports whether err is an APIError with this HTTP status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

func isMissingAccess(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && (ae.Code == 50001 || ae.Code == 50013 || ae.Status == 403)
}

// ErrRESTHalted is returned while the invalid-request ceiling is holding requests (DC-98).
var ErrRESTHalted = errors.New("discord REST paused: too many rejected requests")

// REST is the REST client with per-route bucket rate limiting (discord.md §9.2).
type REST struct {
	base  string
	token []byte
	hc    *http.Client
	lim   *limiter

	// onUnauthorized is called once when any call returns 401 (treated like close code 4004).
	onUnauthorized func()

	// counters for the dashboard (DC-101)
	nReq, n429 atomic.Int64
}

func newREST(base string, token []byte, hc *http.Client) *REST {
	if base == "" {
		base = defaultRESTBase
	}
	if hc == nil {
		tr := &http.Transport{
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     30 * time.Second,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
		}
		hc = &http.Client{Transport: tr, Timeout: 30 * time.Second}
	}
	return &REST{base: strings.TrimRight(base, "/"), token: token, hc: hc, lim: newLimiter()}
}

// call describes one request. route is the template used for rate-limit keys ("/channels/{id}/messages").
type call struct {
	method string
	route  string // template; never contains tokens
	major  string // channel_id, guild_id or webhook id
	path   string // concrete path with ids filled in (may hold an interaction token)
	body   any
	query  string
	noAuth bool // interaction callbacks and webhooks authenticate by token in the path
	create bool // POST that creates something: never retried after a possible send
}

func (r *REST) do(ctx context.Context, c call, out any) error {
	var payload []byte
	if c.body != nil {
		var err error
		if payload, err = json.Marshal(c.body); err != nil {
			return err
		}
	}
	key := c.method + " " + c.route + " " + c.major
	retries5xx, retries429 := 0, 0
	for {
		if err := r.lim.wait(ctx, key); err != nil {
			return err
		}
		status, hdr, data, err := r.send(ctx, c, payload)
		if err != nil { // network error
			r.lim.done(key, nil, 0, time.Now())
			if c.create || retries5xx >= 3 || ctx.Err() != nil {
				return err
			}
			retries5xx++
			if !sleepCtx(ctx, backoff5xx(retries5xx)) {
				return ctx.Err()
			}
			continue
		}
		r.nReq.Add(1)
		if status == 429 { // the body's float retry_after beats the header's rounded seconds
			var b struct {
				RetryAfter float64 `json:"retry_after"`
				Global     bool    `json:"global"`
			}
			if json.Unmarshal(data, &b) == nil {
				if b.RetryAfter > 0 {
					hdr.Set("X-Retry-After-Body", strconv.FormatFloat(b.RetryAfter, 'f', -1, 64))
				}
				if b.Global {
					hdr.Set("X-RateLimit-Global", "true")
				}
			}
		}
		retryAfter := r.lim.done(key, hdr, status, time.Now())
		switch {
		case status == 429:
			r.n429.Add(1)
			if retries429 >= 3 {
				return apiErr(c, status, data)
			}
			retries429++
			d := retryAfter
			if d <= 0 {
				d = time.Second
			}
			if !sleepCtx(ctx, d+jitter(100*time.Millisecond)) {
				return ctx.Err()
			}
			continue
		case status >= 500:
			if c.create || retries5xx >= 3 {
				return apiErr(c, status, data)
			}
			retries5xx++
			if !sleepCtx(ctx, backoff5xx(retries5xx)) {
				return ctx.Err()
			}
			continue
		case status == 401:
			if r.onUnauthorized != nil {
				r.onUnauthorized()
			}
			return apiErr(c, status, data)
		case status >= 300:
			return apiErr(c, status, data)
		}
		if out != nil && len(data) > 0 {
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("discord %s %s: bad JSON: %w", c.method, c.route, err)
			}
		}
		return nil
	}
}

func (r *REST) send(ctx context.Context, c call, payload []byte) (int, http.Header, []byte, error) {
	u := r.base + c.path
	if c.query != "" {
		u += "?" + c.query
	}
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, c.method, u, body)
	if err != nil {
		return 0, nil, nil, errors.New("discord: bad request") // do not echo u: it may hold a token
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if !c.noAuth {
		req.Header.Set("Authorization", "Bot "+string(r.token))
	}
	req.Header.Set("User-Agent", "DiscordBot (mac-commander, 1)")
	resp, err := r.hc.Do(req)
	if err != nil {
		// net/http errors embed the URL; strip it so an interaction token never reaches a log.
		var ue interface{ Unwrap() error }
		if errors.As(err, &ue) && ue.Unwrap() != nil {
			err = ue.Unwrap()
		}
		return 0, nil, nil, fmt.Errorf("discord %s %s: %w", c.method, c.route, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("discord %s %s: read: %w", c.method, c.route, err)
	}
	return resp.StatusCode, resp.Header, data, nil
}

func apiErr(c call, status int, data []byte) error {
	var b struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(data, &b)
	if len(b.Message) > 200 {
		b.Message = b.Message[:200]
	}
	return &APIError{Method: c.method, Route: c.route, Status: status, Code: b.Code, Message: b.Message}
}

func backoff5xx(n int) time.Duration {
	d := 500 * time.Millisecond << (n - 1)
	return d + jitter(d/5)
}

func jitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(max)))
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ---------------------------------------------------------------------------------------
// Limiter

const (
	globalRPS         = 40
	invalidCeiling    = 500
	invalidWindow     = 10 * time.Minute
	invalidHold       = 5 * time.Minute
	resetSlack        = 50 * time.Millisecond
	maxQueuedPerRoute = 64
)

type bucketState struct {
	remaining int
	resetAt   time.Time
	known     bool
}

type routeState struct {
	sem      chan struct{} // capacity 1: calls on one route key go one at a time, in order
	bucketID string        // X-RateLimit-Bucket; routes with the same id share the state below
	local    bucketState   // used until a bucket id is learned
}

type limiter struct {
	mu          sync.Mutex
	routes      map[string]*routeState
	buckets     map[string]*bucketState // bucket id + major -> shared state
	globalUntil time.Time
	// global pacing: at most globalRPS requests per second
	slotAt time.Time
	// invalid-request ceiling
	invalid  []time.Time
	haltTill time.Time
	now      func() time.Time
}

func newLimiter() *limiter {
	return &limiter{routes: map[string]*routeState{}, buckets: map[string]*bucketState{}, now: time.Now}
}

func (l *limiter) route(key string) *routeState {
	l.mu.Lock()
	defer l.mu.Unlock()
	rs := l.routes[key]
	if rs == nil {
		rs = &routeState{sem: make(chan struct{}, 1)}
		l.routes[key] = rs
	}
	return rs
}

func (l *limiter) stateOf(key string, rs *routeState) *bucketState {
	if rs.bucketID == "" {
		return &rs.local
	}
	major := key[strings.LastIndexByte(key, ' ')+1:]
	bk := rs.bucketID + "/" + major
	b := l.buckets[bk]
	if b == nil {
		b = &bucketState{}
		l.buckets[bk] = b
	}
	return b
}

// wait blocks until a request on key may be sent. On success the caller holds the route and
// must call done.
func (l *limiter) wait(ctx context.Context, key string) error {
	rs := l.route(key)
	select {
	case rs.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	for {
		l.mu.Lock()
		now := l.now()
		if now.Before(l.haltTill) {
			l.mu.Unlock()
			<-rs.sem
			return ErrRESTHalted
		}
		var delay time.Duration
		if now.Before(l.globalUntil) {
			delay = l.globalUntil.Sub(now)
		}
		if b := l.stateOf(key, rs); b.known && b.remaining <= 0 && now.Before(b.resetAt) {
			if d := b.resetAt.Sub(now) + resetSlack; d > delay {
				delay = d
			}
		}
		if delay == 0 { // take a global pacing slot
			gap := time.Second / globalRPS
			if l.slotAt.Before(now) {
				l.slotAt = now
			}
			delay = l.slotAt.Sub(now)
			l.slotAt = l.slotAt.Add(gap)
			if delay == 0 {
				l.mu.Unlock()
				return nil
			}
			l.mu.Unlock()
			if !sleepCtx(ctx, delay) {
				<-rs.sem
				return ctx.Err()
			}
			return nil
		}
		l.mu.Unlock()
		if dl, ok := ctx.Deadline(); ok && now.Add(delay).After(dl) {
			<-rs.sem
			return errors.New("discord: rate limited past the call's deadline")
		}
		if !sleepCtx(ctx, delay) {
			<-rs.sem
			return ctx.Err()
		}
	}
}

// done records the response headers and releases the route. It returns the retry_after of a
// 429 (0 otherwise). A nil hdr means a network error.
func (l *limiter) done(key string, hdr http.Header, status int, now time.Time) (retryAfter time.Duration) {
	rs := l.route(key)
	defer func() { <-rs.sem }()
	if hdr == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if id := hdr.Get("X-RateLimit-Bucket"); id != "" && rs.bucketID != id {
		rs.bucketID = id
	}
	b := l.stateOf(key, rs)
	if v := hdr.Get("X-RateLimit-Remaining"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			b.remaining, b.known = n, true
		}
	}
	if v := hdr.Get("X-RateLimit-Reset-After"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			b.resetAt = now.Add(time.Duration(f * float64(time.Second)))
			b.known = true
		}
	}
	if status == 429 {
		ra := parseRetryAfter(hdr)
		retryAfter = ra
		scope := hdr.Get("X-RateLimit-Scope")
		if hdr.Get("X-RateLimit-Global") == "true" || scope == "global" {
			if until := now.Add(ra); until.After(l.globalUntil) {
				l.globalUntil = until
			}
		} else {
			b.remaining, b.known, b.resetAt = 0, true, now.Add(ra)
		}
		if scope != "shared" {
			l.noteInvalidLocked(now)
		}
	} else if status == 401 || status == 403 {
		l.noteInvalidLocked(now)
	}
	return retryAfter
}

// retryAfterBody lets the JSON body override the header; the REST layer reads the header
// first and the body only when it is missing, see parseRetryAfter.
func parseRetryAfter(hdr http.Header) time.Duration {
	for _, h := range []string{"X-Retry-After-Body", "Retry-After"} {
		if v := hdr.Get(h); v != "" {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				return time.Duration(f * float64(time.Second))
			}
		}
	}
	return time.Second
}

func (l *limiter) noteInvalidLocked(now time.Time) {
	cut := now.Add(-invalidWindow)
	i := 0
	for i < len(l.invalid) && l.invalid[i].Before(cut) {
		i++
	}
	l.invalid = append(l.invalid[:0], l.invalid[i:]...)
	l.invalid = append(l.invalid, now)
	if len(l.invalid) >= invalidCeiling {
		l.haltTill = now.Add(invalidHold)
		l.invalid = l.invalid[:0]
	}
}
