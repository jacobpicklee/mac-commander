package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

const testHost = "127.0.0.1:7782"
const testPass = "correct horse battery staple"

type memKC struct {
	mu sync.Mutex
	v  []byte
}

func (m *memKC) get(context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.v == nil {
		return nil, errors.New("not found")
	}
	return append([]byte(nil), m.v...), nil
}
func (m *memKC) set(_ context.Context, v []byte) error {
	m.mu.Lock()
	m.v = append([]byte(nil), v...)
	m.mu.Unlock()
	return nil
}
func (m *memKC) del(context.Context) error { m.mu.Lock(); m.v = nil; m.mu.Unlock(); return nil }

type fakeBrain struct {
	sent []app.OwnerMessage
	err  error
	newN int
}

func (f *fakeBrain) Send(_ context.Context, m app.OwnerMessage) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.sent = append(f.sent, m)
	return "run_test", nil
}
func (f *fakeBrain) Stop(context.Context, string) error { return nil }
func (f *fakeBrain) NewSession(context.Context) error   { f.newN++; return nil }

type fakeMetrics struct{}

func (fakeMetrics) SeriesIDs() []string { return []string{"cpu", "mem_used"} }
func (fakeMetrics) Series(_ context.Context, id string, rng, step time.Duration) (app.Series, error) {
	v := 1.5
	return app.Series{ID: id, T0: 1000, Step: step.Seconds(), V: []*float64{&v, nil}}, nil
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t     *testing.T
	s     *Server
	d     app.Deps
	kc    *memKC
	brain *fakeBrain
	clk   *clock
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	p := paths.At(root, root, filepath.Join(root, "logs"))
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(context.Background(), p.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg := config.Defaults()
	cfg.Dashboard.Listen = testHost
	b := bus.New("boot_test")
	clk := &clock{t: time.Now()}
	d := app.Deps{Cfg: cfg, Paths: p, DB: db, Bus: b, State: state.New(b),
		Log: slog.New(slog.NewTextHandler(testLog{t}, nil)), BootID: "boot_test", Now: clk.now,
		Metrics: fakeMetrics{}}
	br := &fakeBrain{}
	s, err := New(d, br)
	if err != nil {
		t.Fatal(err)
	}
	kc := &memKC{}
	s.kc = kc
	return &env{t: t, s: s, d: d, kc: kc, brain: br, clk: clk}
}

// client is a tiny browser: it keeps the cookie and the CSRF token.
type client struct {
	e      *env
	cookie *http.Cookie
	csrf   string
}

func (e *env) client() *client { return &client{e: e} }

func (c *client) req(method, path string, body any, mut ...func(*http.Request)) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, "http://"+testHost+path, rd)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	if c.csrf != "" && unsafeMethod(method) {
		r.Header.Set("X-CSRF-Token", c.csrf)
	}
	for _, m := range mut {
		m(r)
	}
	r = r.WithContext(withChannel(r.Context(), chLoopback)) // as the loopback listener does
	w := httptest.NewRecorder()
	c.e.s.ServeHTTP(w, r)
	return w
}

func (c *client) take(w *httptest.ResponseRecorder) {
	for _, ck := range w.Result().Cookies() {
		if ck.Name == "cmdr_sid" {
			if ck.MaxAge < 0 {
				c.cookie = nil
			} else {
				c.cookie = ck
			}
		}
	}
	var doc sessionDoc
	if json.Unmarshal(w.Body.Bytes(), &doc) == nil && doc.CSRF != "" {
		c.csrf = doc.CSRF
	}
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	return decode[struct {
		Error struct{ Code string } `json:"error"`
	}](t, w).Error.Code
}

func (e *env) setupCode() string {
	e.t.Helper()
	if err := e.s.ensureSetupCode(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	b, err := os.ReadFile(setupFile(e.d))
	if err != nil {
		e.t.Fatal(err)
	}
	_, code, _ := strings.Cut(strings.TrimSpace(string(b)), "#setup=")
	return code
}

// signedIn runs setup and returns a client with a session.
func (e *env) signedIn() *client {
	e.t.Helper()
	c := e.client()
	w := c.req("POST", "/api/setup", map[string]string{"code": e.setupCode(), "passphrase": testPass})
	if w.Code != 200 {
		e.t.Fatalf("setup: %d %s", w.Code, w.Body)
	}
	c.take(w)
	return c
}

// ---- tests ----

func TestSetupLoginFlow(t *testing.T) {
	e := newEnv(t)
	c := e.client()

	doc := decode[sessionDoc](t, c.req("GET", "/api/session", nil))
	if doc.Authenticated || !doc.SetupRequired {
		t.Fatalf("fresh session doc: %+v", doc)
	}
	code := e.setupCode()
	fi, err := os.Stat(setupFile(e.d))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("setup-url file: %v %v", fi, err)
	}
	if w := c.req("GET", "/api/setup/status", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"setup_required":true`) {
		t.Fatalf("setup status: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/setup", map[string]string{"code": "nope", "passphrase": testPass}); w.Code != 403 || errCode(t, w) != "invalid_setup_code" {
		t.Fatalf("bad code: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/setup", map[string]string{"code": code, "passphrase": "short"}); w.Code != 422 {
		t.Fatalf("short passphrase: %d %s", w.Code, w.Body)
	}
	w := c.req("POST", "/api/setup", map[string]string{"code": code, "passphrase": testPass})
	if w.Code != 200 {
		t.Fatalf("setup: %d %s", w.Code, w.Body)
	}
	c.take(w)
	if c.cookie == nil || !c.cookie.HttpOnly || c.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie: %+v", c.cookie)
	}
	if _, err := os.Stat(setupFile(e.d)); !os.IsNotExist(err) {
		t.Fatalf("setup-url should be gone: %v", err)
	}
	if !strings.HasPrefix(string(e.kc.v), "$argon2id$v=19$m=12288,t=3,p=1$") {
		t.Fatalf("hash not in keychain: %q", e.kc.v)
	}
	var meta string
	_ = e.d.DB.R.QueryRow(`SELECT value FROM settings WHERE key='dashboard.passphrase'`).Scan(&meta)
	if strings.Contains(meta, "argon2") || !strings.Contains(meta, "set_at") {
		t.Fatalf("settings metadata: %q", meta)
	}
	if w := c.req("GET", "/api/setup/status", nil); w.Code != 404 {
		t.Fatalf("setup status after setup: %d", w.Code)
	}
	if w := e.client().req("POST", "/api/setup", map[string]string{"code": code, "passphrase": testPass}); w.Code != 404 {
		t.Fatalf("second setup: %d", w.Code)
	}

	doc = decode[sessionDoc](t, c.req("GET", "/api/session", nil))
	if !doc.Authenticated || doc.CSRF != c.csrf || doc.Channel != "loopback" || doc.BootID != "boot_test" {
		t.Fatalf("authed session doc: %+v", doc)
	}
	if w := c.req("GET", "/api/snapshot", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"mode":"assist"`) {
		t.Fatalf("snapshot: %d %s", w.Code, w.Body)
	}
	if w := e.client().req("GET", "/api/snapshot", nil); w.Code != 401 || errCode(t, w) != "unauthenticated" {
		t.Fatalf("unauthenticated snapshot: %d %s", w.Code, w.Body)
	}

	// logout, wrong passphrase, right passphrase
	if w := c.req("POST", "/api/logout", nil); w.Code != 204 {
		t.Fatalf("logout: %d", w.Code)
	}
	old := c.cookie
	c.take(c.req("GET", "/api/session", nil))
	c2 := e.client()
	if w := c2.req("POST", "/api/login", map[string]string{"passphrase": "wrong wrong wrong"}); w.Code != 401 || errCode(t, w) != "invalid_credentials" {
		t.Fatalf("wrong login: %d %s", w.Code, w.Body)
	}
	w = c2.req("POST", "/api/login", map[string]string{"passphrase": testPass})
	if w.Code != 200 {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	c2.take(w)
	if w := c2.req("GET", "/api/snapshot", nil); w.Code != 200 {
		t.Fatalf("snapshot after login: %d", w.Code)
	}
	_ = old

	// security page lists the events
	w = c2.req("GET", "/api/security", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "login_ok") || !strings.Contains(w.Body.String(), "login_fail") {
		t.Fatalf("security: %d %s", w.Code, w.Body)
	}
}

func TestCSRFAndGate(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()

	w := c.req("POST", "/api/mode", map[string]string{"mode": "observe"}, func(r *http.Request) { r.Header.Del("X-CSRF-Token") })
	if w.Code != 403 || errCode(t, w) != "csrf" {
		t.Fatalf("missing csrf: %d %s", w.Code, w.Body)
	}
	w = c.req("POST", "/api/mode", map[string]string{"mode": "observe"}, func(r *http.Request) { r.Header.Set("X-CSRF-Token", "wrong") })
	if w.Code != 403 || errCode(t, w) != "csrf" {
		t.Fatalf("wrong csrf: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/mode", map[string]string{"mode": "observe"}); w.Code != 200 || e.d.State.Mode().Mode != "observe" {
		t.Fatalf("mode with csrf: %d %s", w.Code, w.Body)
	}

	// Host
	w = c.req("GET", "/api/session", nil, func(r *http.Request) { r.Host = "evil.example:7782" })
	if w.Code != 403 || errCode(t, w) != "forbidden_host" {
		t.Fatalf("host: %d %s", w.Code, w.Body)
	}
	w = c.req("GET", "/api/session", nil, func(r *http.Request) { r.Host = "[::1]:7782" })
	if w.Code != 403 {
		t.Fatalf("ipv6 host: %d", w.Code)
	}
	if w := c.req("GET", "/healthz", nil, func(r *http.Request) { r.Host = "localhost:7782" }); w.Code != 200 {
		t.Fatalf("localhost host: %d", w.Code)
	}
	// Origin
	for _, o := range []string{"http://evil.example", "null", "http://127.0.0.1:9999"} {
		w = c.req("POST", "/api/mode", map[string]string{"mode": "assist"}, func(r *http.Request) { r.Header.Set("Origin", o) })
		if w.Code != 403 || errCode(t, w) != "forbidden_origin" {
			t.Fatalf("origin %q: %d %s", o, w.Code, w.Body)
		}
	}
	w = c.req("POST", "/api/mode", map[string]string{"mode": "assist"}, func(r *http.Request) { r.Header.Set("Origin", "http://"+testHost) })
	if w.Code != 200 {
		t.Fatalf("good origin: %d %s", w.Code, w.Body)
	}
	// Sec-Fetch-Site
	for _, v := range []string{"cross-site", "same-site"} {
		w = c.req("GET", "/api/session", nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", v) })
		if w.Code != 403 || errCode(t, w) != "forbidden_site" {
			t.Fatalf("sec-fetch-site %s: %d", v, w.Code)
		}
	}
	if w := c.req("GET", "/api/session", nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }); w.Code != 200 {
		t.Fatalf("same-origin: %d", w.Code)
	}
	// content type
	w = c.req("POST", "/api/mode", map[string]string{"mode": "assist"}, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") })
	if w.Code != 415 {
		t.Fatalf("content type: %d", w.Code)
	}
	// unknown fields, OPTIONS, bad JSON
	if w := c.req("POST", "/api/mode", map[string]any{"mode": "assist", "x": 1}); w.Code != 400 {
		t.Fatalf("unknown field: %d", w.Code)
	}
	if w := c.req("OPTIONS", "/api/snapshot", nil); w.Code != 405 || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("options: %d", w.Code)
	}
	// Tailscale headers on loopback are ignored; Funnel marker refused
	if w := c.req("GET", "/api/session", nil, func(r *http.Request) { r.Header.Set("Tailscale-User-Login", "x@y") }); w.Code != 200 {
		t.Fatalf("loopback with tailscale header: %d", w.Code)
	}
	if w := c.req("GET", "/api/session", nil, func(r *http.Request) { r.Header.Set("Tailscale-Funnel-Request", "?1") }); w.Code != 403 {
		t.Fatalf("funnel: %d", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/", "/api/session", "/nope", "/api/nope"} {
		w := e.client().req("GET", path, nil)
		h := w.Header()
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "upgrade-insecure") {
			t.Errorf("%s csp: %q", path, csp)
		}
		for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
			"Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY"} {
			if h.Get(k) != v {
				t.Errorf("%s %s = %q", path, k, h.Get(k))
			}
		}
		if h.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s sends CORS", path)
		}
	}
	// headers are also on a rejected Host
	w := e.client().req("GET", "/", nil, func(r *http.Request) { r.Host = "evil.example" })
	if w.Code != 403 || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("rejected host: %d", w.Code)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	e.signedIn()
	c := e.client()
	bad := map[string]string{"passphrase": "definitely not it"}
	for i := 0; i < 5; i++ {
		if w := c.req("POST", "/api/login", bad); w.Code != 401 {
			t.Fatalf("attempt %d: %d %s", i, w.Code, w.Body)
		}
	}
	w := c.req("POST", "/api/login", bad)
	if w.Code != 429 || errCode(t, w) != "rate_limited" {
		t.Fatalf("after 5 failures: %d %s", w.Code, w.Body)
	}
	ra, _ := strconv.Atoi(w.Header().Get("Retry-After"))
	if ra < 1 || ra > 30 {
		t.Fatalf("Retry-After %q", w.Header().Get("Retry-After"))
	}
	// even the right passphrase is refused while locked, without being checked
	if w := c.req("POST", "/api/login", map[string]string{"passphrase": testPass}); w.Code != 429 {
		t.Fatalf("right passphrase during lock: %d", w.Code)
	}
	// after the lock the right one works and resets the counter
	e.clk.add(31 * time.Second)
	if w := c.req("POST", "/api/login", map[string]string{"passphrase": testPass}); w.Code != 200 {
		t.Fatalf("login after lock: %d %s", w.Code, w.Body)
	}
	// the sixth failure locks for longer (60 s) once the counter has run on
	var n int
	_ = e.d.DB.R.QueryRow(`SELECT count(*) FROM auth_events WHERE kind='locked'`).Scan(&n)
	if n != 1 {
		t.Fatalf("locked events: %d", n)
	}
}

func TestLimiterBackoff(t *testing.T) {
	var l limiter
	now := time.Now()
	var locks []time.Duration
	for i := 0; i < 12; i++ {
		_, lk := l.fail(now)
		locks = append(locks, lk)
		now = now.Add(lk + time.Second)
	}
	want := []time.Duration{0, 0, 0, 0, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i := range want {
		if locks[i] != want[i] {
			t.Fatalf("lock[%d] = %v, want %v (%v)", i, locks[i], want[i], locks)
		}
	}
	l.reset()
	if l.locked(now) != 0 {
		t.Fatal("reset did not clear the lock")
	}
}

func TestStepupGatesAutopilot(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	w := c.req("POST", "/api/mode", map[string]string{"mode": "autopilot"})
	if w.Code != 403 || errCode(t, w) != "stepup_required" {
		t.Fatalf("autopilot without step-up: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/stepup", map[string]string{"passphrase": "wrong wrong wrong"}); w.Code != 401 {
		t.Fatalf("bad step-up: %d", w.Code)
	}
	if w := c.req("POST", "/api/stepup", map[string]string{"passphrase": testPass}); w.Code != 200 {
		t.Fatalf("step-up: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/mode", map[string]string{"mode": "autopilot"}); w.Code != 200 || e.d.State.Mode().Mode != "autopilot" {
		t.Fatalf("autopilot after step-up: %d %s", w.Code, w.Body)
	}
	// the step-up expires
	e.clk.add(6 * time.Minute)
	if w := c.req("POST", "/api/logout-all", nil); w.Code != 403 {
		t.Fatalf("logout-all after expiry: %d", w.Code)
	}
	// pause needs no step-up and resume returns to the earlier mode
	if w := c.req("POST", "/api/pause", nil); w.Code != 200 || e.d.State.Mode().Mode != "paused" {
		t.Fatalf("pause: %d", w.Code)
	}
	if w := c.req("POST", "/api/resume", nil); w.Code != 200 || e.d.State.Mode().Mode != "autopilot" {
		t.Fatalf("resume: %d %s", w.Code, w.Body)
	}
}

func TestSessionExpiry(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.clk.add(23 * time.Hour)
	if w := c.req("GET", "/api/snapshot", nil); w.Code != 200 { // slides the idle window
		t.Fatalf("within idle: %d", w.Code)
	}
	e.clk.add(23 * time.Hour)
	if w := c.req("GET", "/api/snapshot", nil); w.Code != 200 {
		t.Fatalf("idle window should have slid: %d", w.Code)
	}
	e.clk.add(25 * time.Hour)
	if w := c.req("GET", "/api/snapshot", nil); w.Code != 401 {
		t.Fatalf("after idle: %d", w.Code)
	}
	// absolute lifetime
	c = e.client()
	w := c.req("POST", "/api/login", map[string]string{"passphrase": testPass})
	c.take(w)
	for i := 0; i < 15; i++ {
		e.clk.add(23 * time.Hour)
		c.req("GET", "/api/snapshot", nil)
	}
	if w := c.req("GET", "/api/snapshot", nil); w.Code != 401 {
		t.Fatalf("after session_max: %d", w.Code)
	}
}

func TestResetPassphrase(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	url, err := resetPassphrase(context.Background(), e.d, e.kc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(url, "http://"+testHost+"/#setup=") {
		t.Fatalf("url %q", url)
	}
	if e.kc.v != nil {
		t.Fatal("keychain hash survived")
	}
	if w := c.req("GET", "/api/snapshot", nil); w.Code != 401 {
		t.Fatalf("old session after reset: %d", w.Code)
	}
	if fi, err := os.Stat(setupFile(e.d)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("setup-url: %v %v", fi, err)
	}
	// the new link works
	_, code, _ := strings.Cut(url, "#setup=")
	w := e.client().req("POST", "/api/setup", map[string]string{"code": code, "passphrase": "another long passphrase"})
	if w.Code != 200 {
		t.Fatalf("setup after reset: %d %s", w.Code, w.Body)
	}
	// an expired code is refused
	e2 := newEnv(t)
	code2 := e2.setupCode()
	e2.clk.add(16 * time.Minute)
	if w := e2.client().req("POST", "/api/setup", map[string]string{"code": code2, "passphrase": testPass}); w.Code != 403 {
		t.Fatalf("expired code: %d", w.Code)
	}
	// ... and housekeeping renews it
	e2.s.housekeep(context.Background())
	if b, _ := os.ReadFile(setupFile(e2.d)); strings.Contains(string(b), code2) || len(b) == 0 {
		t.Fatalf("code not renewed: %q", b)
	}
}

func TestSetupRefusedOnTailnetHost(t *testing.T) {
	e := newEnv(t)
	e.d.Cfg.Dashboard.PublicURL = "https://mac.example.ts.net"
	e.d.Cfg.Dashboard.TailscaleServe = true
	s, err := New(e.d, e.brain)
	if err != nil {
		t.Fatal(err)
	}
	s.kc = e.kc
	code := func() string { e.s = s; return e.setupCode() }()
	do := func(host, path string, body any, hdr map[string]string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "https://"+host+path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		r = r.WithContext(withChannel(r.Context(), chTailnet))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	// no identity header: refused before anything else
	if w := do("mac.example.ts.net", "/api/setup", map[string]string{"code": code, "passphrase": testPass}, nil); w.Code != 403 || errCode(t, w) != "forbidden_identity" {
		t.Fatalf("no identity: %d %s", w.Code, w.Body)
	}
	id := map[string]string{"Tailscale-User-Login": "me@example.com"}
	if w := do("mac.example.ts.net", "/api/setup", map[string]string{"code": code, "passphrase": testPass}, id); w.Code != 403 || errCode(t, w) != "forbidden_host" {
		t.Fatalf("setup on tailnet host: %d %s", w.Code, w.Body)
	}
	if w := do("mac.example.ts.net", "/api/login", map[string]string{"passphrase": testPass}, id); w.Code != 401 {
		t.Fatalf("tailnet login with no hash: %d", w.Code)
	}
	if w := do("other.ts.net", "/api/session", nil, id); w.Code != 403 {
		t.Fatalf("other host: %d", w.Code)
	}
	w := do("mac.example.ts.net", "/api/session", nil, id)
	if w.Header().Get("Content-Security-Policy") == "" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests") {
		t.Fatalf("tailnet csp: %q", w.Header().Get("Content-Security-Policy"))
	}
}

func TestStatic(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	w := c.req("GET", "/", nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("shell: %d %v", w.Code, w.Header())
	}
	etag := w.Header().Get("ETag")
	if etag != `"`+e.s.assets.hash+`"` || strings.Contains(w.Body.String(), "{{v}}") {
		t.Fatalf("etag %q body %q", etag, w.Body)
	}
	if w := c.req("GET", "/", nil, func(r *http.Request) { r.Header.Set("If-None-Match", etag) }); w.Code != 304 {
		t.Fatalf("conditional: %d", w.Code)
	}
	p := "/a/" + e.s.assets.hash + "/app.js"
	w = c.req("GET", p, nil)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		!strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") || w.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("asset: %d %v", w.Code, w.Header())
	}
	if w := c.req("GET", "/a/0000000000/app.js", nil); w.Code != 404 {
		t.Fatalf("unknown hash: %d", w.Code)
	}
	if w := c.req("GET", "/a/"+e.s.assets.hash+"/nope.js", nil); w.Code != 404 {
		t.Fatalf("unknown file: %d", w.Code)
	}
	w = c.req("GET", "/app.css", nil, func(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip") })
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("unversioned asset: %d %v", w.Code, w.Header())
	}
	if w := c.req("GET", "/healthz", nil); w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("healthz: %d", w.Code)
	}
	if w := c.req("GET", "/api/nope", nil); w.Code != 404 || errCode(t, w) != "not_found" {
		t.Fatalf("api 404: %d", w.Code)
	}
}

func TestReadEndpoints(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()

	e.d.State.SetProcs([]state.Proc{
		{PID: 1, Name: "a", CPU: 50, Mem: 10},
		{PID: 2, Name: "b", CPU: 10, Mem: 900},
		{PID: 3, Name: "c", CPU: 30, Mem: 500},
	}, time.Now())
	type procs struct {
		Rows []struct {
			PID int `json:"pid"`
		} `json:"rows"`
	}
	order := func(q string) []int {
		p := decode[procs](t, c.req("GET", "/api/processes"+q, nil))
		var out []int
		for _, r := range p.Rows {
			out = append(out, r.PID)
		}
		return out
	}
	if got := order(""); len(got) != 3 || got[0] != 1 || got[1] != 3 {
		t.Fatalf("cpu sort: %v", got)
	}
	if got := order("?sort=mem&limit=2"); len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("mem sort: %v", got)
	}
	if w := c.req("GET", "/api/processes?sort=bogus", nil); w.Code != 422 {
		t.Fatalf("bad sort: %d", w.Code)
	}
	// shared state must not have been reordered
	if rows, _ := e.d.State.Procs(); rows[0].PID != 1 || rows[1].PID != 2 {
		t.Fatalf("state slice was reordered: %v", rows)
	}

	w := c.req("GET", "/api/metrics?series=cpu&range=1h", nil)
	if w.Code != 200 {
		t.Fatalf("metrics: %d %s", w.Code, w.Body)
	}
	m := decode[struct {
		Range  string
		Step   float64
		Series map[string]struct {
			T0 float64
			V  []*float64
		}
	}](t, w)
	if m.Range != "1h" || m.Step != 15 || len(m.Series["cpu"].V) != 2 || m.Series["cpu"].V[1] != nil {
		t.Fatalf("metrics doc: %+v", m)
	}
	if w := c.req("GET", "/api/metrics?series=nope", nil); w.Code != 422 {
		t.Fatalf("unknown series: %d", w.Code)
	}
	if w := c.req("GET", "/api/metrics?range=2y", nil); w.Code != 422 {
		t.Fatalf("bad range: %d", w.Code)
	}
	if w := c.req("GET", "/api/metrics?range=90d&step=1", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"step":3888`) {
		t.Fatalf("step floor for 90d: %s", w.Body)
	}

	for _, p := range []string{"/api/brain", "/api/discord", "/api/activity", "/api/incidents", "/api/mode", "/api/audit"} {
		if w := c.req("GET", p, nil); w.Code != 200 {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	// M4 routes without d.Actions / d.Protected
	for _, p := range []string{"/api/approvals", "/api/rules", "/api/protected"} {
		if w := c.req("GET", p, nil); w.Code != 503 || errCode(t, w) != "unavailable" {
			t.Fatalf("%s without provider: %d %s", p, w.Code, w.Body)
		}
	}
	if w := c.req("GET", "/api/snapshot", nil); !strings.Contains(w.Body.String(), `"approvals":[]`) || !strings.Contains(w.Body.String(), `"protected_ready":false`) {
		t.Fatalf("snapshot without actions: %s", w.Body)
	}
	// inventory/storage without providers
	if w := c.req("GET", "/api/inventory/startup", nil); w.Code != 503 {
		t.Fatalf("inventory without provider: %d", w.Code)
	}
}

type fakeInv struct{ refreshed int }

func (f *fakeInv) Sections() []string { return []string{"startup", "apps"} }
func (f *fakeInv) Section(_ context.Context, n string) (json.RawMessage, error) {
	return json.RawMessage(`{"section":"` + n + `","items":[]}`), nil
}
func (f *fakeInv) Refresh(context.Context, string) error { f.refreshed++; return nil }
func (f *fakeInv) Changes(_ context.Context, since int64, limit int) (json.RawMessage, error) {
	return json.RawMessage(`{"items":[],"next":null,"since":` + strconv.FormatInt(since, 10) + `}`), nil
}

type fakeStore struct{}

func (fakeStore) Overview(context.Context) (json.RawMessage, error) {
	return json.RawMessage(`{"volumes":[]}`), nil
}
func (fakeStore) Reclaimable(_ context.Context, id string) (json.RawMessage, error) {
	if id == "missing" {
		return nil, os.ErrNotExist
	}
	return json.RawMessage(`{"items":[],"next":null}`), nil
}

func TestInventoryAndStorage(t *testing.T) {
	e := newEnv(t)
	inv := &fakeInv{}
	e.d.Inventory, e.d.Storage = inv, fakeStore{}
	s, _ := New(e.d, e.brain)
	s.kc = e.kc
	e.s = s
	c := e.signedIn()

	if w := c.req("GET", "/api/inventory/startup", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"section":"startup"`) {
		t.Fatalf("section: %d %s", w.Code, w.Body)
	}
	if w := c.req("GET", "/api/inventory/bogus", nil); w.Code != 404 {
		t.Fatalf("unknown section: %d", w.Code)
	}
	if w := c.req("GET", "/api/inventory/changes?since=1234", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"since":1234`) {
		t.Fatalf("changes: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/inventory/startup/refresh", nil); w.Code != 202 || inv.refreshed != 1 {
		t.Fatalf("refresh: %d", w.Code)
	}
	if w := c.req("POST", "/api/inventory/startup/refresh", nil); w.Code != 429 {
		t.Fatalf("second refresh: %d", w.Code)
	}
	if w := c.req("GET", "/api/storage", nil); w.Code != 200 {
		t.Fatalf("storage: %d", w.Code)
	}
	if w := c.req("GET", "/api/storage/reclaimable/dev.go", nil); w.Code != 200 {
		t.Fatalf("reclaimable: %d", w.Code)
	}
	if w := c.req("GET", "/api/storage/reclaimable/missing", nil); w.Code != 404 {
		t.Fatalf("missing reclaimable: %d", w.Code)
	}
}

func TestChat(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()

	w := c.req("POST", "/api/chat", map[string]string{"text": " hello ", "client_id": "c1"})
	if w.Code != 202 || len(e.brain.sent) != 1 || e.brain.sent[0].Channel != "dashboard" || e.brain.sent[0].Text != "hello" {
		t.Fatalf("send: %d %s %+v", w.Code, w.Body, e.brain.sent)
	}
	if !strings.Contains(w.Body.String(), `"run_id":"run_test"`) {
		t.Fatalf("send body: %s", w.Body)
	}
	if w := c.req("POST", "/api/chat", map[string]string{"text": "hello", "client_id": "c1"}); w.Code != 202 || len(e.brain.sent) != 1 {
		t.Fatalf("retry with the same client_id must not resend: %d %d", w.Code, len(e.brain.sent))
	}
	if w := c.req("POST", "/api/chat", map[string]string{"text": "  "}); w.Code != 422 {
		t.Fatalf("empty: %d", w.Code)
	}
	if w := c.req("POST", "/api/chat", map[string]string{"text": strings.Repeat("x", chatMax+1)}); w.Code != 413 {
		t.Fatalf("too large: %d", w.Code)
	}
	if w := c.req("POST", "/api/chat", map[string]string{"text": "/new"}); w.Code != 200 || e.brain.newN != 1 || len(e.brain.sent) != 1 {
		t.Fatalf("/new: %d", w.Code)
	}
	e.brain.err = app.ErrPaused
	if w := c.req("POST", "/api/chat", map[string]string{"text": "again"}); w.Code != 409 || errCode(t, w) != "paused" {
		t.Fatalf("paused: %d %s", w.Code, w.Body)
	}
	e.brain.err = app.ErrUnavailable
	if w := c.req("POST", "/api/chat", map[string]string{"text": "again"}); w.Code != 503 || errCode(t, w) != "brain_unavailable" {
		t.Fatalf("unavailable: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/brain/new", nil); w.Code != 200 || e.brain.newN != 2 {
		t.Fatalf("brain/new: %d", w.Code)
	}
	if w := c.req("POST", "/api/brain/stop", nil); w.Code != 200 {
		t.Fatalf("stop: %d", w.Code)
	}

	// history, paged, oldest first within the page
	now := time.Now().UnixMilli()
	for i, row := range []struct{ role, src, text string }{{"owner", "dashboard", "one"}, {"claude", "daemon", "two"}, {"owner", "discord", "three"}} {
		if _, err := e.d.DB.W.Exec(`INSERT INTO chat_messages(session_id, role, source, text, created_at) VALUES('s', ?, ?, ?, ?)`,
			row.role, row.src, row.text, now+int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	type page struct {
		Items []struct{ ID, Role, Source, Text string }
		Next  *string
	}
	p := decode[page](t, c.req("GET", "/api/chat?limit=2", nil))
	if len(p.Items) != 2 || p.Items[0].Text != "two" || p.Items[1].Text != "three" || p.Items[1].Source != "discord" || p.Items[0].Role != "assistant" || p.Next == nil {
		t.Fatalf("page 1: %+v", p)
	}
	p = decode[page](t, c.req("GET", "/api/chat?limit=2&cursor="+*p.Next, nil))
	if len(p.Items) != 1 || p.Items[0].Text != "one" || p.Items[0].Source != "web" || p.Items[0].Role != "user" || p.Next != nil {
		t.Fatalf("page 2: %+v", p)
	}
}

func TestActivityFromAudit(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	if w := c.req("GET", "/api/activity", nil); w.Body.String() != "{\"items\":[],\"next\":null}\n" {
		t.Fatalf("empty activity: %q", w.Body)
	}
	for i := 1; i <= 3; i++ {
		_, err := e.d.DB.W.Exec(`INSERT INTO audit(seq, at, kind, tier, proposer, channel, action, outcome, slots, digests, prev_hash, hash)
			VALUES(?, ?, 'tool_call', 'T0', 'claude', 'internal', 'storage_reclaimable', 'allowed', 0, x'', zeroblob(32), zeroblob(32))`,
			i, 1766311267000+int64(i))
		if err != nil {
			t.Fatal(err)
		}
	}
	type items struct {
		Items []struct {
			ID, Kind, Actor, Title, Status string
		}
		Next *string
	}
	got := decode[items](t, c.req("GET", "/api/activity?limit=2", nil))
	if len(got.Items) != 2 || got.Next == nil || got.Items[0].Title != "storage_reclaimable" || got.Items[0].Actor != "claude" ||
		got.Items[0].Status != "ok" || !strings.HasPrefix(got.Items[0].ID, "aud_") || len(got.Items[0].ID) != 30 {
		t.Fatalf("activity: %+v", got)
	}
	got = decode[items](t, c.req("GET", "/api/activity?limit=2&before="+*got.Next, nil))
	if len(got.Items) != 1 || got.Next != nil {
		t.Fatalf("activity page 2: %+v", got)
	}
	if w := c.req("GET", "/api/snapshot", nil); !strings.Contains(w.Body.String(), `"activity":[{`) {
		t.Fatalf("snapshot activity: %s", w.Body)
	}
}

// ---- SSE ----

type sseClient struct {
	t    *testing.T
	resp *http.Response
	rd   *bufio.Reader
	ch   chan sseEvent
}

type sseEvent struct {
	ID, Type, Data string
}

func (e *env) openStream(c *client, ts *httptest.Server, query string, hdr map[string]string) *sseClient {
	e.t.Helper()
	req, _ := http.NewRequest("GET", ts.URL+"/api/stream"+query, nil)
	req.Host = testHost
	req.AddCookie(c.cookie)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	sc := &sseClient{t: e.t, resp: resp, rd: bufio.NewReader(resp.Body), ch: make(chan sseEvent, 256)}
	if resp.StatusCode != 200 {
		return sc
	}
	go func() {
		var ev sseEvent
		for {
			line, err := sc.rd.ReadString('\n')
			if err != nil {
				close(sc.ch)
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case line == "":
				if ev.Type != "" {
					sc.ch <- ev
				}
				ev = sseEvent{}
			case strings.HasPrefix(line, "id: "):
				ev.ID = line[4:]
			case strings.HasPrefix(line, "event: "):
				ev.Type = line[7:]
			case strings.HasPrefix(line, "data: "):
				ev.Data = line[6:]
			}
		}
	}()
	e.t.Cleanup(func() { resp.Body.Close() })
	return sc
}

func (sc *sseClient) next(d time.Duration) (sseEvent, bool) {
	select {
	case ev, ok := <-sc.ch:
		return ev, ok
	case <-time.After(d):
		return sseEvent{}, false
	}
}

func (sc *sseClient) expect(typ string) sseEvent {
	sc.t.Helper()
	ev, ok := sc.next(3 * time.Second)
	if !ok || ev.Type != typ {
		sc.t.Fatalf("want %s, got %+v (ok=%v)", typ, ev, ok)
	}
	return ev
}

func TestSSEFramingAndReplay(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	ts := e.server()

	sc := e.openStream(c, ts, "", nil)
	if ct := sc.resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	if sc.resp.Header.Get("Cache-Control") != "no-store" || sc.resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("headers: %v", sc.resp.Header)
	}
	hello := sc.expect("hello")
	var h struct {
		SID        string `json:"sid"`
		BootID     string `json:"boot_id"`
		ServerTime string `json:"server_time"`
		Version    string `json:"version"`
		LastID     uint64 `json:"last_id"`
	}
	if err := json.Unmarshal([]byte(hello.Data), &h); err != nil || !strings.HasPrefix(h.SID, "s_") || h.BootID != "boot_test" || h.Version == "" || h.ServerTime == "" {
		t.Fatalf("hello: %s %v", hello.Data, err)
	}

	e.d.State.SetMode(state.Mode{Mode: "observe", By: "dashboard"})
	ev := sc.expect("mode")
	if ev.ID == "" || !strings.Contains(ev.Data, `"mode":"observe"`) {
		t.Fatalf("mode event: %+v", ev)
	}
	first, _ := strconv.Atoi(ev.ID)

	// metrics carry no id and are delivered
	e.d.State.SetMetrics(state.Metrics{T: 1})
	if ev := sc.expect("metrics"); ev.ID != "" {
		t.Fatalf("metrics must have no id: %+v", ev)
	}
	// procs are held back unless the client is on the Processes page
	e.d.State.SetProcs([]state.Proc{{PID: 1}}, time.Now())
	e.d.State.SetMode(state.Mode{Mode: "assist"})
	if ev := sc.expect("mode"); ev.Type != "mode" {
		t.Fatal("procs leaked")
	}

	// replay from Last-Event-ID (header) and from ?last=
	e.d.State.SetMode(state.Mode{Mode: "autopilot"})
	sc.expect("mode")
	sc2 := e.openStream(c, ts, "", map[string]string{"Last-Event-ID": strconv.Itoa(first)})
	sc2.expect("hello")
	if ev := sc2.expect("mode"); !strings.Contains(ev.Data, "assist") {
		t.Fatalf("replay 1: %+v", ev)
	}
	if ev := sc2.expect("mode"); !strings.Contains(ev.Data, "autopilot") {
		t.Fatalf("replay 2: %+v", ev)
	}
	sc3 := e.openStream(c, ts, "?last="+strconv.Itoa(first), nil)
	sc3.expect("hello")
	sc3.expect("mode")

	// too old: more than the ring holds
	for i := 0; i < 1100; i++ {
		e.d.Bus.Publish("toast", map[string]any{"i": i})
	}
	sc4 := e.openStream(c, ts, "?last=1", nil)
	sc4.expect("hello")
	if ev := sc4.expect("resync"); !strings.Contains(ev.Data, "too_old") {
		t.Fatalf("resync: %+v", ev)
	}
}

func TestSSEProcsAndViewers(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	ts := e.server()

	sc := e.openStream(c, ts, "?page=processes", nil)
	hello := sc.expect("hello")
	var h struct{ SID string }
	_ = json.Unmarshal([]byte(hello.Data), &h)
	if e.d.State.Viewers() != 1 {
		t.Fatalf("viewers = %d after open", e.d.State.Viewers())
	}
	e.d.State.SetProcs([]state.Proc{{PID: 7}}, time.Now())
	if ev := sc.expect("procs"); !strings.Contains(ev.Data, `"pid":7`) {
		t.Fatalf("procs: %+v", ev)
	}

	hint := func(body map[string]any) int {
		return c.req("POST", "/api/stream/hint", body).Code
	}
	// the test client talks to the recorder-based path, which shares the server
	if hint(map[string]any{"sid": h.SID, "visible": false}) != 204 {
		t.Fatal("hint hidden")
	}
	if e.d.State.Viewers() != 0 {
		t.Fatalf("viewers = %d after hidden", e.d.State.Viewers())
	}
	if hint(map[string]any{"sid": h.SID, "visible": false}) != 204 || e.d.State.Viewers() != 0 {
		t.Fatal("hidden twice must stay at 0")
	}
	if hint(map[string]any{"sid": h.SID, "visible": true}) != 204 || e.d.State.Viewers() != 1 {
		t.Fatalf("viewers = %d after visible", e.d.State.Viewers())
	}
	if hint(map[string]any{"sid": "s_unknown", "visible": true}) != 404 {
		t.Fatal("unknown sid")
	}
	if hint(map[string]any{"sid": h.SID, "page": "overview"}) != 204 {
		t.Fatal("page hint")
	}
	e.d.State.SetProcs([]state.Proc{{PID: 8}}, time.Now())
	e.d.State.SetMode(state.Mode{Mode: "observe"})
	if ev := sc.expect("mode"); ev.Type != "mode" { // procs were skipped
		t.Fatal("procs leaked after page change")
	}
	sc.resp.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for e.d.State.Viewers() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if e.d.State.Viewers() != 0 {
		t.Fatalf("viewer not released on close: %d", e.d.State.Viewers())
	}

	// opened hidden: not a viewer
	sc = e.openStream(c, ts, "?visible=0", nil)
	sc.expect("hello")
	if e.d.State.Viewers() != 0 {
		t.Fatalf("hidden stream counted: %d", e.d.State.Viewers())
	}
}

func TestSSEHiddenCoalescing(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	ts := e.server()
	sc := e.openStream(c, ts, "?visible=0", nil)
	var hh struct{ SID string }
	_ = json.Unmarshal([]byte(sc.expect("hello").Data), &hh)
	// hidden: a delta is held, a discrete event passes at once and flushes the delta first
	e.d.Bus.Publish("chat.delta", map[string]any{"id": "msg_1", "seq": 1, "text": "he"})
	e.d.Bus.Publish("chat.delta", map[string]any{"id": "msg_1", "seq": 2, "text": "llo"})
	if ev, ok := sc.next(300 * time.Millisecond); ok {
		t.Fatalf("hidden delta was sent at once: %+v", ev)
	}
	e.d.Bus.Publish("chat.done", map[string]any{"id": "msg_1", "status": "done"})
	d := sc.expect("chat.delta")
	if !strings.Contains(d.Data, `"text":"hello"`) || !strings.Contains(d.Data, `"seq":2`) {
		t.Fatalf("merged delta: %s", d.Data)
	}
	sc.expect("chat.done")
	// hidden metrics: the first goes out, the rest wait
	e.d.State.SetMetrics(state.Metrics{T: 1})
	sc.expect("metrics")
	e.d.State.SetMetrics(state.Metrics{T: 2})
	if ev, ok := sc.next(300 * time.Millisecond); ok {
		t.Fatalf("hidden metrics sent too soon: %+v", ev)
	}
	// becoming visible flushes the held metrics
	if w := c.req("POST", "/api/stream/hint", map[string]any{"sid": hh.SID, "visible": true}); w.Code != 204 {
		t.Fatalf("hint: %d", w.Code)
	}
	if ev := sc.expect("metrics"); !strings.Contains(ev.Data, `"t":2`) {
		t.Fatalf("flushed metrics: %+v", ev)
	}
	// visible: deltas coalesce within the 100 ms window
	for i := 0; i < 5; i++ {
		e.d.Bus.Publish("chat.delta", map[string]any{"id": "msg_2", "seq": i, "text": "a"})
	}
	d = sc.expect("chat.delta")
	if !strings.Contains(d.Data, `"text":"aaaaa"`) {
		t.Fatalf("visible coalescing: %s", d.Data)
	}
}

func TestSSEStreamCap(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	ts := e.server()
	var streams []*sseClient
	for i := 0; i < maxStreams; i++ {
		sc := e.openStream(c, ts, "", nil)
		sc.expect("hello")
		streams = append(streams, sc)
	}
	// a fifth from the same session replaces the oldest
	fifth := e.openStream(c, ts, "", nil)
	if fifth.resp.StatusCode != 200 {
		t.Fatalf("same-session fifth: %d", fifth.resp.StatusCode)
	}
	fifth.expect("hello")
	if _, ok := streams[0].next(2 * time.Second); ok {
		// either an event or EOF is possible; EOF reports ok=false
		t.Log("oldest stream produced an event")
	}
	e.s.streamsMu.Lock()
	n := len(e.s.streams)
	e.s.streamsMu.Unlock()
	if n != maxStreams {
		t.Fatalf("streams = %d", n)
	}
	// a fifth from another session gets 429
	c2 := e.client()
	w := c2.req("POST", "/api/login", map[string]string{"passphrase": testPass})
	c2.take(w)
	other := e.openStream(c2, ts, "", nil)
	defer other.resp.Body.Close()
	if other.resp.StatusCode != 429 {
		t.Fatalf("other-session fifth: %d", other.resp.StatusCode)
	}
}

func TestSSEAuthEvent(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	ts := e.server()
	sc := e.openStream(c, ts, "", nil)
	sc.expect("hello")
	if w := c.req("POST", "/api/logout", nil); w.Code != 204 {
		t.Fatal("logout")
	}
	if ev := sc.expect("auth"); !strings.Contains(ev.Data, "revoked") {
		t.Fatalf("auth: %+v", ev)
	}
	if _, ok := sc.next(2 * time.Second); ok {
		t.Fatal("stream stayed open after auth")
	}
}

func TestSSEHeartbeat(t *testing.T) {
	if testing.Short() {
		t.Skip("waits 15 s")
	}
	e := newEnv(t)
	c := e.signedIn()
	ts := e.server()
	sc := e.openStream(c, ts, "", nil)
	sc.expect("hello")
	start := time.Now()
	ev, ok := sc.next(17 * time.Second)
	if !ok || ev.Type != "hb" || !strings.Contains(ev.Data, `"t":`) || time.Since(start) < 14*time.Second {
		t.Fatalf("heartbeat: %+v ok=%v after %v", ev, ok, time.Since(start))
	}
}

func TestHoldMerge(t *testing.T) {
	mk := func(typ, data string) bus.Event { return bus.Event{Type: typ, Data: json.RawMessage(data)} }
	h := holdMerge(nil, mk("activity", `{"item":{"id":"a","status":"running"}}`))
	h = holdMerge(h, mk("chat.delta", `{"id":"m","seq":1,"text":"a"}`))
	h = holdMerge(h, mk("chat.delta", `{"id":"m","seq":2,"text":"b"}`))
	h = holdMerge(h, mk("chat.delta", `{"id":"other","seq":1,"text":"z"}`))
	h = holdMerge(h, mk("activity", `{"item":{"id":"a","status":"ok"}}`))
	if len(h) != 3 || !strings.Contains(string(h[0].Data), `"text":"ab"`) || !strings.Contains(string(h[1].Data), "other") || !strings.Contains(string(h[2].Data), `"ok"`) {
		t.Fatalf("held: %v", h)
	}
}

func TestPassphraseChange(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	other := e.client()
	w := other.req("POST", "/api/login", map[string]string{"passphrase": testPass})
	other.take(w)

	if w := c.req("PUT", "/api/passphrase", map[string]string{"current": testPass, "new": "a brand new passphrase"}); w.Code != 403 {
		t.Fatalf("without step-up: %d", w.Code)
	}
	c.req("POST", "/api/stepup", map[string]string{"passphrase": testPass})
	if w := c.req("PUT", "/api/passphrase", map[string]string{"current": testPass, "new": "short"}); w.Code != 422 {
		t.Fatalf("short new: %d", w.Code)
	}
	if w := c.req("PUT", "/api/passphrase", map[string]string{"current": "wrong wrong wrong", "new": "a brand new passphrase"}); w.Code != 401 {
		t.Fatalf("wrong current: %d", w.Code)
	}
	if w := c.req("PUT", "/api/passphrase", map[string]string{"current": testPass, "new": "a brand new passphrase"}); w.Code != 204 {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	if w := other.req("GET", "/api/snapshot", nil); w.Code != 401 {
		t.Fatalf("other session after change: %d", w.Code)
	}
	if w := c.req("GET", "/api/snapshot", nil); w.Code != 200 {
		t.Fatalf("own session after change: %d", w.Code)
	}
	if w := e.client().req("POST", "/api/login", map[string]string{"passphrase": testPass}); w.Code != 401 {
		t.Fatalf("old passphrase: %d", w.Code)
	}
	if w := e.client().req("POST", "/api/login", map[string]string{"passphrase": "a brand new passphrase"}); w.Code != 200 {
		t.Fatalf("new passphrase: %d", w.Code)
	}
}

func TestArgonParamsAndRehash(t *testing.T) {
	phc, err := hashPass("secret passphrase!")
	if err != nil || !strings.HasPrefix(phc, "$argon2id$v=19$m=12288,t=3,p=1$") {
		t.Fatalf("phc %q %v", phc, err)
	}
	if ok, weak := checkPass([]byte(phc), "secret passphrase!"); !ok || weak {
		t.Fatalf("check: %v %v", ok, weak)
	}
	if ok, _ := checkPass([]byte(phc), "other"); ok {
		t.Fatal("wrong passphrase accepted")
	}
	// a hash with weaker parameters verifies, is flagged, and is rehashed at the next login
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte("secret passphrase!"), salt, 1, 4096, 1, 32)
	weakPHC := "$argon2id$v=19$m=4096,t=1,p=1$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key)
	if ok, weak := checkPass([]byte(weakPHC), "secret passphrase!"); !ok || !weak {
		t.Fatalf("weak hash: ok=%v weak=%v", ok, weak)
	}
	e := newEnv(t)
	e.signedIn()
	e.kc.v = []byte(weakPHC)
	if w := e.client().req("POST", "/api/login", map[string]string{"passphrase": "secret passphrase!"}); w.Code != 200 {
		t.Fatalf("login with weak hash: %d %s", w.Code, w.Body)
	}
	if !strings.HasPrefix(string(e.kc.v), "$argon2id$v=19$m=12288,t=3,p=1$") {
		t.Fatalf("not rehashed: %q", e.kc.v)
	}
	if w := e.client().req("POST", "/api/login", map[string]string{"passphrase": "secret passphrase!"}); w.Code != 200 {
		t.Fatalf("login after rehash: %d", w.Code)
	}
	for _, bad := range []string{"", "$argon2id$v=19$m=999999999,t=3,p=1$AAAA$AAAA", "$bcrypt$x", "$argon2id$v=19$m=12288,t=3,p=1$%%%$%%%"} {
		if ok, _ := checkPass([]byte(bad), "x"); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestHashingIsSerialized(t *testing.T) {
	e := newEnv(t)
	if !e.s.acquire(context.Background(), true) {
		t.Fatal("first acquire")
	}
	if e.s.acquire(context.Background(), true) {
		t.Fatal("second concurrent acquire must fail")
	}
	e.s.release()
	if !e.s.acquire(context.Background(), true) {
		t.Fatal("acquire after release")
	}
	e.s.release()
}

type testLog struct{ t *testing.T }

func (l testLog) Write(p []byte) (int, error) {
	l.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

// server mounts the handler on a real listener. Cleanup runs last-in-first-out, so the
// stream bodies opened later are closed before the server waits for its handlers.
func (e *env) server() *httptest.Server {
	ts := httptest.NewUnstartedServer(e.s)
	ts.Config.BaseContext = func(net.Listener) context.Context { return withChannel(context.Background(), chLoopback) }
	ts.Start()
	e.t.Cleanup(ts.Close)
	return ts
}

// serverOn mounts the handler on a real listener of the given channel, as Run does.
func (e *env) serverOn(s *Server, ch string) *httptest.Server {
	ts := httptest.NewUnstartedServer(s)
	ts.Config.BaseContext = func(net.Listener) context.Context { return withChannel(context.Background(), ch) }
	ts.Start()
	e.t.Cleanup(ts.Close)
	return ts
}

// tailnetEnv is an env whose server also has a tailnet channel (Tailscale Serve + https URL).
func tailnetEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.d.Cfg.Dashboard.PublicURL = "https://mac.example.ts.net"
	e.d.Cfg.Dashboard.TailscaleServe = true
	s, err := New(e.d, e.brain)
	if err != nil {
		t.Fatal(err)
	}
	s.kc = e.kc
	e.s = s
	return e
}

// doOn sends a request through the handler as if it arrived on the listener of channel ch.
func doOn(t *testing.T, s *Server, ch, method, host, path string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "http://"+host+path, nil)
	r.Host = host
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r.WithContext(withChannel(r.Context(), ch)))
	return w
}

func TestChannelFromSocketNotHost(t *testing.T) {
	e := tailnetEnv(t)
	id := map[string]string{"Tailscale-User-Login": "me@example.com"}
	const ts = "mac.example.ts.net"

	// tailnet listener, loopback Host: refused (it used to be treated as loopback)
	for _, h := range []string{testHost, "localhost:7782", "127.0.0.1:7777"} {
		w := doOn(t, e.s, chTailnet, "GET", h, "/api/session", id)
		if w.Code != 403 || errCode(t, w) != "forbidden_host" {
			t.Fatalf("tailnet listener, Host %s: %d %s", h, w.Code, w.Body)
		}
		// ... with and without an identity, and on the loopback-only routes
		if w := doOn(t, e.s, chTailnet, "GET", h, "/healthz", nil); w.Code != 403 {
			t.Fatalf("tailnet listener healthz, Host %s: %d", h, w.Code)
		}
		if w := doOn(t, e.s, chTailnet, "GET", h, "/api/setup/status", id); w.Code != 403 {
			t.Fatalf("tailnet listener setup, Host %s: %d", h, w.Code)
		}
	}
	// loopback listener, ts.net Host: refused
	for _, h := range []string{ts, ts + ":443"} {
		w := doOn(t, e.s, chLoopback, "GET", h, "/api/session", nil)
		if w.Code != 403 || errCode(t, w) != "forbidden_host" {
			t.Fatalf("loopback listener, Host %s: %d %s", h, w.Code, w.Body)
		}
	}
	// no channel at all (a handler mounted without a listener) fails closed
	r := httptest.NewRequest("GET", "http://"+testHost+"/healthz", nil)
	w := httptest.NewRecorder()
	e.s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("no channel: %d", w.Code)
	}

	// normal paths on both
	if w := doOn(t, e.s, chLoopback, "GET", testHost, "/healthz", nil); w.Code != 200 {
		t.Fatalf("loopback healthz: %d", w.Code)
	}
	if w := doOn(t, e.s, chLoopback, "GET", "localhost:7782", "/api/session", nil); w.Code != 200 {
		t.Fatalf("loopback localhost: %d", w.Code)
	}
	for _, h := range []string{ts, ts + ":443"} {
		w := doOn(t, e.s, chTailnet, "GET", h, "/api/session", id)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests") {
			t.Fatalf("tailnet Host %s: %d %v", h, w.Code, w.Header())
		}
	}
	// the tailnet listener keeps the identity and Funnel rules; loopback strips Tailscale-* headers
	if w := doOn(t, e.s, chTailnet, "GET", ts, "/api/session", nil); w.Code != 403 || errCode(t, w) != "forbidden_identity" {
		t.Fatalf("tailnet without identity: %d %s", w.Code, w.Body)
	}
	if w := doOn(t, e.s, chTailnet, "GET", ts, "/api/session", map[string]string{"Tailscale-User-Login": "x@y", "Tailscale-Funnel-Request": "?1"}); w.Code != 403 {
		t.Fatalf("tailnet funnel: %d", w.Code)
	}
	if w := doOn(t, e.s, chLoopback, "GET", testHost, "/api/session", id); w.Code != 200 {
		t.Fatalf("loopback with tailscale header: %d", w.Code)
	}
}

// Over real sockets: each listener's channel comes from the socket, whatever Host says.
func TestChannelOverRealListeners(t *testing.T) {
	e := tailnetEnv(t)
	loop, tail := e.serverOn(e.s, chLoopback), e.serverOn(e.s, chTailnet)
	get := func(ts *httptest.Server, host, path string) int {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.Host = host
		req.Header.Set("Tailscale-User-Login", "me@example.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get(tail, "127.0.0.1:7777", "/api/setup/status"); c != 403 {
		t.Fatalf("tailnet socket claiming loopback: %d", c)
	}
	if c := get(loop, "mac.example.ts.net", "/api/session"); c != 403 {
		t.Fatalf("loopback socket claiming tailnet: %d", c)
	}
	if c := get(loop, testHost, "/healthz"); c != 200 {
		t.Fatalf("loopback socket: %d", c)
	}
	if c := get(tail, "mac.example.ts.net", "/api/session"); c != 200 {
		t.Fatalf("tailnet socket: %d", c)
	}
}

func TestTailnetListenerOnlyWhenServing(t *testing.T) {
	e := newEnv(t)
	if e.s.tailnetListen != "" {
		t.Fatalf("tailnet listener without Tailscale Serve: %q", e.s.tailnetListen)
	}
	e.d.Cfg.Dashboard.TailscaleServe = true
	s, err := New(e.d, e.brain) // no public_url
	if err != nil || s.tailnetListen != "" {
		t.Fatalf("no https public_url: %v %q", err, s.tailnetListen)
	}
	e.d.Cfg.Dashboard.PublicURL = "http://mac.example.ts.net"
	if s, err = New(e.d, e.brain); err != nil || s.tailnetListen != "" {
		t.Fatalf("http public_url: %v %q", err, s.tailnetListen)
	}
	e.d.Cfg.Dashboard.PublicURL = "https://mac.example.ts.net"
	if s, err = New(e.d, e.brain); err != nil || s.tailnetListen != e.d.Cfg.Dashboard.TailnetListen {
		t.Fatalf("serving: %v %q", err, s.tailnetListen)
	}
}

func TestRunServesBothListeners(t *testing.T) {
	e := tailnetEnv(t)
	free := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().String()
	}
	e.d.Cfg.Dashboard.Listen, e.d.Cfg.Dashboard.TailnetListen = free(), free()
	s, err := New(e.d, e.brain)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	get := func(addr, host string) int {
		for i := 0; i < 100; i++ {
			req, _ := http.NewRequest("GET", "http://"+addr+"/healthz", nil)
			req.Host = host
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
				return resp.StatusCode
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("listener never came up: " + addr)
		return 0
	}
	if c := get(e.d.Cfg.Dashboard.Listen, e.d.Cfg.Dashboard.Listen); c != 200 {
		t.Fatalf("loopback listener: %d", c)
	}
	// the tailnet listener serves the public host only, and healthz is loopback-only
	if c := get(e.d.Cfg.Dashboard.TailnetListen, e.d.Cfg.Dashboard.Listen); c != 403 {
		t.Fatalf("tailnet listener with loopback Host: %d", c)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after ctx was done")
	}
}

// SSE-08: the session is rechecked on its own ticker, so a deleted session ends the stream
// even while events keep flowing (they used to reset the only timer that did the check).
func TestSSESessionRecheck(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		kill         func(e *env)
	}{
		{"deleted", "revoked", func(e *env) {
			if _, err := e.d.DB.W.Exec(`DELETE FROM web_sessions`); err != nil {
				t.Fatal(err)
			}
		}},
		{"expired", "expired", func(e *env) { e.clk.add(24 * 365 * time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.s.recheckEvery = 100 * time.Millisecond
			c := e.signedIn()
			ts := e.server()
			sc := e.openStream(c, ts, "", nil)
			sc.expect("hello")
			tc.kill(e)
			stop := make(chan struct{})
			defer close(stop)
			go func() { // metrics keep arriving the whole time
				for i := 1; ; i++ {
					select {
					case <-stop:
						return
					case <-time.After(10 * time.Millisecond):
						e.d.State.SetMetrics(state.Metrics{T: float64(i)})
					}
				}
			}()
			deadline := time.After(3 * time.Second)
			for {
				select {
				case <-deadline:
					t.Fatal("no auth event while metrics kept flowing")
				case ev, ok := <-sc.ch:
					if !ok {
						t.Fatal("stream closed without an auth event")
					}
					if ev.Type != "auth" {
						continue
					}
					if !strings.Contains(ev.Data, tc.reason) {
						t.Fatalf("auth: %+v", ev)
					}
					return
				}
			}
		})
	}
}

// Housekeeping that prunes a session ends its streams immediately, not at the next recheck.
func TestHousekeepKicksStreams(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	ts := e.server()
	sc := e.openStream(c, ts, "", nil)
	sc.expect("hello")
	e.clk.add(24 * 365 * time.Hour)
	e.s.housekeep(context.Background())
	if ev := sc.expect("auth"); !strings.Contains(ev.Data, "expired") {
		t.Fatalf("auth: %+v", ev)
	}
}

func TestSetupLink(t *testing.T) {
	e := newEnv(t)
	code := e.setupCode()
	ctx := context.Background()
	link, exp, err := SetupLink(ctx, e.d)
	if err != nil || !strings.HasSuffix(link, "#setup="+code) || !exp.After(e.clk.now()) {
		t.Fatalf("valid code not reused: %q %v %v", link, exp, err)
	}
	// with under 2 minutes left, or expired, a new code is issued and the file follows it
	e.clk.add(14 * time.Minute)
	link2, _, err := SetupLink(ctx, e.d)
	if err != nil || strings.Contains(link2, code) {
		t.Fatalf("near-expiry code reused: %q %v", link2, err)
	}
	if b, _ := os.ReadFile(setupFile(e.d)); strings.TrimSpace(string(b)) != link2 {
		t.Fatalf("setup-url %q, want %q", b, link2)
	}
	_, code2, _ := strings.Cut(link2, "#setup=")
	if w := e.client().req("POST", "/api/setup", map[string]string{"code": code2, "passphrase": testPass}); w.Code != 200 {
		t.Fatalf("setup with the new link: %d %s", w.Code, w.Body)
	}
	if _, _, err := SetupLink(ctx, e.d); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("after setup: %v", err)
	}
}
