// Package web is the dashboard's HTTP server: static files, the JSON API, SSE and sign-in
// (docs/spec/dashboard.md §6, §8, §10, §11).
//
// Every request passes the same gate, in this order (AUTH-02): channel (the listening socket,
// never the Host header) and that channel's Host allowlist, Tailscale rules, Origin, Sec-Fetch-Site, JSON content type; then, per route, the session cookie,
// the CSRF header and step-up. Nothing here starts a goroutine per request.
package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"strings"
	"sync"
	"time"

	"maccommander/internal/app"
	assets "maccommander/web"
)

// Channels (data.md §3.11).
const (
	chLoopback = "loopback"
	chTailnet  = "tailnet"
)

const (
	maxBody    = 64 << 10 // AUTH-05
	chatMax    = 32 << 10
	maxStreams = 4 // SSE-07
)

// Server is the dashboard. Build it with New and run it with Run.
type Server struct {
	d     app.Deps
	brain app.Brain
	log   *slog.Logger

	listen        string          // loopback listener (chLoopback)
	tailnetListen string          // listener Tailscale Serve proxies to (chTailnet); "" when off
	hosts         map[string]bool // channel+"|"+Host -> allowed; see hostKey
	tailnetURL    string          // "https://machine.tailnet.ts.net" or ""
	reqIdentity   bool            // dashboard.require_tailnet_identity
	account       string

	kc          keychain
	hashSem     chan struct{} // one Argon2id computation at a time (12 MiB each)
	lim         limiter
	setupMu     sync.Mutex
	setupLogged bool

	assets *assetSet
	mux    *http.ServeMux

	streamsMu sync.Mutex
	streams   map[string]*stream

	recheckEvery time.Duration // how often an open stream rechecks its session (SSE-08)

	refreshMu sync.Mutex
	refreshed map[string]time.Time

	chatMu   sync.Mutex
	chatSeen map[string]string // client_id -> run_id
	chatFIFO []string
}

// New builds the server. It does not listen and does not touch the Keychain.
func New(d app.Deps, brain app.Brain) (*Server, error) {
	listen := d.Cfg.Dashboard.Listen
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, errors.New("dashboard.listen: " + err.Error())
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("dashboard.listen must be a loopback address (WEB-03)")
	}
	as, err := loadAssets(assets.FS)
	if err != nil {
		return nil, err
	}
	s := &Server{
		d: d, brain: brain, log: d.Log,
		listen:       listen,
		hosts:        map[string]bool{},
		kc:           realKeychain{},
		hashSem:      make(chan struct{}, 1),
		assets:       as,
		mux:          http.NewServeMux(),
		streams:      make(map[string]*stream, maxStreams+1),
		recheckEvery: recheckEvery,
		refreshed:    map[string]time.Time{},
		chatSeen:     make(map[string]string, 64),
	}
	s.allow(chLoopback, listen)
	s.allow(chLoopback, "127.0.0.1:"+port)
	s.allow(chLoopback, "localhost:"+port)
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if u, err := user.Current(); err == nil {
		s.account = u.Username
	} else {
		s.account = os.Getenv("USER")
	}
	// The tailnet name comes from dashboard.public_url (https only). commanderd never runs
	// `tailscale serve` or reads Tailscale's config itself.
	if pu, err := url.Parse(d.Cfg.Dashboard.PublicURL); err == nil && pu.Scheme == "https" && pu.Host != "" {
		h := strings.ToLower(pu.Host)
		s.allow(chTailnet, h)
		if pu.Port() == "" {
			s.allow(chTailnet, h+":443")
		}
		s.tailnetURL = "https://" + h
		// The tailnet listener exists only behind Tailscale Serve with an https public URL.
		if d.Cfg.Dashboard.TailscaleServe {
			th, _, err := net.SplitHostPort(d.Cfg.Dashboard.TailnetListen)
			if err != nil {
				return nil, errors.New("dashboard.tailnet_listen: " + err.Error())
			}
			if ip := net.ParseIP(th); ip == nil || !ip.IsLoopback() || d.Cfg.Dashboard.TailnetListen == listen {
				return nil, errors.New("dashboard.tailnet_listen must be a loopback address different from dashboard.listen")
			}
			s.tailnetListen = d.Cfg.Dashboard.TailnetListen
		}
	}
	if v := d.Cfg.Dashboard.RequireTailnetIdentity; v != nil {
		s.reqIdentity = *v
	} else {
		s.reqIdentity = d.Cfg.Dashboard.TailscaleServe
	}
	s.routes()
	return s, nil
}

// Handler is the whole HTTP surface (tests mount it on httptest).
func (s *Server) Handler() http.Handler { return s }

// chanKey carries the channel of the listening socket a request arrived on.
type chanKey struct{}

func withChannel(ctx context.Context, ch string) context.Context {
	return context.WithValue(ctx, chanKey{}, ch)
}

// channelOf is the channel of the socket r arrived on. It is never derived from the Host
// header, which any peer can set to anything. "" means unknown and is refused.
func (s *Server) channelOf(r *http.Request) string {
	ch, _ := r.Context().Value(chanKey{}).(string)
	return ch
}

func hostKey(ch, host string) string { return ch + "|" + strings.ToLower(host) }

func (s *Server) allow(ch, host string) { s.hosts[hostKey(ch, host)] = true }

// httpServer builds the http.Server for one listener; every request on it carries ch.
func (s *Server) httpServer(ctx context.Context, ch string) *http.Server {
	return &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second, // AUTH-05; the SSE handler lifts it for its own connection
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return withChannel(ctx, ch) },
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
}

// Run serves until ctx is done or either listener fails.
func (s *Server) Run(ctx context.Context) error {
	type listener struct {
		ch, addr string
		ln       net.Listener
		hs       *http.Server
	}
	ls := []*listener{{ch: chLoopback, addr: s.listen}}
	if s.tailnetListen != "" {
		ls = append(ls, &listener{ch: chTailnet, addr: s.tailnetListen})
	}
	for i, l := range ls {
		ln, err := net.Listen("tcp", l.addr)
		if err != nil {
			for _, p := range ls[:i] {
				_ = p.ln.Close()
			}
			return err
		}
		l.ln, l.hs = ln, s.httpServer(ctx, l.ch)
	}
	errc := make(chan error, len(ls))
	for _, l := range ls {
		go func() { errc <- l.hs.Serve(l.ln) }()
		s.log.Info("dashboard listening", "addr", l.addr, "channel", l.ch)
	}
	shutdown := func() {
		var wg sync.WaitGroup
		for _, l := range ls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sc, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if l.hs.Shutdown(sc) != nil {
					_ = l.hs.Close()
				}
			}()
		}
		wg.Wait()
	}

	s.housekeep(ctx)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			shutdown()
			return nil
		case err := <-errc:
			shutdown()
			if err == nil || errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-t.C:
			s.housekeep(ctx)
		}
	}
}

// housekeep prunes expired sessions and keeps a valid setup code while no passphrase exists.
func (s *Server) housekeep(ctx context.Context) {
	now := s.d.Now().UnixMilli()
	idle := max(s.d.Cfg.Dashboard.SessionIdle.Duration, s.d.Cfg.Dashboard.TailnetSessionIdle.Duration)
	if err := s.pruneSessions(ctx, now, idle); err != nil && ctx.Err() == nil {
		s.log.Warn("web: prune sessions", "err", err)
	}
	if has, err := hasPassphrase(ctx, s.d); err == nil && !has {
		if err := s.ensureSetupCode(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("web: setup code", "err", err)
		}
	}
}

// pruneSessions deletes expired sessions and ends their open streams at once.
func (s *Server) pruneSessions(ctx context.Context, now int64, idle time.Duration) error {
	rows, err := s.d.DB.W.QueryContext(ctx, `DELETE FROM web_sessions WHERE expires_at <= ? OR last_seen_at <= ? RETURNING id_hash`,
		now, now-idle.Milliseconds())
	if err != nil {
		return err
	}
	var gone [][32]byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err == nil && len(b) == 32 {
			gone = append(gone, [32]byte(b))
		}
	}
	err = errors.Join(rows.Err(), rows.Close())
	for i := range gone {
		s.kickStreams(&gone[i], "expired")
	}
	return err
}

// ---- request gate ----

var (
	hdrCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; font-src 'none'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; worker-src 'none'"

	vCSP        = []string{hdrCSP}
	vCSPTailnet = []string{hdrCSP + "; upgrade-insecure-requests"}
	vNosniff    = []string{"nosniff"}
	vNoRef      = []string{"no-referrer"}
	vSame       = []string{"same-origin"}
	vPerms      = []string{"camera=(), microphone=(), geolocation=(), usb=(), payment=()"}
	vDeny       = []string{"DENY"}
	vNoStore    = []string{"no-store"}
	vHSTS       = []string{"max-age=31536000"}
)

func setSecurityHeaders(h http.Header, ch string) {
	if ch == chTailnet {
		h["Content-Security-Policy"] = vCSPTailnet
		h["Strict-Transport-Security"] = vHSTS
	} else {
		h["Content-Security-Policy"] = vCSP
	}
	h["X-Content-Type-Options"] = vNosniff
	h["Referrer-Policy"] = vNoRef
	h["Cross-Origin-Opener-Policy"] = vSame
	h["Cross-Origin-Resource-Policy"] = vSame
	h["Permissions-Policy"] = vPerms
	h["X-Frame-Options"] = vDeny
}

func unsafeMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ch := s.channelOf(r)
	setSecurityHeaders(w.Header(), ch)
	if r.Method == http.MethodPost && isSudoPath(r.URL.Path) {
		// Any reply sent before handleSudo has read the password closes the connection, so
		// net/http never drains the unread body through its own buffers to reuse it.
		// handleSudo removes the header once the body is read.
		w.Header().Set("Connection", "close")
	}
	// The channel is the socket the request arrived on; the Host header must then belong to
	// that channel's allowlist, so a tailnet peer cannot pose as loopback or the reverse.
	if ch == "" || !s.hosts[hostKey(ch, r.Host)] {
		writeErr(w, 403, "forbidden_host", "Host not allowed.")
		return
	}
	if _, funnel := r.Header["Tailscale-Funnel-Request"]; funnel {
		writeErr(w, 403, "forbidden_host", "Funnel requests are refused.")
		return
	}
	if ch == chLoopback {
		// AUTH-18: any process can send these to 127.0.0.1, so they carry no meaning here.
		for k := range r.Header {
			if strings.HasPrefix(k, "Tailscale-") {
				delete(r.Header, k)
			}
		}
	} else if s.reqIdentity && !s.identityAllowed(r.Header.Get("Tailscale-User-Login")) {
		writeErr(w, 403, "forbidden_identity", "This tailnet identity may not use the dashboard.")
		return
	}
	if r.Method == http.MethodOptions {
		w.Header().Set("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE")
		writeErr(w, 405, "method_not_allowed", "No CORS.")
		return
	}
	if o := r.Header.Get("Origin"); o != "" {
		scheme := "http://"
		if ch == chTailnet {
			scheme = "https://"
		}
		if !strings.EqualFold(o, scheme+r.Host) {
			writeErr(w, 403, "forbidden_origin", "Origin not allowed.")
			return
		}
	}
	if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" && sf != "same-origin" &&
		!(sf == "none" && (r.Method == http.MethodGet || r.Method == http.MethodHead)) {
		writeErr(w, 403, "forbidden_site", "Cross-site requests are not allowed.")
		return
	}
	// JSON only, except the password endpoint, whose body is the raw password (policy.md §5.3).
	if ct := r.Header.Get("Content-Type"); unsafeMethod(r.Method) && r.ContentLength != 0 && !isJSON(ct) &&
		!(r.Method == http.MethodPost && isSudoPath(r.URL.Path) && isOctet(ct)) {
		writeErr(w, 415, "unsupported_media_type", "Content-Type must be application/json.")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header()["Cache-Control"] = vNoStore
	}
	s.mux.ServeHTTP(w, r)
}

func isJSON(ct string) bool {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.EqualFold(strings.TrimSpace(ct), "application/json")
}

// identityAllowed implements WEB-05: a second factor on the tailnet channel, never a grant.
func (s *Server) identityAllowed(login string) bool {
	if login == "" {
		return false
	}
	want := s.d.Cfg.Dashboard.TailnetLogins
	if len(want) == 0 {
		return true // none configured yet: the header must at least be present
	}
	for _, w := range want {
		if strings.EqualFold(w, login) {
			return true
		}
	}
	return false
}

// ---- routing helpers ----

type authLevel int

const (
	lvlPublic authLevel = iota
	lvlSession
	lvlStepup
)

type handlerFunc func(w http.ResponseWriter, r *http.Request, sess *session)

// route registers pattern behind the session, CSRF and step-up checks.
func (s *Server) route(pattern string, lvl authLevel, h handlerFunc) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		var sess *session
		if lvl >= lvlSession {
			var err error
			sess, err = s.authenticate(r)
			if err != nil {
				s.authFailed(w, err)
				return
			}
			if unsafeMethod(r.Method) && !csrfOK(r, sess) {
				writeErr(w, 403, "csrf", "Missing or wrong CSRF token.")
				return
			}
			if lvl >= lvlStepup && !sess.steppedUp(s.d.Now()) {
				writeErr(w, 403, "stepup_required", "Enter your passphrase again to continue.")
				return
			}
		}
		h(w, r, sess)
	})
}

// ---- JSON helpers ----

type apiError struct {
	Code       string  `json:"code"`
	Message    string  `json:"message"`
	Field      *string `json:"field"`
	RetryAfter *int    `json:"retry_after"`
	Detail     any     `json:"detail"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg, Detail: struct{}{}}})
}

func writeErrField(w http.ResponseWriter, status int, code, msg, field string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg, Field: &field, Detail: struct{}{}}})
}

func writeRateLimited(w http.ResponseWriter, retryAfter time.Duration) {
	secs := int((retryAfter + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", itoa(secs))
	writeJSON(w, 429, map[string]apiError{"error": {Code: "rate_limited", Message: "Too many attempts. Try again later.", RetryAfter: &secs, Detail: struct{}{}}})
}

func writeDetailErr(w http.ResponseWriter, status int, code, msg string, detail any) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg, Detail: detail}})
}

func internalErr(w http.ResponseWriter, log *slog.Logger, what string, err error) {
	log.Error("web: "+what, "err", err)
	writeErr(w, 500, "internal", "Something went wrong.")
}

// readJSON decodes a small JSON body into v, rejecting unknown fields. An empty body leaves v
// untouched. It writes the error response and returns false on failure.
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, err2 := dec.Token(); err2 != io.EOF {
			err = errors.New("trailing data")
		}
	}
	if err == nil || errors.Is(err, io.EOF) {
		return true
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeErr(w, 413, "too_large", "Request body too large.")
	} else {
		writeErr(w, 400, "bad_json", "Request body is not valid JSON for this endpoint.")
	}
	return false
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func isoMs(ms int64) string { return time.UnixMilli(ms).Format(time.RFC3339) }

func isoPtr(ms int64) *string {
	if ms <= 0 {
		return nil
	}
	s := isoMs(ms)
	return &s
}
