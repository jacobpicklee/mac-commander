package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"maccommander/internal/app"
	"maccommander/internal/ids"
	"maccommander/internal/secrets"
)

// Argon2id parameters (SPEC WEB-04, U16): 12 MiB, 3 passes, 1 lane.
const (
	argonM    = 12 * 1024 // KiB
	argonT    = 3
	argonP    = 1
	argonSalt = 16
	argonKey  = 32

	minPass = 12
	maxPass = 256

	stepupTTL   = 5 * time.Minute
	seenEvery   = time.Minute
	maxSessions = 20
)

// ---- Keychain ----

// keychain holds the passphrase hash. The real one is the login Keychain; tests use memory.
type keychain interface {
	get(ctx context.Context) ([]byte, error)
	set(ctx context.Context, v []byte) error
	del(ctx context.Context) error
}

// keychainService is secrets.Dashboard. For manual runs against a scratch MC_ROOT the
// MC_DASHBOARD_KEYCHAIN_SERVICE variable points it elsewhere, so a test daemon never
// overwrites the real passphrase.
func keychainService() string {
	if os.Getenv("MC_ROOT") != "" {
		if v := os.Getenv("MC_DASHBOARD_KEYCHAIN_SERVICE"); v != "" {
			return v
		}
	}
	return secrets.Dashboard
}

type realKeychain struct{}

func (realKeychain) get(ctx context.Context) ([]byte, error) {
	return secrets.Get(ctx, keychainService())
}
func (realKeychain) set(ctx context.Context, v []byte) error {
	return secrets.Set(ctx, keychainService(), v)
}
func (realKeychain) del(ctx context.Context) error { return secrets.Delete(ctx, keychainService()) }

// ---- Argon2id (callers hold hashSem) ----

var dummySalt = []byte("mc-dummy-salt-16")

// hashPass returns a PHC string for pass.
func hashPass(pass string) (string, error) {
	salt := make([]byte, argonSalt)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pass), salt, argonT, argonM, argonP, argonKey)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonM, argonT, argonP,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// checkPass compares pass with a PHC string in constant time. weak is true when the stored
// parameters are below the current ones (AUTH-09).
func checkPass(phc []byte, pass string) (ok, weak bool) {
	parts := strings.Split(string(phc), "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, false
	}
	if m < 8 || m > 64*1024 || t < 1 || t > 10 || p < 1 || p > 4 {
		return false, false // never let a stored string drive a huge allocation
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) < 16 || len(want) > 64 {
		return false, false
	}
	got := argon2.IDKey([]byte(pass), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, m < argonM || t < argonT
}

// acquire takes the hashing slot. With try it fails at once when the slot is taken.
func (s *Server) acquire(ctx context.Context, try bool) bool {
	if try {
		select {
		case s.hashSem <- struct{}{}:
			return true
		default:
			return false
		}
	}
	select {
	case s.hashSem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) release() {
	<-s.hashSem
	debug.FreeOSMemory() // AUTH-06: give the 12 MiB back
}

// verify checks pass against the stored hash. When no hash exists it still burns one
// Argon2id so timing does not reveal the setup state. The caller holds the hashing slot.
func (s *Server) verify(ctx context.Context, pass string) (ok, weak bool, err error) {
	has, err := hasPassphrase(ctx, s.d)
	if err != nil {
		return false, false, err
	}
	if !has {
		argon2.IDKey([]byte(pass), dummySalt, argonT, argonM, argonP, argonKey)
		return false, false, nil
	}
	phc, err := s.kc.get(ctx)
	if err != nil {
		argon2.IDKey([]byte(pass), dummySalt, argonT, argonM, argonP, argonKey)
		return false, false, err
	}
	ok, weak = checkPass(phc, pass)
	secrets.Zero(phc)
	return ok, weak, nil
}

// storePass hashes pass and saves it (Keychain, then the metadata row). Caller holds the slot.
func (s *Server) storePass(ctx context.Context, pass string) error {
	phc, err := hashPass(pass)
	if err != nil {
		return err
	}
	b := []byte(phc)
	err = s.kc.set(ctx, b)
	secrets.Zero(b)
	if err != nil {
		return err
	}
	now := s.d.Now().UnixMilli()
	return s.d.DB.SetSetting(ctx, "dashboard.passphrase", `{"set_at":`+strconv.FormatInt(now, 10)+`}`, now)
}

func hasPassphrase(ctx context.Context, d app.Deps) (bool, error) {
	_, ok, err := d.DB.Setting(ctx, "dashboard.passphrase")
	return ok, err
}

func validPass(p string) bool {
	n := utf8.RuneCountInString(p)
	return n >= minPass && n <= maxPass
}

// ---- login rate limit (AUTH-10) ----

type limiter struct {
	mu          sync.Mutex
	fails       int
	lastFail    time.Time
	lockedUntil time.Time
}

// locked returns how long the lock still lasts, or 0.
func (l *limiter) locked(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.lockedUntil) {
		return l.lockedUntil.Sub(now)
	}
	return 0
}

// fail records a failed attempt. It reports the failure count in the current run and the
// lock it started (0 if none).
func (l *limiter) fail(now time.Time) (n int, lock time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// A quiet half hour forgives old failures (longer than the 15 min lock cap, so a patient
	// guesser stays at the cap).
	if l.fails > 0 && now.Sub(l.lastFail) > 30*time.Minute && !now.Before(l.lockedUntil) {
		l.fails = 0
	}
	l.fails++
	l.lastFail = now
	if l.fails >= 5 {
		lock = min(30*time.Second<<min(l.fails-5, 10), 15*time.Minute)
		l.lockedUntil = now.Add(lock)
	}
	return l.fails, lock
}

func (l *limiter) reset() {
	l.mu.Lock()
	l.fails, l.lockedUntil = 0, time.Time{}
	l.mu.Unlock()
}

// ---- sessions ----

type session struct {
	idHash  [32]byte
	csrf    string
	channel string
	created int64 // ms
	seen    int64
	expires int64
	stepup  int64 // ms, 0 when none
}

func (se *session) steppedUp(now time.Time) bool { return se.stepup > now.UnixMilli() }

func csrfOK(r *http.Request, se *session) bool {
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(se.csrf)) == 1
}

var errNoSession = errors.New("no session")

// errExpired is errNoSession for a session that ran out its idle or absolute lifetime.
var errExpired = fmt.Errorf("%w: expired", errNoSession)

func cookieName(ch string) string {
	if ch == chTailnet {
		return "__Host-cmdr_sid"
	}
	return "cmdr_sid"
}

func randB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashID(id string) ([32]byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(id)), true
}

func (s *Server) idleFor(ch string) time.Duration {
	if ch == chTailnet {
		return s.d.Cfg.Dashboard.TailnetSessionIdle.Duration
	}
	return s.d.Cfg.Dashboard.SessionIdle.Duration
}

func (s *Server) maxFor(ch string) time.Duration {
	if ch == chTailnet {
		return s.d.Cfg.Dashboard.TailnetSessionMax.Duration
	}
	return s.d.Cfg.Dashboard.SessionMax.Duration
}

// lookup finds the live session for id hash h on channel ch. touch updates last_seen
// (at most once a minute). Expired rows are deleted.
func (s *Server) lookup(ctx context.Context, h [32]byte, ch string, touch bool) (*session, error) {
	se := &session{idHash: h}
	var stepup sql.NullInt64
	err := s.d.DB.R.QueryRowContext(ctx, `SELECT csrf_token, channel, created_at, last_seen_at, expires_at, stepup_until
		FROM web_sessions WHERE id_hash = ?`, h[:]).Scan(&se.csrf, &se.channel, &se.created, &se.seen, &se.expires, &stepup)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNoSession
	}
	if err != nil {
		return nil, err
	}
	se.stepup = stepup.Int64
	if se.channel != ch {
		return nil, errNoSession
	}
	now := s.d.Now().UnixMilli()
	if now >= se.expires || now >= se.seen+s.idleFor(ch).Milliseconds() {
		_, _ = s.d.DB.W.ExecContext(ctx, `DELETE FROM web_sessions WHERE id_hash = ?`, h[:])
		s.kickStreams(&h, "expired")
		return nil, errExpired
	}
	if touch && now-se.seen >= seenEvery.Milliseconds() {
		if _, err := s.d.DB.W.ExecContext(ctx, `UPDATE web_sessions SET last_seen_at = ? WHERE id_hash = ?`, now, h[:]); err == nil {
			se.seen = now
		}
	}
	return se, nil
}

// authenticate returns the session behind r's cookie.
func (s *Server) authenticate(r *http.Request) (*session, error) { return s.authenticateTouch(r, true) }

func (s *Server) authenticateTouch(r *http.Request, touch bool) (*session, error) {
	ch := s.channelOf(r)
	c, err := r.Cookie(cookieName(ch))
	if err != nil {
		return nil, errNoSession
	}
	h, ok := hashID(c.Value)
	if !ok {
		return nil, errNoSession
	}
	return s.lookup(r.Context(), h, ch, touch)
}

func (s *Server) authFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, errNoSession) {
		writeErr(w, 401, "unauthenticated", "Sign in first.")
		return
	}
	internalErr(w, s.log, "session lookup", err)
}

// createSession stores a new session and sets the cookie.
func (s *Server) createSession(ctx context.Context, w http.ResponseWriter, r *http.Request, ch string) (*session, error) {
	id := randB64(32)
	h, _ := hashID(id)
	now := s.d.Now().UnixMilli()
	se := &session{idHash: h, csrf: randB64(32), channel: ch, created: now, seen: now,
		expires: now + s.maxFor(ch).Milliseconds()}
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO web_sessions(id_hash, csrf_token, channel, ua_hint, created_at, last_seen_at, expires_at)
		VALUES(?,?,?,?,?,?,?)`, h[:], se.csrf, ch, uaHint(r.UserAgent()), now, now, se.expires); err != nil {
		return nil, err
	}
	// Keep the table small: the newest maxSessions survive.
	if _, err := tx.ExecContext(ctx, `DELETE FROM web_sessions WHERE id_hash IN
		(SELECT id_hash FROM web_sessions ORDER BY created_at DESC, id_hash DESC LIMIT -1 OFFSET ?)`, maxSessions); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName(ch), Value: id, Path: "/", HttpOnly: true,
		Secure: ch == chTailnet, SameSite: http.SameSiteStrictMode, MaxAge: int(s.maxFor(ch) / time.Second)})
	return se, nil
}

func (s *Server) clearCookie(w http.ResponseWriter, ch string) {
	http.SetCookie(w, &http.Cookie{Name: cookieName(ch), Value: "", Path: "/", HttpOnly: true,
		Secure: ch == chTailnet, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (s *Server) deleteSession(ctx context.Context, h [32]byte) {
	_, _ = s.d.DB.W.ExecContext(ctx, `DELETE FROM web_sessions WHERE id_hash = ?`, h[:])
}

// uaHint turns a User-Agent into "Safari on Mac" (display only, at most 80 bytes).
func uaHint(ua string) string {
	br := "Browser"
	switch {
	case strings.Contains(ua, "Edg/"):
		br = "Edge"
	case strings.Contains(ua, "Firefox/"):
		br = "Firefox"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/"):
		br = "Chrome"
	case strings.Contains(ua, "Safari/"):
		br = "Safari"
	case strings.Contains(ua, "curl/"):
		br = "curl"
	}
	os := ""
	switch {
	case strings.Contains(ua, "iPhone"):
		os = " on iPhone"
	case strings.Contains(ua, "iPad"):
		os = " on iPad"
	case strings.Contains(ua, "Android"):
		os = " on Android"
	case strings.Contains(ua, "Macintosh"):
		os = " on Mac"
	case strings.Contains(ua, "Windows"):
		os = " on Windows"
	case strings.Contains(ua, "Linux"):
		os = " on Linux"
	}
	return br + os
}

// ---- auth events ----

func (s *Server) event(ctx context.Context, kind, ch, identity, ua string) {
	var chv, idv any
	if ch != "" {
		chv = ch
	}
	if identity != "" {
		idv = identity
	}
	now := s.d.Now().UnixMilli()
	if _, err := s.d.DB.W.ExecContext(ctx, `INSERT INTO auth_events(at, kind, channel, identity, ua_hint) VALUES(?,?,?,?,?)`,
		now, kind, chv, idv, ua); err != nil {
		s.log.Warn("web: auth event", "err", err)
		return
	}
	_, _ = s.d.DB.W.ExecContext(ctx, `DELETE FROM auth_events WHERE id <= (SELECT max(id) FROM auth_events) - 200`)
}

func identityOf(r *http.Request, ch string) string {
	if ch != chTailnet {
		return ""
	}
	v := r.Header.Get("Tailscale-User-Login")
	if len(v) > 200 {
		v = v[:200]
	}
	return v
}

// ---- documents ----

type sessionDoc struct {
	Authenticated bool    `json:"authenticated"`
	SetupRequired bool    `json:"setup_required"`
	CSRF          string  `json:"csrf,omitempty"`
	Account       string  `json:"account,omitempty"`
	Channel       string  `json:"channel,omitempty"`
	ExpiresAt     string  `json:"expires_at,omitempty"`
	IdleExpiresAt string  `json:"idle_expires_at,omitempty"`
	StepupUntil   *string `json:"stepup_until"`
	ServerTime    string  `json:"server_time,omitempty"`
	Version       string  `json:"version,omitempty"`
	BootID        string  `json:"boot_id,omitempty"`
}

func (s *Server) sessionDoc(se *session) sessionDoc {
	now := s.d.Now()
	idle := se.seen + s.idleFor(se.channel).Milliseconds()
	var su *string
	if se.steppedUp(now) {
		v := isoMs(se.stepup)
		su = &v
	}
	return sessionDoc{Authenticated: true, CSRF: se.csrf, Account: s.account, Channel: se.channel,
		ExpiresAt: isoMs(se.expires), IdleExpiresAt: isoMs(min(idle, se.expires)), StepupUntil: su,
		ServerTime: now.Format(time.RFC3339), Version: app.Version, BootID: s.d.BootID}
}

// ---- handlers ----

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, _ *session) {
	se, err := s.authenticate(r)
	if err == nil {
		writeJSON(w, 200, s.sessionDoc(se))
		return
	}
	if !errors.Is(err, errNoSession) {
		internalErr(w, s.log, "session", err)
		return
	}
	has, err := hasPassphrase(r.Context(), s.d)
	if err != nil {
		internalErr(w, s.log, "session", err)
		return
	}
	writeJSON(w, 200, map[string]bool{"authenticated": false, "setup_required": !has})
}

type passBody struct {
	Passphrase string `json:"passphrase"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, _ *session) {
	var b passBody
	if !readJSON(w, r, 4<<10, &b) {
		return
	}
	ctx := r.Context()
	ch := s.channelOf(r)
	if !s.checkSecret(ctx, w, r, ch, b.Passphrase, "login_fail") {
		return
	}
	se, err := s.createSession(ctx, w, r, ch)
	if err != nil {
		internalErr(w, s.log, "create session", err)
		return
	}
	s.event(ctx, "login_ok", ch, identityOf(r, ch), uaHint(r.UserAgent()))
	writeJSON(w, 200, s.sessionDoc(se))
}

// checkSecret is the shared login / step-up verification: lock check, one hash at a time,
// failure bookkeeping, rehash of weak parameters. It writes the error response itself and
// returns false unless the passphrase was right.
func (s *Server) checkSecret(ctx context.Context, w http.ResponseWriter, r *http.Request, ch, pass, failKind string) bool {
	now := s.d.Now()
	if wait := s.lim.locked(now); wait > 0 {
		writeRateLimited(w, wait)
		return false
	}
	if !s.acquire(ctx, true) {
		writeRateLimited(w, time.Second)
		return false
	}
	defer s.release()
	ok, weak, err := s.verify(ctx, pass)
	if err != nil {
		internalErr(w, s.log, "verify passphrase", err)
		return false
	}
	if !ok {
		n, lock := s.lim.fail(s.d.Now())
		ua := uaHint(r.UserAgent())
		s.event(ctx, failKind, ch, identityOf(r, ch), ua)
		if lock > 0 {
			s.event(ctx, "locked", ch, identityOf(r, ch), ua)
		}
		if n == 5 {
			s.d.Bus.Publish("toast", map[string]any{"id": ids.New(ids.Toast), "level": "warn",
				"text": "5 failed dashboard sign-ins in a row."})
		}
		writeErr(w, 401, "invalid_credentials", "Wrong passphrase.")
		return false
	}
	s.lim.reset()
	if weak {
		if err := s.storePass(ctx, pass); err != nil {
			s.log.Warn("web: rehash passphrase", "err", err)
		}
	}
	return true
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, se *session) {
	ctx := r.Context()
	s.deleteSession(ctx, se.idHash)
	s.event(ctx, "logout", se.channel, "", uaHint(r.UserAgent()))
	s.kickStreams(&se.idHash, "revoked")
	s.clearCookie(w, se.channel)
	w.WriteHeader(204)
}

func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request, se *session) {
	ctx := r.Context()
	if _, err := s.d.DB.W.ExecContext(ctx, `DELETE FROM web_sessions`); err != nil {
		internalErr(w, s.log, "logout all", err)
		return
	}
	s.event(ctx, "logout_all", se.channel, "", uaHint(r.UserAgent()))
	s.kickStreams(nil, "revoked")
	s.clearCookie(w, se.channel)
	w.WriteHeader(204)
}

func (s *Server) handleStepup(w http.ResponseWriter, r *http.Request, se *session) {
	var b passBody
	if !readJSON(w, r, 4<<10, &b) {
		return
	}
	ctx := r.Context()
	if !s.checkSecret(ctx, w, r, se.channel, b.Passphrase, "stepup_fail") {
		return
	}
	until := s.d.Now().Add(stepupTTL).UnixMilli()
	if _, err := s.d.DB.W.ExecContext(ctx, `UPDATE web_sessions SET stepup_until = ? WHERE id_hash = ?`, until, se.idHash[:]); err != nil {
		internalErr(w, s.log, "stepup", err)
		return
	}
	s.event(ctx, "stepup_ok", se.channel, identityOf(r, se.channel), uaHint(r.UserAgent()))
	writeJSON(w, 200, map[string]string{"stepup_until": isoMs(until)})
}

func (s *Server) handlePassphrase(w http.ResponseWriter, r *http.Request, se *session) {
	var b struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, 4<<10, &b) {
		return
	}
	if !validPass(b.New) {
		writeErrField(w, 422, "validation", "Use 12 to 256 characters.", "new")
		return
	}
	ctx := r.Context()
	if !s.checkSecret(ctx, w, r, se.channel, b.Current, "stepup_fail") {
		return
	}
	// checkSecret released the slot; take it again for the new hash.
	if !s.acquire(ctx, false) {
		writeErr(w, 503, "busy", "Try again.")
		return
	}
	err := s.storePass(ctx, b.New)
	s.release()
	if err != nil {
		internalErr(w, s.log, "store passphrase", err)
		return
	}
	if _, err := s.d.DB.W.ExecContext(ctx, `DELETE FROM web_sessions WHERE id_hash <> ?`, se.idHash[:]); err != nil {
		internalErr(w, s.log, "end sessions", err)
		return
	}
	s.event(ctx, "passphrase_changed", se.channel, "", uaHint(r.UserAgent()))
	s.kickOthers(&se.idHash, "passphrase_changed")
	w.WriteHeader(204)
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request, se *session) {
	ctx := r.Context()
	type sess struct {
		ID       string `json:"id"`
		Channel  string `json:"channel"`
		Created  string `json:"created"`
		LastSeen string `json:"last_seen"`
		Current  bool   `json:"current"`
		UA       string `json:"ua"`
	}
	type ev struct {
		TS       string  `json:"ts"`
		Type     string  `json:"type"`
		Channel  *string `json:"channel"`
		Identity *string `json:"identity"`
	}
	out := struct {
		Sessions  []sess `json:"sessions"`
		Events    []ev   `json:"events"`
		Tailscale struct {
			Serve            bool     `json:"serve"`
			URL              *string  `json:"url"`
			Funnel           bool     `json:"funnel"`
			IdentityRequired bool     `json:"identity_required"`
			Logins           []string `json:"logins"`
		} `json:"tailscale"`
		Listen string `json:"listen"`
	}{Sessions: []sess{}, Events: []ev{}, Listen: s.listen}

	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT id_hash, channel, COALESCE(ua_hint,''), created_at, last_seen_at
		FROM web_sessions WHERE expires_at > ? ORDER BY last_seen_at DESC`, s.d.Now().UnixMilli())
	if err != nil {
		internalErr(w, s.log, "security", err)
		return
	}
	for rows.Next() {
		var h []byte
		var x sess
		var c, l int64
		if err := rows.Scan(&h, &x.Channel, &x.UA, &c, &l); err != nil {
			rows.Close()
			internalErr(w, s.log, "security", err)
			return
		}
		x.ID = hex.EncodeToString(h[:min(len(h), 8)])
		x.Created, x.LastSeen = isoMs(c), isoMs(l)
		x.Current = len(h) == 32 && [32]byte(h) == se.idHash
		out.Sessions = append(out.Sessions, x)
	}
	rows.Close()

	rows, err = s.d.DB.R.QueryContext(ctx, `SELECT at, kind, channel, identity FROM auth_events ORDER BY id DESC LIMIT 20`)
	if err != nil {
		internalErr(w, s.log, "security", err)
		return
	}
	for rows.Next() {
		var x ev
		var at int64
		var c, id sql.NullString
		if err := rows.Scan(&at, &x.Type, &c, &id); err != nil {
			rows.Close()
			internalErr(w, s.log, "security", err)
			return
		}
		x.TS = isoMs(at)
		if c.Valid {
			x.Channel = &c.String
		}
		if id.Valid {
			x.Identity = &id.String
		}
		out.Events = append(out.Events, x)
	}
	rows.Close()

	out.Tailscale.Serve = s.d.Cfg.Dashboard.TailscaleServe
	if s.tailnetURL != "" {
		u := s.tailnetURL
		out.Tailscale.URL = &u
	}
	out.Tailscale.IdentityRequired = s.reqIdentity
	out.Tailscale.Logins = append([]string{}, s.d.Cfg.Dashboard.TailnetLogins...)
	writeJSON(w, 200, out)
}
