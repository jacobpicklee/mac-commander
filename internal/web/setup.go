package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"maccommander/internal/app"
)

// First-run setup (dashboard.md §5.7, WEB-06).
//
// The setup code is 32 random bytes, base64url, valid for 15 minutes. The database keeps
// only its SHA-256 (settings['dashboard.setup']); the code itself exists in the setup link,
// which is written to <Root>/setup-url (0600) and logged. While no passphrase exists the
// server renews an expired code, so the file always holds a link that works.

const (
	setupTTL     = 15 * time.Minute
	setupKey     = "dashboard.setup"
	setupURLFile = "setup-url"
)

type setupRecord struct {
	SHA     string `json:"sha256"`
	Expires int64  `json:"expires_at"` // ms
}

func setupFile(d app.Deps) string { return filepath.Join(d.Paths.Root, setupURLFile) }

func readSetupRecord(ctx context.Context, d app.Deps) (setupRecord, bool) {
	v, ok, err := d.DB.Setting(ctx, setupKey)
	if err != nil || !ok {
		return setupRecord{}, false
	}
	var r setupRecord
	if json.Unmarshal([]byte(v), &r) != nil {
		return setupRecord{}, false
	}
	return r, true
}

// newSetupCode makes a fresh code and returns the link that carries it.
func newSetupCode(ctx context.Context, d app.Deps) (string, error) {
	code := randB64(32)
	sum := sha256.Sum256([]byte(code))
	now := d.Now()
	rec, _ := json.Marshal(setupRecord{SHA: hex.EncodeToString(sum[:]), Expires: now.Add(setupTTL).UnixMilli()})
	link := "http://" + d.Cfg.Dashboard.Listen + "/#setup=" + code
	// File first: a code nobody can read is no use.
	tmp := setupFile(d) + ".tmp"
	if err := os.WriteFile(tmp, []byte(link+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, setupFile(d)); err != nil {
		return "", err
	}
	if err := d.DB.SetSetting(ctx, setupKey, string(rec), now.UnixMilli()); err != nil {
		return "", err
	}
	return link, nil
}

// ensureSetupCode keeps a valid code while setup is pending and logs the link when it makes one.
func (s *Server) ensureSetupCode(ctx context.Context) error {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if rec, ok := readSetupRecord(ctx, s.d); ok && s.d.Now().UnixMilli() < rec.Expires {
		if b, err := os.ReadFile(setupFile(s.d)); err == nil && len(b) > 0 {
			if !s.setupLogged {
				s.setupLogged = true
				s.log.Info("dashboard setup required: open this link on this Mac to set a passphrase",
					"url", strings.TrimSpace(string(b)), "file", setupFile(s.d))
			}
			return nil
		}
	}
	link, err := newSetupCode(ctx, s.d)
	if err != nil {
		return err
	}
	s.setupLogged = true
	s.log.Info("dashboard setup required: open this link on this Mac to set a passphrase", "url", link, "file", setupFile(s.d))
	return nil
}

func clearSetupCode(ctx context.Context, d app.Deps) {
	_ = d.DB.DeleteSetting(ctx, setupKey)
	_ = os.Remove(setupFile(d))
}

func (s *Server) setupCodeValid(ctx context.Context, code string) bool {
	rec, ok := readSetupRecord(ctx, s.d)
	if !ok || s.d.Now().UnixMilli() >= rec.Expires || code == "" || len(code) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(code))
	want, err := hex.DecodeString(rec.SHA)
	return err == nil && subtle.ConstantTimeCompare(sum[:], want) == 1
}

// ErrSetupDone is SetupLink's answer once a passphrase exists.
var ErrSetupDone = errors.New("setup is already done; run `commanderd reset-passphrase` to set a new passphrase")

// SetupLink is `commanderd setup-link`: while no passphrase exists it returns the current
// setup link, or a new one when the current code has expired (valid 15 minutes).
func SetupLink(ctx context.Context, d app.Deps) (link string, expires time.Time, err error) {
	has, err := hasPassphrase(ctx, d)
	if err != nil {
		return "", time.Time{}, err
	}
	if has {
		return "", time.Time{}, ErrSetupDone
	}
	// Reuse a code with at least 2 minutes left, so a link the daemon just logged stays good.
	if rec, ok := readSetupRecord(ctx, d); ok && d.Now().Add(2*time.Minute).UnixMilli() < rec.Expires {
		if b, err := os.ReadFile(setupFile(d)); err == nil && len(strings.TrimSpace(string(b))) > 0 {
			return strings.TrimSpace(string(b)), time.UnixMilli(rec.Expires), nil
		}
	}
	link, err = newSetupCode(ctx, d)
	if err != nil {
		return "", time.Time{}, err
	}
	rec, _ := readSetupRecord(ctx, d)
	return link, time.UnixMilli(rec.Expires), nil
}

// ResetPassphrase is `commanderd reset-passphrase`: it deletes the passphrase hash and every
// session, then issues a new setup link (valid 15 minutes, also written to <Root>/setup-url).
// It needs local access to the same account, which is the point.
func ResetPassphrase(ctx context.Context, d app.Deps) (setupURL string, err error) {
	return resetPassphrase(ctx, d, realKeychain{})
}

func resetPassphrase(ctx context.Context, d app.Deps, kc keychain) (string, error) {
	if err := kc.del(ctx); err != nil {
		return "", err
	}
	if err := d.DB.DeleteSetting(ctx, "dashboard.passphrase"); err != nil {
		return "", err
	}
	// This runs in its own process (`commanderd reset-passphrase`), so it cannot reach the
	// daemon's open streams; each of them notices the missing row at its next session recheck.
	if _, err := d.DB.W.ExecContext(ctx, `DELETE FROM web_sessions`); err != nil {
		return "", err
	}
	now := d.Now().UnixMilli()
	_, _ = d.DB.W.ExecContext(ctx, `INSERT INTO auth_events(at, kind) VALUES(?, 'passphrase_reset')`, now)
	return newSetupCode(ctx, d)
}

func (s *Server) loopbackOnly(w http.ResponseWriter, r *http.Request) bool {
	if s.channelOf(r) != chLoopback {
		writeErr(w, 403, "forbidden_host", "Setup is possible only on this Mac (127.0.0.1).")
		return false
	}
	return true
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.loopbackOnly(w, r) {
		return
	}
	has, err := hasPassphrase(r.Context(), s.d)
	if err != nil {
		internalErr(w, s.log, "setup status", err)
		return
	}
	if has {
		writeErr(w, 404, "not_found", "Already set up.")
		return
	}
	var until *string
	if rec, ok := readSetupRecord(r.Context(), s.d); ok && s.d.Now().UnixMilli() < rec.Expires {
		until = isoPtr(rec.Expires)
	}
	writeJSON(w, 200, map[string]any{"setup_required": true, "code_valid_until": until})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.loopbackOnly(w, r) {
		return
	}
	var b struct {
		Code       string `json:"code"`
		Passphrase string `json:"passphrase"`
	}
	if !readJSON(w, r, 4<<10, &b) {
		return
	}
	ctx := r.Context()
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	has, err := hasPassphrase(ctx, s.d)
	if err != nil {
		internalErr(w, s.log, "setup", err)
		return
	}
	if has {
		writeErr(w, 404, "not_found", "Already set up.")
		return
	}
	if !s.setupCodeValid(ctx, strings.TrimSpace(b.Code)) {
		writeErr(w, 403, "invalid_setup_code", "The setup code is wrong or has expired. Run `commanderd setup-link` in Terminal for a new link.")
		return
	}
	if !validPass(b.Passphrase) {
		writeErrField(w, 422, "validation", "Use 12 to 256 characters.", "passphrase")
		return
	}
	if !s.acquire(ctx, false) {
		writeErr(w, 503, "busy", "Try again.")
		return
	}
	err = s.storePass(ctx, b.Passphrase)
	s.release()
	if err != nil {
		internalErr(w, s.log, "store passphrase", err)
		return
	}
	clearSetupCode(ctx, s.d)
	se, err := s.createSession(ctx, w, r, chLoopback)
	if err != nil {
		internalErr(w, s.log, "create session", err)
		return
	}
	s.event(ctx, "setup_done", chLoopback, "", uaHint(r.UserAgent()))
	writeJSON(w, 200, s.sessionDoc(se))
}
