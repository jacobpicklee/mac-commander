package web

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"maccommander/internal/app"
)

// Every reply sent before the password body was read closes the connection, so net/http never
// drains the unread password into its buffers to reuse the connection. Once the body is read,
// the connection may be kept.
func TestSudoConnectionClose(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	u := "/api/approvals/" + aprID + "/sudo"

	if w := c.raw("POST", u, []byte("pw"), octet("1", "")); w.Code != 202 || w.Header().Get("Connection") != "" {
		t.Fatalf("accepted: %d Connection=%q", w.Code, w.Header().Get("Connection"))
	}
	check := func(name string, want int, body []byte, mut ...func(*http.Request)) {
		t.Helper()
		w := c.raw("POST", u, body, mut...)
		if w.Code != want || w.Header().Get("Connection") != "close" {
			t.Fatalf("%s: %d Connection=%q %s", name, w.Code, w.Header().Get("Connection"), w.Body)
		}
	}
	check("text type", 415, []byte("pw"), func(r *http.Request) { r.Header.Set("Content-Type", "text/plain"); r.Header.Set("X-Card-Rev", "1") })
	check("no card rev", 400, []byte("pw"), octet("", ""))
	check("bad items", 400, []byte("pw"), octet("1", "0,x"))
	check("too long", 413, bytes.Repeat([]byte("a"), 1025), octet("1", ""))
	check("no csrf", 403, []byte("pw"), func(r *http.Request) { octet("1", "")(r); r.Header.Del("X-CSRF-Token") })
	check("no session", 401, []byte("pw"), func(r *http.Request) { octet("1", "")(r); r.Header.Del("Cookie") })

	fa.mu.Lock()
	fa.status = app.SudoStatus{Failures: 3, LockedUntil: e.clk.now().Add(15 * time.Minute)}
	fa.mu.Unlock()
	check("locked", 423, []byte("pw"), octet("1", ""))
	fa.mu.Lock()
	fa.status = app.SudoStatus{NotAdmin: true}
	fa.mu.Unlock()
	check("not admin", 403, []byte("pw"), octet("1", ""))
	fa.mu.Lock()
	fa.status = app.SudoStatus{}
	fa.mu.Unlock()

	// Other routes keep their connections.
	if w := c.raw("POST", "/api/approvals/"+aprID, []byte(`{"decision":"deny"}`), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
	}); w.Header().Get("Connection") != "" {
		t.Fatalf("answer route: Connection=%q", w.Header().Get("Connection"))
	}
}

// sudo on a NOPASSWD Mac: a plain 403 with the daemon's message.
func TestSudoNoPasswordError(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	const msg = "sudo on this Mac runs without a password, so Commander can't confirm it's you. Remove the NOPASSWD rule to use admin actions."
	fa.mu.Lock()
	fa.sudoErr = &app.ActionError{Code: "sudo_no_password", Reason: "SUDO_NO_PASSWORD", Message: msg}
	fa.mu.Unlock()
	w := c.raw("POST", "/api/approvals/"+aprID+"/sudo", []byte("pw"), octet("1", ""))
	if w.Code != 403 || errCode(t, w) != "sudo_no_password" || !strings.Contains(w.Body.String(), "Remove the NOPASSWD rule") {
		t.Fatalf("no password: %d %s", w.Code, w.Body)
	}
}
