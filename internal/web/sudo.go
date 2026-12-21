package web

// The one endpoint that takes the owner's admin password (PL-06, policy.md §5.3):
//
//	POST /api/approvals/{id}/sudo
//	Content-Type: application/octet-stream      body: the password's raw bytes, at most 1 KiB
//	X-CSRF-Token: …   X-Card-Rev: <n>   X-Items: 0,2 (optional; "i0,i2" is accepted too)
//
// Session, CSRF, Host, Origin and Sec-Fetch-Site are checked by the common gate and route().
// The body goes straight from the connection into a fixed-size secret.Buffer: it is never
// read with io.ReadAll, never converted to a string, never logged and never echoed. The
// buffer is zeroed when the handler returns (AnswerSudo zeroes it too, on every path).
// TestSudoHandlerNeverStringifies checks this file's code for that.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
)

const (
	sudoMax  = 1024            // bytes
	sudoWait = 6 * time.Minute // AnswerSudo blocks up to 5 minutes; a minute of slack
)

func isOctet(ct string) bool {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.EqualFold(strings.TrimSpace(ct), "application/octet-stream")
}

// isSudoPath reports whether p is the password endpoint, the only route with a non-JSON body.
func isSudoPath(p string) bool {
	return strings.HasPrefix(p, "/api/approvals/") && strings.HasSuffix(p, "/sudo") && strings.Count(p, "/") == 4
}

// sudoHeaders parses X-Card-Rev (required) and X-Items (optional).
func sudoHeaders(h http.Header) (rev int, items []int, ok bool) {
	rv := strings.TrimSpace(h.Get("X-Card-Rev"))
	n, err := strconv.Atoi(rv)
	if err != nil || n < 0 || rv == "" || rv[0] == '+' || len(rv) > 9 {
		return 0, nil, false
	}
	xi := strings.TrimSpace(h.Get("X-Items"))
	if xi == "" {
		return n, nil, true
	}
	if len(xi) > 256 {
		return 0, nil, false
	}
	items, ok = parseItems(strings.Split(xi, ","))
	if !ok || len(items) == 0 {
		return 0, nil, false
	}
	return n, items, true
}

func (s *Server) handleSudo(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	id, ok := s.approvalID(w, r)
	if !ok {
		return
	}
	if !isOctet(r.Header.Get("Content-Type")) {
		writeErr(w, 415, "unsupported_media_type", "Content-Type must be application/octet-stream.")
		return
	}
	if s.localOnlyRefused(w, r) {
		return
	}
	rev, items, ok := sudoHeaders(r.Header)
	if !ok {
		writeErr(w, 400, "bad_request", "X-Card-Rev is required; X-Items lists item indexes such as 0,2.")
		return
	}
	// Lockout first: a locked endpoint reads no password at all (policy.md §5.3 step 1).
	st := s.d.Actions.SudoStatus()
	if st.NotAdmin {
		writeErr(w, 403, "not_admin", "This Mac account can't use sudo, so privileged actions are off.")
		return
	}
	if now := s.d.Now(); st.LockedUntil.After(now) {
		writeDetailErr(w, 423, "privileged_locked", "Privileged actions are locked after wrong passwords.",
			map[string]any{"until": st.LockedUntil, "failures": st.Failures})
		return
	}
	if r.ContentLength > sudoMax {
		writeErr(w, 413, "too_large", "The password is longer than 1 KiB.")
		return
	}
	pw := secret.New(sudoMax)
	defer pw.Zero()
	if _, err := pw.ReadFrom(io.LimitReader(r.Body, sudoMax+1)); err != nil {
		switch {
		case errors.Is(err, secret.ErrTooLong):
			writeErr(w, 413, "too_large", "The password is longer than 1 KiB.")
		case errors.Is(err, secret.ErrEmpty):
			writeErrField(w, 400, "bad_request", "Enter the password.", "password")
		case errors.Is(err, secret.ErrBadByte):
			writeErrField(w, 400, "bad_request", "The password can't contain a line break or NUL.", "password")
		default:
			writeErr(w, 400, "bad_request", "Couldn't read the request.")
		}
		return
	}
	// The whole body is read: the connection may be reused. Every earlier return (415, 400,
	// 403, 413, 423, and the gate's refusals) keeps the Connection: close set by ServeHTTP.
	w.Header().Del("Connection")
	// AnswerSudo blocks until the privileged batch ends (up to 5 minutes). The server's 15 s
	// read timeout would otherwise cancel the request context (net/http's background read
	// fails at the deadline) and a write deadline could cut the reply, so both are lifted
	// for this request only, after the body is read. The batch must not stop half-run
	// because the tab closed, so the call does not inherit the connection's cancellation.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(sudoWait))
	_ = rc.SetWriteDeadline(time.Now().Add(sudoWait))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), sudoWait)
	defer cancel()
	req := app.AnswerRequest{ApprovalID: id, Verdict: policy.Approve, Items: items, CardRev: rev, Actor: s.actor(r, se)}
	ap, err := s.d.Actions.AnswerSudo(ctx, req, pw)
	if err != nil {
		s.writeActionErr(w, "sudo answer", err)
		return
	}
	status := 200
	if ap.Status == "running" || ap.Status == "approved" {
		status = 202 // progress follows over SSE
	}
	writeJSON(w, status, ap)
}
