package actions

import (
	"context"
	"strings"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
)

func sudoPW(t *testing.T, s string) *secret.Buffer {
	t.Helper()
	b := secret.New(1024)
	if _, err := b.ReadFrom(strings.NewReader(s)); err != nil {
		t.Fatal(err)
	}
	return b
}

// privCard proposes one privileged item (dns_flush unless named) and returns its approval id.
func privCard(h *harness, op ...string) string {
	h.t.Helper()
	name := "privileged_run.dns_flush"
	if len(op) > 0 {
		name = "privileged_run." + op[0]
	}
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{item(name, `{}`)}, Proposer: claude("s1")})
	if res.Status != app.StatusPendingApproval {
		h.t.Fatalf("privileged card: %+v", res)
	}
	return res.ApprovalID
}

func (h *harness) answerSudo(id, pw string) (app.ApprovalView, error) {
	b := sudoPW(h.t, pw)
	v, err := h.s.AnswerSudo(context.Background(), app.AnswerRequest{ApprovalID: id, Verdict: policy.Approve, Actor: dash}, b)
	if b.Len() != 0 {
		h.t.Fatal("buffer not zeroed")
	}
	return v, err
}

// The lock is checked again after privSem is taken: an attempt that passed the first check
// while another request used the third wrong password never reaches sudo. buildState (via
// Facts) runs between the two checks, so the hook locks the counter exactly there.
func TestSudoLockRecheckedAfterPrivSem(t *testing.T) {
	ops := newFakeOps()
	h := newHarness(t, "", ops) // not started: no background caller of Facts
	id := privCard(h)
	ctx := context.Background()
	ops.mu.Lock()
	ops.onFacts = func() {
		if err := h.s.storeSudo(ctx, sudoSetting{Fails: sudoMaxFails, LockedUntil: ms(h.clk.Now().Add(sudoLockFor))}); err != nil {
			t.Error(err)
		}
	}
	calls := ops.preflight
	ops.mu.Unlock()

	_, err := h.answerSudo(id, ops.password)
	actionErr(t, err, "privileged_locked")
	if ops.preflight != calls {
		t.Fatal("a locked attempt reached sudo")
	}
	if st := h.s.SudoStatus(); st.Failures != sudoMaxFails || !st.LockedUntil.After(h.clk.Now()) {
		t.Fatalf("the right password cleared the lock: %+v", st)
	}
	if h.approvalStatus(id) != "pending" {
		t.Fatal("the card was answered")
	}
}

// A counter that can't be read or saved never fails open.
func TestSudoStateFailsClosed(t *testing.T) {
	ops := newFakeOps()
	h := newHarness(t, "", ops)
	h.start()
	id := privCard(h)
	ctx := context.Background()

	// Unreadable setting: reported locked, AnswerSudo refuses before sudo.
	if err := h.d.DB.SetSetting(ctx, "priv.sudo", `"not an object"`, 1); err != nil {
		t.Fatal(err)
	}
	if st := h.s.SudoStatus(); !st.LockedUntil.After(h.clk.Now()) {
		t.Fatalf("unreadable counter reported unlocked: %+v", st)
	}
	if _, err := h.s.buildState(ctx, claude("s1"), stateOpts{}); err == nil {
		t.Fatal("buildState ignored the unreadable counter")
	}
	calls := ops.preflight
	_, err := h.answerSudo(id, ops.password)
	actionErr(t, err, "unavailable")
	if ops.preflight != calls {
		t.Fatal("an unreadable counter let the password through")
	}

	// Saving fails: the wrong password is an error, and admin actions are held locked in
	// memory, so the next attempt (even with the right password) never reaches sudo.
	if err := h.d.DB.DeleteSetting(ctx, "priv.sudo"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TRIGGER no_sudo_ins BEFORE INSERT ON settings WHEN NEW.key = 'priv.sudo' BEGIN SELECT RAISE(FAIL, 'disk full'); END`,
		`CREATE TRIGGER no_sudo_upd BEFORE UPDATE ON settings WHEN NEW.key = 'priv.sudo' BEGIN SELECT RAISE(FAIL, 'disk full'); END`,
	} {
		if _, err := h.d.DB.W.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.answerSudo(id, "wrong"); err == nil {
		t.Fatal("an uncounted wrong password returned no error")
	} else {
		actionErr(t, err, "unavailable")
	}
	if _, _, err := h.s.countBadPassword(ctx, "mid-batch", id); err == nil {
		t.Fatal("countBadPassword: no error when the save failed")
	}
	calls = ops.preflight
	_, err = h.answerSudo(id, ops.password)
	actionErr(t, err, "privileged_locked")
	if ops.preflight != calls {
		t.Fatal("the in-memory hold let the password through")
	}
	for _, q := range []string{`DROP TRIGGER no_sudo_ins`, `DROP TRIGGER no_sudo_upd`} {
		if _, err := h.d.DB.W.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	h.clk.Add(sudoLockFor + time.Minute)
	if v, err := h.answerSudo(id, ops.password); err != nil || v.Status != "done" {
		t.Fatalf("after the hold: %v %s", err, v.Status)
	}
}

// sudo without a password can't confirm the owner: refused, nothing counted, card pending.
func TestSudoNoPasswordRefused(t *testing.T) {
	ops := newFakeOps()
	h := newHarness(t, "", ops)
	h.start()
	id := privCard(h)
	ops.mu.Lock()
	ops.result = PreflightNoPassword
	ops.mu.Unlock()
	for range sudoMaxFails + 1 {
		_, err := h.answerSudo(id, "anything at all")
		ae := actionErr(t, err, "sudo_no_password")
		if ae.Message != msgNoPassword || ae.Reason != "SUDO_NO_PASSWORD" {
			t.Fatalf("message: %+v", ae)
		}
	}
	if st := h.s.SudoStatus(); st.Failures != 0 || !st.LockedUntil.IsZero() {
		t.Fatalf("counted: %+v", st)
	}
	if h.approvalStatus(id) != "pending" || ops.op("privileged_run.dns_flush").Runs() != 0 {
		t.Fatal("ran without a confirmed password")
	}
	if n := len(h.auditRows("WHERE kind = 'sudo_auth' AND outcome = 'no_password'")); n != sudoMaxFails+1 {
		t.Fatalf("no_password audit rows: %d", n)
	}
}

// "Not admin" is re-asked after an hour instead of switching admin actions off for good.
func TestSudoNotAdminExpires(t *testing.T) {
	ops := newFakeOps()
	h := newHarness(t, "", ops)
	h.start()
	id := privCard(h)
	ops.mu.Lock()
	ops.result = PreflightNotAdmin
	ops.mu.Unlock()
	_, err := h.answerSudo(id, ops.password)
	actionErr(t, err, "not_admin")
	if st := h.s.SudoStatus(); !st.NotAdmin {
		t.Fatalf("not admin not recorded: %+v", st)
	}
	h.clk.Add(sudoNotAdminFor - time.Minute)
	if !h.s.SudoStatus().NotAdmin {
		t.Fatal("expired early")
	}
	h.clk.Add(2 * time.Minute)
	if h.s.SudoStatus().NotAdmin {
		t.Fatal("not admin never expires")
	}
	// Now an admin again: the right password works (on a fresh card; the first one expired).
	ops.mu.Lock()
	ops.result = PreflightOK
	ops.mu.Unlock()
	if v, err := h.answerSudo(privCard(h, "btm_dump"), ops.password); err != nil || v.Status != "done" {
		t.Fatalf("after expiry: %v %s", err, v.Status)
	}
	// A flag saved before not_admin_at existed counts as expired.
	if err := h.d.DB.SetSetting(context.Background(), "priv.sudo", `{"fails":0,"locked_until":0,"not_admin":true}`, 1); err != nil {
		t.Fatal(err)
	}
	if h.s.SudoStatus().NotAdmin {
		t.Fatal("legacy not_admin flag is permanent")
	}
}
