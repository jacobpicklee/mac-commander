package actions

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/ids"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
)

func actionErr(t *testing.T, err error, code string) *app.ActionError {
	t.Helper()
	var ae *app.ActionError
	if !errors.As(err, &ae) {
		t.Fatalf("want ActionError %s, got %v", code, err)
	}
	if ae.Code != code {
		t.Fatalf("want code %s, got %s (%s)", code, ae.Code, ae.Message)
	}
	return ae
}

func TestProposeAllowAskRefuse(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()

	// Assist, Claude, T1: a card.
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.one")}, Proposer: claude("s1"), Rationale: "idle 3 h"})
	if res.Status != app.StatusPendingApproval || res.ApprovalID == "" || res.Approval == nil {
		t.Fatalf("assist: %+v", res)
	}
	v := res.Approval
	if v.Status != "pending" || len(v.Items) != 1 || v.Items[0].ID != "i0" || v.Kind != "action_batch" {
		t.Fatalf("view: %+v", v)
	}
	if strings.Join(v.ApproveChannels, ",") != "dashboard,discord" || v.NeedsPassword {
		t.Fatalf("channels: %+v", v.ApproveChannels)
	}
	if v.AlwaysAllow == nil || !v.AlwaysAllow.Offered || len(v.AlwaysAllow.Draft) == 0 {
		t.Fatalf("always allow: %+v", v.AlwaysAllow)
	}
	if v.Items[0].Untrusted["name"] != "Spotify" {
		t.Fatalf("untrusted not sanitized: %q", v.Items[0].Untrusted["name"])
	}
	if !v.Items[0].Undo.Available && v.Items[0].Undo.Recipe == "" {
		t.Fatalf("undo view: %+v", v.Items[0].Undo)
	}
	if h.events.count("approval", `"kind":"created"`) == 0 {
		waitFor(t, "approval created event", func() bool { return h.events.count("approval", `"kind":"created"`) > 0 })
	}

	// Autopilot, T1: runs now, done.
	h.setMode("autopilot")
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.two")}, Proposer: claude("s1")})
	if res.Status != app.StatusDone || res.ActionID == "" || res.Items[0].State != policy.ItemDone {
		t.Fatalf("autopilot: %+v", res)
	}
	if h.ops.op("app_quit").Runs() != 1 {
		t.Fatalf("runs = %d", h.ops.op("app_quit").Runs())
	}
	j := h.journal(res.ActionID)
	if j.State != "done" || j.Approver != "autopilot" || !j.Automatic || j.UndoState != "available" {
		t.Fatalf("journal: %+v", j)
	}
	kinds := map[string]int{}
	for _, r := range h.auditRows("") {
		kinds[r["kind"].(string)+"/"+r["outcome"].(string)]++
	}
	for _, k := range []string{"decision/allowed", "decision/pending", "exec_start/started", "exec_result/done"} {
		if kinds[k] == 0 {
			t.Fatalf("missing audit %s in %v", k, kinds)
		}
	}
	waitFor(t, "activity", func() bool { return h.events.count("activity", res.ActionID) >= 2 })

	// Refusals: invalid params, T3 self, protected.
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{item("app_quit", `{"bundle_id":5}`)}, Proposer: claude("s1")})
	if res.Status != app.StatusRefused || res.Refusal == nil || res.Refusal.Code != "invalid_argument" {
		t.Fatalf("invalid: %+v", res.Refusal)
	}
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.maccommander.commanderd")}, Proposer: claude("s1")})
	if res.Status != app.StatusRefused || res.Refusal.Code != "t3_forbidden" || res.Refusal.Reason != "T3_SELF" {
		t.Fatalf("t3: %+v", res.Refusal)
	}
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.protected")}, Proposer: claude("s1")})
	if res.Status != app.StatusRefused || res.Refusal.Code != "protected" || !res.Refusal.Overridable || res.ApprovalID != "" {
		t.Fatalf("protected: %+v", res)
	}
	if len(h.auditRows("WHERE kind = 't3_block'")) == 0 {
		t.Fatal("no t3_block audit row")
	}
	// The resolver's refusal.
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.missing")}, Proposer: claude("s1")})
	if res.Status != app.StatusRefused || res.Refusal.Code != "app_not_running" {
		t.Fatalf("resolver refusal: %+v", res.Refusal)
	}

	// A batch: refused items are reported per item; the rest goes on a card.
	h.setMode("assist")
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.three"), quit("com.example.protected"),
		quit("com.example.three"), quit("com.example.four")}, Proposer: claude("s2")})
	if res.Status != app.StatusPendingApproval || len(res.Items) != 4 || res.Items[1].Refusal == nil || res.Items[2].State != policy.ItemNotRun {
		t.Fatalf("batch: %+v", res)
	}
	if len(res.Approval.Items) != 2 {
		t.Fatalf("card items: %d", len(res.Approval.Items))
	}
	// Too many items, and privileged mixed with plain.
	var many []app.ProposedItem
	for i := 0; i < 26; i++ {
		many = append(many, quit("com.example.n"+string(rune('a'+i))))
	}
	res = h.propose(app.ProposeRequest{Items: many, Proposer: claude("s3")})
	if res.Status != app.StatusRefused || res.Refusal.Reason != "E_BATCH_TOO_LARGE" {
		t.Fatalf("too large: %+v", res.Refusal)
	}
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.five"), item("privileged_run.dns_flush", `{}`)}, Proposer: claude("s3")})
	if res.Status != app.StatusRefused || res.Refusal.Code != "invalid_argument" {
		t.Fatalf("mixed privileged: %+v", res.Refusal)
	}

	// Preview creates nothing.
	var before int
	h.d.DB.R.QueryRow("SELECT COUNT(*) FROM approvals").Scan(&before)
	pr, err := h.s.Preview(ctx, app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.six")}, Proposer: claude("s4")})
	if err != nil || len(pr) != 1 || pr[0].State != policy.ItemPending {
		t.Fatalf("preview: %+v %v", pr, err)
	}
	var after int
	h.d.DB.R.QueryRow("SELECT COUNT(*) FROM approvals").Scan(&after)
	if after != before {
		t.Fatal("preview created an approval")
	}

	// Owner click in the dashboard: OK_OWNER, runs.
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.seven")}, Proposer: policy.Proposer{Kind: policy.ByOwner}, Actor: dash})
	if res.Status != app.StatusDone {
		t.Fatalf("owner: %+v", res)
	}
	if j := h.journal(res.ActionID); j.Approver != "owner" || j.Automatic {
		t.Fatalf("owner journal: %+v", j)
	}
}

func TestDedupAndSupersede(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	a := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.dup")}, Proposer: claude("s1")})
	b := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.dup")}, Proposer: claude("s1")})
	if !b.Deduplicated || b.ApprovalID != a.ApprovalID || b.Status != app.StatusPendingApproval {
		t.Fatalf("dedup: %+v", b)
	}
	// Another session proposes the same action: the old card is superseded (PL-22).
	old, _ := h.s.Approval(ctx, a.ApprovalID)
	c := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.dup")}, Proposer: claude("s2")})
	if c.Deduplicated || c.ApprovalID == a.ApprovalID {
		t.Fatalf("supersede created no new card: %+v", c)
	}
	v, _ := h.s.Approval(ctx, a.ApprovalID)
	if v.Status != "superseded" || v.CardRev <= old.CardRev || v.Items[0].Status != "superseded" {
		t.Fatalf("old card: status %s rev %d→%d item %s", v.Status, old.CardRev, v.CardRev, v.Items[0].Status)
	}
	// Answering the superseded card fails.
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: a.ApprovalID, Verdict: policy.Approve, Actor: dash})
	if err == nil {
		t.Fatal("answer on superseded card worked")
	}
}

func TestCASRaceFirstAnswerWins(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.race")}, Proposer: claude("s1")})
	rev := res.Approval.CardRev
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, req := range []app.AnswerRequest{
		{ApprovalID: res.ApprovalID, Verdict: policy.Approve, CardRev: rev, Actor: dash},
		{ApprovalID: res.ApprovalID, Verdict: policy.DenyVerdict, CardRev: rev, Actor: disc},
	} {
		wg.Add(1)
		go func(i int, req app.AnswerRequest) {
			defer wg.Done()
			_, errs[i] = h.s.Answer(ctx, req)
		}(i, req)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
			continue
		}
		var ae *app.ActionError
		if !errors.As(err, &ae) || (ae.Code != "already_answered" && ae.Code != "stale_card") || ae.Approval == nil {
			t.Fatalf("loser: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d answers won", ok)
	}
	// A repeat of the same answer by the same actor says so.
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.DenyVerdict, Actor: disc})
	actionErr(t, err, "already_answered")
	var n int
	h.d.DB.R.QueryRow("SELECT COUNT(*) FROM journal WHERE approval_id = ?", res.ApprovalID).Scan(&n)
	if errs[0] == nil && n != 1 || errs[1] == nil && n != 0 {
		t.Fatalf("journal rows %d", n)
	}
}

func TestStaleCardAndExpiry(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.exp")}, Proposer: claude("s1")})
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, CardRev: res.Approval.CardRev + 5, Actor: disc})
	ae := actionErr(t, err, "stale_card")
	if ae.Approval == nil || ae.Approval.ApprovalID != res.ApprovalID {
		t.Fatal("stale_card without the current approval")
	}
	h.clk.Add(31 * time.Minute)
	_, err = h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: dash})
	actionErr(t, err, "expired")
	h.s.sweep(ctx)
	v, _ := h.s.Approval(ctx, res.ApprovalID)
	if v.Status != "expired" || v.Items[0].Status != "expired" {
		t.Fatalf("after sweep: %s / %s", v.Status, v.Items[0].Status)
	}
	waitFor(t, "approval_resolved", func() bool {
		for _, e := range h.sink.all() {
			if e.kind == "approval_resolved" && strings.Contains(string(e.body), `"decision":"expired"`) {
				return true
			}
		}
		return false
	})

	// Approved but never started within expiry + 10 min: stale with EXPIRED (PL-20).
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.late")}, Proposer: claude("s1")})
	block := make(chan struct{})
	h.ops.op("app_launch").block = block
	h.setMode("autopilot")
	started := make(chan string, 1)
	h.ops.op("app_launch").started = started
	go h.s.Propose(ctx, app.ProposeRequest{Items: []app.ProposedItem{item("app_launch", `{"bundle_id":"com.example.blocker"}`)}, Proposer: claude("s9")})
	<-started // the worker is busy now
	h.setMode("assist")
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: dash}); err != nil {
		t.Fatal(err)
	}
	h.clk.Add(41 * time.Minute)
	h.s.sweep(ctx)
	close(block)
	waitFor(t, "stale", func() bool { return h.approvalStatus(res.ApprovalID) == "stale" })
	v, _ = h.s.Approval(ctx, res.ApprovalID)
	if v.Items[0].Reason != "EXPIRED" || h.ops.op("app_quit").Runs() != 0 {
		t.Fatalf("late item: %+v runs %d", v.Items[0], h.ops.op("app_quit").Runs())
	}
}

func TestPausedDenyWorksApproveFails(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	a := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.p1")}, Proposer: claude("s1")})
	b := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.p2")}, Proposer: claude("s1")})
	if err := app.Pause(ctx, h.d, "dashboard"); err != nil {
		t.Fatal(err)
	}
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: a.ApprovalID, Verdict: policy.Approve, Actor: dash})
	actionErr(t, err, "paused")
	v, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: b.ApprovalID, Verdict: policy.DenyVerdict, Actor: disc})
	if err != nil || v.Status != "denied" {
		t.Fatalf("deny while paused: %v %s", err, v.Status)
	}
	// New proposals are refused while paused.
	r := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.p3")}, Proposer: claude("s1")})
	if r.Status != app.StatusRefused || r.Refusal.Code != "paused" {
		t.Fatalf("propose while paused: %+v", r.Refusal)
	}
}

func TestPauseHoldsAndResumeRechecks(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	ok := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.h1")}, Proposer: claude("s1")})
	gone := h.propose(app.ProposeRequest{Items: []app.ProposedItem{item("app_force_quit", `{"bundle_id":"com.example.h2"}`)}, Proposer: claude("s1")})

	// Keep the worker busy so the approved items wait in the queue.
	block := make(chan struct{})
	started := make(chan string, 1)
	h.ops.op("app_launch").block, h.ops.op("app_launch").started = block, started
	h.setMode("autopilot")
	go h.s.Propose(ctx, app.ProposeRequest{Items: []app.ProposedItem{item("app_launch", `{"bundle_id":"com.example.blocker"}`)}, Proposer: claude("s9")})
	<-started
	h.setMode("assist")
	for _, id := range []string{ok.ApprovalID, gone.ApprovalID} {
		if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: id, Verdict: policy.Approve, Actor: dash}); err != nil {
			t.Fatal(err)
		}
	}
	if err := app.Pause(ctx, h.d, "discord"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "held", func() bool {
		v, _ := h.s.Approval(ctx, ok.ApprovalID)
		return v.Items[0].Status == "held"
	})
	close(block) // the running action finishes; nothing new starts
	time.Sleep(100 * time.Millisecond)
	if h.ops.op("app_quit").Runs() != 0 || h.ops.op("app_force_quit").Runs() != 0 {
		t.Fatal("an item ran while paused")
	}
	for _, id := range []string{ok.ApprovalID, gone.ApprovalID} {
		if v, _ := h.s.Approval(ctx, id); v.Items[0].Status != "held" {
			t.Fatalf("%s: %s", id, v.Items[0].Status)
		}
	}
	// While held, the force-quit target exited: resume re-checks and makes it stale.
	h.ops.op("app_force_quit").checkCode = "STALE_PROCESS"
	if err := app.Resume(ctx, h.d, "dashboard"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "resume runs", func() bool { return h.approvalStatus(ok.ApprovalID) == "done" })
	waitFor(t, "resume re-checks", func() bool { return h.approvalStatus(gone.ApprovalID) == "stale" })
	if h.ops.op("app_force_quit").Runs() != 0 {
		t.Fatal("stale item ran")
	}
	v, _ := h.s.Approval(ctx, gone.ApprovalID)
	if v.Items[0].Reason != "STALE_PROCESS" || v.Items[0].Error == nil || v.Items[0].Error.Code != "stale" {
		t.Fatalf("stale item view: %+v", v.Items[0])
	}
}

func TestPreconditionStaleNothingRuns(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	h.ops.op("app_quit").checkCode = "STALE_PROCESS"
	h.setMode("autopilot")
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.stale")}, Proposer: claude("s1")})
	if res.Items[0].State != policy.ItemStale || res.Items[0].Refusal == nil || res.Items[0].Refusal.Reason != "STALE_PROCESS" {
		t.Fatalf("auto stale: %+v", res.Items[0])
	}
	h.setMode("assist")
	card := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.stale2")}, Proposer: claude("s1")})
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: card.ApprovalID, Verdict: policy.Approve, Actor: dash}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "stale card", func() bool { return h.approvalStatus(card.ApprovalID) == "stale" })
	if h.ops.op("app_quit").Runs() != 0 {
		t.Fatal("ran despite a stale precondition")
	}
	// A target that became protected after approval: STALE_PROTECTED.
	h.ops.op("app_quit").checkCode = ""
	card = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.becomes")}, Proposer: claude("s1")})
	h.prot.v.ids["com.example.becomes"] = true
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: card.ApprovalID, Verdict: policy.Approve, Actor: dash}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "stale protected", func() bool { return h.approvalStatus(card.ApprovalID) == "stale" })
	v, _ := h.s.Approval(ctx, card.ApprovalID)
	if v.Items[0].Reason != "STALE_PROTECTED" || h.ops.op("app_quit").Runs() != 0 {
		t.Fatalf("protected after approval: %+v", v.Items[0])
	}
}

func TestCrashRecovery(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "c.db")
	h := newHarness(t, dbPath, nil)
	ctx := context.Background()
	now := h.clk.Now()
	mk := func(name, params, state string, created time.Time) string {
		t.Helper()
		a, verr := policy.Prepare(name, json.RawMessage(params), h.s.env)
		if verr != nil {
			t.Fatal(verr)
		}
		policy.Classify(&a, h.s.env)
		id := ids.NewAt(ids.Action, created)
		if err := h.s.insertJournal(ctx, h.d.DB.W, id, "", -1, a, Display{Label: name}, claude("s1"), "autopilot", "", true, created, ""); err != nil {
			t.Fatal(err)
		}
		if state == "started" {
			if _, err := h.d.DB.W.Exec("UPDATE journal SET state = 'started', started_at = ? WHERE id = ?", ms(created), id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	approved := mk("app_quit", `{"bundle_id":"com.example.r1"}`, "approved", now)
	approvedOld := mk("app_quit", `{"bundle_id":"com.example.r2"}`, "approved", now.Add(-2*time.Hour))
	startedDone := mk("app_launch", `{"bundle_id":"com.example.r3"}`, "started", now)
	startedRerun := mk("app_quit", `{"bundle_id":"com.example.r4"}`, "started", now)
	startedNonIdem := mk("process_signal", `{"pid":4242,"sig":"TERM","start_time":"2026-12-21T09:00:00.000Z"}`, "started", now)
	startedPriv := mk("privileged_run.dns_flush", `{}`, "started", now)
	approvedPriv := mk("privileged_run.btm_dump", `{}`, "approved", now)

	h.ops.op("app_launch").probe = ProbeDone
	h.ops.op("app_quit").probe = ProbeNotDone
	h.ops.op("process_signal").probe = ProbeNotDone
	h.setMode("autopilot")
	h.start()

	want := map[string]string{approved: "done", approvedOld: "stale", startedDone: "done", startedRerun: "done",
		startedNonIdem: "interrupted", startedPriv: "interrupted", approvedPriv: "not_run"}
	waitFor(t, "recovery", func() bool {
		for id, st := range want {
			j, _ := loadJournal(ctx, h.d.DB.R, id)
			if j == nil || j.State != st {
				if j != nil {
					t.Logf("%s %s: %s (%s) want %s", id, j.Action, j.State, j.Reason, st)
				}
				return false
			}
		}
		return true
	})
	if h.ops.op("app_launch").Runs() != 0 {
		t.Fatal("probed-done action ran again")
	}
	if h.ops.op("app_quit").Runs() != 2 { // the approved row, and the idempotent re-run
		t.Fatalf("idempotent re-run: %d", h.ops.op("app_quit").Runs())
	}
	if h.ops.op("process_signal").Runs() != 0 || h.ops.op("privileged_run.dns_flush").Runs() != 0 {
		t.Fatal("non-idempotent or privileged action re-ran")
	}
	if h.journal(approvedOld).Reason != "EXPIRED" || h.journal(startedPriv).Reason != "INTERRUPTED" {
		t.Fatal("reasons")
	}
}

func TestSudoLockoutZeroingAndCanary(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "c.db")
	ops := newFakeOps()
	h := newHarness(t, dbPath, ops)
	h.start()
	ctx := context.Background()
	const canary = "CANARY-pw-7f3a91"
	ops.password = canary

	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{item("privileged_run.dns_flush", `{}`)}, Proposer: claude("s1")})
	if res.Status != app.StatusPendingApproval || !res.Approval.NeedsPassword || !res.Approval.Privileged ||
		strings.Join(res.Approval.ApproveChannels, ",") != "dashboard" || len(res.Approval.PrivilegedOps) == 0 {
		t.Fatalf("privileged card: %+v", res.Approval)
	}
	// Answer (no password) refuses a privileged approve.
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: dash})
	actionErr(t, err, "validation")

	pw := func(s string) *secret.Buffer {
		b := secret.New(1024)
		if _, err := b.ReadFrom(strings.NewReader(s)); err != nil {
			t.Fatal(err)
		}
		return b
	}
	wrong := []string{"wrong-1-" + canary[:3], "wrong-2", "wrong-3"}
	for i, w := range wrong {
		b := pw(w)
		_, err := h.s.AnswerSudo(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: dash}, b)
		if b.Len() != 0 {
			t.Fatal("buffer not zeroed after a wrong password")
		}
		if i < 2 {
			ae := actionErr(t, err, "wrong_password")
			if ae.Details["attempts_left"] != 2-i {
				t.Fatalf("attempts_left = %v", ae.Details["attempts_left"])
			}
		} else {
			actionErr(t, err, "privileged_locked")
		}
	}
	st := h.s.SudoStatus()
	if st.Failures != 3 || st.LockedUntil.Sub(h.clk.Now()) != 15*time.Minute {
		t.Fatalf("status: %+v", st)
	}
	waitFor(t, "lock notice", func() bool { return h.events.count("toast", `"notice":"sudo_locked"`) == 1 })

	// The lock survives a new Service on the same database (PL-36), and a locked attempt
	// never reaches sudo.
	h.stop()
	h2 := newHarness(t, dbPath, ops)
	h2.clk.t = h.clk.Now()
	h2.start()
	calls := ops.preflight
	b := pw(canary)
	_, err = h2.s.AnswerSudo(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: dash}, b)
	ae := actionErr(t, err, "privileged_locked")
	if ae.Details["until"] == nil || ops.preflight != calls || b.Len() != 0 {
		t.Fatalf("locked attempt: %+v preflights %d→%d", ae.Details, calls, ops.preflight)
	}

	// After 15 minutes the right password works; the batch runs before AnswerSudo returns.
	h2.clk.Add(16 * time.Minute)
	b = pw(canary)
	v, err := h2.s.AnswerSudo(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: dash}, b)
	if err != nil {
		t.Fatal(err)
	}
	if b.Len() != 0 || ops.lastPW.Len() != 0 {
		t.Fatal("buffer not zeroed after the batch")
	}
	if v.Status != "done" || ops.op("privileged_run.dns_flush").Runs() != 1 {
		t.Fatalf("batch: %s runs %d", v.Status, ops.op("privileged_run.dns_flush").Runs())
	}
	if st := h2.s.SudoStatus(); st.Failures != 0 {
		t.Fatalf("counter not reset: %+v", st)
	}
	outcomes := map[string]int{}
	for _, r := range h2.auditRows("WHERE kind = 'sudo_auth'") {
		outcomes[r["outcome"].(string)]++
	}
	if outcomes["bad"] != 3 || outcomes["ok"] != 1 || len(outcomes) != 2 {
		t.Fatalf("sudo_auth outcomes %v", outcomes)
	}

	// Canary: the password appears in no audit row, log line or event.
	rows, err := h2.d.DB.R.Query("SELECT * FROM audit")
	if err != nil {
		t.Fatal(err)
	}
	cols, _ := rows.Columns()
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		rows.Scan(ptrs...)
		for _, v := range vals {
			var s string
			switch x := v.(type) {
			case string:
				s = x
			case []byte:
				s = string(x)
			}
			if strings.Contains(s, canary) || strings.Contains(s, "wrong-2") {
				t.Fatalf("password in an audit row: %q", s)
			}
		}
	}
	rows.Close()
	for _, tbl := range []string{"journal", "approval_items", "approvals", "settings"} {
		var n int
		h2.d.DB.R.QueryRow("SELECT COUNT(*) FROM "+tbl+" WHERE CAST("+map[string]string{
			"journal": "COALESCE(result_json,'') || COALESCE(action_json,'')", "approval_items": "COALESCE(answer_json,'') || action_json",
			"approvals": "title", "settings": "value"}[tbl]+" AS TEXT) LIKE ?", "%"+canary+"%").Scan(&n)
		if n != 0 {
			t.Fatalf("password in %s", tbl)
		}
	}
	for _, l := range []string{h.logs.String(), h2.logs.String()} {
		if strings.Contains(l, canary) || strings.Contains(l, "wrong-2") {
			t.Fatal("password in a log line")
		}
	}
	for _, el := range []*eventLog{h.events, h2.events} {
		for _, e := range el.all() {
			if strings.Contains(string(e.Data), canary) || strings.Contains(string(e.Data), "wrong-2") {
				t.Fatalf("password in a %s event", e.Type)
			}
		}
	}
	for _, e := range append(h.sink.all(), h2.sink.all()...) {
		if strings.Contains(string(e.body), canary) {
			t.Fatal("password delivered to Claude")
		}
	}
}

func TestUndoRoundTrip(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	h.setMode("autopilot")
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.undo")}, Proposer: claude("s1")})
	if res.Status != app.StatusDone {
		t.Fatalf("quit: %+v", res)
	}
	h.setMode("assist")
	u, err := h.s.Undo(ctx, res.ActionID, dash)
	if err != nil {
		t.Fatal(err)
	}
	if u.Status != app.StatusDone || h.ops.op("app_launch").Runs() != 1 {
		t.Fatalf("undo: %+v", u)
	}
	inv := h.journal(u.ActionID)
	if inv.Action != "app_launch" || inv.UndoOf != res.ActionID || inv.Approver != "owner" {
		t.Fatalf("inverse row: %+v", inv)
	}
	if h.journal(res.ActionID).UndoState != "used" {
		t.Fatal("original not marked used")
	}
	_, err = h.s.Undo(ctx, res.ActionID, dash)
	actionErr(t, err, "already_undone")
	_, err = h.s.Undo(ctx, u.ActionID, dash) // app_launch's fake run records no undo
	actionErr(t, err, "undo_unavailable")
	if len(h.auditRows("WHERE kind = 'undo'")) < 2 {
		t.Fatal("undo audit rows")
	}
	// The undo window.
	h.setMode("autopilot")
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.undo2")}, Proposer: claude("s1")})
	h.clk.Add(25 * time.Hour)
	_, err = h.s.Undo(ctx, res.ActionID, dash)
	actionErr(t, err, "undo_unavailable")
}

func TestRateLimitsFromJournal(t *testing.T) {
	h := newHarness(t, "", nil)
	h.d.Cfg.Policy.Limits.ActionsPerRun = 2
	h.start()
	h.setMode("autopilot")
	for i, want := range []string{app.StatusDone, app.StatusDone, app.StatusRefused} {
		res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.rate" + string(rune('a'+i)))}, Proposer: claude("r1")})
		if res.Status != want {
			t.Fatalf("proposal %d: %s %+v", i, res.Status, res.Refusal)
		}
		if want == app.StatusRefused && (res.Refusal.Code != "rate_limited" || res.Refusal.Reason != "RATE_RUN_ACTIONS") {
			t.Fatalf("refusal: %+v", res.Refusal)
		}
	}
	// A different run has its own count; the daily automatic limit comes from the journal too.
	h.d.Cfg.Policy.Limits.AutoActionsPerDay = 3
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.ratez")}, Proposer: claude("r2")})
	if res.Status != app.StatusDone {
		t.Fatalf("third automatic action: %s", res.Status)
	}
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.ratey")}, Proposer: claude("r2")})
	if res.Status != app.StatusPendingApproval {
		t.Fatalf("over the daily automatic limit: %s", res.Status)
	}
	v := res.Approval
	if v.Items[0].Reason != "RATE_DAY_AUTO" {
		t.Fatalf("reason %s", v.Items[0].Reason)
	}
	// Rolling 24 h: a day later the count is clear.
	h.clk.Add(25 * time.Hour)
	res = h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.ratex")}, Proposer: claude("r3")})
	if res.Status != app.StatusDone {
		t.Fatalf("next day: %s", res.Status)
	}
}

func TestDryRunWritesWouldRun(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.dry")}, Proposer: claude("s1"), DryRun: true})
	if res.Status != app.StatusDryRun || len(res.Items[0].Plan) == 0 || res.ApprovalID != "" {
		t.Fatalf("dry run: %+v", res)
	}
	if h.ops.op("app_quit").Runs() != 0 || h.ops.op("app_quit").plans != 1 {
		t.Fatal("dry run ran or did not plan")
	}
	j := h.journal(res.Items[0].ActionID)
	if !j.DryRun || !strings.Contains(string(j.ResultJSON), "would_run") || j.UndoState != "none" {
		t.Fatalf("journal: %+v", j)
	}
	rows := h.auditRows("WHERE kind = 'exec_result' AND outcome = 'would_run'")
	if len(rows) != 1 || !strings.Contains(rows[0]["result"].(string), `"dry_run":true`) {
		t.Fatalf("audit: %v", rows)
	}
	// executor.dry_run: an approved card is planned, not run.
	h.d.Cfg.Executor.DryRun = true
	card := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.dry2")}, Proposer: claude("s1")})
	if _, err := h.s.Answer(context.Background(), app.AnswerRequest{ApprovalID: card.ApprovalID, Verdict: policy.Approve, Actor: dash}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "planned", func() bool { return h.approvalStatus(card.ApprovalID) == "done" })
	if h.ops.op("app_quit").Runs() != 0 || len(h.auditRows("WHERE kind = 'exec_result' AND outcome = 'would_run'")) != 2 {
		t.Fatal("executor.dry_run ran the action")
	}
	h.d.Cfg.Executor.DryRun = false
	// Dry runs count towards nothing.
	c, _ := h.s.counters(context.Background(), claude("s1"), h.clk.Now(), stateOpts{})
	if c.RunActions != 0 {
		t.Fatalf("dry run counted: %+v", c)
	}
}

func TestAlwaysAllowFromDiscordAndResolvedEvent(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.always")}, Proposer: claude("s1")})
	v, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.AlwaysAllow, Actor: disc})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "done", func() bool { return h.approvalStatus(res.ApprovalID) == "done" })
	rules, err := h.s.Rules(ctx)
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules: %v %d", err, len(rules))
	}
	r := rules[0]
	if r.Status != "active" || r.Provenance.CreatedVia != "discord" || r.ExpiresAt == nil ||
		r.ExpiresAt.Sub(h.clk.Now()) != 7*24*time.Hour {
		t.Fatalf("rule: %+v", r)
	}
	if v.Channels.AnsweredVia == nil || *v.Channels.AnsweredVia != "discord" {
		t.Fatalf("answered via: %+v", v.Channels)
	}
	waitFor(t, "notices", func() bool {
		return h.events.count("toast", `"notice":"rule_created_discord"`) == 1 &&
			h.events.count("toast", `"notice":"approved_from_discord"`) == 1
	})
	if len(h.auditRows("WHERE kind = 'rule_change'")) == 0 {
		t.Fatal("no rule_change audit")
	}
	// The next identical proposal is allowed by the rule.
	again := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.always")}, Proposer: claude("s2")})
	if again.Status != app.StatusDone || h.journal(again.ActionID).Approver != "rule" {
		t.Fatalf("rule did not apply: %+v", again)
	}
	// approval_resolved went to the proposing session, with names under untrusted.
	waitFor(t, "approval_resolved", func() bool {
		for _, e := range h.sink.all() {
			if e.session == "s1" && e.kind == "approval_resolved" && strings.Contains(string(e.body), `"untrusted":{"names":["Spotify"]}`) {
				return true
			}
		}
		return false
	})
}

func TestRulesCRUD(t *testing.T) {
	h := newHarness(t, "", nil)
	ctx := context.Background()
	body := json.RawMessage(`{"name":"Quit Spotify","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.spotify.client"}}},
		"enabled":true,"provenance":{"source":"settings","created_via":"dashboard"},"expires_at":null}`)
	r, err := h.s.ProposeRule(ctx, body, claude("s1"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "proposed" || r.Enabled || r.Provenance.Source != "claude_proposal" || r.Provenance.SessionID != "s1" {
		t.Fatalf("proposal: %+v (PI-26)", r)
	}
	_, err = h.s.AcceptRule(ctx, r.ID, nil, disc)
	actionErr(t, err, "local_only")
	a, err := h.s.AcceptRule(ctx, r.ID, nil, dash)
	if err != nil || a.Status != "active" || a.Provenance.AcceptedAt == nil || a.ExpiresAt == nil {
		t.Fatalf("accept: %+v %v", a, err)
	}
	d, err := h.s.SetRuleEnabled(ctx, r.ID, false, disc) // revoke works from Discord
	if err != nil || d.Status != "disabled" {
		t.Fatalf("disable: %+v %v", d, err)
	}
	_, err = h.s.SetRuleEnabled(ctx, r.ID, true, disc)
	actionErr(t, err, "local_only")
	e, err := h.s.SetRuleEnabled(ctx, r.ID, true, dash)
	if err != nil || e.Status != "active" {
		t.Fatalf("enable: %+v %v", e, err)
	}
	s, err := h.s.SaveRule(ctx, json.RawMessage(`{"name":"Ask before quitting Chrome","effect":"ask","match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.google.Chrome"}}},"enabled":true,"expires_at":null}`), dash)
	if err != nil || s.Status != "active" || s.Provenance.Source != "settings" {
		t.Fatalf("save: %+v %v", s, err)
	}
	if err := h.s.RejectRule(ctx, s.ID, dash); err != nil {
		t.Fatal(err)
	}
	var versions, audits int
	h.d.DB.R.QueryRow("SELECT COUNT(*) FROM rule_versions WHERE rule_id = ?", r.ID).Scan(&versions)
	h.d.DB.R.QueryRow("SELECT COUNT(*) FROM audit WHERE kind = 'rule_change'").Scan(&audits)
	if versions != 4 || audits != 6 {
		t.Fatalf("versions %d audits %d", versions, audits)
	}
}

func TestOwnerProtectedOverride(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.protected")},
		Proposer: policy.Proposer{Kind: policy.ByOwner}, Actor: dash})
	if res.Status != app.StatusRefused || res.ApprovalID == "" || res.Approval.Kind != "protected_override" || res.Approval.Status != "refused" {
		t.Fatalf("override card: %+v", res)
	}
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Override: true, Actor: disc})
	actionErr(t, err, "local_only")
	v, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Override: true, Actor: dash})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "override ran", func() bool { return h.approvalStatus(res.ApprovalID) == "done" })
	_ = v
	var consumed int
	h.d.DB.R.QueryRow("SELECT COUNT(*) FROM protected_overrides WHERE consumed_at IS NOT NULL").Scan(&consumed)
	if consumed != 1 || len(h.auditRows("WHERE kind = 'protected_override'")) != 1 {
		t.Fatal("override not consumed or not audited")
	}
	// Claude can't get an override card.
	c := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.protected")}, Proposer: claude("s1")})
	if c.ApprovalID != "" {
		t.Fatal("Claude got an override card")
	}
}

func TestCancel(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.c1")}, Proposer: claude("s1")})
	other := claude("s2")
	_, err := h.s.Cancel(ctx, res.ApprovalID, app.Actor{Channel: policy.Internal}, &other)
	actionErr(t, err, "invalid_state")
	mine := claude("s1")
	v, err := h.s.Cancel(ctx, res.ApprovalID, app.Actor{Channel: policy.Internal}, &mine)
	if err != nil || v.Status != "cancelled" {
		t.Fatalf("cancel: %+v %v", v, err)
	}
	list, _, err := h.s.Approvals(ctx, app.ApprovalFilter{Status: "pending"})
	if err != nil || len(list) != 0 {
		t.Fatalf("pending list: %d %v", len(list), err)
	}
	all, _, _ := h.s.Approvals(ctx, app.ApprovalFilter{Status: "all", Limit: 1})
	if len(all) != 1 {
		t.Fatal("all list")
	}
}

func TestAllowedRunningThenEvent(t *testing.T) {
	h := newHarness(t, "", nil)
	h.s.runWait = 50 * time.Millisecond
	h.start()
	h.setMode("autopilot")
	block := make(chan struct{})
	h.ops.op("app_quit").block = block
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.slow")}, Proposer: claude("s7")})
	if res.Status != app.StatusRunning || res.ActionID == "" || res.Items[0].State != policy.ItemRunning {
		t.Fatalf("running: %+v", res)
	}
	close(block)
	waitFor(t, "late outcome event", func() bool {
		for _, e := range h.sink.all() {
			if e.session == "s7" && strings.Contains(string(e.body), res.ActionID) && strings.Contains(string(e.body), `"state":"done"`) {
				return true
			}
		}
		return false
	})
}

// blockingOp's Resolve and Check never return in time (a syscall stuck on a permission prompt).
type blockingOp struct {
	Op
	release chan struct{}
}

func (b blockingOp) Resolve(ctx context.Context, a *policy.Action) (Display, *app.Refusal) {
	<-b.release
	a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetPath, Path: "/late"})
	return Display{}, nil
}

func (b blockingOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	<-b.release
	return "", ""
}

func TestResolveAndCheckAreBounded(t *testing.T) {
	b := blockingOp{release: make(chan struct{})}
	defer close(b.release)
	a := policy.Action{Name: "files_trash"}
	start := time.Now()
	_, ref := resolveBounded(context.Background(), b, &a, 50*time.Millisecond)
	if ref == nil || ref.Code != "permission_missing" || time.Since(start) > 2*time.Second {
		t.Fatalf("resolve: %+v after %v", ref, time.Since(start))
	}
	if len(a.Targets) != 0 {
		t.Fatal("a late resolve must not write to the caller's action")
	}
	if code, _ := checkBounded(context.Background(), b, &a, 50*time.Millisecond); code == "" {
		t.Fatal("a check that can't finish must count as stale")
	}
}

func TestTildeHome(t *testing.T) {
	for in, want := range map[string]string{
		"/Users/u":                "~",
		"/Users/u/a b.txt":        "~/a b.txt",
		"x /Users/u/Downloads y":  "x ~/Downloads y",
		"/Users/uu/file":          "/Users/uu/file",
		"/Library/LaunchDaemons/": "/Library/LaunchDaemons/",
	} {
		if got := tildeHome(in, "/Users/u"); got != want {
			t.Errorf("tildeHome(%q) = %q, want %q", in, got, want)
		}
	}
	d := sanitizeDisplay(Display{Argv: []string{"files_trash", "/Users/u/x"}, PrivArgv: [][]string{{"/bin/mv", "/Users/u/y", "/Library/z"}}}, "/Users/u")
	if d.Argv[1] != "~/x" || d.PrivArgv[0][1] != "~/y" || d.PrivArgv[0][2] != "/Library/z" {
		t.Fatalf("%+v", d)
	}
}
