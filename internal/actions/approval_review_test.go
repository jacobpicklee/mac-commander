package actions

import (
	"context"
	"strings"
	"testing"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

func largeOld(ids ...string) app.ProposedItem {
	return item("storage_clean", `{"category_ids":["large_old_files"],"item_ids":["`+strings.Join(ids, `","`)+`"]}`)
}

// PL-10, PI-24: two 15 GB cards, each under 20 GB when proposed, both offered to Discord.
// The second Discord approval would pass 20 GB in 24 h, so it is refused; the dashboard may.
func TestDayBytesRecountedAtAnswer(t *testing.T) {
	h := newHarness(t, "", nil)
	h.ops.op("storage_clean").bytes = 15e9
	h.start()
	ctx := context.Background()
	a := h.propose(app.ProposeRequest{Items: []app.ProposedItem{largeOld("it_0000000a")}, Proposer: claude("s1")})
	b := h.propose(app.ProposeRequest{Items: []app.ProposedItem{largeOld("it_0000000b")}, Proposer: claude("s2")})
	for _, r := range []app.ProposeResult{a, b} {
		if r.Status != app.StatusPendingApproval || strings.Join(r.Approval.ApproveChannels, ",") != "dashboard,discord" {
			t.Fatalf("15 GB card: %+v", r)
		}
	}
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: a.ApprovalID, Verdict: policy.Approve, Actor: disc}); err != nil {
		t.Fatal(err)
	}
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: b.ApprovalID, Verdict: policy.Approve, Actor: disc})
	if ae := actionErr(t, err, "local_only"); ae.Reason != "WRONG_CHANNEL" {
		t.Fatalf("reason %s", ae.Reason)
	}
	if h.approvalStatus(b.ApprovalID) != "pending" {
		t.Fatal("refused answer changed the card")
	}
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: b.ApprovalID, Verdict: policy.Approve, Actor: dash}); err != nil {
		t.Fatalf("dashboard: %v", err)
	}
	waitFor(t, "both ran", func() bool {
		return h.approvalStatus(a.ApprovalID) == "done" && h.approvalStatus(b.ApprovalID) == "done"
	})
}

// "Always allow" on one named storage item makes a rule for those items only.
func TestAlwaysAllowStoragePinsItems(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{largeOld("it_00000001")}, Proposer: claude("s1")})
	if res.Status != app.StatusPendingApproval {
		t.Fatalf("card: %+v", res)
	}
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.AlwaysAllow, Actor: disc}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "done", func() bool { return h.approvalStatus(res.ApprovalID) == "done" })
	rules, err := h.s.Rules(ctx)
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules: %v %d", err, len(rules))
	}
	if !strings.Contains(string(rules[0].Match.Params["item_ids"].Eq), "it_00000001") {
		t.Fatalf("rule does not pin the item: %+v", rules[0].Match.Params)
	}
	other := h.propose(app.ProposeRequest{Items: []app.ProposedItem{largeOld("it_00000002", "it_00000003")}, Proposer: claude("s2")})
	if other.Status != app.StatusPendingApproval {
		t.Fatalf("other items ran under the rule: %+v", other)
	}
	same := h.propose(app.ProposeRequest{Items: []app.ProposedItem{largeOld("it_00000001")}, Proposer: claude("s3")})
	if same.Status != app.StatusDone || h.journal(same.ActionID).Approver != "rule" {
		t.Fatalf("same item: %+v", same)
	}
}

// AUTH-21: with policy.local_only_loopback, an owner's local-only click from the tailnet is a
// card only a loopback dashboard session can approve.
func TestLocalOnlyLoopbackOwnerClick(t *testing.T) {
	h := newHarness(t, "", nil)
	h.d.Cfg.Policy.LocalOnlyLoopback = true
	h.start()
	ctx := context.Background()
	tailnet := app.Actor{Channel: policy.Dashboard, ID: "sess_tail"}
	owner := policy.Proposer{Kind: policy.ByOwner, Confirmed: true}
	disable := item("startup_disable", `{"label":"com.ea.origin.WebHelper"}`)
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{disable}, Proposer: owner, Actor: tailnet})
	if res.Status != app.StatusPendingApproval || strings.Join(res.Approval.ApproveChannels, ",") != "dashboard" {
		t.Fatalf("tailnet click: %+v", res)
	}
	if h.ops.op("startup_disable").Runs() != 0 {
		t.Fatal("ran from the tailnet")
	}
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: tailnet})
	actionErr(t, err, "local_only")
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: dash}); err != nil {
		t.Fatalf("loopback answer: %v", err)
	}
	waitFor(t, "done", func() bool { return h.approvalStatus(res.ApprovalID) == "done" })
	// A loopback click runs at once.
	again := h.propose(app.ProposeRequest{Items: []app.ProposedItem{item("startup_disable", `{"label":"com.ea.origin.Other"}`)}, Proposer: owner, Actor: dash})
	if again.Status != app.StatusDone {
		t.Fatalf("loopback click: %+v", again)
	}
}

// The expiry sweep's stale (and not_run) write must not land on a row a worker has started.
func TestFinishLeavesStartedRow(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	block, started := make(chan struct{}), make(chan string, 1)
	h.ops.op("app_quit").block, h.ops.op("app_quit").started = block, started
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.slow")}, Proposer: claude("s1")})
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Actor: dash}); err != nil {
		t.Fatal(err)
	}
	jid := <-started
	jr := h.journal(jid)
	if jr.State != "started" {
		t.Fatalf("journal %s", jr.State)
	}
	h.s.markStale(ctx, jr, policy.Action{}, policy.Proposer{}, policy.EXPIRED, "")
	h.s.markNotRun(ctx, jid, policy.EXPIRED)
	if j := h.journal(jid); j.State != "started" {
		t.Fatalf("stale write landed on a started row: %s", j.State)
	}
	if st := h.approvalStatus(res.ApprovalID); st == "stale" || st == "not_run" {
		t.Fatalf("card marked %s while running", st)
	}
	close(block)
	waitFor(t, "done", func() bool { return h.approvalStatus(res.ApprovalID) == "done" })
	if j := h.journal(jid); j.State != "done" {
		t.Fatalf("journal %s", j.State)
	}
}

// The one-time override exists only once the dashboard answer succeeds, and the item uses it
// up as it starts.
func TestOverrideWrittenWithAnswer(t *testing.T) {
	h := newHarness(t, "", nil)
	h.start()
	ctx := context.Background()
	overrides := func(where string) int {
		var n int
		h.d.DB.R.QueryRow("SELECT COUNT(*) FROM protected_overrides " + where).Scan(&n)
		return n
	}
	res := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.protected")},
		Proposer: policy.Proposer{Kind: policy.ByOwner}, Actor: dash})
	if res.Approval == nil || res.Approval.Kind != "protected_override" {
		t.Fatalf("override card: %+v", res)
	}
	_, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Override: true, Actor: disc})
	actionErr(t, err, "local_only")
	_, err = h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Override: true, CardRev: res.Approval.CardRev + 5, Actor: dash})
	actionErr(t, err, "stale_card")
	if n := overrides(""); n != 0 {
		t.Fatalf("refused answers left %d override rows", n)
	}
	if _, err := h.s.Answer(ctx, app.AnswerRequest{ApprovalID: res.ApprovalID, Verdict: policy.Approve, Override: true, Actor: dash}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "override ran", func() bool { return h.approvalStatus(res.ApprovalID) == "done" })
	if overrides("") != 1 || overrides("WHERE consumed_at IS NOT NULL AND approval_id = '"+res.ApprovalID+"'") != 1 {
		t.Fatal("override not written once and used up")
	}
	// Nothing left over: the same click is refused again.
	again := h.propose(app.ProposeRequest{Items: []app.ProposedItem{quit("com.example.protected")},
		Proposer: policy.Proposer{Kind: policy.ByOwner}, Actor: dash})
	if again.Status != app.StatusRefused || h.ops.op("app_quit").Runs() != 1 {
		t.Fatalf("second click: %+v runs %d", again, h.ops.op("app_quit").Runs())
	}
}
