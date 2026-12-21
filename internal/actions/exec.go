package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
)

// job is an ordered list of journal rows to run, one at a time (tools.md §6).
type job struct {
	ids     []string
	priv    bool
	sudo    Sudo
	pw      *secret.Buffer // privileged only: for counting a mid-batch auth failure
	session string         // for the late outcome event of an allowed call

	done chan struct{}

	mu       sync.Mutex
	finished bool
	late     bool // the caller stopped waiting: deliver the outcome as an event
	authFail bool
}

// wait waits up to d for the job; false means it is still running (status running).
func (j *job) wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-j.done:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.finished {
		return true
	}
	j.late = true
	return false
}

func (s *Service) enqueue(ctx context.Context, j *job) error {
	if j.done == nil {
		j.done = make(chan struct{})
	}
	s.markQueued(ctx, j.ids)
	select {
	case s.normalQ <- j:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-s.normalQ:
			s.runJob(ctx, j)
		}
	}
}

// runJob runs the items in order. A privileged batch stops at the first failure that
// leaves the password unusable (auth failure, pause, timeout): the rest become not_run.
func (s *Service) runJob(ctx context.Context, j *job) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("actions.job_panic", "panic", fmt.Sprint(r))
		}
		j.mu.Lock()
		j.finished = true
		late := j.late
		j.mu.Unlock()
		close(j.done)
		if late && j.session != "" {
			s.deliverLate(j)
		}
	}()
	stop := policy.ReasonCode("")
	for _, id := range j.ids {
		if stop != "" {
			s.markNotRun(ctx, id, stop)
			continue
		}
		st, reason := s.runItem(ctx, id, j)
		if j.priv && (st == "failed" || st == "stale" || st == "interrupted" || st == "not_run") {
			if reason == "" {
				reason = "INTERRUPTED"
			}
			if st == "failed" || st == "interrupted" || st == "not_run" {
				stop = reason
			}
		}
	}
}

// deliverLate sends the outcome of an allowed call that returned "running" (tools.md §1.5).
func (s *Service) deliverLate(j *job) {
	if s.d.Events == nil {
		return
	}
	ctx := s.ctx()
	var items []resolvedItem
	for i, id := range j.ids {
		jr, err := loadJournal(ctx, s.d.DB.R, id)
		if err != nil {
			continue
		}
		ri := resolvedItem{Index: i, Action: jr.Action, State: jr.State, ActionID: jr.ID, Reason: jr.Reason}
		if len(jr.ResultJSON) > 0 && json.Valid(jr.ResultJSON) {
			ri.Result = jr.ResultJSON
		}
		items = append(items, ri)
	}
	s.queueEvent(j.session, map[string]any{"decision": "approved", "decided_via": "policy", "items": items})
}

// paused reports the kill switch (PL-40: checked before each step, not only by Decide).
func (s *Service) paused() bool { return app.Paused(s.d) }

// runItem is §4.5 and §4.6 for one journal row. It returns the final journal state.
func (s *Service) runItem(ctx context.Context, id string, j *job) (string, policy.ReasonCode) {
	jr, err := loadJournal(ctx, s.d.DB.R, id)
	if err != nil {
		return "", ""
	}
	if jr.State != "approved" {
		return jr.State, policy.ReasonCode(jr.Reason)
	}
	p := decodeProposer(jr.ProposerJSON)
	a, err := decodeAction(jr.ActionJSON)
	if err != nil || len(jr.Hash) != 32 || string(a.Hash[:]) != string(jr.Hash) {
		// PL-04: only the exact action that was decided may run.
		s.finish(ctx, jr, a, p, "failed", "E_HASH", marshalNoEscape(map[string]any{"error": "the stored action does not match its hash"}), nil, time.Now())
		return "failed", "E_HASH"
	}
	if jr.ApprovalID != "" {
		var itemHash []byte
		if err := s.d.DB.R.QueryRowContext(ctx, "SELECT action_hash FROM approval_items WHERE approval_id = ? AND idx = ?",
			jr.ApprovalID, jr.ItemIdx).Scan(&itemHash); err != nil || string(itemHash) != string(jr.Hash) {
			s.finish(ctx, jr, a, p, "failed", "E_HASH", marshalNoEscape(map[string]any{"error": "the approved action does not match"}), nil, time.Now())
			return "failed", "E_HASH"
		}
	}
	if s.paused() {
		if j.priv {
			s.markNotRun(ctx, id, "PAUSED")
			return "not_run", "PAUSED"
		}
		s.markHeld(ctx, jr)
		return "approved", "PAUSED"
	}
	if s.pastGrace(ctx, jr) {
		s.markStale(ctx, jr, a, p, "EXPIRED", "")
		return "stale", "EXPIRED"
	}
	op, ok := s.ops.Op(a.Name)
	if !ok {
		s.finish(ctx, jr, a, p, "failed", "E_UNKNOWN_ACTION", nil, nil, time.Now())
		return "failed", "E_UNKNOWN_ACTION"
	}

	// §4.5: steps 1–4 again for owner-approved items, all of Decide for automatic ones.
	st, err := s.buildState(ctx, p, stateOpts{excludeJournal: id, ownPrivBatch: j.priv})
	if err != nil {
		s.markStale(ctx, jr, a, p, "INTERRUPTED", "state: "+err.Error())
		return "stale", "INTERRUPTED"
	}
	d := policy.Recheck(a, p, st, jr.Automatic)
	switch {
	case d.Outcome == policy.Deny && d.Reason == "PAUSED":
		if j.priv {
			s.markNotRun(ctx, id, "PAUSED")
			return "not_run", "PAUSED"
		}
		s.markHeld(ctx, jr)
		return "approved", "PAUSED"
	case d.Outcome == policy.Deny:
		code := d.Reason
		if code == "PROTECTED" || code == "PROTECTED_BUILD" {
			code = "STALE_PROTECTED"
		}
		s.markStale(ctx, jr, a, p, code, d.Message)
		return "stale", code
	case jr.Automatic && d.Outcome != policy.Allow:
		s.markStale(ctx, jr, a, p, d.Reason, d.Message)
		return "stale", d.Reason
	}
	if code, detail := checkBounded(ctx, op, &a, resolveTimeout); code != "" {
		s.markStale(ctx, jr, a, p, code, detail)
		return "stale", code
	}

	if s.d.Cfg.Executor.DryRun {
		// executor.dry_run (§8.2): plan instead of running.
		s.planItem(ctx, a, op, decodeDisplay(jr.DisplayJSON), p, policy.Decision{}, jr.ID)
		s.afterItem(ctx, jr)
		return "done", ""
	}

	// Claim: approved → started, durably, before anything runs (§4.6 step 2).
	now := s.d.Now()
	if ok, err := s.claim(ctx, jr, a, now, d.Override); errors.Is(err, errOverrideUsed) {
		s.markStale(ctx, jr, a, p, "STALE_PROTECTED", "the one-time override was already used or ran out")
		return "stale", "STALE_PROTECTED"
	} else if err != nil || !ok {
		return "", ""
	}
	s.audit(ctx, audit.Record{Kind: "exec_start", Tier: a.Tier.String(), SessionID: p.SessionID, RunID: p.RunID,
		Proposer: proposerString(p), Channel: auditChannel(p.Channel), Action: a.Name, ActionHash: a.Hash[:],
		ApprovalID: jr.ApprovalID, Item: itemPtr(jr.ItemIdx), JournalID: jr.ID, Outcome: "started", Params: a.Params})
	if jr.ApprovalID != "" {
		s.publishApproval(ctx, "updated", jr.ApprovalID)
	}
	disp := decodeDisplay(jr.DisplayJSON)
	s.publishActivity(jr, p, firstNonEmpty(disp.Label, a.Name), "running", a.Tier.String(), 0)

	rc := RunContext{JournalID: jr.ID, ApprovalID: jr.ApprovalID, Now: s.d.Now, Sudo: j.sudo,
		Step: func(n int) error {
			_, _ = s.d.DB.W.ExecContext(context.WithoutCancel(ctx), "UPDATE journal SET step = ? WHERE id = ?", n, jr.ID)
			if s.paused() {
				return ErrPaused
			}
			return nil
		}}
	t0 := time.Now()
	out, rerr := s.safeRun(ctx, op, &a, rc)
	elapsed := time.Since(t0)

	switch {
	case rerr == nil:
		res := out.Result
		if len(res) == 0 || !json.Valid(res) {
			res = json.RawMessage(`{}`)
		}
		if out.Partial {
			res = mergeJSON(res, map[string]any{"partial": true})
		}
		s.finishOutcome(ctx, jr, a, p, out, res, elapsed)
		return "done", ""
	case isSudoAuth(rerr):
		j.mu.Lock()
		j.authFail = true
		j.mu.Unlock()
		if _, _, err := s.countBadPassword(ctx, "mid-batch", jr.ApprovalID); err != nil {
			// countBadPassword already holds admin actions locked in memory when the save fails.
			s.log.Error("actions.sudo_count", "err", err)
		}
		s.finish(ctx, jr, a, p, "failed", "SUDO_BAD_PASSWORD", errResult(out, "sudo rejected the password"), nil, t0)
		return "failed", "SUDO_BAD_PASSWORD"
	case errors.Is(rerr, ErrPaused):
		s.finish(ctx, jr, a, p, "interrupted", "PAUSED", errResult(out, "paused at a step boundary"), nil, t0)
		return "interrupted", "PAUSED"
	case j.priv && (errors.Is(rerr, context.DeadlineExceeded) || errors.Is(rerr, ErrSudoTimeout)):
		s.finish(ctx, jr, a, p, "failed", "SUDO_TIMEOUT", errResult(out, "the admin batch ran out of time"), nil, t0)
		return "failed", "SUDO_TIMEOUT"
	default:
		s.finish(ctx, jr, a, p, "failed", "", errResult(out, rerr.Error()), out.Undo, t0)
		return "failed", ""
	}
}

func (s *Service) safeRun(ctx context.Context, op Op, a *policy.Action, rc RunContext) (out Outcome, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("action panicked: %v", r)
		}
	}()
	return op.Run(ctx, a, rc)
}

// isSudoAuth recognises a mid-batch authentication failure (ops aliases ErrSudoAuth).
func isSudoAuth(err error) bool { return errors.Is(err, ErrSudoAuth) }

func errResult(out Outcome, msg string) json.RawMessage {
	m := map[string]any{"error": msg}
	if len(out.Result) > 0 && json.Valid(out.Result) {
		m["partial"] = out.Result
	}
	return marshalNoEscape(m)
}

func mergeJSON(b json.RawMessage, add map[string]any) json.RawMessage {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil || m == nil {
		m = map[string]any{"result": b}
	}
	for k, v := range add {
		m[k] = v
	}
	return marshalNoEscape(m)
}

func itemPtr(i int) *int {
	if i < 0 {
		return nil
	}
	return &i
}

// errOverrideUsed: the execution-time check relied on a one-time override that is no
// longer there to use up (consumed by another action, or expired since).
var errOverrideUsed = errors.New("protected override already used")

// claim moves approved → started. When the execution-time check passed only because of a
// one-time protected override (override), that override is used up in the same transaction,
// whether it came from an override card or a direct dashboard click; if none is left the
// claim fails with errOverrideUsed and nothing runs. An override card's own override is used
// up either way, so it never outlives its one action.
func (s *Service) claim(ctx context.Context, jr *journalRow, a policy.Action, now time.Time, override bool) (bool, error) {
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE journal SET state = 'started', started_at = ? WHERE id = ? AND state = 'approved'", ms(now), jr.ID)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	if override {
		// This approval's own override first, then the oldest one for the hash.
		res, err := tx.ExecContext(ctx, `UPDATE protected_overrides SET consumed_at = ?1 WHERE id = (
			SELECT id FROM protected_overrides WHERE action_hash = ?2 AND consumed_at IS NULL AND expires_at > ?1
			ORDER BY (approval_id IS NOT NULL AND approval_id = ?3) DESC, created_at, id LIMIT 1)`,
			ms(now), a.Hash[:], jr.ApprovalID)
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return false, errOverrideUsed
		}
	}
	if jr.ApprovalID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE approval_items SET state = 'running', version = version + 1, updated_at = ?
			WHERE approval_id = ? AND idx = ?`, ms(now), jr.ApprovalID, jr.ItemIdx); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE protected_overrides SET consumed_at = ?
			WHERE approval_id = ? AND action_hash = ? AND consumed_at IS NULL`, ms(now), jr.ApprovalID, a.Hash[:]); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// finishOutcome commits done with the result and undo recipe (§4.6 step 4).
func (s *Service) finishOutcome(ctx context.Context, jr *journalRow, a policy.Action, p policy.Proposer, out Outcome, res json.RawMessage, elapsed time.Duration) {
	s.finish(ctx, jr, a, p, "done", "", res, out.Undo, time.Now().Add(-elapsed))
	if out.FreedBytes > 0 && a.Flags.Destructive {
		_, _ = s.d.DB.W.ExecContext(context.WithoutCancel(ctx), "UPDATE journal SET impact_bytes = ? WHERE id = ?", out.FreedBytes, jr.ID)
	}
}

// finish commits a terminal state for a started (or approved) row and the item, then audits,
// publishes and checks whether the approval is complete. stale and not_run end only a row
// that has not started: a row another worker claimed meanwhile is that worker's to finish
// (the expiry sweep must not mark a running action stale). When the journal row did not
// change, nothing else is written, audited or published.
func (s *Service) finish(ctx context.Context, jr *journalRow, a policy.Action, p policy.Proposer, state string, reason policy.ReasonCode, result json.RawMessage, undo *policy.UndoRecipe, t0 time.Time) {
	ctx = context.WithoutCancel(ctx)
	now := s.d.Now()
	undoState, undoJSON := "none", []byte(nil)
	var validUntil any
	if state == "done" && undo != nil && undo.Kind != policy.UndoNone && undo.Inverse != nil {
		undoState, undoJSON = "available", encodeUndo(undo)
		if !undo.ValidUntil.IsZero() {
			validUntil = ms(undo.ValidUntil)
		}
	}
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		s.log.Error("actions.finish", "err", err)
		return
	}
	defer tx.Rollback()
	from := "state IN ('approved','started')"
	if state == "stale" || state == "not_run" {
		from = "state = 'approved'"
	}
	jres, err := tx.ExecContext(ctx, `UPDATE journal SET state = ?, reason = ?, finished_at = ?, result_json = ?, undo_json = ?,
		undo_state = ?, undo_valid_until = ? WHERE id = ? AND `+from,
		state, nullStr(string(reason)), ms(now), nullBytes(result), nullBytes(undoJSON), undoState, validUntil, jr.ID)
	if err != nil {
		s.log.Error("actions.finish", "err", err)
		return
	}
	if n, err := jres.RowsAffected(); err != nil || n == 0 {
		s.log.Info("actions.finish_skipped", "journal_id", jr.ID, "state", state)
		return
	}
	if jr.ApprovalID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE approval_items SET state = ?, reason = ?, version = version + 1, updated_at = ?
			WHERE approval_id = ? AND idx = ?`, state, nullStr(string(reason)), ms(now), jr.ApprovalID, jr.ItemIdx); err != nil {
			s.log.Error("actions.finish", "err", err)
			return
		}
	}
	if state == "done" && jr.UndoOf != "" {
		if _, err := tx.ExecContext(ctx, "UPDATE journal SET undo_state = 'used' WHERE id = ? AND undo_state = 'available'", jr.UndoOf); err != nil {
			s.log.Error("actions.finish", "err", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		s.log.Error("actions.finish", "err", err)
		return
	}
	outcome := state
	rec := audit.Record{Kind: "exec_result", Tier: a.Tier.String(), SessionID: p.SessionID, RunID: p.RunID,
		Proposer: proposerString(p), Channel: auditChannel(p.Channel), Action: a.Name, ApprovalID: jr.ApprovalID,
		Item: itemPtr(jr.ItemIdx), JournalID: jr.ID, Outcome: outcome, Reason: string(reason), Params: a.Params}
	if len(jr.Hash) == 32 {
		rec.ActionHash = jr.Hash
	}
	if len(result) > 0 {
		rec.Result = result
	}
	if undoJSON != nil {
		rec.Undo = undoJSON
	}
	if a.Name == "" {
		rec.Action = jr.Action
		rec.Params = nil
	}
	s.audit(ctx, rec)
	if state == "done" && jr.UndoOf != "" {
		s.audit(ctx, audit.Record{Kind: "undo", Proposer: "owner", Channel: auditChannel(p.Channel), Action: rec.Action,
			JournalID: jr.UndoOf, Outcome: "undone", Result: marshalNoEscape(map[string]any{"undone_by": jr.ID})})
	}
	status := map[string]string{"done": "ok", "failed": "error", "stale": "stale", "interrupted": "error", "not_run": "skipped"}[state]
	disp := decodeDisplay(jr.DisplayJSON)
	s.publishActivity(jr, p, firstNonEmpty(disp.Label, jr.Action), status, a.Tier.String(), time.Since(t0))
	s.afterItem(ctx, jr)
}

// afterItem publishes the card and checks for completion.
func (s *Service) afterItem(ctx context.Context, jr *journalRow) {
	if jr.ApprovalID == "" {
		return
	}
	s.publishApproval(ctx, "updated", jr.ApprovalID)
	s.checkTerminal(ctx, jr.ApprovalID)
}

// checkTerminal sets done_at once every item is terminal, and then feeds the result back to
// the proposing session (§4.7). done_at makes it happen once.
func (s *Service) checkTerminal(ctx context.Context, id string) {
	ctx = context.WithoutCancel(ctx)
	ap, err := loadApproval(ctx, s.d.DB.R, id)
	if err != nil || ap.DoneAt != 0 || ap.State == "pending" {
		return
	}
	for _, it := range ap.Items {
		if !policy.ItemState(it.State).Terminal() {
			return
		}
	}
	res, err := s.d.DB.W.ExecContext(ctx, "UPDATE approvals SET done_at = ? WHERE id = ? AND done_at IS NULL", ms(s.d.Now()), id)
	if err != nil {
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return
	}
	s.resolved(ctx, id)
}

func (s *Service) markStale(ctx context.Context, jr *journalRow, a policy.Action, p policy.Proposer, code policy.ReasonCode, detail string) {
	res := map[string]any{"reason": string(code)}
	if detail != "" {
		res["detail"] = sanitize(detail, s.env.Home, 200)
	}
	s.finish(ctx, jr, a, p, "stale", code, marshalNoEscape(res), nil, time.Now())
}

func (s *Service) markNotRun(ctx context.Context, id string, code policy.ReasonCode) {
	jr, err := loadJournal(ctx, s.d.DB.R, id)
	if err != nil || jr.State != "approved" {
		return // a started row is finished by the worker that claimed it
	}
	a, _ := decodeAction(jr.ActionJSON)
	s.finish(ctx, jr, a, decodeProposer(jr.ProposerJSON), "not_run", code, nil, nil, time.Now())
}

func (s *Service) markHeld(ctx context.Context, jr *journalRow) {
	if jr.ApprovalID == "" {
		return // journal stays approved; resume re-queues it
	}
	if _, err := s.d.DB.W.ExecContext(context.WithoutCancel(ctx), `UPDATE approval_items SET state = 'held', version = version + 1, updated_at = ?
		WHERE approval_id = ? AND idx = ? AND state IN ('approved','queued')`, ms(s.d.Now()), jr.ApprovalID, jr.ItemIdx); err == nil {
		s.publishApproval(ctx, "updated", jr.ApprovalID)
	}
}

func (s *Service) markQueued(ctx context.Context, ids []string) {
	for _, id := range ids {
		_, _ = s.d.DB.W.ExecContext(context.WithoutCancel(ctx), `UPDATE approval_items SET state = 'queued', version = version + 1, updated_at = ?
			WHERE state IN ('approved','held') AND (approval_id, idx) IN (SELECT approval_id, item_idx FROM journal WHERE id = ? AND state = 'approved')`,
			ms(s.d.Now()), id)
	}
}

// pastGrace: an approved item that hasn't started within expiry plus 10 min is stale (PL-20).
func (s *Service) pastGrace(ctx context.Context, jr *journalRow) bool {
	deadline := jr.CreatedAt + (s.ttl() + approvedGrace).Milliseconds()
	if jr.ApprovalID != "" {
		var exp int64
		if err := s.d.DB.R.QueryRowContext(ctx, "SELECT expires_at FROM approvals WHERE id = ?", jr.ApprovalID).Scan(&exp); err == nil {
			deadline = exp + approvedGrace.Milliseconds()
		}
	}
	return ms(s.d.Now()) > deadline
}

// ---------------------------------------------------------------------------- pause, resume, sweep

// onPause holds approved items that have not started (§8.1 step 4).
func (s *Service) onPause(ctx context.Context) {
	rows, err := s.d.DB.W.ExecContext(ctx, `UPDATE approval_items SET state = 'held', version = version + 1, updated_at = ?
		WHERE state IN ('approved','queued')`, ms(s.d.Now()))
	if err != nil {
		return
	}
	if n, _ := rows.RowsAffected(); n > 0 {
		for _, id := range s.approvalsWith(ctx, "held") {
			s.publishApproval(ctx, "updated", id)
		}
	}
}

// onResume re-checks held items: expiry first, then the preconditions as they run (§8.1).
func (s *Service) onResume(ctx context.Context) {
	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT id, COALESCE(approval_id,''), action FROM journal
		WHERE state = 'approved' AND dry_run = 0 ORDER BY approval_id, item_idx, created_at`)
	if err != nil {
		return
	}
	type rec struct{ id, ap, action string }
	var recs []rec
	for rows.Next() {
		var r rec
		if rows.Scan(&r.id, &r.ap, &r.action) == nil {
			recs = append(recs, r)
		}
	}
	rows.Close()
	var cur *job
	curAp := "\x00"
	flush := func() {
		if cur != nil && len(cur.ids) > 0 {
			_ = s.enqueue(ctx, cur)
		}
		cur = nil
	}
	for _, r := range recs {
		if isPrivilegedName(r.action) {
			s.markNotRun(ctx, r.id, "PAUSED") // the password is gone
			continue
		}
		jr, err := loadJournal(ctx, s.d.DB.R, r.id)
		if err != nil {
			continue
		}
		if s.pastGrace(ctx, jr) {
			a, _ := decodeAction(jr.ActionJSON)
			s.markStale(ctx, jr, a, decodeProposer(jr.ProposerJSON), "EXPIRED", "")
			continue
		}
		if r.ap != curAp || r.ap == "" {
			flush()
			curAp = r.ap
			cur = &job{done: make(chan struct{})}
		}
		cur.ids = append(cur.ids, r.id)
	}
	flush()
}

func (s *Service) approvalsWith(ctx context.Context, itemState string) []string {
	rows, err := s.d.DB.R.QueryContext(ctx, "SELECT DISTINCT approval_id FROM approval_items WHERE state = ?", itemState)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out
}

// sweep expires pending approvals and makes approved-but-never-started items stale (PL-20).
func (s *Service) sweep(ctx context.Context) {
	now := s.d.Now()
	rows, err := s.d.DB.R.QueryContext(ctx, "SELECT id FROM approvals WHERE state = 'pending' AND expires_at <= ?", ms(now))
	if err != nil {
		return
	}
	var expired []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			expired = append(expired, id)
		}
	}
	rows.Close()
	for _, id := range expired {
		if s.expire(ctx, id, now) {
			s.publishApproval(ctx, "updated", id)
			s.checkTerminal(ctx, id)
		}
	}
	// Undo buttons whose window passed.
	_, _ = s.d.DB.W.ExecContext(ctx, `UPDATE journal SET undo_state = 'expired'
		WHERE undo_state = 'available' AND undo_valid_until IS NOT NULL AND undo_valid_until <= ?`, ms(now))
	// Approved items that never started (held, or stuck in a queue across the grace).
	jrows, err := s.d.DB.R.QueryContext(ctx, `SELECT j.id FROM journal j LEFT JOIN approvals a ON a.id = j.approval_id
		WHERE j.state = 'approved' AND j.dry_run = 0 AND (
			(a.id IS NOT NULL AND a.expires_at + ? < ?) OR (a.id IS NULL AND j.created_at + ? < ?))`,
		approvedGrace.Milliseconds(), ms(now), (s.ttl() + approvedGrace).Milliseconds(), ms(now))
	if err != nil {
		return
	}
	var stale []string
	for jrows.Next() {
		var id string
		if jrows.Scan(&id) == nil {
			stale = append(stale, id)
		}
	}
	jrows.Close()
	for _, id := range stale {
		jr, err := loadJournal(ctx, s.d.DB.R, id)
		if err != nil {
			continue
		}
		a, _ := decodeAction(jr.ActionJSON)
		s.markStale(ctx, jr, a, decodeProposer(jr.ProposerJSON), "EXPIRED", "")
	}
}

// expire moves a pending approval past its expiry to expired (or approved, when some items
// were approved before it ran out); its pending items become not_run with EXPIRED.
func (s *Service) expire(ctx context.Context, id string, now time.Time) bool {
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE approval_items SET state = 'not_run', reason = 'EXPIRED', version = version + 1, updated_at = ?
		WHERE approval_id = ? AND state = 'pending' AND (SELECT expires_at FROM approvals WHERE id = ?) <= ?`, ms(now), id, id, ms(now))
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	var state string
	if err := tx.QueryRowContext(ctx, "SELECT state FROM approvals WHERE id = ?", id).Scan(&state); err != nil || state != "pending" {
		return false
	}
	if err := finalizeIfAnswered(ctx, tx, id, "expired", now); err != nil {
		return false
	}
	if _, err := tx.ExecContext(ctx, "UPDATE approvals SET card_rev = card_rev + 1 WHERE id = ?", id); err != nil {
		return false
	}
	if tx.Commit() != nil {
		return false
	}
	s.audit(ctx, audit.Record{Kind: "approval_answer", ApprovalID: id, Channel: "internal", Proposer: "system",
		Outcome: "expired", Reason: "EXPIRED", Result: marshalNoEscape(map[string]any{"items_expired": n})})
	return true
}

// ---------------------------------------------------------------------------- crash recovery

// recover applies the §4.6 table to rows a previous run left approved or started.
func (s *Service) recover(ctx context.Context) error {
	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT id FROM journal WHERE state IN ('approved','started') AND dry_run = 0
		ORDER BY COALESCE(approval_id, id), item_idx, created_at`)
	if err != nil {
		return err
	}
	var idsList []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			idsList = append(idsList, id)
		}
	}
	rows.Close()
	var jobs []*job
	var cur *job
	curAp := "\x00"
	add := func(jr *journalRow) {
		if cur == nil || jr.ApprovalID != curAp || jr.ApprovalID == "" {
			cur = &job{done: make(chan struct{})}
			jobs = append(jobs, cur)
			curAp = jr.ApprovalID
		}
		cur.ids = append(cur.ids, jr.ID)
	}
	for _, id := range idsList {
		jr, err := loadJournal(ctx, s.d.DB.R, id)
		if err != nil {
			continue
		}
		a, aerr := decodeAction(jr.ActionJSON)
		p := decodeProposer(jr.ProposerJSON)
		priv := isPrivilegedName(jr.Action)
		switch jr.State {
		case "approved":
			switch {
			case priv:
				s.finish(ctx, jr, a, p, "not_run", "INTERRUPTED", nil, nil, time.Now())
			case aerr != nil:
				s.finish(ctx, jr, a, p, "failed", "E_HASH", nil, nil, time.Now())
			case s.pastGrace(ctx, jr):
				s.markStale(ctx, jr, a, p, "EXPIRED", "")
			default:
				add(jr) // runItem re-checks pause and preconditions
			}
		case "started":
			if priv || aerr != nil {
				s.interrupted(ctx, jr, a, p)
				continue
			}
			op, ok := s.ops.Op(a.Name)
			spec, sok := policy.Lookup(a.Name)
			if !ok || !sok {
				s.interrupted(ctx, jr, a, p)
				continue
			}
			switch op.Probe(ctx, &a, jr.ResultJSON) {
			case ProbeDone:
				s.finish(ctx, jr, a, p, "done", "", json.RawMessage(`{"recovered":true}`), nil, time.Now())
			case ProbeNotDone:
				if spec.Idempotent {
					if _, err := s.d.DB.W.ExecContext(ctx, "UPDATE journal SET state = 'approved', started_at = NULL WHERE id = ? AND state = 'started'", jr.ID); err == nil {
						if jr.ApprovalID != "" {
							_, _ = s.d.DB.W.ExecContext(ctx, "UPDATE approval_items SET state = 'queued' WHERE approval_id = ? AND idx = ?", jr.ApprovalID, jr.ItemIdx)
						}
						jr.State = "approved"
						add(jr)
						continue
					}
				}
				s.interrupted(ctx, jr, a, p)
			default:
				s.interrupted(ctx, jr, a, p)
			}
		}
	}
	for _, j := range jobs {
		if len(j.ids) > 0 {
			if err := s.enqueue(ctx, j); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) interrupted(ctx context.Context, jr *journalRow, a policy.Action, p policy.Proposer) {
	s.finish(ctx, jr, a, p, "interrupted", "INTERRUPTED", marshalNoEscape(map[string]any{"step": jr.Step}), nil, time.Now())
	s.notice(noticeInterrupted, "warn", "Commander restarted during an action. Check the result and re-approve if needed.",
		"Open", "#/audit/"+jr.ID, map[string]any{"journal_id": jr.ID})
}
