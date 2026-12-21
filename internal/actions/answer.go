package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/ids"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
)

// answerResult is what a committed answer did.
type answerResult struct {
	approved []string // journal ids, in item order
	ruleID   string
	view     app.ApprovalView
}

// Answer records an approve, deny or always-allow (§4.2–§4.4). First answer wins.
func (s *Service) Answer(ctx context.Context, req app.AnswerRequest) (app.ApprovalView, error) {
	r, err := s.answer(ctx, req, false)
	if err != nil {
		return r.view, err
	}
	if len(r.approved) > 0 {
		j := &job{ids: r.approved, done: make(chan struct{})}
		if err := s.enqueue(s.ctx(), j); err != nil {
			return r.view, err
		}
	}
	return r.view, nil
}

func channelName(c policy.Channel) string {
	switch c {
	case policy.Dashboard, policy.Discord:
		return c.String()
	}
	return "internal"
}

func (s *Service) currentView(ctx context.Context, id string) *app.ApprovalView {
	return s.viewPtr(ctx, id)
}

// classify explains why an answer can't apply (§4.3), with the current card.
func (s *Service) classify(ctx context.Context, ap *approvalRow, idxs []int, req app.AnswerRequest, now time.Time) *app.ActionError {
	cur := s.currentView(ctx, ap.ID)
	mk := func(code string, reason policy.ReasonCode, msg string) *app.ActionError {
		return &app.ActionError{Code: code, Reason: reason, Message: msg, Approval: cur}
	}
	// Already answered: the first non-pending target item says by whom.
	for _, idx := range idxs {
		it := ap.item(idx)
		if it == nil || it.State == string(policy.ItemPending) {
			continue
		}
		return s.alreadyAnswered(ap, it, req, cur)
	}
	switch ap.State {
	case "pending":
	case "expired":
		return mk("expired", "EXPIRED", policy.Message("EXPIRED", nil))
	case "superseded", "cancelled":
		return mk("already_answered", "", "This card was "+ap.State+".")
	default:
		for _, it := range ap.Items {
			if it.State != string(policy.ItemPending) {
				return s.alreadyAnswered(ap, it, req, cur)
			}
		}
		return mk("already_answered", "", "Already "+ap.State+".")
	}
	if !now.Before(fromMs(ap.ExpiresAt)) {
		return mk("expired", "EXPIRED", policy.Message("EXPIRED", nil))
	}
	if req.CardRev != 0 && req.CardRev != ap.CardRev {
		return mk("stale_card", "STALE_CARD", policy.Message("STALE_CARD", nil))
	}
	return nil
}

type storedAnswer struct {
	Verdict  string `json:"verdict"`
	Channel  string `json:"channel"`
	Actor    string `json:"actor,omitempty"`
	CardRev  int    `json:"card_rev"`
	At       int64  `json:"at"`
	Password bool   `json:"password_verified,omitempty"`
	Override bool   `json:"override,omitempty"`
	RuleID   string `json:"rule_id,omitempty"`
}

func (s *Service) alreadyAnswered(ap *approvalRow, it *itemRow, req app.AnswerRequest, cur *app.ApprovalView) *app.ActionError {
	var a storedAnswer
	_ = json.Unmarshal(it.AnswerJSON, &a)
	at := ""
	if a.At > 0 {
		at = fromMs(a.At).Local().Format("15:04")
	}
	verdict := "approved"
	if it.State == string(policy.ItemDenied) || a.Verdict == string(policy.DenyVerdict) {
		verdict = "denied"
	}
	msg := fmt.Sprintf("Already %s on %s at %s.", verdict, firstNonEmpty(a.Channel, "another channel"), at)
	if it.AnswerJSON == nil {
		msg = "This item is already " + itemStatus(ap, it) + "."
	} else if a.Actor != "" && a.Actor == req.Actor.ID && a.Channel == channelName(req.Actor.Channel) &&
		(string(req.Verdict) == a.Verdict || (req.Verdict == policy.AlwaysAllow && a.Verdict == string(policy.Approve))) {
		msg = fmt.Sprintf("Already %s by you on %s at %s.", verdict, a.Channel, at)
	}
	return &app.ActionError{Code: "already_answered", Message: msg, Approval: cur,
		Details: map[string]any{"state": it.State, "channel": a.Channel}}
}

func checkCode(code policy.ReasonCode) string {
	switch code {
	case "STALE_CARD":
		return "stale_card"
	case "EXPIRED":
		return "expired"
	case "WRONG_CHANNEL":
		return "local_only"
	case "PAUSED_NO_APPROVE", "PAUSED":
		return "paused"
	case "ALREADY_ANSWERED":
		return "already_answered"
	}
	return "validation"
}

// answer validates, CASes and journals one answer in a single transaction (§4.2).
func (s *Service) answer(ctx context.Context, req app.AnswerRequest, pwVerified bool) (answerResult, error) {
	var out answerResult
	ap, err := loadApproval(ctx, s.d.DB.R, req.ApprovalID)
	if errors.Is(err, errNotFound) {
		return out, errf("not_found", "", "No approval %s.", req.ApprovalID)
	}
	if err != nil {
		return out, err
	}
	now := s.d.Now()
	out.view = s.viewOf(ctx, ap)

	targets := req.Items
	if targets == nil {
		targets = ap.pendingIdx()
		if len(targets) == 0 {
			targets = []int{}
			for _, it := range ap.Items {
				targets = append(targets, it.Idx)
			}
		}
	}
	for _, idx := range req.Items {
		if ap.item(idx) == nil {
			return out, &app.ActionError{Code: "validation", Message: "No item " + strconv.Itoa(idx) + " on this card.", Approval: &out.view}
		}
	}
	if e := s.classify(ctx, ap, targets, req, now); e != nil {
		return out, e
	}
	cardRev := req.CardRev
	if cardRev == 0 {
		cardRev = ap.CardRev
	}
	if req.Override {
		return s.answerOverride(ctx, ap, req, cardRev, now)
	}
	if ap.Kind == "override" && req.Verdict != policy.DenyVerdict {
		return out, &app.ActionError{Code: "validation", Reason: "PROTECTED", Message: "This needs the one-time override in the dashboard.", Approval: &out.view}
	}
	approving := req.Verdict == policy.Approve || req.Verdict == policy.AlwaysAllow
	if approving && !pwVerified && ap.privileged() {
		return out, &app.ActionError{Code: "validation", Reason: "ASK_PRIVILEGED", Message: policy.Message("ASK_PRIVILEGED", nil), Approval: &out.view}
	}

	st, err := s.buildState(ctx, ap.proposer(), stateOpts{})
	if err != nil {
		return out, err
	}
	ans := policy.Answer{Verdict: req.Verdict, Items: req.Items, Channel: req.Actor.Channel, ActorID: req.Actor.ID,
		Loopback: req.Actor.Loopback, CardRev: cardRev, At: now, PasswordVerified: pwVerified}
	var chk policy.AnswerCheck
	if ap.Kind == "override" {
		// deny of an override card: no channel rule applies (PL-12)
		chk = policy.AnswerCheck{Deny: targets}
	} else {
		chk = policy.CheckAnswer(ap.policyApproval(), ans, st)
	}
	if chk.Code != "" {
		return out, &app.ActionError{Code: checkCode(chk.Code), Reason: chk.Code,
			Message: firstNonEmpty(chk.Message, policy.Message(chk.Code, nil)), Approval: &out.view}
	}
	if len(chk.Approve) == 0 && len(chk.Deny) == 0 {
		if len(chk.Skipped) > 0 {
			return out, &app.ActionError{Code: "local_only", Reason: "WRONG_CHANNEL", Message: policy.Message("WRONG_CHANNEL", nil), Approval: &out.view}
		}
		return out, &app.ActionError{Code: "already_answered", Message: "Nothing on this card is waiting for an answer.", Approval: &out.view}
	}
	if !pwVerified {
		for _, idx := range chk.Approve {
			if it := ap.item(idx); it != nil && it.Privileged {
				return out, &app.ActionError{Code: "validation", Reason: "ASK_PRIVILEGED", Message: policy.Message("ASK_PRIVILEGED", nil), Approval: &out.view}
			}
		}
	}

	// Always allow… (§4.4): one item; the rule is built before the transaction (pure).
	var rule *policy.Rule
	if req.Verdict == policy.AlwaysAllow {
		if len(chk.Approve) != 1 {
			return out, &app.ActionError{Code: "validation", Message: "Always allow applies to one item.", Approval: &out.view}
		}
		r, e := s.alwaysRule(ctx, ap, ap.item(chk.Approve[0]), req, now)
		if e != nil {
			e.Approval = &out.view
			return out, e
		}
		rule = &r
	}

	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	verdictStr := string(req.Verdict)
	if req.Verdict == policy.AlwaysAllow {
		verdictStr = string(policy.Approve)
	}
	mkAnswer := func(v string) string {
		sa := storedAnswer{Verdict: v, Channel: channelName(req.Actor.Channel), Actor: req.Actor.ID, CardRev: cardRev,
			At: ms(now), Password: pwVerified}
		if rule != nil {
			sa.RuleID = rule.ID
		}
		return string(marshalNoEscape(sa))
	}
	cas := func(idx int, state, answer string) (bool, error) {
		res, err := tx.ExecContext(ctx, `UPDATE approval_items SET state = ?, answer_json = ?, version = version + 1, updated_at = ?
			WHERE approval_id = ? AND idx = ? AND state = 'pending'
			  AND (SELECT card_rev FROM approvals WHERE id = ?) = ?
			  AND (SELECT expires_at FROM approvals WHERE id = ?) > ?`,
			state, answer, ms(now), ap.ID, idx, ap.ID, cardRev, ap.ID, ms(now))
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n == 1, nil
	}
	lost := func() (answerResult, error) {
		tx.Rollback()
		cur, err := loadApproval(ctx, s.d.DB.R, ap.ID)
		if err != nil {
			return out, err
		}
		if e := s.classify(ctx, cur, targets, req, s.d.Now()); e != nil {
			return out, e
		}
		return out, &app.ActionError{Code: "already_answered", Message: "Another answer arrived first.", Approval: s.currentView(ctx, ap.ID)}
	}
	approver := channelName(req.Actor.Channel)
	if approver == "internal" {
		approver = "owner"
	}
	p := ap.proposer()
	for _, idx := range chk.Approve {
		ok, err := cas(idx, string(policy.ItemApproved), mkAnswer(verdictStr))
		if err != nil {
			return out, err
		}
		if !ok {
			return lost()
		}
		it := ap.item(idx)
		if it.aerr != nil {
			return out, &app.ActionError{Code: "validation", Reason: "E_HASH", Message: "The stored action is unreadable.", Approval: &out.view}
		}
		jid := ids.NewAt(ids.Action, now)
		if err := s.insertJournal(ctx, tx, jid, ap.ID, idx, it.a, it.disp, p, approver, "", false, now, it.UndoOf); err != nil {
			return out, err
		}
		out.approved = append(out.approved, jid)
	}
	for _, idx := range chk.Deny {
		ok, err := cas(idx, string(policy.ItemDenied), mkAnswer(string(policy.DenyVerdict)))
		if err != nil {
			return out, err
		}
		if !ok {
			return lost()
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET card_rev = card_rev + 1, version = version + 1,
		answered_at = COALESCE(answered_at, ?), answered_via = COALESCE(answered_via, ?), answered_by = COALESCE(answered_by, ?)
		WHERE id = ?`, ms(now), channelName(req.Actor.Channel), nullStr(req.Actor.ID), ap.ID); err != nil {
		return out, err
	}
	if err := finalizeIfAnswered(ctx, tx, ap.ID, "denied", now); err != nil {
		return out, err
	}
	if rule != nil {
		via := channelName(req.Actor.Channel)
		if err := insertRule(ctx, tx, *rule, "active", "approval", via, ap.ID, "", via, ms(now), true); err != nil {
			return out, err
		}
		out.ruleID = rule.ID
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}

	// After the commit: audit, notices, events.
	for _, idx := range chk.Approve {
		s.auditAnswer(ctx, ap, idx, req, "approved", pwVerified)
	}
	for _, idx := range chk.Deny {
		s.auditAnswer(ctx, ap, idx, req, "denied", pwVerified)
	}
	if rule != nil {
		s.auditRule(ctx, rule.ID, "active", channelName(req.Actor.Channel), ruleBody(*rule), "always allow from "+ap.ID)
		if req.Actor.Channel == policy.Discord {
			s.notice(noticeRuleDiscord, "info", "Rule created from Discord: "+rule.Name+" · expires in 7 days.",
				"Revoke", "#/rules/"+rule.ID, map[string]any{"rule_id": rule.ID, "approval_id": ap.ID})
		}
	}
	if req.Actor.Channel == policy.Discord && len(chk.Approve) > 0 {
		s.notice(noticeApprovedDiscord, "info", "Approved from Discord: "+ap.Title+".", "Undo", "#/approvals/"+ap.ID,
			map[string]any{"approval_id": ap.ID, "journal_ids": out.approved})
	}
	s.publishApproval(ctx, "updated", ap.ID)
	s.checkTerminal(ctx, ap.ID)
	if v, err := s.view(ctx, ap.ID); err == nil {
		out.view = v
	}
	return out, nil
}

// alwaysRule builds the rule of "Always allow…": from Discord only the exact-match rule with
// a 7-day expiry; from the dashboard the owner's draft (or the exact rule).
func (s *Service) alwaysRule(ctx context.Context, ap *approvalRow, it *itemRow, req app.AnswerRequest, now time.Time) (policy.Rule, *app.ActionError) {
	if it == nil || it.aerr != nil {
		return policy.Rule{}, &app.ActionError{Code: "validation", Message: "That item can't be turned into a rule."}
	}
	spec, ok := policy.Lookup(it.Action)
	scope := policy.RuleNone
	if ok {
		scope = spec.Ruleable
		if spec.RuleableFor != nil {
			scope = spec.RuleableFor(it.a.Params, &it.a)
		}
	}
	localOnly := it.LocalOnly || it.Privileged || it.dec.Approver == policy.DashboardOnly
	var r policy.Rule
	switch req.Actor.Channel {
	case policy.Discord:
		if len(req.RuleDraft) > 0 {
			return r, &app.ActionError{Code: "validation", Reason: "RULE_E_CHANNEL", Message: "From Discord, \"Always allow\" can only create an exact-match rule. Edit rules in the dashboard."}
		}
		if scope != policy.RuleAuto || localOnly {
			return r, &app.ActionError{Code: "validation", Reason: "RULE_E_NOT_RULEABLE", Message: "\"Always allow\" isn't available for this action."}
		}
		var rerr *policy.RuleError
		r, rerr = policy.ExactRule(it.a, now, "discord")
		if rerr != nil {
			return r, ruleErr(rerr).(*app.ActionError)
		}
		t := now.Add(discordRuleTTL).UTC()
		r.ExpiresAt = &t
	case policy.Dashboard:
		if localOnly && scope == policy.RuleNone {
			return r, &app.ActionError{Code: "validation", Reason: "RULE_E_NOT_RULEABLE", Message: "\"Always allow\" isn't available for this action."}
		}
		var rerr *policy.RuleError
		if len(req.RuleDraft) > 0 && string(req.RuleDraft) != "null" {
			r, rerr = policy.ParseRule(req.RuleDraft, s.ruleCtx(ctx, "dashboard", false, ""))
		} else {
			r, rerr = policy.ExactRule(it.a, now, "dashboard")
			if rerr == nil && r.ExpiresAt == nil {
				d := s.d.Cfg.Policy.RuleDefaultExpiry.Duration
				if d <= 0 {
					d = 30 * 24 * time.Hour
				}
				t := now.Add(d).UTC()
				r.ExpiresAt = &t
			}
		}
		if rerr != nil {
			return r, ruleErr(rerr).(*app.ActionError)
		}
	default:
		return r, &app.ActionError{Code: "validation", Message: "\"Always allow\" comes from the dashboard or Discord."}
	}
	r.ID = ids.NewAt(ids.Rule, now)
	r.Enabled = true
	r.Provenance, r.Version = nil, 0
	return r, nil
}

func (s *Service) auditAnswer(ctx context.Context, ap *approvalRow, idx int, req app.AnswerRequest, outcome string, pw bool) {
	it := ap.item(idx)
	rec := audit.Record{Kind: "approval_answer", SessionID: ap.SessionID, RunID: ap.RunID, Proposer: "owner",
		Channel: channelName(req.Actor.Channel), ApprovalID: ap.ID, Item: itemPtr(idx), Outcome: outcome,
		Answer: marshalNoEscape(map[string]any{"verdict": string(req.Verdict), "channel": channelName(req.Actor.Channel),
			"actor": req.Actor.ID, "card_rev": req.CardRev, "password_verified": pw, "override": req.Override})}
	if it != nil {
		rec.Action, rec.Tier = it.Action, it.Tier
		if len(it.Hash) == 32 {
			rec.ActionHash = it.Hash
		}
		if it.aerr == nil {
			rec.Params = it.a.Params
		}
	}
	s.audit(ctx, rec)
}

// answerOverride is the dashboard's one-time protected override (§2.1 step 3): the item is
// decided again as the owner's confirmed dashboard click with the override in place, and a
// protected_overrides row bound to its hash for 10 minutes is written in the same
// transaction as the approval, so a refused or lost answer leaves no override behind. The
// executor uses it up when the item starts (claim).
func (s *Service) answerOverride(ctx context.Context, ap *approvalRow, req app.AnswerRequest, cardRev int, now time.Time) (answerResult, error) {
	out := answerResult{view: s.viewOf(ctx, ap)}
	if req.Actor.Channel != policy.Dashboard {
		return out, &app.ActionError{Code: "local_only", Reason: "WRONG_CHANNEL", Message: policy.Message("WRONG_CHANNEL", nil), Approval: &out.view}
	}
	if s.d.Cfg.Policy.LocalOnlyLoopback && !req.Actor.Loopback {
		return out, &app.ActionError{Code: "local_only", Reason: "WRONG_CHANNEL", Message: "Approve in the dashboard on this Mac.", Approval: &out.view}
	}
	if ap.Kind != "override" || len(ap.Items) != 1 {
		return out, &app.ActionError{Code: "validation", Message: "Only a protected refusal can be overridden.", Approval: &out.view}
	}
	if s.paused() {
		return out, &app.ActionError{Code: "paused", Reason: "PAUSED_NO_APPROVE", Message: policy.Message("PAUSED_NO_APPROVE", nil), Approval: &out.view}
	}
	it := ap.Items[0]
	if it.aerr != nil {
		return out, &app.ActionError{Code: "validation", Reason: "E_HASH", Message: "The stored action is unreadable.", Approval: &out.view}
	}
	if len(it.Hash) != 32 {
		return out, &app.ActionError{Code: "validation", Reason: "E_HASH", Message: "The stored action is unreadable.", Approval: &out.view}
	}
	p := ap.proposer()
	p.Kind, p.Channel, p.Confirmed, p.Loopback = policy.ByOwner, policy.Dashboard, true, req.Actor.Loopback
	st, err := s.buildState(ctx, p, stateOpts{})
	if err != nil {
		return out, err
	}
	// Decide as if the override were stored already; it is written below with the approval.
	var h [32]byte
	copy(h[:], it.Hash)
	st.Overrides = append(st.Overrides, policy.Override{ActionHash: h, ExpiresAt: now.Add(overrideTTL)})
	d := policy.Decide(it.a, p, st)
	if d.Outcome == policy.Deny {
		return out, &app.ActionError{Code: "validation", Reason: d.Reason, Message: d.Message, Approval: &out.view}
	}

	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	answer := string(marshalNoEscape(storedAnswer{Verdict: string(policy.Approve), Channel: "dashboard", Actor: req.Actor.ID,
		CardRev: cardRev, At: ms(now), Override: true}))
	res, err := tx.ExecContext(ctx, `UPDATE approval_items SET state = 'approved', answer_json = ?, decision_json = ?, version = version + 1,
		updated_at = ? WHERE approval_id = ? AND idx = ? AND state = 'pending'
		  AND (SELECT card_rev FROM approvals WHERE id = ?) = ?
		  AND (SELECT expires_at FROM approvals WHERE id = ?) > ?`,
		answer, string(encodeDecision(d)), ms(now), ap.ID, it.Idx, ap.ID, cardRev, ap.ID, ms(now))
	if err != nil {
		return out, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		tx.Rollback()
		cur, err := loadApproval(ctx, s.d.DB.R, ap.ID)
		if err != nil {
			return out, err
		}
		if e := s.classify(ctx, cur, []int{it.Idx}, req, s.d.Now()); e != nil {
			return out, e
		}
		return out, &app.ActionError{Code: "already_answered", Message: "Another answer arrived first.", Approval: s.currentView(ctx, ap.ID)}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO protected_overrides(approval_id, action_hash, created_at, expires_at)
		VALUES(?, ?, ?, ?)`, ap.ID, it.Hash, ms(now), ms(now.Add(overrideTTL))); err != nil {
		return out, err
	}
	jid := ids.NewAt(ids.Action, now)
	if err := s.insertJournal(ctx, tx, jid, ap.ID, it.Idx, it.a, it.disp, p, "dashboard", "", false, now, it.UndoOf); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET state = 'approved', card_rev = card_rev + 1, version = version + 1,
		answered_at = ?, answered_via = 'dashboard', answered_by = ? WHERE id = ?`, ms(now), nullStr(req.Actor.ID), ap.ID); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	s.audit(ctx, audit.Record{Kind: "protected_override", Tier: it.Tier, Proposer: "owner", Channel: "dashboard",
		Action: it.Action, ActionHash: it.Hash, ApprovalID: ap.ID, Item: itemPtr(it.Idx), Outcome: "granted",
		Reason: "PROTECTED", Params: it.a.Params,
		Answer: marshalNoEscape(map[string]any{"channel": "dashboard", "actor": req.Actor.ID, "override": true})})
	s.auditAnswer(ctx, ap, it.Idx, req, "approved", false)
	s.notice(noticeOverride, "info", "Protection overridden once for one action.", "Open", "#/approvals/"+ap.ID,
		map[string]any{"approval_id": ap.ID})
	s.publishApproval(ctx, "updated", ap.ID)
	out.approved = []string{jid}
	if v, err := s.view(ctx, ap.ID); err == nil {
		out.view = v
	}
	return out, nil
}

// Cancel withdraws a pending approval (approval_cancel, or the owner). Claude may cancel only
// its own session's cards, and only before any item was answered.
func (s *Service) Cancel(ctx context.Context, approvalID string, by app.Actor, proposer *policy.Proposer) (app.ApprovalView, error) {
	ap, err := loadApproval(ctx, s.d.DB.R, approvalID)
	if errors.Is(err, errNotFound) {
		return app.ApprovalView{}, errf("not_found", "", "No approval %s.", approvalID)
	}
	if err != nil {
		return app.ApprovalView{}, err
	}
	cur := s.viewOf(ctx, ap)
	if proposer != nil && (proposer.SessionID == "" || proposer.SessionID != ap.SessionID) {
		return cur, &app.ActionError{Code: "invalid_state", Message: "That approval isn't yours.", Approval: &cur,
			Details: map[string]any{"state": ap.State}}
	}
	if ap.State != "pending" {
		return cur, &app.ActionError{Code: "invalid_state", Message: "The approval is already " + ap.State + ".", Approval: &cur,
			Details: map[string]any{"state": ap.State}}
	}
	if proposer != nil {
		for _, it := range ap.Items {
			if it.State != string(policy.ItemPending) {
				return cur, &app.ActionError{Code: "invalid_state", Message: "The owner already answered part of it.", Approval: &cur,
					Details: map[string]any{"state": "answered"}}
			}
		}
	}
	now := s.d.Now()
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return cur, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE approval_items SET state = 'not_run', reason = 'CANCELLED', version = version + 1, updated_at = ?
		WHERE approval_id = ? AND state = 'pending'`, ms(now), ap.ID); err != nil {
		return cur, err
	}
	res, err := tx.ExecContext(ctx, "UPDATE approvals SET card_rev = card_rev + 1, version = version + 1 WHERE id = ? AND state = 'pending'", ap.ID)
	if err != nil {
		return cur, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return cur, &app.ActionError{Code: "invalid_state", Message: "The approval changed meanwhile.", Approval: &cur}
	}
	if err := finalizeIfAnswered(ctx, tx, ap.ID, "cancelled", now); err != nil {
		return cur, err
	}
	if err := tx.Commit(); err != nil {
		return cur, err
	}
	who, ch := "owner", channelName(by.Channel)
	if proposer != nil {
		who = proposerString(*proposer)
	}
	s.audit(ctx, audit.Record{Kind: "approval_answer", SessionID: ap.SessionID, RunID: ap.RunID, Proposer: who, Channel: ch,
		ApprovalID: ap.ID, Outcome: "cancelled", Answer: marshalNoEscape(map[string]any{"verdict": "cancel", "channel": ch, "actor": by.ID})})
	s.publishApproval(ctx, "updated", ap.ID)
	if proposer == nil {
		s.checkTerminal(ctx, ap.ID)
	} else {
		// Claude withdrew it: nothing to report back, just close it.
		_, _ = s.d.DB.W.ExecContext(ctx, "UPDATE approvals SET done_at = ? WHERE id = ? AND done_at IS NULL", ms(now), ap.ID)
	}
	v, err := s.view(ctx, ap.ID)
	return v, err
}

// ---------------------------------------------------------------------------- sudo

// msgNoPassword is shown when sudo on this Mac runs without a password (PreflightNoPassword).
const msgNoPassword = "sudo on this Mac runs without a password, so Commander can't confirm it's you. Remove the NOPASSWD rule to use admin actions."

// sudoGate reads the wrong-password counter under sudoMu and refuses when admin actions are
// locked, or when the counter can't be read (fail closed, PL-36).
func (s *Service) sudoGate(ctx context.Context, approvalID string) (app.SudoStatus, *app.ActionError) {
	s.sudoMu.Lock()
	ss, err := s.sudoState(ctx)
	s.sudoMu.Unlock()
	if err != nil {
		s.log.Error("actions.sudo_state", "approval_id", approvalID, "err", err)
		return ss, &app.ActionError{Code: "unavailable", Reason: "SUDO_STATE", Approval: s.viewPtr(ctx, approvalID),
			Message: "Commander can't read its wrong-password counter right now, so admin actions are paused. Nothing was run."}
	}
	if now := s.d.Now(); now.Before(ss.LockedUntil) {
		return ss, &app.ActionError{Code: "privileged_locked", Reason: "SUDO_LOCKED",
			Message:  policy.Message("SUDO_LOCKED", map[string]string{"time": ss.LockedUntil.Local().Format("15:04")}),
			Approval: s.viewPtr(ctx, approvalID), Details: map[string]any{"until": ss.LockedUntil.UTC().Format(time.RFC3339),
				"retry_after_s": int(ss.LockedUntil.Sub(now).Seconds()) + 1}}
	}
	return ss, nil
}

// AnswerSudo approves a privileged card with the admin password (policy.md §5.3) and runs the
// batch. pw is zeroed before this returns, on every path (PL-35); it is never logged, audited
// or published.
func (s *Service) AnswerSudo(ctx context.Context, req app.AnswerRequest, pw *secret.Buffer) (app.ApprovalView, error) {
	defer pw.Zero()

	if _, e := s.sudoGate(ctx, req.ApprovalID); e != nil {
		return derefView(e.Approval), e
	}
	now := s.d.Now()
	ap, err := loadApproval(ctx, s.d.DB.R, req.ApprovalID)
	if errors.Is(err, errNotFound) {
		return app.ApprovalView{}, errf("not_found", "", "No approval %s.", req.ApprovalID)
	}
	if err != nil {
		return app.ApprovalView{}, err
	}
	cur := s.viewOf(ctx, ap)
	if !ap.privileged() {
		return cur, &app.ActionError{Code: "validation", Message: "This card doesn't need a password.", Approval: &cur}
	}
	if req.Verdict != policy.Approve {
		return cur, &app.ActionError{Code: "validation", Message: "The password endpoint only approves.", Approval: &cur}
	}
	if req.Actor.Channel != policy.Dashboard {
		return cur, &app.ActionError{Code: "local_only", Reason: "WRONG_CHANNEL", Message: policy.Message("WRONG_CHANNEL", nil), Approval: &cur}
	}
	targets := req.Items
	if targets == nil {
		targets = ap.pendingIdx()
	}
	if e := s.classify(ctx, ap, targets, req, now); e != nil {
		return cur, e
	}
	// The answer must be acceptable before the password is tried, so a stale card never
	// costs an attempt.
	st, err := s.buildState(ctx, ap.proposer(), stateOpts{})
	if err != nil {
		return cur, err
	}
	cardRev := req.CardRev
	if cardRev == 0 {
		cardRev = ap.CardRev
	}
	chk := policy.CheckAnswer(ap.policyApproval(), policy.Answer{Verdict: policy.Approve, Items: req.Items, Channel: policy.Dashboard,
		ActorID: req.Actor.ID, Loopback: req.Actor.Loopback, CardRev: cardRev, At: now, PasswordVerified: true}, st)
	if chk.Code != "" {
		return cur, &app.ActionError{Code: checkCode(chk.Code), Reason: chk.Code, Message: firstNonEmpty(chk.Message, policy.Message(chk.Code, nil)), Approval: &cur}
	}
	if len(chk.Approve) == 0 {
		return cur, &app.ActionError{Code: "already_answered", Message: "Nothing on this card is waiting for an answer.", Approval: &cur}
	}

	select {
	case s.privSem <- struct{}{}:
	default:
		return cur, &app.ActionError{Code: "busy", Reason: "BUSY_PRIVILEGED", Message: policy.Message("BUSY_PRIVILEGED", nil), Approval: &cur,
			Details: map[string]any{"retry_after_s": 30}}
	}
	defer func() { <-s.privSem }()

	// Check the lock again now that this is the only attempt in flight: another request may
	// have used the third wrong password between the check above and taking privSem.
	ss, e := s.sudoGate(ctx, ap.ID)
	if e != nil {
		return derefView(e.Approval), e
	}

	sudo, res := s.ops.Preflight(ctx, pw)
	switch res {
	case PreflightOK:
	case PreflightBadPassword:
		fails, locked, cerr := s.countBadPassword(ctx, "preflight", ap.ID)
		cur = derefView(s.viewPtr(ctx, ap.ID))
		if cerr != nil {
			return cur, &app.ActionError{Code: "unavailable", Reason: "SUDO_STATE", Approval: &cur,
				Message: "Wrong password, and Commander couldn't record it, so admin actions are locked for 15 minutes."}
		}
		if locked {
			until := now.Add(sudoLockFor)
			if ls, err := s.sudoState(ctx); err == nil {
				until = ls.LockedUntil
			}
			return cur, &app.ActionError{Code: "privileged_locked", Reason: "SUDO_LOCKED",
				Message: policy.Message("SUDO_LOCKED", map[string]string{"time": until.Local().Format("15:04")}), Approval: &cur,
				Details: map[string]any{"until": until.UTC().Format(time.RFC3339), "attempts_left": 0}}
		}
		return cur, &app.ActionError{Code: "wrong_password", Reason: "SUDO_BAD_PASSWORD",
			Message: policy.Message("SUDO_BAD_PASSWORD", map[string]string{"n": strconv.Itoa(fails)}), Approval: &cur,
			Details: map[string]any{"attempts_left": sudoMaxFails - fails, "failures": fails}}
	case PreflightNoPassword:
		// The password was never written to sudo and says nothing about the owner: not counted.
		s.auditSudo(ctx, ap.ID, "no_password", ss.Failures)
		return cur, &app.ActionError{Code: "sudo_no_password", Reason: "SUDO_NO_PASSWORD", Message: msgNoPassword, Approval: &cur}
	case PreflightNotAdmin:
		s.sudoMu.Lock()
		v, err := s.loadSudo(ctx)
		if err == nil {
			v.NotAdmin, v.NotAdminAt = true, ms(s.d.Now())
			err = s.storeSudo(ctx, v)
		}
		s.sudoMu.Unlock()
		if err != nil {
			s.log.Error("actions.sudo_state", "approval_id", ap.ID, "err", err)
		}
		s.auditSudo(ctx, ap.ID, "not_admin", ss.Failures)
		return cur, &app.ActionError{Code: "not_admin", Reason: "SUDO_NOT_ADMIN", Message: "This account can't use admin rights, so admin actions are off.", Approval: &cur}
	case PreflightTimeout:
		s.auditSudo(ctx, ap.ID, "timeout", ss.Failures)
		return cur, &app.ActionError{Code: "sudo_timeout", Reason: "SUDO_TIMEOUT", Message: "sudo did not answer in time. Try again.", Approval: &cur}
	default:
		s.log.Warn("actions.preflight_error", "approval_id", ap.ID)
		return cur, &app.ActionError{Code: "validation", Reason: "SUDO_ERROR", Message: "sudo failed unexpectedly. Nothing was run.", Approval: &cur}
	}
	if sudo == nil {
		return cur, &app.ActionError{Code: "validation", Reason: "SUDO_ERROR", Message: "sudo failed unexpectedly. Nothing was run.", Approval: &cur}
	}

	// A correct password resets the counter and the not-admin flag. If that can't be saved
	// the old count stays, which errs on the locked side.
	s.sudoMu.Lock()
	if err := s.storeSudo(ctx, sudoSetting{}); err != nil {
		s.log.Error("actions.sudo_state", "approval_id", ap.ID, "err", err)
	}
	s.sudoMu.Unlock()
	s.auditSudo(ctx, ap.ID, "ok", 0)

	ar, err := s.answer(ctx, req, true)
	if err != nil {
		return ar.view, err
	}
	if len(ar.approved) == 0 {
		return ar.view, nil
	}
	// Run the batch with the password, at most 5 minutes, and wait: the buffer must be
	// zeroed before we return (app.Actions contract).
	bctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), privBatchMax)
	defer cancel()
	j := &job{ids: ar.approved, priv: true, sudo: sudo, pw: pw, done: make(chan struct{})}
	s.markQueued(bctx, j.ids)
	s.privRunning.Add(1)
	fin := make(chan struct{})
	go func() {
		defer close(fin)
		defer s.privRunning.Add(-1)
		defer pw.Zero() // PL-35: in the batch goroutine, also on panic
		s.runJob(bctx, j)
	}()
	<-fin
	return derefView(s.viewPtr(context.WithoutCancel(ctx), ap.ID)), nil
}

func derefView(v *app.ApprovalView) app.ApprovalView {
	if v == nil {
		return app.ApprovalView{}
	}
	return *v
}

// countBadPassword adds one wrong password (PL-36). The third locks admin actions for 15 min.
// If the counter can't be read or saved it returns the error and locks admin actions in
// memory for 15 minutes (holdSudo), so a caller that drops the error still fails closed.
func (s *Service) countBadPassword(ctx context.Context, where, approvalID string) (fails int, locked bool, err error) {
	s.sudoMu.Lock()
	now := s.d.Now()
	v, err := s.loadSudo(ctx)
	if err == nil {
		v.Fails = v.view(now).Failures + 1
		if v.Fails >= sudoMaxFails {
			v.LockedUntil = ms(now.Add(sudoLockFor))
			locked = true
		}
		err = s.storeSudo(ctx, v)
	}
	if err != nil {
		s.holdSudo(now)
	}
	s.sudoMu.Unlock()
	if err != nil {
		s.log.Error("actions.sudo_count", "where", where, "approval_id", approvalID, "err", err)
		s.auditSudo(ctx, approvalID, "bad", -1)
		return sudoMaxFails, true, err
	}
	fails = v.Fails
	until := fromMs(v.LockedUntil)
	s.auditSudo(ctx, "", "bad", fails)
	if locked {
		s.notice(noticeSudoLocked, "crit", fmt.Sprintf("A wrong admin password was entered %d times in the dashboard. Admin actions are locked until %s.",
			sudoMaxFails, until.Local().Format("15:04")), "", "", map[string]any{"locked_until": until.UTC().Format(time.RFC3339),
			"approval_id": approvalID, "attempts": fails, "max": sudoMaxFails})
	} else {
		// Discord shows this on the approval's card (policy.md §5.5), not as a separate line.
		s.notice(noticeSudoWrong, "warn", fmt.Sprintf("Wrong admin password entered in the dashboard, %d/%d.", fails, sudoMaxFails), "", "",
			map[string]any{"approval_id": approvalID, "attempts": fails, "max": sudoMaxFails})
	}
	return fails, locked, nil
}

// auditSudo writes a sudo_auth row: outcome ok | bad | timeout | not_admin | no_password, the
// counter in result (-1 when it could not be saved), nothing else (§9.1).
func (s *Service) auditSudo(ctx context.Context, approvalID, outcome string, fails int) {
	s.audit(ctx, audit.Record{Kind: "sudo_auth", Proposer: "owner", Channel: "dashboard", ApprovalID: approvalID,
		Outcome: outcome, Result: marshalNoEscape(map[string]any{"failures": fails})})
}
