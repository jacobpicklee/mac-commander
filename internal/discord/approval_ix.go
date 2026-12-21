package discord

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// Approval clicks (discord.md §6): buttons, the batch select menu, the "Always allow…" confirm
// and the optional deny-reason modal. The owner, guild and channel checks ran in
// handleInteraction. A custom_id is only a lookup key (DC-42): what runs is read from the
// executor, and the policy engine decides again whether Discord may answer (DC-72).

const (
	msgOutOfDate   = "This card is out of date. Use the newest card for this approval."
	msgDashboard   = "Approve in the dashboard."
	msgNoApprovals = "Approvals aren't available yet."
	msgPaused      = "Paused. Resume first."
	msgGone        = "That approval no longer exists."
	msgTooLate     = "It is too late to add a reason."
)

func (b *Bot) handleApprovalComponent(ctx context.Context, ix *Interaction, cid CustomID) {
	if b.d.Actions == nil {
		b.respondMsg(ctx, ix, msgNoApprovals, true)
		return
	}
	act := cid.Action
	switch act {
	case actOK, actNo, actAlways, actSel, actRule, actCancel, actReason:
	default:
		b.respondMsg(ctx, ix, "That control isn't available.", true)
		return
	}
	row, found := b.am.newestCard(ctx, cid.Ref)
	msgID := ""
	if ix.Message != nil {
		msgID = ix.Message.ID
	}
	valid := found && row.ver == cid.Ver
	switch act {
	case actOK, actNo, actAlways, actSel:
		valid = valid && row.state == "live" && row.msg() == msgID // DC-44 (a), (b)
	case actRule, actCancel:
		valid = valid && row.state == "live"
	}
	if !valid {
		b.log.Info("discord.card_stale", "approval", cid.Ref, "action", act)
		b.respondMsg(ctx, ix, msgOutOfDate, true)
		return
	}
	lctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	av, err := b.d.Actions.Approval(lctx, cid.Ref)
	cancel()
	if err != nil {
		b.respondMsg(ctx, ix, msgGone, true)
		return
	}
	if av.CardRev != cid.Ver { // the executor already moved on to a newer card
		b.respondMsg(ctx, ix, msgOutOfDate, true)
		return
	}
	if act == actReason {
		b.openReasonModal(ctx, ix, av, cid)
		return
	}
	if av.Status != "pending" { // DC-44 (c), DC-46
		b.respondMsg(ctx, ix, answeredText(av), true)
		b.am.sync(ctx, av, false) // the card is behind: show its real state
		return
	}
	uid := ix.UserID()
	actor := app.Actor{Channel: policy.Discord, ID: uid}

	switch act {
	case actNo: // deny always works, in every state (PL-12)
		items, ok := b.itemArg(av, cid.Arg)
		if !ok {
			b.respondMsg(ctx, ix, "That item isn't on this card.", true)
			return
		}
		b.runAnswer(ctx, ix, app.AnswerRequest{ApprovalID: av.ApprovalID, Verdict: policy.DenyVerdict, Items: items, CardRev: cid.Ver, Actor: actor})

	case actOK:
		if b.refuseApprove(ctx, ix, av) {
			return
		}
		items, msg := b.approveItems(av, row, cid)
		if msg != "" {
			b.respondMsg(ctx, ix, msg, true)
			return
		}
		b.runAnswer(ctx, ix, app.AnswerRequest{ApprovalID: av.ApprovalID, Verdict: policy.Approve, Items: items, CardRev: cid.Ver, Actor: actor})

	case actAlways:
		if denyOnly(av) || av.AlwaysAllow == nil || !av.AlwaysAllow.Offered {
			b.log.Warn("discord.forged_always", "approval", av.ApprovalID)
			b.respondMsg(ctx, ix, msgDashboard, true)
			return
		}
		if b.refuseApprove(ctx, ix, av) {
			return
		}
		m := outFor(fmt.Sprintf("Always allow **%s**? %s Expires in 7 days. The dashboard will show a notice with Revoke.", ruleSummary(av), ruleScopeText(av)), true)
		m.Components = []any{row2(
			btn(3, "Create rule", apprID(av, actRule, ""), false),
			btn(2, "Cancel", apprID(av, actCancel, ""), false))}
		b.respondOut(ctx, ix, respMessage, m)

	case actCancel:
		b.respondOut(ctx, ix, respUpdate, withNoComponents(outFor("Cancelled. Nothing was approved.", true)))

	case actRule:
		if denyOnly(av) || av.AlwaysAllow == nil || !av.AlwaysAllow.Offered || b.refuseApproveQuiet(av) {
			b.respondOut(ctx, ix, respUpdate, withNoComponents(outFor(msgDashboard, true)))
			return
		}
		if !b.respondOut(ctx, ix, respUpdate, withNoComponents(outFor("Creating the rule…", true))) {
			return
		}
		seq := b.am.seqOf(av.ApprovalID)
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		nav, err := b.d.Actions.Answer(cctx, app.AnswerRequest{ApprovalID: av.ApprovalID, Verdict: policy.AlwaysAllow, CardRev: cid.Ver, Actor: actor})
		if err != nil {
			b.editOriginal(ctx, ix, b.answerErrText(ctx, err))
			return
		}
		b.editOriginal(ctx, ix, "Approved, and the rule is on. It expires in 7 days; the dashboard has a Revoke button.")
		b.am.afterAnswer(ctx, nav, seq)

	case actSel:
		if denyOnly(av) {
			b.respondMsg(ctx, ix, msgDashboard, true)
			return
		}
		allowed := map[int]bool{}
		for _, it := range approvable(av) {
			allowed[it.Index] = true
		}
		var sel []int
		for _, v := range ix.Data.Values {
			if n, err := strconv.Atoi(v); err == nil && allowed[n] {
				sel = append(sel, n)
			}
		}
		sort.Ints(sel)
		sel = dedupInts(sel)
		b.am.saveSelection(ctx, row.msgID, sel)
		raw, _ := json.Marshal(sel)
		row.selection = sql.NullString{String: string(raw), Valid: true}
		b.respondOut(ctx, ix, respUpdate, renderApproval(av, b.am.opts(av.ApprovalID, &row)))
	}
}

func row2(cs ...map[string]any) map[string]any { return row(cs...) }

func dedupInts(xs []int) []int {
	out := xs[:0]
	for i, x := range xs {
		if i == 0 || x != xs[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// itemArg turns the optional item index of a custom_id into the Items of an answer. nil means
// "every pending item the channel may answer". ok is false for an index not on the card.
func (b *Bot) itemArg(av app.ApprovalView, arg string) ([]int, bool) {
	if arg == "" {
		return nil, true
	}
	n, err := strconv.Atoi(arg)
	if err != nil {
		return nil, false
	}
	for _, it := range av.Items {
		if it.Index == n && it.Status == string(policy.ItemPending) {
			return []int{n}, true
		}
	}
	return nil, false
}

// approveItems works out which items an Approve click covers. A non-empty msg is the reply
// for a click that cannot be honoured.
func (b *Bot) approveItems(av app.ApprovalView, row cardRow, cid CustomID) (items []int, msg string) {
	apv := approvable(av)
	if cid.Kind == KindBatch { // the saved selection, never anything the click sent
		sel := selectionOf(row)
		items = []int{}
		for _, it := range apv {
			if sel == nil || sel[it.Index] {
				items = append(items, it.Index)
			}
		}
		if len(items) == 0 {
			return nil, "Nothing is selected."
		}
		return items, ""
	}
	if cid.Arg == "" {
		return nil, ""
	}
	n, err := strconv.Atoi(cid.Arg)
	if err != nil {
		return nil, "That item isn't on this card."
	}
	for _, it := range apv {
		if it.Index == n {
			return []int{n}, ""
		}
	}
	return nil, msgDashboard // a dashboard-only item, or one already answered
}

// refuseApprove is the defence in depth of DC-72: whatever the custom_id says, a local-only,
// privileged or dashboard-only card is never approved from here, and a card that cannot show
// all its parameters is not approved above T1 (DC-70). It replies and returns true.
func (b *Bot) refuseApprove(ctx context.Context, ix *Interaction, av app.ApprovalView) bool {
	if b.refuseApproveQuiet(av) {
		msg := msgDashboard
		if denyOnly(av) {
			b.log.Warn("discord.wrong_channel", "approval", av.ApprovalID)
		} else {
			msg = "Not all parameters fit on this card, so approve it in the dashboard."
		}
		b.respondMsg(ctx, ix, msg, true)
		return true
	}
	return false
}

func (b *Bot) refuseApproveQuiet(av app.ApprovalView) bool {
	if denyOnly(av) {
		return true
	}
	return aboveT1(av.Tier) && paramsTruncated(av)
}

// runAnswer acknowledges, answers through the executor, and shows the result on the card.
func (b *Bot) runAnswer(ctx context.Context, ix *Interaction, req app.AnswerRequest) {
	if !b.respond(ctx, ix, interactionResponse{Type: respDeferredUpdate}) {
		return // DC-41: the ack failed, so nothing is done; the owner presses again
	}
	seq := b.am.seqOf(req.ApprovalID)
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	av, err := b.d.Actions.Answer(cctx, req)
	if err != nil {
		b.followup(ctx, ix, b.answerErrText(ctx, err))
		return
	}
	if req.Verdict == policy.DenyVerdict && av.Status == "denied" {
		b.am.offerReason(av.ApprovalID)
	}
	b.am.afterAnswer(ctx, av, seq)
}

func (b *Bot) followup(ctx context.Context, ix *Interaction, content string) {
	b.mu.RLock()
	appID := b.appID
	b.mu.RUnlock()
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := b.rest.Followup(cctx, appID, ix, outFor(content, true)); err != nil {
		b.log.Warn("discord.followup_failed", "err", sanitizeErr(err))
	}
}

// answerErrText maps an Actions error to the one-sentence ephemeral reply. When the error
// carries the current approval and the card is behind, the card is corrected too.
func (b *Bot) answerErrText(ctx context.Context, err error) string {
	var ae *app.ActionError
	if !errors.As(err, &ae) {
		b.log.Warn("discord.answer_failed", "err", sanitizeErr(err))
		return "I couldn't do that. Check the dashboard."
	}
	if ae.Approval != nil && ae.Code != "stale_card" {
		defer b.am.sync(ctx, *ae.Approval, false)
	}
	switch {
	case string(ae.Reason) == "WRONG_CHANNEL" || ae.Code == "local_only":
		b.log.Warn("discord.wrong_channel", "code", ae.Code)
		return msgDashboard
	case string(ae.Reason) == "STALE_CARD" || ae.Code == "stale_card":
		return msgOutOfDate
	case string(ae.Reason) == "PAUSED_NO_APPROVE" || ae.Code == "paused":
		return msgPaused
	case ae.Code == "expired" || string(ae.Reason) == "EXPIRED":
		if ae.Approval != nil {
			return answeredText(*ae.Approval)
		}
		return "This approval expired. Ask me again if you still want it."
	case ae.Code == "already_answered":
		if ae.Approval != nil {
			return answeredText(*ae.Approval)
		}
		return "Already answered."
	case ae.Code == "validation" && ae.Approval != nil && ae.Approval.NeedsPassword:
		return msgDashboard
	case ae.Code == "privileged_locked":
		return "Admin actions are locked for now. Try again later in the dashboard."
	case ae.Code == "not_found":
		return msgGone
	case ae.Code == "invalid_state":
		return "That approval can't be answered now."
	case ae.Code == "busy":
		return "Busy. Try again in a moment."
	}
	b.log.Warn("discord.answer_failed", "code", ae.Code, "reason", string(ae.Reason))
	return "I couldn't do that. Check the dashboard."
}

func answerTime(av app.ApprovalView) string {
	if av.Channels.AnsweredAt != nil {
		return " at " + clock(*av.Channels.AnsweredAt, nil)
	}
	return ""
}

// answeredText is the reply to a click on a card whose approval is no longer pending (DC-46).
func answeredText(av app.ApprovalView) string {
	via := ""
	if av.Channels.AnsweredVia != nil {
		switch *av.Channels.AnsweredVia {
		case "dashboard":
			via = " (from the dashboard)"
		case "discord":
			via = " (from Discord)"
		}
	}
	switch av.Status {
	case "denied":
		return "Already denied" + answerTime(av) + via + "."
	case "expired":
		return "This approval expired at " + clock(av.Expires, nil) + ". Ask me again if you still want it."
	case "cancelled":
		return "This approval was cancelled."
	case "superseded":
		return msgOutOfDate
	case "stale", "refused":
		return "That approval can't be answered now."
	}
	return "Already approved" + answerTime(av) + via + "."
}

// ---- deny reason modal --------------------------------------------------------------------

func (b *Bot) openReasonModal(ctx context.Context, ix *Interaction, av app.ApprovalView, cid CustomID) {
	if av.Status != "denied" || !b.am.reasonOffered(av.ApprovalID) {
		b.respondMsg(ctx, ix, msgTooLate, true)
		return
	}
	b.respond(ctx, ix, interactionResponse{Type: 9, Data: map[string]any{
		"custom_id": cid.String(),
		"title":     "Why deny? (optional)",
		"components": []any{row2(map[string]any{
			"type": 4, "custom_id": "text", "label": "Reason shown to Claude, not a password",
			"style": 2, "required": false, "max_length": 500})},
	}})
}

// handleModalSubmit takes the deny reason. It is owner text: scanned for secrets first
// (DC-51), then shown on the card and passed to Claude as untrusted owner feedback (DC-50).
func (b *Bot) handleModalSubmit(ctx context.Context, ix *Interaction) {
	cid, err := ParseCustomID(ix.Data.CustomID)
	if err != nil || (cid.Kind != KindApproval && cid.Kind != KindBatch) || cid.Action != actReason {
		b.respondMsg(ctx, ix, notYet, true)
		return
	}
	text := ix.modalText()
	if p := ScanSecret(text); p != "" {
		b.log.Warn("discord.secret_detected", "pattern", p, "where", "modal")
		b.respondMsg(ctx, ix, "That looked like a secret, so I did not use it. I never take passwords here.", true)
		return
	}
	if b.d.Actions == nil {
		b.respondMsg(ctx, ix, msgNoApprovals, true)
		return
	}
	av, err := b.d.Actions.Approval(ctx, cid.Ref)
	if err != nil {
		b.respondMsg(ctx, ix, msgGone, true)
		return
	}
	if av.CardRev != cid.Ver || av.Status != "denied" || !b.am.reasonOffered(av.ApprovalID) {
		b.respondMsg(ctx, ix, msgTooLate, true)
		return
	}
	if !b.respond(ctx, ix, interactionResponse{Type: respDeferredUpdate}) {
		return
	}
	reason := truncate(oneLine(text), 500)
	if reason == "" {
		return
	}
	b.am.setReason(av.ApprovalID, reason)
	b.am.mu.Lock()
	delete(b.am.offers, av.ApprovalID)
	b.am.mu.Unlock()
	if b.d.Events != nil && av.RunID != "" {
		body := map[string]any{"approval_id": av.ApprovalID, "owner_feedback": escapeEnvelope(reason), "untrusted": true}
		if err := b.d.Events.DeliverEvent(ctx, av.RunID, "approval_denied_reason", body); err != nil {
			b.log.Warn("discord.reason_delivery_failed", "err", sanitizeErr(err))
		}
	}
	b.am.sync(ctx, av, false)
}
