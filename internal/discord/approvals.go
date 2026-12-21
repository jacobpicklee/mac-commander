package discord

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
)

// Approval cards: posting, editing in place, and the discord_cards rows (discord.md §6.3,
// §7.4). The cards come from the bus: {"kind":"created"|"updated","approval_id","approval":View}
// on type "approval". The executor's facts for the owner arrive on type "notice":
//
//	{"kind":"wrong_password","approval_id":"apr_…","attempts":2,"max":3,"text":"…","discord":false}
//	{"kind":"lockout"|"rule_created"|"approved_from_discord"|…,"text":"…","discord":true}
//
// A notice with discord:true is posted in the channel as one line. A notice with kind
// "wrong_password" and an approval_id also puts "Wrong password entered in the dashboard (n/3)"
// on that approval's card. Fields other than kind and text are optional.

const (
	resendWindow  = 5 * time.Minute // DC-75: older unanswered approvals are not re-sent
	amTick        = 20 * time.Second
	maxTracked    = 64
	reconcileRows = 100
)

type cardRow struct {
	msgID, chanID int64
	ref           string
	ver           int
	state         string // live | superseded | final
	selection     sql.NullString
	postedAt      int64
}

func (r cardRow) msg() string     { return sid(r.msgID) }
func (r cardRow) channel() string { return sid(r.chanID) }

type waitingCard struct {
	av app.ApprovalView
	at time.Time
}

type approvalMgr struct {
	b *Bot

	cardMu         sync.Mutex // one card edit at a time, so renders never reorder
	mu             sync.Mutex // guards the maps below
	seq            map[string]uint64
	notes          map[string]string    // approval id -> wrong-password line
	reason         map[string]string    // approval id -> the owner's deny reason
	offers         map[string]time.Time // approval id -> when the "Add a reason…" button goes
	order          []string
	wait           []waitingCard
	needsReconcile bool
}

func newApprovalMgr(b *Bot) *approvalMgr {
	return &approvalMgr{b: b, seq: map[string]uint64{}, notes: map[string]string{}, reason: map[string]string{},
		offers: map[string]time.Time{}, needsReconcile: true}
}

func (m *approvalMgr) remember(id string) {
	m.order = append(m.order, id)
	if len(m.order) > maxTracked {
		old := m.order[0]
		m.order = m.order[1:]
		delete(m.seq, old)
		delete(m.notes, old)
		delete(m.reason, old)
		delete(m.offers, old)
	}
}

func (m *approvalMgr) connected() bool {
	m.b.mu.RLock()
	defer m.b.mu.RUnlock()
	return m.b.ready && m.b.gwState == "ready" && m.b.channelID != ""
}

func (m *approvalMgr) run(ctx context.Context) {
	tick := time.NewTicker(amTick)
	defer tick.Stop()
	for ctx.Err() == nil {
		sub, _, _ := m.b.d.Bus.Subscribe(64, 0, func(t string) bool { return t == "approval" || t == "notice" || t == "toast" })
		m.mu.Lock()
		m.needsReconcile = true // events may have been missed
		m.mu.Unlock()
		m.loop(ctx, sub, tick.C)
		m.b.d.Bus.Unsubscribe(sub)
	}
}

func (m *approvalMgr) loop(ctx context.Context, sub *bus.Sub, tick <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			m.onTick(ctx)
		case ev, ok := <-sub.C:
			if !ok {
				return
			}
			func() {
				defer func() {
					if r := recover(); r != nil {
						m.b.log.Error("discord.approval_panic", "panic", fmt.Sprint(r))
					}
				}()
				switch ev.Type {
				case "approval":
					m.onApprovalEvent(ctx, ev.Data)
				case "notice":
					m.onNotice(ctx, ev.Data)
				case "toast":
					m.onExecutorToast(ctx, ev.Data)
				}
			}()
		}
	}
}

// ---- events ------------------------------------------------------------------------------

func (m *approvalMgr) onApprovalEvent(ctx context.Context, data json.RawMessage) {
	var w struct {
		Kind       string            `json:"kind"`
		ApprovalID string            `json:"approval_id"`
		Approval   *app.ApprovalView `json:"approval"`
	}
	if json.Unmarshal(data, &w) != nil || w.Approval == nil {
		return
	}
	av := *w.Approval
	if av.ApprovalID == "" {
		av.ApprovalID = w.ApprovalID
	}
	if av.ApprovalID == "" {
		return
	}
	m.sync(ctx, av, true)
}

// onExecutorToast handles the executor's notices, which it publishes as toasts with a
// "notice" kind (internal/actions/events.go). A wrong admin password goes on the approval's
// card; the notifier skips that toast so it is not also posted as a line. Other kinds are
// left to the notifier's warn/crit forwarding.
func (m *approvalMgr) onExecutorToast(ctx context.Context, data json.RawMessage) {
	var t struct {
		Notice     string `json:"notice"`
		Text       string `json:"text"`
		ApprovalID string `json:"approval_id"`
		Attempts   int    `json:"attempts"`
		Max        int    `json:"max"`
	}
	if json.Unmarshal(data, &t) != nil || t.Notice != "sudo_wrong_password" || t.ApprovalID == "" {
		return
	}
	b, _ := json.Marshal(map[string]any{"kind": "wrong_password", "approval_id": t.ApprovalID,
		"attempts": t.Attempts, "max": t.Max, "text": t.Text})
	m.onNotice(ctx, b)
}

func (m *approvalMgr) onNotice(ctx context.Context, data json.RawMessage) {
	var n struct {
		Kind       string `json:"kind"`
		Text       string `json:"text"`
		Discord    bool   `json:"discord"`
		ApprovalID string `json:"approval_id"`
		Attempts   int    `json:"attempts"`
		Max        int    `json:"max"`
	}
	if json.Unmarshal(data, &n) != nil {
		return
	}
	onCard := false
	if n.Kind == "wrong_password" && n.ApprovalID != "" {
		max := n.Max
		if max <= 0 {
			max = 3
		}
		note := n.Text
		if n.Attempts > 0 {
			note = fmt.Sprintf("Wrong password entered in the dashboard (%d/%d)", n.Attempts, max)
		}
		if note != "" {
			m.mu.Lock()
			if _, ok := m.notes[n.ApprovalID]; !ok {
				m.remember(n.ApprovalID)
			}
			m.notes[n.ApprovalID] = note
			m.mu.Unlock()
			onCard = m.refresh(ctx, n.ApprovalID)
		}
	}
	if n.Discord && n.Text != "" && !onCard {
		if !m.connected() {
			return
		}
		m.b.say(ctx, m.b.channel(), truncate(escUntrusted(n.Text), 600))
	}
}

// refresh re-renders the card of id from the executor's current view. It reports whether a
// card was edited.
func (m *approvalMgr) refresh(ctx context.Context, id string) bool {
	if m.b.d.Actions == nil || !m.connected() {
		return false
	}
	av, err := m.b.d.Actions.Approval(ctx, id)
	if err != nil {
		return false
	}
	return m.sync(ctx, av, false)
}

// ---- store -------------------------------------------------------------------------------

// newestCard is the newest card row of an approval, whatever its state (DC-44).
func (m *approvalMgr) newestCard(ctx context.Context, ref string) (cardRow, bool) {
	var r cardRow
	r.ref = ref
	err := m.b.d.DB.R.QueryRowContext(ctx, `
SELECT message_id, channel_id, card_version, state, selection_json, posted_at FROM discord_cards
WHERE kind = 'approval' AND ref_id = ? ORDER BY card_version DESC, posted_at DESC LIMIT 1`, ref).
		Scan(&r.msgID, &r.chanID, &r.ver, &r.state, &r.selection, &r.postedAt)
	return r, err == nil
}

func (m *approvalMgr) insertCard(ctx context.Context, r cardRow) error {
	_, err := m.b.d.DB.W.ExecContext(ctx, `
INSERT OR REPLACE INTO discord_cards (message_id, channel_id, kind, ref_id, card_version, state, selection_json, posted_at, edited_at)
VALUES (?, ?, 'approval', ?, ?, 'live', ?, ?, NULL)`, r.msgID, r.chanID, r.ref, r.ver, r.selection, m.b.d.Now().UnixMilli())
	return err
}

func (m *approvalMgr) setCardState(ctx context.Context, msgID int64, state string) {
	_, _ = m.b.d.DB.W.ExecContext(ctx, `UPDATE discord_cards SET state = ?, edited_at = ? WHERE message_id = ?`,
		state, m.b.d.Now().UnixMilli(), msgID)
}

func (m *approvalMgr) saveSelection(ctx context.Context, msgID int64, sel []int) {
	raw, _ := json.Marshal(sel)
	_, _ = m.b.d.DB.W.ExecContext(ctx, `UPDATE discord_cards SET selection_json = ?, edited_at = ? WHERE message_id = ?`,
		string(raw), m.b.d.Now().UnixMilli(), msgID)
}

// selectionOf decodes a row's saved selection; nil means "not saved yet" (everything).
func selectionOf(r cardRow) map[int]bool {
	if !r.selection.Valid || r.selection.String == "" {
		return nil
	}
	var xs []int
	if json.Unmarshal([]byte(r.selection.String), &xs) != nil {
		return nil
	}
	out := make(map[int]bool, len(xs))
	for _, x := range xs {
		out[x] = true
	}
	return out
}

func (m *approvalMgr) opts(id string, row *cardRow) cardOpts {
	o := cardOpts{DashURL: m.b.d.Cfg.Dashboard.PublicURL}
	if row != nil {
		o.Selection = selectionOf(*row)
	}
	m.mu.Lock()
	o.Note, o.Reason = m.notes[id], m.reason[id]
	if until, ok := m.offers[id]; ok && m.b.d.Now().Before(until) {
		o.ReasonBtn = true
	}
	m.mu.Unlock()
	return o
}

func terminalApproval(status string) bool {
	switch status {
	case "pending", "approved", "running":
		return false
	}
	return true
}

// ---- sync --------------------------------------------------------------------------------

// sync makes Discord show av: post the first card, a new message when the card revision
// changed (the old one is superseded, DC-45), or an edit in place. fromEvent marks a bus
// event, which bumps the event counter that tells a click handler its own edit is outdated.
func (m *approvalMgr) sync(ctx context.Context, av app.ApprovalView, fromEvent bool) bool {
	m.cardMu.Lock()
	defer m.cardMu.Unlock()
	if fromEvent {
		m.mu.Lock()
		if _, ok := m.seq[av.ApprovalID]; !ok {
			m.remember(av.ApprovalID)
		}
		m.seq[av.ApprovalID]++
		m.mu.Unlock()
	}
	if !m.connected() {
		if av.Status == "pending" {
			m.hold(av)
		}
		return false
	}
	row, have := m.newestCard(ctx, av.ApprovalID)
	switch {
	case !have:
		if av.Status != "pending" {
			return false // nobody saw this card
		}
		return m.post(ctx, av)
	case row.ver < av.CardRev:
		if av.Status != "pending" {
			return m.edit(ctx, row, av)
		}
		ok := m.post(ctx, av)
		if ok && row.state == "live" {
			m.supersede(ctx, row)
		}
		return ok
	case row.ver == av.CardRev:
		return m.edit(ctx, row, av)
	}
	return false // an older revision's event
}

func (m *approvalMgr) hold(av app.ApprovalView) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.wait {
		if m.wait[i].av.ApprovalID == av.ApprovalID {
			m.wait[i].av = av
			return
		}
	}
	if len(m.wait) < maxTracked {
		m.wait = append(m.wait, waitingCard{av: av, at: m.b.d.Now()})
	}
}

// target is where the card goes: the incident's thread when the bot knows it, else the channel.
func (m *approvalMgr) target(ctx context.Context, av app.ApprovalView) string {
	if av.IncidentID != "" {
		if th, ok := m.b.threadForIncident(ctx, av.IncidentID); ok {
			return th
		}
	}
	return m.b.channel()
}

func (m *approvalMgr) post(ctx context.Context, av app.ApprovalView) bool {
	b := m.b
	ch := m.target(ctx, av)
	out := renderApproval(av, m.opts(av.ApprovalID, nil))
	msg, err := b.post(ctx, ch, out)
	if err != nil && ch != b.channel() { // a missing or archived thread: use the channel
		ch = b.channel()
		msg, err = b.post(ctx, ch, out)
	}
	if err != nil {
		b.log.Warn("discord.card_post_failed", "approval", av.ApprovalID, "err", sanitizeErr(err))
		m.hold(av)
		return false
	}
	if err := m.insertCard(ctx, cardRow{msgID: i64(msg.ID), chanID: i64(ch), ref: av.ApprovalID, ver: av.CardRev}); err != nil {
		b.log.Warn("discord.card_store_failed", "err", err)
	}
	return true
}

// supersede removes the buttons of an old card revision (DC-45).
func (m *approvalMgr) supersede(ctx context.Context, row cardRow) {
	m.setCardState(ctx, row.msgID, "superseded")
	c := "-# Superseded by a newer card"
	err := m.b.rest.EditMessage(ctx, row.channel(), row.msg(), OutMessage{Content: &c, Components: []any{}, AllowedMentions: noMentions()})
	if err != nil {
		m.b.log.Warn("discord.card_supersede_failed", "err", sanitizeErr(err))
	}
}

// edit re-renders the card in place. It marks the row final when the approval is over.
func (m *approvalMgr) edit(ctx context.Context, row cardRow, av app.ApprovalView) bool {
	out := renderApproval(av, m.opts(av.ApprovalID, &row))
	err := m.b.rest.EditMessage(ctx, row.channel(), row.msg(), out)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == 404 { // the message was deleted
			m.setCardState(ctx, row.msgID, "final")
			return false
		}
		m.b.log.Warn("discord.card_edit_failed", "approval", av.ApprovalID, "err", sanitizeErr(err))
		return false
	}
	if terminalApproval(av.Status) && row.state == "live" {
		m.setCardState(ctx, row.msgID, "final")
		m.mu.Lock()
		delete(m.notes, av.ApprovalID)
		m.mu.Unlock()
	}
	return true
}

// afterAnswer edits the card from a click handler's result, unless a bus event already
// rendered the card since the click began (seq changed), which is at least as new.
func (m *approvalMgr) afterAnswer(ctx context.Context, av app.ApprovalView, seqBefore uint64) {
	m.cardMu.Lock()
	m.mu.Lock()
	changed := m.seq[av.ApprovalID] != seqBefore
	m.mu.Unlock()
	m.cardMu.Unlock()
	if changed {
		return
	}
	m.sync(ctx, av, false)
}

func (m *approvalMgr) seqOf(id string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seq[id]
}

// ---- tick: held cards, expiring reason buttons, restart reconcile -------------------------

func (m *approvalMgr) onTick(ctx context.Context) {
	if !m.connected() {
		return
	}
	m.mu.Lock()
	wait, reconcile := m.wait, m.needsReconcile
	m.wait = nil
	var gone []string
	now := m.b.d.Now()
	for id, until := range m.offers {
		if !now.Before(until) {
			gone = append(gone, id)
		}
	}
	m.mu.Unlock()

	for _, w := range wait {
		if m.b.d.Now().Sub(w.at) <= resendWindow { // DC-75
			m.sync(ctx, w.av, false)
		}
	}
	for _, id := range gone {
		m.mu.Lock()
		delete(m.offers, id)
		m.mu.Unlock()
		m.refresh(ctx, id)
	}
	if reconcile && m.b.d.Actions != nil {
		m.mu.Lock()
		m.needsReconcile = false
		m.mu.Unlock()
		m.reconcile(ctx)
	}
}

// reconcile makes the live cards match the executor after a restart or a dropped bus
// subscription: an approval answered or expired meanwhile loses its buttons, and a pending
// approval from the last five minutes that never got a card gets one. Buttons on old messages
// keep working because every click is checked against discord_cards.
func (m *approvalMgr) reconcile(ctx context.Context) {
	rows, err := m.b.d.DB.R.QueryContext(ctx, `
SELECT message_id, channel_id, ref_id, card_version, state, selection_json, posted_at FROM discord_cards
WHERE kind = 'approval' AND state = 'live' ORDER BY posted_at DESC LIMIT ?`, reconcileRows)
	if err != nil {
		return
	}
	var live []cardRow
	for rows.Next() {
		var r cardRow
		if rows.Scan(&r.msgID, &r.chanID, &r.ref, &r.ver, &r.state, &r.selection, &r.postedAt) == nil {
			live = append(live, r)
		}
	}
	rows.Close()
	seen := map[string]bool{}
	for _, r := range live {
		seen[r.ref] = true
		av, err := m.b.d.Actions.Approval(ctx, r.ref)
		if err != nil {
			continue
		}
		if av.Status == "pending" && av.CardRev == r.ver {
			continue // nothing changed; its buttons still resolve
		}
		m.sync(ctx, av, false)
	}
	pend, _, err := m.b.d.Actions.Approvals(ctx, app.ApprovalFilter{Status: "pending", Limit: 50})
	if err != nil {
		return
	}
	now := m.b.d.Now()
	for _, av := range pend {
		if seen[av.ApprovalID] || now.Sub(av.Created) > resendWindow {
			continue
		}
		if _, have := m.newestCard(ctx, av.ApprovalID); !have {
			m.sync(ctx, av, false)
		}
	}
}

// ---- helpers for the handlers -------------------------------------------------------------

func (m *approvalMgr) offerReason(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.offers[id]; !ok {
		m.remember(id)
	}
	m.offers[id] = m.b.d.Now().Add(reasonOfferFor)
}

func (m *approvalMgr) setReason(id, text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.reason[id]; !ok {
		m.remember(id)
	}
	m.reason[id] = text
}

func (m *approvalMgr) reasonOffered(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.offers[id]
	return ok && m.b.d.Now().Before(until)
}

// cardLink is a link to the card's message, for /status.
func (b *Bot) cardLink(ctx context.Context, ref string) string {
	r, ok := b.am.newestCard(ctx, ref)
	if !ok {
		return ""
	}
	return fmt.Sprintf("https://discord.com/channels/%s/%s/%s", b.guild(), r.channel(), r.msg())
}

// pendingSummary is the "Pending approvals" field of /status: a count and up to five links.
func (b *Bot) pendingSummary(ctx context.Context) string {
	if b.d.Actions == nil {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	items, _, err := b.d.Actions.Approvals(cctx, app.ApprovalFilter{Status: "pending", Limit: 100})
	if err != nil {
		return "unknown"
	}
	if len(items) == 0 {
		return "none"
	}
	n := fmt.Sprint(len(items))
	if len(items) >= 100 {
		n = "100+"
	}
	var ls []string
	for i, av := range items {
		if i == 5 {
			ls = append(ls, fmt.Sprintf("+%d more", len(items)-5))
			break
		}
		t := truncate(escUntrusted(av.Title), 40)
		if u := b.cardLink(ctx, av.ApprovalID); u != "" {
			t = "[" + t + "](" + u + ")"
		}
		ls = append(ls, "• "+t)
	}
	return truncate(n+"\n"+strings.Join(ls, "\n"), 1000)
}
