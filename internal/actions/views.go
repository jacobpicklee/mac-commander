package actions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// view builds the dashboard.md §11.4 approval object.
func (s *Service) view(ctx context.Context, id string) (app.ApprovalView, error) {
	ap, err := loadApproval(ctx, s.d.DB.R, id)
	if err != nil {
		return app.ApprovalView{}, err
	}
	return s.viewOf(ctx, ap), nil
}

func (s *Service) viewPtr(ctx context.Context, id string) *app.ApprovalView {
	v, err := s.view(ctx, id)
	if err != nil {
		return nil
	}
	return &v
}

func undoLabel(k policy.UndoKind) string {
	switch k {
	case policy.UndoRelaunch:
		return "Relaunch the app"
	case policy.UndoQuit:
		return "Quit the app"
	case policy.UndoPutBack:
		return "Put Back from the Trash"
	case policy.UndoRestorePlist:
		return "Restore the startup item"
	case policy.UndoDisable:
		return "Disable it again"
	case policy.UndoRestoreSetting:
		return "Restore the previous setting"
	case policy.UndoPrivRestore:
		return "Restore from quarantine (needs your password)"
	case policy.UndoReinstall:
		return "Reinstall"
	}
	return "Cannot be undone"
}

// undoView says how an item can be undone: the real recipe once it ran, the catalog's
// promise before.
func (s *Service) undoView(name string, j *journalRow) app.UndoView {
	if j != nil && j.State == "done" {
		u, _ := decodeUndo(j.UndoJSON)
		if u == nil || u.Kind == policy.UndoNone || u.Inverse == nil {
			return app.UndoView{Recipe: undoLabel(policy.UndoNone)}
		}
		v := app.UndoView{Recipe: undoLabel(u.Kind), Password: u.Password}
		if !u.ValidUntil.IsZero() {
			t := u.ValidUntil
			v.ValidUntil = &t
		}
		v.Available = j.UndoState == "available" && (u.ValidUntil.IsZero() || s.d.Now().Before(u.ValidUntil))
		if j.UndoState == "used" {
			v.Recipe = "Undone"
		}
		return v
	}
	spec, ok := policy.Lookup(name)
	if !ok || spec.Undo == "" || spec.Undo == policy.UndoNone {
		return app.UndoView{Recipe: undoLabel(policy.UndoNone)}
	}
	return app.UndoView{Recipe: undoLabel(spec.Undo), Password: spec.Undo == policy.UndoPrivRestore}
}

func approvalKind(ap *approvalRow) string {
	switch ap.Kind {
	case "override":
		return "protected_override"
	case "t1_read":
		return "t1_read"
	}
	for _, it := range ap.Items {
		if it.a.Flags.StopsProtected {
			return "power"
		}
	}
	return "action_batch"
}

func sourceName(p string) string {
	if p == "owner" {
		return "you"
	}
	return p
}

// itemStatus is the state shown for an item: not_run items that never ran show why the card
// ended (expired, cancelled, superseded).
func itemStatus(ap *approvalRow, it *itemRow) string {
	if it.State == string(policy.ItemNotRun) && it.j == nil {
		switch it.Reason {
		case "EXPIRED":
			return "expired"
		case "SUPERSEDED":
			return "superseded"
		case "CANCELLED":
			return "cancelled"
		}
	}
	return it.State
}

// aggregateStatus is the card status (§4.1): running while any item runs; done, failed or
// partial once every item is terminal; otherwise the approval state.
func aggregateStatus(ap *approvalRow) string {
	if ap.Kind == "override" && ap.State == "pending" {
		return "refused"
	}
	running, waiting := false, false
	terminal := true
	ran, done, failed, stale := 0, 0, 0, 0
	for _, it := range ap.Items {
		st := policy.ItemState(it.State)
		switch st {
		case policy.ItemRunning:
			running = true
		case policy.ItemApproved, policy.ItemQueued, policy.ItemHeld:
			waiting = true
		}
		if !st.Terminal() {
			terminal = false
		}
		if it.j != nil {
			ran++
			switch it.j.State {
			case "done":
				done++
			case "stale":
				stale++
			case "failed", "interrupted", "not_run":
				failed++
			}
		}
	}
	switch {
	case running:
		return "running"
	case ap.State == "pending":
		return "pending"
	case waiting:
		return "approved"
	case !terminal:
		return ap.State
	case ran == 0:
		return ap.State // denied | expired | cancelled | superseded
	case done == len(ap.Items):
		return "done"
	case done == 0 && stale == ran && ran == len(ap.Items):
		return "stale"
	case done == 0 && ran == len(ap.Items):
		return "failed"
	case done == 0 && failed > 0 && stale == 0:
		return "failed"
	}
	return "partial"
}

func tierRank(t string) int {
	if tt, ok := policy.ParseTier(t); ok {
		return int(tt)
	}
	return -1
}

func refusalOf(d policy.Decision) *app.Refusal {
	r := &app.Refusal{Code: policy.RefusalCode(d.Reason), Reason: d.Reason, Message: d.Message, Overridable: d.Overridable,
		Details: map[string]any{"reason_code": string(d.Reason)}}
	if r.Message == "" {
		r.Message = policy.Message(d.Reason, nil)
	}
	if d.RuleID != "" {
		r.Details["rule_id"] = d.RuleID
	}
	if len(d.Hits) > 0 {
		r.Details["why"] = d.Hits[0].Why
		r.Details["entry"] = d.Hits[0].Entry
	}
	switch d.Reason {
	case "PROTECTED_BUILD", "SUDO_LOCKED", "BUSY_PRIVILEGED", "PAUSED", "RATE_RUN_ACTIONS", "RATE_RUN_PENDING":
		r.Retryable = true
	}
	return r
}

// execError describes a failed or stale item.
func execError(j *journalRow) *app.Refusal {
	if j == nil {
		return nil
	}
	switch j.State {
	case "stale", "failed", "interrupted", "not_run":
	default:
		return nil
	}
	code := "exec_failed"
	switch j.State {
	case "stale":
		code = "stale"
	case "interrupted":
		code = "interrupted"
	case "not_run":
		code = "not_run"
	}
	reason := policy.ReasonCode(j.Reason)
	msg := ""
	if reason != "" {
		msg = policy.Message(reason, nil)
	}
	var res struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(j.ResultJSON, &res)
	if msg == "" || msg == string(reason) {
		switch {
		case res.Detail != "":
			msg = res.Detail
		case res.Error != "":
			msg = res.Error
		case msg == "":
			msg = "The action did not complete."
		}
	}
	return &app.Refusal{Code: code, Reason: reason, Message: msg, Details: map[string]any{"reason_code": string(reason)}}
}

func (s *Service) discordStatus(ctx context.Context, ap *approvalRow, localOnly bool) string {
	var n int
	_ = s.d.DB.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM discord_cards WHERE kind = 'approval' AND ref_id = ?", ap.ID).Scan(&n)
	switch {
	case n == 0:
		return "not_sent"
	case localOnly:
		return "info_only"
	}
	return "sent"
}

func (s *Service) viewOf(ctx context.Context, ap *approvalRow) app.ApprovalView {
	v := app.ApprovalView{ApprovalID: ap.ID, Kind: approvalKind(ap), Status: aggregateStatus(ap), Title: ap.Title,
		Source: sourceName(ap.Proposer), Reason: ap.Rationale, CardRev: ap.CardRev, Created: fromMs(ap.CreatedAt),
		Expires: fromMs(ap.ExpiresAt), IncidentID: ap.IncidentID, RunID: ap.RunID, Items: []app.ApprovalItemView{}}
	tier := ""
	anyChannel := false
	impacts := []string{}
	seenImpact := map[string]bool{}
	pending := ap.State == "pending"
	for _, it := range ap.Items {
		if tierRank(it.Tier) > tierRank(tier) {
			tier = it.Tier
		}
		if it.Privileged {
			v.Privileged = true
		}
		if it.LocalOnly || it.dec.Approver == policy.DashboardOnly {
			v.LocalOnly = true
		} else if it.State == string(policy.ItemPending) {
			anyChannel = true
		}
		v.ImpactBytes += it.ImpactBytes
		if it.disp.Impact != "" && !seenImpact[it.disp.Impact] {
			seenImpact[it.disp.Impact] = true
			impacts = append(impacts, it.disp.Impact)
		}
		iv := app.ApprovalItemView{ID: "i" + strconv.Itoa(it.Idx), Index: it.Idx, Action: it.Action, Tier: it.Tier,
			Label: it.disp.Label, Identity: it.disp.Identity, Detail: it.disp.Detail, EstBytes: it.ImpactBytes,
			Argv: it.disp.Argv, Params: it.a.Params, Status: itemStatus(ap, it), Approver: it.dec.Approver.String(),
			Reason: it.dec.Reason, Untrusted: it.disp.Untrusted}
		if iv.Argv == nil {
			iv.Argv = []string{it.Action}
		}
		if it.Reason != "" {
			iv.Reason = policy.ReasonCode(it.Reason)
		}
		if it.j != nil {
			iv.ActionID = it.j.ID
			if len(it.j.ResultJSON) > 0 && json.Valid(it.j.ResultJSON) {
				iv.Result = it.j.ResultJSON
			}
			if it.j.Reason != "" {
				iv.Reason = policy.ReasonCode(it.j.Reason)
			}
			iv.Error = execError(it.j)
		}
		iv.Undo = s.undoView(it.Action, it.j)
		if iv.Undo.Available && !v.Undo.Available {
			v.Undo = iv.Undo
		}
		if v.Undo.Recipe == "" {
			v.Undo = iv.Undo
		}
		if it.Privileged {
			v.PrivilegedOps = append(v.PrivilegedOps, it.disp.PrivArgv...)
		}
		if it.a.Flags.StopsProtected {
			v.ProtectedStops = append(v.ProtectedStops, it.dec.Hits...)
		}
		v.Items = append(v.Items, iv)
	}
	v.Tier = tier
	if len(impacts) > 0 {
		v.Impact = strings.Join(impacts, "; ")
	}
	if ap.Kind == "override" && len(ap.Items) > 0 {
		v.Refusal = refusalOf(ap.Items[0].dec)
	}
	v.Channels = app.ChannelsView{Discord: s.discordStatus(ctx, ap, v.LocalOnly && !anyChannel)}
	if ap.AnsweredVia != "" {
		via, by := ap.AnsweredVia, ap.AnsweredBy
		at := fromMs(ap.AnsweredAt)
		v.Channels.AnsweredVia, v.Channels.AnsweredAt = &via, &at
		if by != "" {
			v.Channels.AnsweredBy = &by
		}
	}
	v.ApproveChannels = []string{"dashboard"}
	if pending && anyChannel && !v.Privileged && ap.Kind != "override" {
		v.ApproveChannels = []string{"dashboard", "discord"}
	}
	v.NeedsPassword = pending && v.Privileged
	if pending && ap.Kind != "override" {
		v.AlwaysAllow = s.alwaysAllow(ap)
	}
	return v
}

// alwaysAllow offers "Always allow…" for the first pending item whose action may run under an
// automatic rule and is not local-only (§4.4), with the exact-match draft.
func (s *Service) alwaysAllow(ap *approvalRow) *app.AlwaysAllowView {
	for _, it := range ap.Items {
		if it.State != string(policy.ItemPending) || it.aerr != nil || it.LocalOnly || it.Privileged ||
			it.dec.Approver == policy.DashboardOnly || it.a.Flags.LocalOnly {
			continue
		}
		spec, ok := policy.Lookup(it.Action)
		if !ok {
			continue
		}
		scope := spec.Ruleable
		if spec.RuleableFor != nil {
			scope = spec.RuleableFor(it.a.Params, &it.a)
		}
		if scope != policy.RuleAuto {
			continue
		}
		r, rerr := policy.ExactRule(it.a, s.d.Now(), "dashboard")
		if rerr != nil {
			continue
		}
		return &app.AlwaysAllowView{Offered: true, Draft: marshalNoEscape(r)}
	}
	return &app.AlwaysAllowView{Offered: false}
}

// Approval returns one approval.
func (s *Service) Approval(ctx context.Context, approvalID string) (app.ApprovalView, error) {
	v, err := s.view(ctx, approvalID)
	if errors.Is(err, errNotFound) {
		return v, errf("not_found", "", "No approval %s.", approvalID)
	}
	return v, err
}

// Approvals lists approvals, newest first. The cursor is opaque.
func (s *Service) Approvals(ctx context.Context, f app.ApprovalFilter) ([]app.ApprovalView, string, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 25
	}
	if limit > 100 {
		limit = 100
	}
	where := []string{}
	args := []any{}
	if f.Status == "" || f.Status == "pending" {
		where = append(where, "state = 'pending'")
	}
	if f.Cursor != "" {
		at, id, ok := strings.Cut(f.Cursor, ".")
		n, err := strconv.ParseInt(at, 10, 64)
		if !ok || err != nil {
			return nil, "", errf("validation", "", "Bad cursor.")
		}
		where = append(where, "(created_at < ? OR (created_at = ? AND id < ?))")
		args = append(args, n, n, id)
	}
	q := "SELECT id, created_at FROM approvals"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, limit+1)
	rows, err := s.d.DB.R.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, "", err
	}
	type key struct {
		id string
		at int64
	}
	var keys []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.id, &k.at); err != nil {
			rows.Close()
			return nil, "", err
		}
		keys = append(keys, k)
	}
	rows.Close()
	next := ""
	if len(keys) > limit {
		keys = keys[:limit]
		last := keys[len(keys)-1]
		next = fmt.Sprintf("%d.%s", last.at, last.id)
	}
	out := make([]app.ApprovalView, 0, len(keys))
	for _, k := range keys {
		v, err := s.view(ctx, k.id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) || errors.Is(err, errNotFound) {
				continue
			}
			return nil, "", err
		}
		out = append(out, v)
	}
	return out, next, nil
}

// itemStateOf maps a journal state to the item state a caller sees.
func itemStateOf(j *journalRow) policy.ItemState {
	switch j.State {
	case "approved":
		return policy.ItemQueued
	case "started":
		return policy.ItemRunning
	}
	return policy.ItemState(j.State)
}
