package actions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/ids"
	"maccommander/internal/policy"
)

// Rules (policy.md §6, data.md §3.7). Every change writes a rule_change audit row and a
// rule_versions row.

const maxOpenRuleProposals = 5 // tools.md rule_propose

type ruleRow struct {
	ID, Name, Status, Effect, Source, CreatedVia, ApprovalID, SessionID, InvalidReason string
	Version                                                                            int
	Body                                                                               []byte
	CreatedAt, UpdatedAt, AcceptedAt, ExpiresAt, LastFiredAt                           int64
	FiresTotal                                                                         int
}

const ruleCols = `id, name, status, effect, source, created_via, COALESCE(approval_id,''), COALESCE(session_id,''),
	COALESCE(invalid_reason,''), version, body_json, created_at, updated_at, COALESCE(accepted_at,0),
	COALESCE(expires_at,0), COALESCE(last_fired_at,0), fires_total`

func scanRule(sc interface{ Scan(...any) error }) (*ruleRow, error) {
	var r ruleRow
	var body string
	err := sc.Scan(&r.ID, &r.Name, &r.Status, &r.Effect, &r.Source, &r.CreatedVia, &r.ApprovalID, &r.SessionID,
		&r.InvalidReason, &r.Version, &body, &r.CreatedAt, &r.UpdatedAt, &r.AcceptedAt, &r.ExpiresAt, &r.LastFiredAt, &r.FiresTotal)
	r.Body = []byte(body)
	return &r, err
}

// rule decodes the stored body and fills the server-set fields.
func (r *ruleRow) rule() policy.Rule {
	var pr policy.Rule
	_ = json.Unmarshal(r.Body, &pr)
	pr.ID, pr.Version, pr.Enabled = r.ID, r.Version, r.Status == "active"
	pr.Name = r.Name
	pr.Effect = r.Effect
	if r.ExpiresAt > 0 {
		t := fromMs(r.ExpiresAt)
		pr.ExpiresAt = &t
	} else {
		pr.ExpiresAt = nil
	}
	prov := &policy.RuleProvenance{Source: r.Source, ApprovalID: r.ApprovalID, SessionID: r.SessionID, CreatedVia: r.CreatedVia}
	if r.AcceptedAt > 0 {
		t := fromMs(r.AcceptedAt)
		prov.AcceptedAt = &t
	}
	pr.Provenance = prov
	return pr
}

func (r *ruleRow) view() app.RuleView {
	v := app.RuleView{Rule: r.rule(), Status: r.Status, InvalidReason: r.InvalidReason, FiresTotal: r.FiresTotal,
		CreatedAt: fromMs(r.CreatedAt)}
	if r.LastFiredAt > 0 {
		t := fromMs(r.LastFiredAt)
		v.LastFiredAt = &t
	}
	return v
}

// ruleBody is what goes into body_json: the rule without its server-set fields.
func ruleBody(r policy.Rule) []byte {
	r.ID, r.Provenance, r.Version = "", nil, 0
	return marshalNoEscape(r)
}

func (s *Service) loadRules(ctx context.Context, q querier, where string, args ...any) ([]*ruleRow, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+ruleCols+" FROM rules "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ruleRow
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) loadRule(ctx context.Context, q querier, id string) (*ruleRow, error) {
	r, err := scanRule(q.QueryRowContext(ctx, "SELECT "+ruleCols+" FROM rules WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	return r, err
}

// activeRules loads the active rules for State, re-validating each (§6.4). A rule that is past
// its expiry becomes expired; one that no longer validates becomes invalid, with a notice.
func (s *Service) activeRules(ctx context.Context, now time.Time) ([]policy.Rule, error) {
	rows, err := s.loadRules(ctx, s.d.DB.R, "WHERE status = 'active'")
	if err != nil {
		return nil, err
	}
	all := make([]policy.Rule, len(rows))
	for i, r := range rows {
		all[i] = r.rule()
	}
	var out []policy.Rule
	var view policy.ProtectedView = emptyView{}
	if s.d.Protected != nil {
		if v := s.d.Protected.View(); v != nil {
			view = v
		}
	}
	for i, r := range rows {
		if r.ExpiresAt > 0 && r.ExpiresAt <= ms(now) {
			s.setRuleStatus(ctx, r, "expired", "", "system")
			continue
		}
		others := make([]policy.Rule, 0, len(all)-1)
		others = append(others, all[:i]...)
		others = append(others, all[i+1:]...)
		if rerr := policy.ValidateRule(all[i], policy.RuleContext{Now: now, Env: s.env, Protected: view,
			Existing: others, CreatedVia: r.CreatedVia}); rerr != nil {
			s.setRuleStatus(ctx, r, "invalid", rerr.Code+": "+rerr.Message, "system")
			s.notice(noticeRuleInvalid, "warn", "A rule was turned off because it is no longer valid: "+rerr.Code+".",
				"Rules", "#/rules", map[string]any{"rule_id": r.ID})
			continue
		}
		out = append(out, all[i])
	}
	return out, nil
}

// setRuleStatus changes only the status (expiry, invalidation), with a version row and audit.
func (s *Service) setRuleStatus(ctx context.Context, r *ruleRow, status, invalid, by string) {
	now := ms(s.d.Now())
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE rules SET status = ?, invalid_reason = ?, version = version + 1, updated_at = ?
		WHERE id = ? AND status = ?`, status, nullStr(invalid), now, r.ID, r.Status); err != nil {
		return
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO rule_versions(rule_id, version, body_json, status, effect, changed_at, changed_by)
		VALUES(?, ?, ?, ?, ?, ?, ?)`, r.ID, r.Version+1, string(r.Body), status, r.Effect, now, by); err != nil {
		return
	}
	if tx.Commit() != nil {
		return
	}
	s.auditRule(ctx, r.ID, status, by, r.Body, invalid)
}

func (s *Service) ruleCtx(ctx context.Context, via string, accepting bool, exclude string) policy.RuleContext {
	var view policy.ProtectedView = emptyView{}
	if s.d.Protected != nil {
		if v := s.d.Protected.View(); v != nil {
			view = v
		}
	}
	rc := policy.RuleContext{Now: s.d.Now(), Env: s.env, Protected: view, CreatedVia: via, Accepting: accepting}
	if rows, err := s.loadRules(ctx, s.d.DB.R, "WHERE status IN ('active','disabled','proposed')"); err == nil {
		for _, r := range rows {
			if r.ID != exclude {
				rc.Existing = append(rc.Existing, r.rule())
			}
		}
	}
	return rc
}

func ruleErr(e *policy.RuleError) error {
	return &app.ActionError{Code: "validation", Reason: policy.ReasonCode(e.Code), Message: e.Message,
		Details: map[string]any{"code": e.Code}}
}

func ownerOnly(by app.Actor) error {
	if by.Channel != policy.Dashboard {
		return errf("local_only", "WRONG_CHANNEL", "Rules are edited in the dashboard.")
	}
	return nil
}

// insertRule stores a new rule (inside tx) with version 1.
func insertRule(ctx context.Context, tx querier, r policy.Rule, status, source, via, approvalID, sessionID, by string, now int64, accepted bool) error {
	var exp, acc any
	if r.ExpiresAt != nil {
		exp = ms(*r.ExpiresAt)
	}
	if accepted {
		acc = now
	}
	body := string(ruleBody(r))
	if _, err := tx.ExecContext(ctx, `INSERT INTO rules(id, version, name, status, effect, body_json, source, created_via,
		approval_id, session_id, created_at, updated_at, accepted_at, expires_at) VALUES(?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Name, status, r.Effect, body, source, via, nullStr(approvalID), nullStr(sessionID), now, now, acc, exp); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO rule_versions(rule_id, version, body_json, status, effect, changed_at, changed_by)
		VALUES(?, 1, ?, ?, ?, ?, ?)`, r.ID, body, status, r.Effect, now, by)
	return err
}

func (s *Service) auditRule(ctx context.Context, id, outcome, by string, body []byte, note string) {
	res := map[string]any{"rule_id": id, "status": outcome}
	if note != "" {
		res["note"] = note
	}
	ch := by
	switch by {
	case "dashboard", "discord":
	default:
		ch = "internal"
	}
	proposer := "owner"
	switch by {
	case "claude":
		proposer = "claude"
	case "system":
		proposer = "system"
	}
	rec := audit.Record{Kind: "rule_change", Proposer: proposer, Channel: ch, Outcome: outcome,
		Result: marshalNoEscape(res)}
	if len(body) > 0 {
		rec.Params = body
	}
	if _, err := s.aw.Append(ctx, rec); err != nil {
		s.log.Error("actions.audit", "kind", "rule_change", "err", err)
	}
}

// ProposeRule stores Claude's rule disabled, status proposed (POL-03). Provenance and enabled
// come from the server, never from the body (PI-26).
func (s *Service) ProposeRule(ctx context.Context, body json.RawMessage, p policy.Proposer) (app.RuleView, error) {
	r, rerr := policy.ParseRule(body, s.ruleCtx(ctx, "claude", false, ""))
	if rerr != nil {
		return app.RuleView{}, ruleErr(rerr)
	}
	var open int
	if err := s.d.DB.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM rules WHERE status = 'proposed'").Scan(&open); err != nil {
		return app.RuleView{}, err
	}
	if open >= maxOpenRuleProposals {
		return app.RuleView{}, errf("validation", "RATE_RUN_PENDING", "%d rule proposals are already waiting for the owner.", open)
	}
	now := ms(s.d.Now())
	r.ID = ids.NewAt(ids.Rule, s.d.Now())
	r.Enabled = false
	r.Provenance, r.Version = nil, 0
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return app.RuleView{}, err
	}
	defer tx.Rollback()
	if err := insertRule(ctx, tx, r, "proposed", "claude_proposal", "claude", "", p.SessionID, "claude", now, false); err != nil {
		return app.RuleView{}, err
	}
	if err := tx.Commit(); err != nil {
		return app.RuleView{}, err
	}
	s.auditRule(ctx, r.ID, "proposed", "claude", ruleBody(r), "")
	row, err := s.loadRule(ctx, s.d.DB.R, r.ID)
	if err != nil {
		return app.RuleView{}, err
	}
	return row.view(), nil
}

// Rules lists every rule that is not rejected, newest first.
func (s *Service) Rules(ctx context.Context) ([]app.RuleView, error) {
	rows, err := s.loadRules(ctx, s.d.DB.R, "WHERE status <> 'rejected' ORDER BY created_at DESC, id DESC LIMIT 500")
	if err != nil {
		return nil, err
	}
	now := ms(s.d.Now())
	out := make([]app.RuleView, 0, len(rows))
	for _, r := range rows {
		v := r.view()
		if v.Status == "active" && r.ExpiresAt > 0 && r.ExpiresAt <= now {
			v.Status = "expired"
			v.Enabled = false
		}
		out = append(out, v)
	}
	return out, nil
}

// SaveRule creates a rule, or edits one when body carries the id of an existing rule
// (dashboard only).
func (s *Service) SaveRule(ctx context.Context, body json.RawMessage, by app.Actor) (app.RuleView, error) {
	if err := ownerOnly(by); err != nil {
		return app.RuleView{}, err
	}
	var hdr struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &hdr)
	var existing *ruleRow
	if hdr.ID != "" {
		r, err := s.loadRule(ctx, s.d.DB.R, hdr.ID)
		if err != nil {
			return app.RuleView{}, errf("not_found", "", "No rule %s.", hdr.ID)
		}
		existing = r
	}
	exclude := ""
	if existing != nil {
		exclude = existing.ID
	}
	r, rerr := policy.ParseRule(body, s.ruleCtx(ctx, "dashboard", existing != nil && existing.Status == "proposed", exclude))
	if rerr != nil {
		return app.RuleView{}, ruleErr(rerr)
	}
	now := ms(s.d.Now())
	status := "disabled"
	if r.Enabled {
		status = "active"
	}
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return app.RuleView{}, err
	}
	defer tx.Rollback()
	if existing == nil {
		r.ID = ids.NewAt(ids.Rule, s.d.Now())
		if err := insertRule(ctx, tx, r, status, "settings", "dashboard", "", "", "dashboard", now, true); err != nil {
			return app.RuleView{}, err
		}
	} else {
		if existing.Status == "proposed" {
			status = "proposed" // a proposal is edited, then accepted with AcceptRule
		}
		r.ID = existing.ID
		var exp any
		if r.ExpiresAt != nil {
			exp = ms(*r.ExpiresAt)
		}
		body := string(ruleBody(r))
		if _, err := tx.ExecContext(ctx, `UPDATE rules SET version = version + 1, name = ?, status = ?, effect = ?, body_json = ?,
			updated_at = ?, expires_at = ?, invalid_reason = NULL WHERE id = ?`, r.Name, status, r.Effect, body, now, exp, r.ID); err != nil {
			return app.RuleView{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO rule_versions(rule_id, version, body_json, status, effect, changed_at, changed_by)
			VALUES(?, ?, ?, ?, ?, ?, 'dashboard')`, r.ID, existing.Version+1, body, status, r.Effect, now); err != nil {
			return app.RuleView{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return app.RuleView{}, err
	}
	s.auditRule(ctx, r.ID, status, "dashboard", ruleBody(r), "")
	row, err := s.loadRule(ctx, s.d.DB.R, r.ID)
	if err != nil {
		return app.RuleView{}, err
	}
	return row.view(), nil
}

// AcceptRule activates Claude's proposal (dashboard only, POL-03), optionally with edits.
func (s *Service) AcceptRule(ctx context.Context, ruleID string, edits json.RawMessage, by app.Actor) (app.RuleView, error) {
	if err := ownerOnly(by); err != nil {
		return app.RuleView{}, errf("local_only", "RULE_E_PROVENANCE", "Claude's proposals can only be accepted by you in the dashboard.")
	}
	row, err := s.loadRule(ctx, s.d.DB.R, ruleID)
	if err != nil {
		return app.RuleView{}, errf("not_found", "", "No rule %s.", ruleID)
	}
	if row.Status != "proposed" {
		return app.RuleView{}, errf("invalid_state", "", "Only proposed rules can be accepted; this one is %s.", row.Status)
	}
	rc := s.ruleCtx(ctx, "dashboard", true, row.ID)
	var r policy.Rule
	if len(edits) > 0 && string(edits) != "null" {
		var rerr *policy.RuleError
		if r, rerr = policy.ParseRule(edits, rc); rerr != nil {
			return app.RuleView{}, ruleErr(rerr)
		}
	} else {
		r = row.rule()
		if rerr := policy.ValidateRule(r, rc); rerr != nil {
			return app.RuleView{}, ruleErr(rerr)
		}
	}
	now := s.d.Now()
	if r.ExpiresAt == nil {
		d := s.d.Cfg.Policy.RuleDefaultExpiry.Duration
		if d <= 0 {
			d = 30 * 24 * time.Hour
		}
		t := now.Add(d).UTC()
		r.ExpiresAt = &t
	}
	r.ID, r.Enabled = row.ID, true
	body := string(ruleBody(r))
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return app.RuleView{}, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE rules SET version = version + 1, name = ?, status = 'active', effect = ?, body_json = ?,
		updated_at = ?, accepted_at = ?, expires_at = ?, invalid_reason = NULL WHERE id = ? AND status = 'proposed'`,
		r.Name, r.Effect, body, ms(now), ms(now), ms(*r.ExpiresAt), r.ID)
	if err != nil {
		return app.RuleView{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return app.RuleView{}, errf("invalid_state", "", "The rule changed meanwhile.")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO rule_versions(rule_id, version, body_json, status, effect, changed_at, changed_by)
		VALUES(?, ?, ?, 'active', ?, ?, 'dashboard')`, r.ID, row.Version+1, body, r.Effect, ms(now)); err != nil {
		return app.RuleView{}, err
	}
	if err := tx.Commit(); err != nil {
		return app.RuleView{}, err
	}
	s.auditRule(ctx, r.ID, "active", "dashboard", []byte(body), "accepted")
	row, err = s.loadRule(ctx, s.d.DB.R, r.ID)
	if err != nil {
		return app.RuleView{}, err
	}
	return row.view(), nil
}

// RejectRule rejects a proposal, or retires any rule (dashboard only).
func (s *Service) RejectRule(ctx context.Context, ruleID string, by app.Actor) error {
	if err := ownerOnly(by); err != nil {
		return err
	}
	row, err := s.loadRule(ctx, s.d.DB.R, ruleID)
	if err != nil {
		return errf("not_found", "", "No rule %s.", ruleID)
	}
	if row.Status == "rejected" {
		return nil
	}
	s.setRuleStatus(ctx, row, "rejected", "", "dashboard")
	return nil
}

// SetRuleEnabled turns an accepted rule on or off. Turning it on re-validates it.
func (s *Service) SetRuleEnabled(ctx context.Context, ruleID string, enabled bool, by app.Actor) (app.RuleView, error) {
	row, err := s.loadRule(ctx, s.d.DB.R, ruleID)
	if err != nil {
		return app.RuleView{}, errf("not_found", "", "No rule %s.", ruleID)
	}
	// Turning a rule off is stricter, so any owner channel may do it ("Revoke", U33); turning
	// one on is the dashboard's.
	if enabled {
		if err := ownerOnly(by); err != nil {
			return app.RuleView{}, err
		}
	}
	switch row.Status {
	case "proposed":
		return app.RuleView{}, errf("invalid_state", "RULE_E_PROVENANCE", "Accept the proposal first.")
	case "rejected":
		return app.RuleView{}, errf("invalid_state", "", "The rule was rejected.")
	}
	target := "disabled"
	if enabled {
		target = "active"
		r := row.rule()
		r.Enabled = true
		if rerr := policy.ValidateRule(r, s.ruleCtx(ctx, row.CreatedVia, false, row.ID)); rerr != nil {
			return app.RuleView{}, ruleErr(rerr)
		}
		if row.ExpiresAt > 0 && row.ExpiresAt <= ms(s.d.Now()) {
			return app.RuleView{}, errf("validation", "RULE_E_EXPIRY", "The rule has expired; edit its expiry first.")
		}
	}
	if row.Status != target {
		s.setRuleStatus(ctx, row, target, "", by.Channel.String())
	}
	row, err = s.loadRule(ctx, s.d.DB.R, ruleID)
	if err != nil {
		return app.RuleView{}, err
	}
	return row.view(), nil
}
