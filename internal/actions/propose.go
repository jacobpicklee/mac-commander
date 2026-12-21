package actions

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/ids"
	"maccommander/internal/policy"
)

// prepItem is one requested item on its way through the pipeline.
type prepItem struct {
	idx    int // index in the request
	name   string
	a      policy.Action
	disp   Display
	op     Op
	dec    policy.Decision
	ref    *app.Refusal
	dupOf  int // >= 0: same hash as an earlier item
	cardIx int // index on the approval card
	jid    string
}

type proposeOpts struct {
	undoOf string // the journal row this proposal undoes
}

// Propose is the proposal pipeline (policy.md §2, tools.md §6).
func (s *Service) Propose(ctx context.Context, req app.ProposeRequest) (app.ProposeResult, error) {
	return s.propose(ctx, req, proposeOpts{})
}

// Preview decides without creating, running or auditing anything. Item states: approved
// (would run), pending (would ask), denied (refused, with the refusal).
func (s *Service) Preview(ctx context.Context, req app.ProposeRequest) ([]app.ItemResult, error) {
	items, whole := s.prepare(ctx, req)
	if whole != nil {
		out := make([]app.ItemResult, len(req.Items))
		for i, it := range req.Items {
			out[i] = app.ItemResult{Index: i, Action: it.Name, State: policy.ItemDenied, Refusal: whole}
		}
		return out, nil
	}
	s.resolve(ctx, items)
	p := s.proposer(req)
	st, err := s.buildState(ctx, p, stateOpts{})
	if err != nil {
		return nil, err
	}
	s.decideAll(items, p, st)
	out := make([]app.ItemResult, 0, len(items))
	for _, it := range items {
		r := app.ItemResult{Index: it.idx, Action: it.name}
		switch {
		case it.dupOf >= 0:
			r.State = policy.ItemNotRun
		case it.ref != nil:
			r.State, r.Refusal = policy.ItemDenied, it.ref
		case it.dec.Outcome == policy.Allow:
			r.State = policy.ItemApproved
		default:
			r.State = policy.ItemPending
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Service) proposer(req app.ProposeRequest) policy.Proposer {
	p := req.Proposer
	if p.Kind == policy.ByOwner {
		// Where the click came from is the actor's, never the request body's.
		p.Channel = req.Actor.Channel
		p.Loopback = req.Actor.Channel == policy.Dashboard && req.Actor.Loopback
	} else {
		p.Loopback = false
	}
	return p
}

func batchRefusal(code string, reason policy.ReasonCode, msg string) *app.Refusal {
	return &app.Refusal{Code: code, Reason: reason, Message: msg, Retryable: code == "invalid_argument",
		Details: map[string]any{"reason_code": string(reason)}}
}

// prepare is step 0 for every item: known action, canonical and valid parameters, duplicates
// collapsed, and the batch rules of tools.md §6. A non-nil refusal refuses the whole proposal.
func (s *Service) prepare(ctx context.Context, req app.ProposeRequest) ([]*prepItem, *app.Refusal) {
	if len(req.Items) == 0 {
		return nil, batchRefusal("invalid_argument", "E_INVALID_PARAMS", "A proposal needs at least one item.")
	}
	if n := s.batchLimit(); len(req.Items) > n {
		return nil, batchRefusal(policy.RefusalCode("E_BATCH_TOO_LARGE"), "E_BATCH_TOO_LARGE",
			policy.Message("E_BATCH_TOO_LARGE", map[string]string{"n": strconv.Itoa(n)}))
	}
	items := make([]*prepItem, len(req.Items))
	seen := map[[32]byte]int{}
	priv, plain := false, false
	for i, ri := range req.Items {
		it := &prepItem{idx: i, name: ri.Name, dupOf: -1, a: policy.Action{Name: ri.Name}}
		items[i] = it
		if _, ok := policy.Lookup(ri.Name); !ok {
			it.ref = &app.Refusal{Code: policy.RefusalCode("E_UNKNOWN_ACTION"), Reason: "E_UNKNOWN_ACTION",
				Message: policy.Message("E_UNKNOWN_ACTION", map[string]string{"name": ri.Name}),
				Details: map[string]any{"reason_code": "E_UNKNOWN_ACTION"}}
			continue
		}
		params := ri.Params
		if len(params) == 0 {
			params = json.RawMessage(`{}`)
		}
		a, verr := policy.Prepare(ri.Name, params, s.env)
		if verr != nil {
			it.ref = validationRefusal(verr)
			continue
		}
		it.a = a
		if j, dup := seen[a.Hash]; dup {
			it.dupOf = j
			continue
		}
		seen[a.Hash] = i
		if isPrivilegedName(a.Name) {
			priv = true
		} else {
			plain = true
		}
	}
	if priv && plain {
		return nil, batchRefusal("invalid_argument", "E_INVALID_PARAMS",
			"A privileged card holds only privileged_run items; propose the others as a separate batch.")
	}
	return items, nil
}

func validationRefusal(v *policy.ValidationError) *app.Refusal {
	d := map[string]any{"reason_code": "E_INVALID_PARAMS", "detail": v.Code}
	if v.Pointer != "" {
		d["pointer"] = v.Pointer
	}
	return &app.Refusal{Code: policy.RefusalCode("E_INVALID_PARAMS"), Reason: "E_INVALID_PARAMS",
		Message: policy.Message("E_INVALID_PARAMS", map[string]string{"detail": v.Message}), Retryable: true, Details: d}
}

// resolve runs each live item's resolver (I/O) and classifies it.
func (s *Service) resolve(ctx context.Context, items []*prepItem) {
	ready := s.protectedReady(ctx)
	for _, it := range items {
		if it.ref != nil || it.dupOf >= 0 {
			continue
		}
		if !ready {
			it.ref = &app.Refusal{Code: "busy", Message: "Commander is still working out what is protected. Try again in a moment.",
				Retryable: true, Details: map[string]any{"retry_after_s": 5}}
			continue
		}
		op, ok := s.ops.Op(it.name)
		if !ok {
			it.ref = &app.Refusal{Code: policy.RefusalCode("E_UNKNOWN_ACTION"), Reason: "E_UNKNOWN_ACTION",
				Message: policy.Message("E_UNKNOWN_ACTION", map[string]string{"name": it.name}),
				Details: map[string]any{"reason_code": "E_UNKNOWN_ACTION"}}
			continue
		}
		it.op = op
		disp, ref := resolveBounded(ctx, op, &it.a, resolveTimeout)
		if ref != nil {
			if ref.Details == nil {
				ref.Details = map[string]any{}
			}
			if ref.Reason == "" && (ref.Code == "not_allowed" || ref.Code == "invalid_argument") {
				ref.Reason = "E_INVALID_PARAMS" // a resolver check failed (orphan check, scope)
			}
			if ref.Reason != "" {
				ref.Details["reason_code"] = string(ref.Reason)
			}
			it.ref = ref
			continue
		}
		it.disp = sanitizeDisplay(disp, s.env.Home)
		policy.Classify(&it.a, s.env)
	}
}

// protectedReady waits briefly for the protected set's first computation (fail closed).
func (s *Service) protectedReady(ctx context.Context) bool {
	if s.d.Protected == nil {
		return true
	}
	for i := 0; i < 30; i++ {
		if s.d.Protected.Ready() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
	return s.d.Protected.Ready()
}

// decideAll runs Decide per live item. Bytes of earlier items in the batch count towards
// the 20 GB total of later ones (PL-10, tools.md §6).
func (s *Service) decideAll(items []*prepItem, p policy.Proposer, st policy.State) {
	var acc int64
	for _, it := range items {
		if it.ref != nil || it.dupOf >= 0 {
			continue
		}
		st2 := st
		st2.Counters.DayBytes += acc
		it.dec = policy.Decide(it.a, p, st2)
		if it.dec.Outcome == policy.Deny {
			it.ref = refusalOf(it.dec)
			continue
		}
		if it.a.Flags.Destructive {
			acc += it.a.Impact.Bytes
		}
	}
}

func (s *Service) propose(ctx context.Context, req app.ProposeRequest, o proposeOpts) (app.ProposeResult, error) {
	p := s.proposer(req)
	items, whole := s.prepare(ctx, req)
	if whole != nil {
		res := app.ProposeResult{Status: app.StatusRefused, Refusal: whole}
		for i, it := range req.Items {
			res.Items = append(res.Items, app.ItemResult{Index: i, Action: it.Name, State: policy.ItemDenied, Refusal: whole})
		}
		s.auditDecision(ctx, p, policy.Action{Name: "batch"}, policy.Decision{Reason: whole.Reason}, "refused", "", -1, nil)
		return res, nil
	}

	// TL-05: an identical pending proposal from the same session returns the existing card.
	if !req.DryRun && p.SessionID != "" {
		if id := s.findDuplicate(ctx, p.SessionID, items); id != "" {
			v, err := s.view(ctx, id)
			if err == nil {
				res := app.ProposeResult{Status: app.StatusPendingApproval, ApprovalID: id, Approval: &v, Deduplicated: true}
				for _, it := range items {
					res.Items = append(res.Items, app.ItemResult{Index: it.idx, Action: it.name, State: policy.ItemPending})
				}
				return res, nil
			}
		}
	}

	s.resolve(ctx, items)

	s.proposeMu.Lock()
	st, err := s.buildState(ctx, p, stateOpts{})
	if err != nil {
		s.proposeMu.Unlock()
		return app.ProposeResult{}, err
	}
	s.decideAll(items, p, st)

	var allowed, asks []*prepItem
	var firstRef *app.Refusal
	for _, it := range items {
		switch {
		case it.dupOf >= 0:
		case it.ref != nil:
			if firstRef == nil {
				firstRef = it.ref
			}
		case it.dec.Outcome == policy.Allow:
			allowed = append(allowed, it)
		default:
			asks = append(asks, it)
		}
	}

	if req.DryRun {
		s.proposeMu.Unlock()
		return s.dryRun(ctx, req, p, items)
	}

	now := s.d.Now()
	var apID string
	var superseded []string
	var overrideCard bool
	if len(allowed) == 0 && len(asks) == 0 {
		// Everything refused. An owner's single dashboard click on a protected target gets an
		// override card, so the dashboard can offer the one-time override (§2.1 step 3).
		live := 0
		var only *prepItem
		for _, it := range items {
			if it.dupOf < 0 {
				live++
				only = it
			}
		}
		if live == 1 && only.dec.Reason == "PROTECTED" && only.dec.Overridable && p.Kind == policy.ByOwner && p.Channel == policy.Dashboard {
			overrideCard = true
			asks = []*prepItem{only}
		}
	}

	if len(allowed) > 0 || len(asks) > 0 {
		tx, err := s.d.DB.W.BeginTx(ctx, nil)
		if err != nil {
			s.proposeMu.Unlock()
			return app.ProposeResult{}, err
		}
		if len(asks) > 0 {
			apID = ids.NewAt(ids.Approval, now)
			superseded, err = s.insertApproval(ctx, tx, apID, req, p, asks, overrideCard, now, o)
			if err != nil {
				tx.Rollback()
				s.proposeMu.Unlock()
				return app.ProposeResult{}, err
			}
		}
		for _, it := range allowed {
			it.jid = ids.NewAt(ids.Action, now)
			if err := s.insertJournal(ctx, tx, it.jid, "", -1, it.a, it.disp, p, approverFor(p, it.dec), it.dec.RuleID, automatic(it.dec), now, o.undoOf); err != nil {
				tx.Rollback()
				s.proposeMu.Unlock()
				return app.ProposeResult{}, err
			}
		}
		if err := tx.Commit(); err != nil {
			s.proposeMu.Unlock()
			return app.ProposeResult{}, err
		}
	}
	s.proposeMu.Unlock()

	// Audit every decision (after the commit: the audit writer has its own transaction).
	for _, it := range items {
		if it.dupOf >= 0 {
			continue
		}
		switch {
		case overrideCard && it.ref != nil:
			s.auditDecision(ctx, p, it.a, it.dec, "refused", apID, it.cardIx, it.ref)
		case it.ref != nil:
			s.auditDecision(ctx, p, it.a, it.dec, "refused", "", -1, it.ref)
			if strings.HasPrefix(string(it.ref.Reason), "T3_") && it.dec.Notify {
				s.notice(noticeT3Block, "warn", "Commander refused a forbidden action: "+it.ref.Message, "Audit", "#/audit", map[string]any{"reason": string(it.ref.Reason)})
			}
		case it.dec.Outcome == policy.Allow:
			s.auditDecision(ctx, p, it.a, it.dec, "allowed", "", -1, nil)
		default:
			s.auditDecision(ctx, p, it.a, it.dec, "pending", apID, it.cardIx, nil)
		}
	}
	for _, id := range superseded {
		s.publishApproval(ctx, "updated", id)
		s.checkTerminal(ctx, id)
	}
	if apID != "" {
		s.publishApproval(ctx, "created", apID)
	}

	// Run the allowed items now, in order, and wait up to 25 s (tools.md §1.5).
	var j *job
	if len(allowed) > 0 {
		j = &job{done: make(chan struct{}), session: p.SessionID}
		for _, it := range allowed {
			j.ids = append(j.ids, it.jid)
		}
		if err := s.enqueue(ctx, j); err != nil {
			return app.ProposeResult{}, err
		}
	}
	finished := true
	if j != nil {
		finished = j.wait(ctx, s.runWait)
	}
	return s.proposeResult(ctx, items, allowed, apID, overrideCard, finished, firstRef)
}

func approverFor(p policy.Proposer, d policy.Decision) string {
	switch {
	case d.Reason == "OK_RULE" || d.RuleID != "" && d.Outcome == policy.Allow && p.Kind != policy.ByOwner:
		return "rule"
	case d.Reason == "OK_AUTOPILOT":
		return "autopilot"
	case p.Kind == policy.ByOwner:
		return "owner"
	case p.Kind == policy.ByPlaybook:
		return "playbook"
	case p.Kind == policy.ByRule:
		return "rule"
	}
	return "autopilot"
}

func automatic(d policy.Decision) bool { return d.Reason == "OK_RULE" || d.Reason == "OK_AUTOPILOT" }

func (s *Service) proposeResult(ctx context.Context, items, allowed []*prepItem, apID string, overrideCard, finished bool, firstRef *app.Refusal) (app.ProposeResult, error) {
	res := app.ProposeResult{ApprovalID: apID}
	if apID != "" {
		res.Approval = s.viewPtr(ctx, apID)
	}
	done, failed, running := 0, 0, 0
	for _, it := range items {
		r := app.ItemResult{Index: it.idx, Action: it.name}
		switch {
		case it.dupOf >= 0:
			r.State = policy.ItemNotRun
			r.Result = json.RawMessage(fmt.Sprintf(`{"duplicate_of":%d}`, it.dupOf))
		case overrideCard:
			r.State, r.Refusal = policy.ItemDenied, it.ref
		case it.ref != nil:
			r.State, r.Refusal = policy.ItemDenied, it.ref
		case it.jid != "":
			r.ActionID = it.jid
			jr, err := loadJournal(ctx, s.d.DB.R, it.jid)
			if err == nil {
				r.State = itemStateOf(jr)
				if len(jr.ResultJSON) > 0 && json.Valid(jr.ResultJSON) {
					r.Result = jr.ResultJSON
				}
				switch jr.State {
				case "done":
					done++
				case "approved", "started":
					running++
				default:
					failed++
					if jr.Reason != "" {
						r.Refusal = execError(jr)
					}
				}
			}
		default:
			r.State = policy.ItemPending
		}
		res.Items = append(res.Items, r)
	}
	if len(allowed) == 1 {
		res.ActionID = allowed[0].jid
	}
	switch {
	case overrideCard:
		res.Status = app.StatusRefused
		res.Refusal = firstRef
	case apID != "":
		res.Status = app.StatusPendingApproval
	case len(allowed) == 0:
		res.Status = app.StatusRefused
		res.Refusal = firstRef
	case running > 0 || !finished:
		res.Status = app.StatusRunning
	case failed == 0:
		res.Status = app.StatusDone
	case done == 0:
		res.Status = "failed"
	default:
		res.Status = app.StatusPartial
	}
	return res, nil
}

// findDuplicate returns a pending approval of the same session whose items have exactly the
// hashes of this proposal (TL-05).
func (s *Service) findDuplicate(ctx context.Context, session string, items []*prepItem) string {
	want := []string{}
	for _, it := range items {
		if it.ref != nil {
			return "" // a refused item: let the pipeline report it
		}
		if it.dupOf < 0 {
			want = append(want, string(it.a.Hash[:]))
		}
	}
	sort.Strings(want)
	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT a.id, ai.action_hash FROM approvals a JOIN approval_items ai ON ai.approval_id = a.id
		WHERE a.state = 'pending' AND a.session_id = ? AND a.kind = 'action' ORDER BY a.created_at DESC, a.id, ai.idx`, session)
	if err != nil {
		return ""
	}
	defer rows.Close()
	got := map[string][]string{}
	var order []string
	for rows.Next() {
		var id string
		var h []byte
		if rows.Scan(&id, &h) != nil {
			return ""
		}
		if _, ok := got[id]; !ok {
			order = append(order, id)
		}
		got[id] = append(got[id], string(h))
	}
	for _, id := range order {
		hs := got[id]
		sort.Strings(hs)
		if len(hs) == len(want) && strings.Join(hs, "\x00") == strings.Join(want, "\x00") {
			return id
		}
	}
	return ""
}

// title composes the card title from daemon-written text only.
func title(asks []*prepItem, override bool) string {
	if override && len(asks) == 1 {
		l := asks[0].disp.Label
		if l == "" {
			l = asks[0].name
		}
		return "Override protection once: " + l
	}
	if len(asks) == 1 {
		if spec, ok := policy.Lookup(asks[0].name); ok && spec.Summary != nil {
			if t := spec.Summary(asks[0].a.Params, &asks[0].a); t != "" {
				return t
			}
		}
		if asks[0].disp.Label != "" {
			return asks[0].disp.Label
		}
		return asks[0].name
	}
	counts := map[string]int{}
	var order []string
	var bytes int64
	for _, it := range asks {
		l := it.disp.Label
		if l == "" {
			l = it.name
		}
		if counts[l] == 0 {
			order = append(order, l)
		}
		counts[l]++
		bytes += it.a.Impact.Bytes
	}
	parts := make([]string, 0, len(order))
	for _, l := range order {
		if counts[l] > 1 {
			parts = append(parts, fmt.Sprintf("%s ×%d", l, counts[l]))
		} else {
			parts = append(parts, l)
		}
	}
	t := strings.Join(parts, " · ")
	if bytes > 0 {
		t += fmt.Sprintf(" · frees ≈ %.1f GB", float64(bytes)/1e9)
	}
	if len(t) > 200 {
		t = fmt.Sprintf("%d actions", len(asks))
	}
	return t
}

func originChannel(c policy.Channel) string { return c.String() }

// insertApproval writes the card and its items, superseding older pending items with the
// same hashes (PL-22). It returns the approvals it changed.
func (s *Service) insertApproval(ctx context.Context, tx *sql.Tx, id string, req app.ProposeRequest, p policy.Proposer, asks []*prepItem, override bool, now time.Time, o proposeOpts) ([]string, error) {
	kind := "action"
	if override {
		kind = "override"
	}
	ttl := s.ttl()
	if override && ttl > overrideTTL {
		ttl = overrideTTL
	}
	ref := ""
	switch p.Kind {
	case policy.ByPlaybook:
		ref = p.PlaybookID
	case policy.ByRule:
		ref = p.RuleID
	}
	var incident any
	if req.IncidentID != "" {
		var one int
		if tx.QueryRowContext(ctx, "SELECT 1 FROM incidents WHERE id = ?", req.IncidentID).Scan(&one) == nil {
			incident = req.IncidentID
		}
	}
	rationale := sanitize(req.Rationale, s.env.Home, 2000)
	if _, err := tx.ExecContext(ctx, `INSERT INTO approvals(id, proposal_id, kind, state, title, rationale, proposer, proposer_ref,
		session_id, run_id, incident_id, origin_channel, unattended, card_rev, version, created_at, expires_at)
		VALUES(?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?)`,
		id, ids.NewAt(ids.Proposal, now), kind, title(asks, override), nullStr(rationale), p.Kind.String(), nullStr(ref),
		nullStr(p.SessionID), nullStr(p.RunID), incident, originChannel(p.Channel), b2i(p.Unattended),
		ms(now), ms(now.Add(ttl))); err != nil {
		return nil, err
	}
	changed := map[string]bool{}
	for i, it := range asks {
		it.cardIx = i
		tier := it.a.Tier.String()
		if it.a.Tier == policy.T3 {
			tier = "T2" // never on a card; defensive for the CHECK
		}
		var pre any
		if len(it.a.Preconds) > 0 {
			pre = string(marshalNoEscape(it.a.Preconds))
		}
		imp := int64(0)
		if it.a.Flags.Destructive {
			imp = it.a.Impact.Bytes
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO approval_items(approval_id, idx, action, action_json, action_hash, tier,
			local_only, privileged, decision_json, preconds_json, impact_bytes, state, version, updated_at, display_json, undo_of)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 1, ?, ?, ?)`,
			id, i, it.a.Name, string(encodeAction(it.a)), it.a.Hash[:], tier, b2i(it.dec.Approver == policy.DashboardOnly || it.a.Flags.LocalOnly),
			b2i(it.a.Flags.Privileged), string(encodeDecision(it.dec)), pre, imp, ms(now), string(encodeDisplay(it.disp)), nullStr(o.undoOf)); err != nil {
			return nil, err
		}
		// PL-22: the same action pending on an older card is superseded there.
		rows, err := tx.QueryContext(ctx, `SELECT ai.approval_id, ai.idx FROM approval_items ai JOIN approvals a ON a.id = ai.approval_id
			WHERE a.state = 'pending' AND ai.state = 'pending' AND ai.action_hash = ? AND a.id <> ?`, it.a.Hash[:], id)
		if err != nil {
			return nil, err
		}
		type ref struct {
			id  string
			idx int
		}
		var olds []ref
		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.id, &r.idx); err != nil {
				rows.Close()
				return nil, err
			}
			olds = append(olds, r)
		}
		rows.Close()
		for _, r := range olds {
			if _, err := tx.ExecContext(ctx, `UPDATE approval_items SET state = 'not_run', reason = 'SUPERSEDED', version = version + 1,
				updated_at = ? WHERE approval_id = ? AND idx = ? AND state = 'pending'`, ms(now), r.id, r.idx); err != nil {
				return nil, err
			}
			changed[r.id] = true
		}
	}
	var out []string
	for old := range changed {
		if _, err := tx.ExecContext(ctx, `UPDATE approvals SET card_rev = card_rev + 1, version = version + 1 WHERE id = ?`, old); err != nil {
			return nil, err
		}
		if err := finalizeIfAnswered(ctx, tx, old, "superseded", now); err != nil {
			return nil, err
		}
		out = append(out, old)
	}
	sort.Strings(out)
	return out, nil
}

// finalizeIfAnswered sets the aggregate state once no item is pending (§4.1): approved when
// any item was approved, else denied when any was denied, else cause.
func finalizeIfAnswered(ctx context.Context, tx querier, id, cause string, now time.Time) error {
	var pending, ran, denied int
	if err := tx.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM approval_items WHERE approval_id = ?1 AND state = 'pending'),
		(SELECT COUNT(*) FROM journal WHERE approval_id = ?1),
		(SELECT COUNT(*) FROM approval_items WHERE approval_id = ?1 AND state = 'denied')`, id).Scan(&pending, &ran, &denied); err != nil {
		return err
	}
	if pending > 0 {
		return nil
	}
	st := cause
	switch {
	case ran > 0:
		st = "approved"
	case denied > 0:
		st = "denied"
	}
	_, err := tx.ExecContext(ctx, `UPDATE approvals SET state = ?, version = version + 1 WHERE id = ? AND state = 'pending'`, st, id)
	return err
}

// insertJournal writes one journal row in state approved (§4.6 step 1).
func (s *Service) insertJournal(ctx context.Context, tx querier, jid, approvalID string, idx int, a policy.Action, disp Display, p policy.Proposer, approver, ruleID string, auto bool, now time.Time, undoOf string) error {
	var item any
	if idx >= 0 {
		item = idx
	}
	imp := int64(0)
	if a.Flags.Destructive {
		imp = a.Impact.Bytes
	}
	var pre any
	if len(a.Preconds) > 0 {
		pre = string(marshalNoEscape(a.Preconds))
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO journal(id, approval_id, item_idx, action, action_json, action_hash, preconds_json,
		state, step, approver, rule_id, run_id, automatic, is_kill, impact_bytes, dry_run, created_at, proposer_json, undo_of, display_json)
		VALUES(?, ?, ?, ?, ?, ?, ?, 'approved', 0, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
		jid, nullStr(approvalID), item, a.Name, string(encodeAction(a)), a.Hash[:], pre, approver, nullStr(ruleID),
		nullStr(p.RunID), b2i(auto), b2i(a.Flags.Kills), imp, ms(now), string(encodeProposer(p)), nullStr(undoOf),
		string(encodeDisplay(disp))); err != nil {
		return err
	}
	if ruleID != "" && approver == "rule" {
		if _, err := tx.ExecContext(ctx, `UPDATE rules SET fires_total = fires_total + 1, last_fired_at = ? WHERE id = ?`, ms(now), ruleID); err != nil {
			return err
		}
	}
	return nil
}

// dryRun is §8.2: validate, decide, check preconditions and plan; run nothing, ask nothing.
func (s *Service) dryRun(ctx context.Context, req app.ProposeRequest, p policy.Proposer, items []*prepItem) (app.ProposeResult, error) {
	res := app.ProposeResult{Status: app.StatusDryRun}
	live := 0
	var firstRef *app.Refusal
	for _, it := range items {
		r := app.ItemResult{Index: it.idx, Action: it.name}
		switch {
		case it.dupOf >= 0:
			r.State = policy.ItemNotRun
		case it.ref != nil:
			r.State, r.Refusal = policy.ItemDenied, it.ref
			if firstRef == nil {
				firstRef = it.ref
			}
			s.auditDecision(ctx, p, it.a, it.dec, "refused", "", -1, it.ref)
		default:
			live++
			outcome := "allowed"
			if it.dec.Outcome == policy.NeedsApproval {
				outcome = "pending"
			}
			s.auditDecision(ctx, p, it.a, it.dec, outcome, "", -1, nil)
			jr, plan, code, detail := s.planItem(ctx, it.a, it.op, it.disp, p, it.dec, "")
			r.Plan, r.ActionID = plan, jr
			if code != "" {
				r.State = policy.ItemStale
				r.Refusal = &app.Refusal{Code: "stale", Reason: code, Message: firstNonEmpty(detail, policy.Message(code, nil)),
					Details: map[string]any{"reason_code": string(code)}}
			} else {
				r.State = policy.ItemDone
				r.Result = json.RawMessage(`{"status":"would_run","dry_run":true}`)
			}
		}
		res.Items = append(res.Items, r)
	}
	if live == 0 {
		res.Status, res.Refusal = app.StatusRefused, firstRef
	}
	return res, nil
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// planItem checks preconditions, builds the plan, writes a dry-run journal row (state done,
// dry_run 1, never counted) and an exec_result audit row with outcome would_run.
func (s *Service) planItem(ctx context.Context, a policy.Action, op Op, disp Display, p policy.Proposer, d policy.Decision, existing string) (string, json.RawMessage, policy.ReasonCode, string) {
	if op == nil {
		return "", nil, "E_UNKNOWN_ACTION", ""
	}
	if code, detail := checkBounded(ctx, op, &a, resolveTimeout); code != "" {
		return "", nil, code, detail
	}
	plan, err := op.Plan(ctx, &a)
	if err != nil {
		return "", nil, "E_INVALID_PARAMS", err.Error()
	}
	if len(plan) == 0 || !json.Valid(plan) {
		plan = json.RawMessage(`{}`)
	}
	now := s.d.Now()
	result := marshalNoEscape(map[string]any{"status": "would_run", "dry_run": true, "plan": plan})
	jid := existing
	if jid == "" {
		jid = ids.NewAt(ids.Action, now)
		var pre any
		if len(a.Preconds) > 0 {
			pre = string(marshalNoEscape(a.Preconds))
		}
		if _, err := s.d.DB.W.ExecContext(ctx, `INSERT INTO journal(id, action, action_json, action_hash, preconds_json, state, approver,
			run_id, automatic, is_kill, impact_bytes, dry_run, created_at, started_at, finished_at, result_json, proposer_json, display_json)
			VALUES(?, ?, ?, ?, ?, 'done', ?, ?, 0, 0, 0, 1, ?, ?, ?, ?, ?, ?)`,
			jid, a.Name, string(encodeAction(a)), a.Hash[:], pre, approverFor(p, d), nullStr(p.RunID), ms(now), ms(now), ms(now),
			string(result), string(encodeProposer(p)), string(encodeDisplay(disp))); err != nil {
			return "", nil, "E_INVALID_PARAMS", "journal: " + err.Error()
		}
	} else {
		// executor.dry_run: an approved row is planned instead of run (§8.2).
		if _, err := s.d.DB.W.ExecContext(ctx, `UPDATE journal SET state = 'done', dry_run = 1, impact_bytes = 0, started_at = ?,
			finished_at = ?, result_json = ? WHERE id = ? AND state = 'approved'`, ms(now), ms(now), string(result), jid); err != nil {
			return "", nil, "E_INVALID_PARAMS", "journal: " + err.Error()
		}
		_, _ = s.d.DB.W.ExecContext(ctx, `UPDATE approval_items SET state = 'done', version = version + 1, updated_at = ?
			WHERE (approval_id, idx) IN (SELECT approval_id, item_idx FROM journal WHERE id = ? AND approval_id IS NOT NULL)`, ms(now), jid)
	}
	s.audit(ctx, audit.Record{Kind: "exec_result", Tier: a.Tier.String(), SessionID: p.SessionID, RunID: p.RunID,
		Proposer: proposerString(p), Channel: auditChannel(p.Channel), Action: a.Name, ActionHash: a.Hash[:], JournalID: jid,
		Outcome: "would_run", Params: a.Params, Result: result})
	return jid, plan, "", ""
}

// ---------------------------------------------------------------------------- audit helpers

func proposerString(p policy.Proposer) string {
	switch p.Kind {
	case policy.ByPlaybook:
		return "playbook:" + p.PlaybookID
	case policy.ByRule:
		return "rule:" + p.RuleID
	}
	return p.Kind.String()
}

func auditChannel(c policy.Channel) string { return c.String() }

func (s *Service) audit(ctx context.Context, r audit.Record) {
	if _, err := s.aw.Append(context.WithoutCancel(ctx), r); err != nil {
		s.log.Error("actions.audit", "kind", r.Kind, "err", err)
	}
}

func (s *Service) auditDecision(ctx context.Context, p policy.Proposer, a policy.Action, d policy.Decision, outcome, apID string, idx int, ref *app.Refusal) {
	kind := "decision"
	if strings.HasPrefix(string(d.Reason), "T3_") {
		kind = "t3_block"
	}
	r := audit.Record{Kind: kind, SessionID: p.SessionID, RunID: p.RunID, Proposer: proposerString(p),
		Channel: auditChannel(p.Channel), Action: a.Name, ApprovalID: apID, Outcome: outcome, Reason: string(d.Reason)}
	if a.Name == "batch" {
		r.Action = "" // the whole proposal was refused before any item was decided
	}
	if ref != nil && d.Reason == "" {
		r.Reason = string(ref.Reason)
	}
	if a.Name != "" && a.Name != "batch" && len(a.Params) > 0 {
		r.Tier = a.Tier.String()
		r.ActionHash = a.Hash[:]
		r.Params = a.Params
		if a.Tier == policy.T0 && outcome == "refused" && d.Reason == "" {
			r.Tier = ""
		}
	}
	if idx >= 0 {
		i := idx
		r.Item = &i
	}
	dj := encodeDecision(d)
	r.Decision = dj
	if ref != nil {
		r.Result = marshalNoEscape(map[string]any{"code": ref.Code, "reason": string(ref.Reason)})
	}
	s.audit(ctx, r)
}
