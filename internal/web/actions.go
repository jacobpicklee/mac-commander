package web

// M4 routes (dashboard.md §11.4, §11.7, §11.8): approvals, owner actions, undo, rules and the
// protected set. Everything goes through d.Actions and d.Protected; when main has not set
// them the routes answer 503 unavailable. The password endpoint is in sudo.go.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/policy"
	"maccommander/internal/state"
	"maccommander/internal/sysutil"
)

func (s *Server) actionRoutes() {
	s.route("GET /api/approvals", lvlSession, s.handleApprovals)
	s.route("GET /api/approvals/{id}", lvlSession, s.handleApproval)
	s.route("POST /api/approvals/{id}", lvlSession, s.handleAnswer)
	s.route("POST /api/approvals/{id}/sudo", lvlSession, s.handleSudo)
	s.route("POST /api/actions", lvlSession, s.handleActions)
	s.route("POST /api/storage/clean", lvlSession, s.handleStorageClean)
	s.route("GET /api/processes/{pid}", lvlSession, s.handleProcess)

	s.route("GET /api/audit", lvlSession, s.handleAudit)
	s.route("GET /api/audit/{id}", lvlSession, s.handleAuditRow)
	s.route("POST /api/audit/{id}/undo", lvlSession, s.handleUndo)

	s.route("GET /api/rules", lvlSession, s.handleRules)
	s.route("POST /api/rules", lvlSession, s.handleRuleSave)
	s.route("PUT /api/rules/{id}", lvlSession, s.handleRuleSave)
	s.route("POST /api/rules/{id}/accept", lvlSession, s.handleRuleAccept)
	s.route("POST /api/rules/{id}/reject", lvlSession, s.handleRuleReject)
	s.route("POST /api/rules/{id}/enabled", lvlSession, s.handleRuleEnabled)

	s.route("GET /api/protected", lvlSession, s.handleProtected)
	s.route("POST /api/protected/links/{id}", lvlSession, s.handleProtectedLink)
	s.route("POST /api/protected/manual", lvlSession, s.handleProtectedAdd)
	s.route("DELETE /api/protected/manual/{id}", lvlSession, s.handleProtectedRemove)
}

const (
	maxItems     = 25 // policy limits.batch_items
	ruleBodyMax  = 16 << 10
	actionBodyMx = 32 << 10
)

// ---- shared helpers ----

func (s *Server) needActions(w http.ResponseWriter) bool {
	if s.d.Actions == nil {
		writeErr(w, 503, "unavailable", "Actions are not running.")
		return false
	}
	return true
}

func (s *Server) needProtected(w http.ResponseWriter) bool {
	if s.d.Protected == nil {
		writeErr(w, 503, "unavailable", "The protected set is not running.")
		return false
	}
	return true
}

// sessionRef is the session's public id: the first 8 bytes of its hash, as on the Security
// page. The cookie value itself never leaves the session table.
func sessionRef(se *session) string { return hex.EncodeToString(se.idHash[:8]) }

// actor is who clicked: the dashboard, this session, and whether the request came in on the
// loopback listener (not through Tailscale Serve, policy.md §2.4).
func (s *Server) actor(r *http.Request, se *session) app.Actor {
	return app.Actor{Channel: policy.Dashboard, ID: sessionRef(se), Loopback: s.channelOf(r) == chLoopback}
}

// owner is the Proposer of a dashboard click. loopback is whether the request reached
// 127.0.0.1 directly: with policy.local_only_loopback a local-only click from the tailnet
// becomes a card that only a loopback session can approve (AUTH-21).
func owner(confirmed, loopback bool) policy.Proposer {
	return policy.Proposer{Kind: policy.ByOwner, Channel: policy.Dashboard, Confirmed: confirmed, Loopback: loopback}
}

// localOnlyRefused enforces policy.local_only_loopback for dashboard-only answers.
func (s *Server) localOnlyRefused(w http.ResponseWriter, r *http.Request) bool {
	if s.d.Cfg.Policy.LocalOnlyLoopback && s.channelOf(r) != chLoopback {
		writeErr(w, 403, "local_only", "This can be approved only on this Mac (policy.local_only_loopback).")
		return true
	}
	return false
}

// parseItems maps card item ids ("i0", "i2"; bare indexes are accepted too) to indexes.
func parseItems(in []string) ([]int, bool) {
	if in == nil {
		return nil, true
	}
	if len(in) > maxItems*2 {
		return nil, false
	}
	out := make([]int, 0, len(in))
	seen := map[int]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		v = strings.TrimPrefix(v, "i")
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 999 || seen[n] || v == "" || v[0] == '+' || v[0] == '-' {
			return nil, false
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, true
}

// codeStatus maps app.ActionError codes to dashboard.md §11.1 statuses and wire codes.
var codeStatus = map[string]struct {
	status int
	code   string
}{
	"already_answered":  {409, "already_answered"},
	"stale_card":        {409, "stale_card"},
	"stale":             {409, "stale"},
	"expired":           {409, "expired"},
	"paused":            {409, "paused"},
	"busy":              {409, "busy"},
	"undo_unavailable":  {409, "undo_unavailable"},
	"already_undone":    {409, "already_undone"},
	"invalid_state":     {409, "wrong_state"},
	"wrong_state":       {409, "wrong_state"},
	"refused_policy":    {409, "refused_policy"},
	"local_only":        {403, "local_only"},
	"not_admin":         {403, "not_admin"},
	"protected":         {403, "protected"},
	"stepup_required":   {403, "stepup_required"},
	"wrong_password":    {401, "wrong_password"},
	"privileged_locked": {423, "privileged_locked"},
	"validation":        {422, "validation"},
	"invalid_argument":  {422, "validation"},
	"rule_not_allowed":  {422, "rule_not_allowed"},
	"not_found":         {404, "not_found"},
	"rate_limited":      {429, "rate_limited"},
	"etag_mismatch":     {412, "etag_mismatch"},
	"sudo_timeout":      {504, "sudo_timeout"},
	"sudo_no_password":  {403, "sudo_no_password"},
	"computing":         {503, "computing"},
	"unavailable":       {503, "unavailable"},
}

// errDoc is an error response that may carry the current approval (409 already_answered
// "body has the approval") or the refused proposal result.
type errDoc struct {
	Error    apiError           `json:"error"`
	Approval *app.ApprovalView  `json:"approval,omitempty"`
	Result   *app.ProposeResult `json:"result,omitempty"`
}

// writeActionErr writes the response for an Actions error.
func (s *Server) writeActionErr(w http.ResponseWriter, what string, err error) {
	var ae *app.ActionError
	if !errors.As(err, &ae) {
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			writeErr(w, 503, "unavailable", "Timed out.")
		case errors.Is(err, os.ErrNotExist), errors.Is(err, sql.ErrNoRows):
			writeErr(w, 404, "not_found", "Not found.")
		case errors.Is(err, app.ErrPaused):
			writeErr(w, 409, "paused", "Commander is paused.")
		default:
			internalErr(w, s.log, what, err)
		}
		return
	}
	m, ok := codeStatus[ae.Code]
	if !ok {
		m.status, m.code = 409, ae.Code
	}
	detail := map[string]any{}
	for k, v := range ae.Details {
		detail[k] = v
	}
	if ae.Reason != "" {
		detail["reason"] = ae.Reason
	}
	if ae.Approval != nil {
		detail["approval"] = ae.Approval
	}
	msg := ae.Message
	if msg == "" {
		msg = strings.ReplaceAll(m.code, "_", " ")
	}
	doc := errDoc{Error: apiError{Code: m.code, Message: msg, Detail: detail}, Approval: ae.Approval}
	if m.status == 429 {
		w.Header().Set("Retry-After", "60")
	}
	writeJSON(w, m.status, doc)
}

// refusalHTTP maps a proposal refusal (tools.md §1.4 codes) to a status and wire code.
func refusalHTTP(code string) (int, string) {
	switch code {
	case "protected":
		return 403, "protected"
	case "invalid_argument":
		return 422, "validation"
	case "not_found":
		return 404, "not_found"
	case "paused":
		return 409, "paused"
	case "rate_limited":
		return 429, "rate_limited"
	case "privileged_locked":
		return 423, "privileged_locked"
	}
	return 409, "refused_policy"
}

// writeProposal answers a Propose or Undo call (dashboard.md §11.4): 200 with the result
// (status done | pending_approval | partial | dry_run), 202 while running, and an error status
// when every item was refused.
func (s *Server) writeProposal(w http.ResponseWriter, r *http.Request, res app.ProposeResult, err error, extra map[string]any) {
	if err != nil {
		s.writeActionErr(w, "propose", err)
		return
	}
	if res.Approval == nil && res.ApprovalID != "" {
		// A refusal that made an override approval (or a card the executor returned by id
		// only): send the card so the client can open it without a second round trip.
		if v, aerr := s.d.Actions.Approval(r.Context(), res.ApprovalID); aerr == nil {
			res.Approval = &v
		}
	}
	if res.Items == nil {
		res.Items = []app.ItemResult{}
	}
	if res.Status == app.StatusRefused {
		ref := res.Refusal
		if ref == nil {
			for _, it := range res.Items {
				if it.Refusal != nil {
					ref = it.Refusal
					break
				}
			}
		}
		if ref == nil {
			ref = &app.Refusal{Code: "not_allowed", Message: "Refused by policy."}
		}
		st, code := refusalHTTP(ref.Code)
		detail := map[string]any{"refusal": ref}
		writeJSON(w, st, errDoc{Error: apiError{Code: code, Message: ref.Message, Detail: detail}, Approval: res.Approval, Result: &res})
		return
	}
	status := 200
	if res.Status == app.StatusRunning {
		status = 202
	}
	if len(extra) == 0 {
		writeJSON(w, status, res)
		return
	}
	// Merge extra keys next to the result's own fields.
	b, mErr := json.Marshal(res)
	if mErr != nil {
		internalErr(w, s.log, "propose result", mErr)
		return
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	for k, v := range extra {
		raw, _ := json.Marshal(v)
		m[k] = raw
	}
	writeJSON(w, status, m)
}

// ---- approvals ----

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.needActions(w) {
		return
	}
	q := r.URL.Query()
	st := q.Get("status")
	switch st {
	case "":
		st = "pending"
	case "pending", "all":
	default:
		writeErrField(w, 422, "validation", "status must be pending or all.", "status")
		return
	}
	cursor := q.Get("cursor")
	if len(cursor) > 128 {
		writeErrField(w, 422, "validation", "Bad cursor.", "cursor")
		return
	}
	items, next, err := s.d.Actions.Approvals(r.Context(), app.ApprovalFilter{Status: st, Cursor: cursor, Limit: pageLimit(q.Get("limit"))})
	if err != nil {
		s.writeActionErr(w, "approvals", err)
		return
	}
	if items == nil {
		items = []app.ApprovalView{}
	}
	var nx any
	if next != "" {
		nx = next
	}
	writeJSON(w, 200, map[string]any{"items": items, "next": nx})
}

func validApprovalID(id string) bool {
	if !strings.HasPrefix(id, "apr_") || len(id) > 64 {
		return false
	}
	for i := 4; i < len(id); i++ {
		if c := id[i]; !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return len(id) > 4
}

func (s *Server) approvalID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !validApprovalID(id) {
		writeErr(w, 404, "not_found", "No such approval.")
		return "", false
	}
	return id, true
}

func (s *Server) handleApproval(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.needActions(w) {
		return
	}
	id, ok := s.approvalID(w, r)
	if !ok {
		return
	}
	ap, err := s.d.Actions.Approval(r.Context(), id)
	if err != nil {
		s.writeActionErr(w, "approval", err)
		return
	}
	writeJSON(w, 200, ap)
}

type answerBody struct {
	Decision string   `json:"decision"`
	Items    []string `json:"items"`
	CardRev  int      `json:"card_rev"`
	Always   *struct {
		Draft json.RawMessage `json:"draft"`
	} `json:"always"`
	Override   bool   `json:"override"`
	Passphrase string `json:"passphrase"` // the dashboard passphrase (step-up), only with override
}

// handleAnswer is POST /api/approvals/{id}: approve or deny. No password is accepted here
// (PL-06): a "password" field is an unknown field and the request is refused as bad JSON.
func (s *Server) handleAnswer(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	id, ok := s.approvalID(w, r)
	if !ok {
		return
	}
	var b answerBody
	if !readJSON(w, r, 8<<10, &b) {
		return
	}
	req := app.AnswerRequest{ApprovalID: id, CardRev: b.CardRev, Actor: s.actor(r, se)}
	switch b.Decision {
	case "approve":
		req.Verdict = policy.Approve
	case "deny":
		req.Verdict = policy.DenyVerdict
	default:
		writeErrField(w, 422, "validation", "decision must be approve or deny.", "decision")
		return
	}
	if b.CardRev < 0 {
		writeErrField(w, 422, "validation", "card_rev must not be negative.", "card_rev")
		return
	}
	items, ok := parseItems(b.Items)
	if !ok {
		writeErrField(w, 422, "validation", `items are card item ids such as "i0".`, "items")
		return
	}
	req.Items = items
	if b.Always != nil {
		if req.Verdict != policy.Approve || b.Override {
			writeErrField(w, 422, "validation", "always goes only with a plain approve.", "always")
			return
		}
		req.Verdict = policy.AlwaysAllow
		req.RuleDraft = b.Always.Draft
	}
	if b.Passphrase != "" && !b.Override {
		writeErrField(w, 422, "validation", "passphrase goes only with override.", "passphrase")
		return
	}
	if b.Override {
		if req.Verdict != policy.Approve {
			writeErrField(w, 422, "validation", "override goes only with approve.", "override")
			return
		}
		if s.localOnlyRefused(w, r) {
			return
		}
		// §5.6: the override needs a fresh step-up. A passphrase in the body is checked like
		// POST /api/stepup and starts a step-up window; otherwise the session's window counts.
		if b.Passphrase != "" {
			if !s.stepUp(r.Context(), w, r, se, b.Passphrase) {
				return
			}
		} else if !se.steppedUp(s.d.Now()) {
			writeErr(w, 403, "stepup_required", "Enter your passphrase again to continue.")
			return
		}
		req.Override = true
	}
	ap, err := s.d.Actions.Answer(r.Context(), req)
	if err != nil {
		s.writeActionErr(w, "answer", err)
		return
	}
	writeJSON(w, 200, ap)
}

// stepUp verifies the passphrase and opens the session's step-up window (AUTH-17). It writes
// the error response itself.
func (s *Server) stepUp(ctx context.Context, w http.ResponseWriter, r *http.Request, se *session, pass string) bool {
	if !s.checkSecret(ctx, w, r, se.channel, pass, "stepup_fail") {
		return false
	}
	until := s.d.Now().Add(stepupTTL).UnixMilli()
	if _, err := s.d.DB.W.ExecContext(ctx, `UPDATE web_sessions SET stepup_until = ? WHERE id_hash = ?`, until, se.idHash[:]); err != nil {
		internalErr(w, s.log, "stepup", err)
		return false
	}
	se.stepup = until
	s.event(ctx, "stepup_ok", se.channel, identityOf(r, se.channel), uaHint(r.UserAgent()))
	return true
}

// ---- owner actions ----

type actionBody struct {
	Tool       string             `json:"tool"`
	Name       string             `json:"name"` // alias of tool (the catalog name)
	Params     json.RawMessage    `json:"params"`
	Items      []app.ProposedItem `json:"items"` // a batch instead of tool+params
	Reason     string             `json:"reason"`
	Confirmed  bool               `json:"confirmed"` // the UI's confirm step for a T2 click
	IncidentID string             `json:"incident_id"`
}

func validName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		if c := n[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func isObject(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return strings.HasPrefix(t, "{") && json.Valid(raw)
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// handleActions is POST /api/actions: an owner click, proposed exactly like a Claude call. A
// click is not an approval of a T2 action (dashboard.md §11.4).
func (s *Server) handleActions(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	var b actionBody
	if !readJSON(w, r, actionBodyMx, &b) {
		return
	}
	items := b.Items
	if len(items) == 0 {
		name := b.Tool
		if name == "" {
			name = b.Name
		}
		if len(b.Params) == 0 {
			b.Params = json.RawMessage(`{}`)
		}
		items = []app.ProposedItem{{Name: name, Params: b.Params}}
	} else if b.Tool != "" || b.Name != "" || len(b.Params) > 0 {
		writeErrField(w, 422, "validation", "Send either tool and params, or items.", "items")
		return
	}
	if len(items) > maxItems {
		writeErrField(w, 422, "validation", "At most 25 items.", "items")
		return
	}
	for _, it := range items {
		if !validName(it.Name) {
			writeErrField(w, 422, "validation", "Unknown action name.", "tool")
			return
		}
		if !isObject(it.Params) {
			writeErrField(w, 422, "validation", "params must be an object.", "params")
			return
		}
	}
	act := s.actor(r, se)
	req := app.ProposeRequest{Items: items, Rationale: clip(b.Reason, 500), Proposer: owner(b.Confirmed, act.Loopback),
		IncidentID: clip(b.IncidentID, 64), Actor: act}
	res, err := s.d.Actions.Propose(r.Context(), req)
	s.writeProposal(w, r, res, err, nil)
}

// handleStorageClean is POST /api/storage/clean: storage_clean as an owner proposal. With
// dry_run it returns the plan as {"preview":{groups,total_bytes,refused}} and runs nothing.
func (s *Server) handleStorageClean(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	var b struct {
		CategoryIDs []string `json:"category_ids"`
		ItemIDs     []string `json:"item_ids"`
		DryRun      bool     `json:"dry_run"`
		Reason      string   `json:"reason"`
		Confirmed   bool     `json:"confirmed"`
		IncidentID  string   `json:"incident_id"`
	}
	if !readJSON(w, r, 16<<10, &b) {
		return
	}
	if len(b.CategoryIDs) < 1 || len(b.CategoryIDs) > 10 {
		writeErrField(w, 422, "validation", "Choose 1 to 10 categories.", "category_ids")
		return
	}
	if len(b.ItemIDs) > 50 {
		writeErrField(w, 422, "validation", "At most 50 items.", "item_ids")
		return
	}
	reason := clip(strings.TrimSpace(b.Reason), 500)
	if reason == "" {
		reason = "Cleaned from the Storage page"
	}
	p := map[string]any{"category_ids": b.CategoryIDs, "reason": reason}
	if len(b.ItemIDs) > 0 {
		p["item_ids"] = b.ItemIDs
	}
	params, _ := json.Marshal(p)
	act := s.actor(r, se)
	req := app.ProposeRequest{Items: []app.ProposedItem{{Name: "storage_clean", Params: params}}, Rationale: reason,
		Proposer: owner(b.Confirmed, act.Loopback), IncidentID: clip(b.IncidentID, 64), Actor: act, DryRun: b.DryRun}
	res, err := s.d.Actions.Propose(r.Context(), req)
	if err != nil || res.Status != app.StatusDryRun {
		s.writeProposal(w, r, res, err, nil)
		return
	}
	s.writeProposal(w, r, res, nil, map[string]any{"preview": cleanPreview(res.Items)})
}

type previewGroup struct {
	ID    string   `json:"id"`
	Bytes int64    `json:"bytes"`
	Paths []string `json:"paths"`
	Tier  string   `json:"tier"`
}

// cleanPreview turns dry-run plans into the Storage page's preview (dashboard.md §11.4).
// The plan is the executor's (tools.md storage_clean dry_run: bytes, items, excluded).
func cleanPreview(items []app.ItemResult) map[string]any {
	groups := []previewGroup{}
	refused := []any{}
	var total int64
	for _, it := range items {
		if it.Refusal != nil {
			refused = append(refused, map[string]any{"id": it.Action, "code": it.Refusal.Code, "reason": it.Refusal.Reason, "message": it.Refusal.Message})
			continue
		}
		var pl struct {
			Bytes          int64    `json:"bytes"`
			EstimatedBytes int64    `json:"estimated_bytes"`
			Tier           string   `json:"tier"`
			Paths          []string `json:"paths"`
			Items          []struct {
				ItemID     string `json:"item_id"`
				CategoryID string `json:"category_id"`
				Bytes      int64  `json:"bytes"`
				CleanTier  string `json:"clean_tier"`
				Path       string `json:"path"`
			} `json:"items"`
			Excluded []json.RawMessage `json:"excluded"`
		}
		_ = json.Unmarshal(it.Plan, &pl)
		var sum int64
		for _, x := range pl.Items {
			id := x.CategoryID
			if id == "" {
				id = x.ItemID
			}
			g := previewGroup{ID: id, Bytes: x.Bytes, Paths: []string{}, Tier: x.CleanTier}
			if x.Path != "" {
				g.Paths = append(g.Paths, x.Path)
			}
			groups = append(groups, g)
			sum += x.Bytes
		}
		b := pl.Bytes
		if b == 0 {
			b = pl.EstimatedBytes
		}
		if len(pl.Items) == 0 {
			paths := pl.Paths
			if paths == nil {
				paths = []string{}
			}
			groups = append(groups, previewGroup{ID: it.Action, Bytes: b, Paths: paths, Tier: pl.Tier})
		}
		if b == 0 {
			b = sum
		}
		total += b
		for _, x := range pl.Excluded {
			refused = append(refused, x)
		}
	}
	return map[string]any{"groups": groups, "total_bytes": total, "refused": refused}
}

// ---- process detail (GET /api/processes/{pid}?start=) ----

func (s *Server) handleProcess(w http.ResponseWriter, r *http.Request, se *session) {
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil || pid <= 0 {
		writeErr(w, 404, "not_found", "No such process.")
		return
	}
	start := r.URL.Query().Get("start")
	all, _ := s.d.State.Procs()
	byPID := make(map[int]int, len(all))
	idx := -1
	for i := range all {
		byPID[all[i].PID] = i
		if all[i].PID == pid && (start == "" || all[i].Start == start) {
			idx = i
		}
	}
	if idx < 0 {
		writeErr(w, 404, "not_found", "That process has already exited.")
		return
	}
	p := all[idx]
	type link struct {
		PID  int    `json:"pid"`
		Name string `json:"name"`
	}
	chain := []link{}
	for cur, n := p.PPID, 0; cur > 1 && n < 8; n++ {
		j, ok := byPID[cur]
		if !ok {
			break
		}
		chain = append(chain, link{all[j].PID, all[j].Name})
		cur = all[j].PPID
	}
	bundle := bundleOf(p.Path)
	out := map[string]any{
		"pid": p.PID, "start": p.Start, "name": p.Name, "path": p.Path, "bundle_id": nilIfEmpty(bundle),
		"signature": nil, "parent_chain": chain, "started": p.Start, "threads": p.Threads, "ports": []int{},
		"cpu": p.CPU, "mem": p.Mem, "protected": p.Protected, "uid": p.UID,
	}
	acts, props := s.processActions(r.Context(), r, se, p, bundle)
	out["actions"], out["proposals"] = acts, props
	writeJSON(w, 200, out)
}

// bundleOf returns the bundle id when exe is an app's main executable (X.app/Contents/MacOS/x).
func bundleOf(exe string) string {
	i := strings.LastIndex(exe, ".app/Contents/MacOS/")
	if i < 0 || strings.Contains(exe[i+len(".app/Contents/MacOS/"):], "/") {
		return ""
	}
	plist := exe[:i+4] + "/Contents/Info.plist"
	if fi, err := os.Stat(plist); err != nil || fi.Size() > 1<<20 {
		return ""
	}
	b, err := os.ReadFile(plist)
	if err != nil {
		return ""
	}
	m, err := sysutil.ParsePlistDict(b)
	if err != nil {
		return ""
	}
	id, _ := m["CFBundleIdentifier"].(string)
	if len(id) > 255 {
		return ""
	}
	return id
}

// processActions previews Quit and Force quit for one process with one Preview call, so the
// detail panel shows only buttons that would run or ask (dashboard.md §4.4). Apps quit
// through app_quit / app_force_quit; other processes get process_signal TERM / KILL.
func (s *Server) processActions(ctx context.Context, r *http.Request, se *session, p state.Proc, bundle string) (map[string]string, map[string]app.ProposedItem) {
	const why = "From the Processes page"
	var quit, force app.ProposedItem
	if bundle != "" {
		bp, _ := json.Marshal(map[string]any{"bundle_id": bundle, "reason": why})
		quit = app.ProposedItem{Name: "app_quit", Params: bp}
		force = app.ProposedItem{Name: "app_force_quit", Params: bp}
	} else {
		tp, _ := json.Marshal(map[string]any{"pid": p.PID, "start_time": p.Start, "sig": "TERM", "reason": why})
		kp, _ := json.Marshal(map[string]any{"pid": p.PID, "start_time": p.Start, "sig": "KILL", "reason": why})
		quit = app.ProposedItem{Name: "process_signal", Params: tp}
		force = app.ProposedItem{Name: "process_signal", Params: kp}
	}
	props := map[string]app.ProposedItem{"quit": quit, "force_quit": force}
	acts := map[string]string{"quit": "unknown", "force_quit": "unknown"}
	if s.d.Actions == nil {
		return map[string]string{"quit": "unavailable", "force_quit": "unavailable"}, props
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	act := s.actor(r, se)
	res, err := s.d.Actions.Preview(ctx, app.ProposeRequest{Items: []app.ProposedItem{quit, force}, Rationale: why,
		Proposer: owner(false, act.Loopback), Actor: act})
	if err != nil {
		return acts, props
	}
	for i, k := range []string{"quit", "force_quit"} {
		if i >= len(res) {
			break
		}
		switch it := res[i]; {
		case it.Refusal != nil:
			acts[k] = "refused"
		case it.State == policy.ItemPending:
			acts[k] = "needs_approval"
		default:
			acts[k] = "allowed"
		}
	}
	return acts, props
}

// ---- audit (GET /api/audit, GET /api/audit/{id}, POST /api/audit/{id}/undo) ----

type auditUndo struct {
	Available  bool    `json:"available"`
	Recipe     string  `json:"recipe,omitempty"`
	State      string  `json:"state"` // none | available | used | expired
	Password   bool    `json:"password,omitempty"`
	ValidUntil *string `json:"valid_until"`
	UndoneAt   *string `json:"undone_at"`
}

type auditRow struct {
	ID         string          `json:"id"`
	TS         string          `json:"ts"`
	Kind       string          `json:"kind"`
	Session    *string         `json:"session"`
	Tool       string          `json:"tool"`
	Target     string          `json:"target"`
	Tier       *string         `json:"tier"`
	Decision   string          `json:"decision"`
	Reason     string          `json:"reason,omitempty"`
	ApprovedBy string          `json:"approved_by"`
	Channel    *string         `json:"channel"`
	ApprovalID *string         `json:"approval_id"`
	JournalID  *string         `json:"journal_id"`
	Params     json.RawMessage `json:"params"`
	Result     json.RawMessage `json:"result"`
	Undo       auditUndo       `json:"undo"`
	Privileged bool            `json:"privileged"`
	Override   bool            `json:"override"`
	Answer     json.RawMessage `json:"answer,omitempty"`
	DecisionJS json.RawMessage `json:"decision_detail,omitempty"`
}

var undoWords = map[string]string{
	"relaunch": "Relaunch the app", "quit": "Quit the app again", "put_back": "Put back from the Trash",
	"restore_plist": "Restore the startup item and load it", "disable": "Disable it again",
	"restore_setting": "Restore the previous setting", "priv_restore": "Restore from quarantine (needs your admin password)",
	"reinstall": "Reinstall with Homebrew",
}

const auditCols = `a.seq, a.at, a.kind, a.tier, a.session_id, a.proposer, a.channel, a.action, a.approval_id, a.journal_id,
	a.outcome, a.reason, a.params, a.result, a.answer, a.decision, j.undo_state, j.undo_json, j.undo_valid_until`

func (s *Server) scanAudit(rows interface{ Scan(...any) error }, full bool) (auditRow, int64, error) {
	var seq, at int64
	var kind string
	var tier, sess, prop, ch, action, appr, jid, outcome, reason, params, result, answer, decision, ustate, ujson sql.NullString
	var uvalid sql.NullInt64
	if err := rows.Scan(&seq, &at, &kind, &tier, &sess, &prop, &ch, &action, &appr, &jid, &outcome, &reason,
		&params, &result, &answer, &decision, &ustate, &ujson, &uvalid); err != nil {
		return auditRow{}, 0, err
	}
	x := auditRow{ID: audit.ID(at, seq), TS: isoMs(at), Kind: kind, Tool: kind, Decision: outcome.String, Reason: reason.String}
	if action.Valid && action.String != "" {
		x.Tool = action.String
	}
	nstr := func(v sql.NullString) *string {
		if !v.Valid {
			return nil
		}
		s := v.String
		return &s
	}
	x.Tier, x.Session, x.Channel, x.ApprovalID, x.JournalID = nstr(tier), nstr(sess), nstr(ch), nstr(appr), nstr(jid)
	switch p := prop.String; {
	case p == "owner":
		x.ApprovedBy = "you"
	case strings.HasPrefix(p, "rule"):
		x.ApprovedBy = "rule"
	case p == "":
		x.ApprovedBy = "commander"
	default:
		x.ApprovedBy = strings.SplitN(p, ":", 2)[0]
	}
	x.Privileged = strings.HasPrefix(x.Tool, "privileged_run.") || strings.HasPrefix(x.Tool, "priv.")
	x.Override = kind == "protected_override"
	if params.Valid {
		x.Params = json.RawMessage(params.String)
		x.Target = targetOf(x.Params)
	}
	if result.Valid {
		x.Result = json.RawMessage(result.String)
	}
	if full {
		if answer.Valid {
			x.Answer = json.RawMessage(answer.String)
		}
		if decision.Valid {
			x.DecisionJS = json.RawMessage(decision.String)
		}
	}
	x.Undo.State = "none"
	if ustate.Valid {
		x.Undo.State = ustate.String
		var rc struct {
			Kind     string `json:"kind"`
			Password bool   `json:"password"`
			Note     string `json:"note"`
		}
		if ujson.Valid {
			_ = json.Unmarshal([]byte(ujson.String), &rc)
		}
		x.Undo.Recipe = undoWords[rc.Kind]
		if x.Undo.Recipe == "" {
			x.Undo.Recipe = rc.Note
		}
		x.Undo.Password = rc.Password
		if uvalid.Valid {
			x.Undo.ValidUntil = isoPtr(uvalid.Int64)
		}
		valid := !uvalid.Valid || uvalid.Int64 > s.d.Now().UnixMilli()
		x.Undo.Available = ustate.String == "available" && valid && kind == "exec_result"
		if ustate.String == "available" && !valid {
			x.Undo.State = "expired"
		}
	}
	return x, seq, nil
}

// targetOf picks a display target from canonical params.
func targetOf(params json.RawMessage) string {
	var m map[string]any
	if json.Unmarshal(params, &m) != nil {
		return ""
	}
	for _, k := range []string{"bundle_id", "label", "path", "paths", "category_ids", "pid", "id", "op"} {
		switch v := m[k].(type) {
		case string:
			return clip(v, 200)
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		case []any:
			var parts []string
			for _, e := range v {
				if s, ok := e.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				return clip(strings.Join(parts, ", "), 200)
			}
		}
	}
	return ""
}

func likeEsc(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, _ *session) {
	q := r.URL.Query()
	var before int64
	if v := q.Get("cursor"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErrField(w, 422, "validation", "Bad cursor.", "cursor")
			return
		}
		before = n
	}
	limit := pageLimit(q.Get("limit"))
	sqlq := `SELECT ` + auditCols + ` FROM audit a LEFT JOIN journal j ON j.id = a.journal_id WHERE (? = 0 OR a.seq < ?)`
	args := []any{before, before}
	if q.Get("reads") != "1" {
		sqlq += ` AND NOT (a.kind = 'tool_call' AND COALESCE(a.tier,'T0') IN ('T0','T1-read'))`
	}
	if v := clip(q.Get("q"), 100); v != "" {
		sqlq += ` AND (a.action LIKE ? ESCAPE '\' OR a.params LIKE ? ESCAPE '\' OR a.reason LIKE ? ESCAPE '\')`
		e := likeEsc(v)
		args = append(args, e, e, e)
	}
	if v := clip(q.Get("tool"), 64); v != "" {
		sqlq += ` AND a.action = ?`
		args = append(args, v)
	}
	if v := clip(q.Get("decision"), 32); v != "" {
		switch v {
		case "auto":
			sqlq += ` AND a.proposer LIKE 'rule%'`
		case "approved":
			sqlq += ` AND a.outcome IN ('approved','allowed','done')`
		default:
			sqlq += ` AND a.outcome = ?`
			args = append(args, v)
		}
	}
	for _, p := range []struct{ k, col string }{{"since", ">="}, {"until", "<"}} {
		if v := q.Get(p.k); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeErrField(w, 422, "validation", p.k+" is an RFC 3339 time.", p.k)
				return
			}
			sqlq += ` AND a.at ` + p.col + ` ?`
			args = append(args, t.UnixMilli())
		}
	}
	sqlq += ` ORDER BY a.seq DESC LIMIT ?`
	args = append(args, limit+1)
	rows, err := s.d.DB.R.QueryContext(r.Context(), sqlq, args...)
	if err != nil {
		internalErr(w, s.log, "audit", err)
		return
	}
	defer rows.Close()
	items := make([]auditRow, 0, limit)
	var lastSeq int64
	more := false
	for rows.Next() {
		if len(items) >= limit {
			more = true
			break
		}
		x, seq, err := s.scanAudit(rows, false)
		if err != nil {
			internalErr(w, s.log, "audit", err)
			return
		}
		lastSeq = seq
		items = append(items, x)
	}
	if err := rows.Err(); err != nil {
		internalErr(w, s.log, "audit", err)
		return
	}
	var nx any
	if more {
		nx = strconv.FormatInt(lastSeq, 10)
	}
	writeJSON(w, 200, map[string]any{"items": items, "next": nx})
}

// auditSeq resolves an aud_ id to its seq, checking the time part too.
func (s *Server) auditSeq(ctx context.Context, id string) (int64, bool) {
	seq, at, err := audit.ParseID(id)
	if err != nil {
		return 0, false
	}
	var got int64
	if s.d.DB.R.QueryRowContext(ctx, `SELECT at FROM audit WHERE seq = ?`, seq).Scan(&got) != nil || got != at {
		return 0, false
	}
	return seq, true
}

func (s *Server) handleAuditRow(w http.ResponseWriter, r *http.Request, _ *session) {
	seq, ok := s.auditSeq(r.Context(), r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "not_found", "No such audit row.")
		return
	}
	row := s.d.DB.R.QueryRowContext(r.Context(), `SELECT `+auditCols+` FROM audit a LEFT JOIN journal j ON j.id = a.journal_id WHERE a.seq = ?`, seq)
	x, _, err := s.scanAudit(row, true)
	if err != nil {
		s.sourceErr(w, "audit row", err)
		return
	}
	writeJSON(w, 200, x)
}

func validJournalID(id string) bool {
	return strings.HasPrefix(id, "act_") && len(id) == 30 && validApprovalID("apr_"+id[4:])
}

// handleUndo is POST /api/audit/{id}/undo. id is the audit row's aud_ id (its journal_id
// names the action) or the act_ journal id itself (an approval card's item). The body is {}:
// a privileged undo comes back pending_approval and is approved through the sudo endpoint.
func (s *Server) handleUndo(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	var b struct{}
	if !readJSON(w, r, 1<<10, &b) {
		return
	}
	id := r.PathValue("id")
	jid := ""
	switch {
	case validJournalID(id):
		jid = id
	case strings.HasPrefix(id, "aud_"):
		seq, ok := s.auditSeq(r.Context(), id)
		if !ok {
			writeErr(w, 404, "not_found", "No such audit row.")
			return
		}
		var j sql.NullString
		if err := s.d.DB.R.QueryRowContext(r.Context(), `SELECT journal_id FROM audit WHERE seq = ?`, seq).Scan(&j); err != nil {
			s.sourceErr(w, "undo", err)
			return
		}
		if !j.Valid || !validJournalID(j.String) {
			writeErr(w, 409, "undo_unavailable", "This row is not an action that can be undone.")
			return
		}
		jid = j.String
	default:
		writeErr(w, 404, "not_found", "No such action.")
		return
	}
	res, err := s.d.Actions.Undo(r.Context(), jid, s.actor(r, se))
	s.writeProposal(w, r, res, err, map[string]any{"undo_of": id, "journal_id": jid})
}

// ---- rules (dashboard.md §11.8, adapted to app.RuleView) ----
//
// GET /api/rules returns {"rules":[RuleView…],"dialog_rules":[RuleView…],"proposals":[RuleView…]}
// with an ETag. A RuleView is policy.Rule plus status, fires_total, last_fired_at and
// created_at: the rule's action is match.action, its mode is effect, its expiry expires_at
// and its hit count fires_total (dashboard.md's tool / mode / expires / hits).

func rulesETag(rs []app.RuleView) string {
	b, _ := json.Marshal(rs)
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:8]) + `"`
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.needActions(w) {
		return
	}
	rs, err := s.d.Actions.Rules(r.Context())
	if err != nil {
		s.writeActionErr(w, "rules", err)
		return
	}
	out := struct {
		Rules       []app.RuleView `json:"rules"`
		DialogRules []app.RuleView `json:"dialog_rules"`
		Proposals   []app.RuleView `json:"proposals"`
	}{[]app.RuleView{}, []app.RuleView{}, []app.RuleView{}}
	for _, x := range rs {
		switch {
		case x.Status == "proposed":
			out.Proposals = append(out.Proposals, x)
		case x.Match.Action == "dialog_respond":
			out.DialogRules = append(out.DialogRules, x)
		default:
			out.Rules = append(out.Rules, x)
		}
	}
	w.Header().Set("ETag", rulesETag(rs))
	writeJSON(w, 200, out)
}

func validRuleID(id string) bool {
	return strings.HasPrefix(id, "rule_") && len(id) <= 64 && validApprovalID("apr_"+id[5:])
}

// handleRuleSave is POST /api/rules (create) and PUT /api/rules/{id} (edit), through
// Actions.SaveRule. Editing needs a passphrase entered within 5 minutes (sign-in or step-up)
// and honours If-Match against the GET /api/rules ETag.
func (s *Server) handleRuleSave(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	id := r.PathValue("id")
	if r.Method == http.MethodPut && !validRuleID(id) {
		writeErr(w, 404, "not_found", "No such rule.")
		return
	}
	now := s.d.Now()
	if !se.steppedUp(now) && now.UnixMilli()-se.created > stepupTTL.Milliseconds() {
		writeErr(w, 403, "stepup_required", "Enter your passphrase again to change rules.")
		return
	}
	var body map[string]json.RawMessage
	if !readJSONLoose(w, r, ruleBodyMax, &body) {
		return
	}
	if body == nil {
		writeErr(w, 400, "bad_json", "A rule object is required.")
		return
	}
	delete(body, "id")
	if id != "" {
		body["id"], _ = json.Marshal(id)
	}
	if im := r.Header.Get("If-Match"); im != "" {
		rs, err := s.d.Actions.Rules(r.Context())
		if err != nil {
			s.writeActionErr(w, "rules", err)
			return
		}
		if im != rulesETag(rs) {
			writeErr(w, 412, "etag_mismatch", "Rules changed. Review and save again.")
			return
		}
	}
	raw, _ := json.Marshal(body)
	rv, err := s.d.Actions.SaveRule(r.Context(), raw, s.actor(r, se))
	if err != nil {
		s.writeActionErr(w, "save rule", err)
		return
	}
	status := 200
	if id == "" {
		status = 201
	}
	writeJSON(w, status, rv)
}

// readJSONLoose is readJSON without DisallowUnknownFields, for documents another package
// validates (rule bodies).
func readJSONLoose(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	err := dec.Decode(v)
	if err == nil {
		if _, err2 := dec.Token(); err2 != io.EOF {
			err = errors.New("trailing data")
		}
	}
	if err == nil || errors.Is(err, io.EOF) {
		return true
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeErr(w, 413, "too_large", "Request body too large.")
	} else {
		writeErr(w, 400, "bad_json", "Request body is not valid JSON for this endpoint.")
	}
	return false
}

func (s *Server) ruleID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !validRuleID(id) {
		writeErr(w, 404, "not_found", "No such rule.")
		return "", false
	}
	return id, true
}

func (s *Server) handleRuleAccept(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	id, ok := s.ruleID(w, r)
	if !ok {
		return
	}
	var b struct {
		Edits json.RawMessage `json:"edits"`
	}
	if !readJSON(w, r, ruleBodyMax, &b) {
		return
	}
	if len(b.Edits) > 0 && !isObject(b.Edits) {
		writeErrField(w, 422, "validation", "edits must be an object.", "edits")
		return
	}
	rv, err := s.d.Actions.AcceptRule(r.Context(), id, b.Edits, s.actor(r, se))
	if err != nil {
		s.writeActionErr(w, "accept rule", err)
		return
	}
	writeJSON(w, 200, rv)
}

func (s *Server) handleRuleReject(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	id, ok := s.ruleID(w, r)
	if !ok {
		return
	}
	var b struct{}
	if !readJSON(w, r, 1<<10, &b) {
		return
	}
	if err := s.d.Actions.RejectRule(r.Context(), id, s.actor(r, se)); err != nil {
		s.writeActionErr(w, "reject rule", err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) handleRuleEnabled(w http.ResponseWriter, r *http.Request, se *session) {
	if !s.needActions(w) {
		return
	}
	id, ok := s.ruleID(w, r)
	if !ok {
		return
	}
	var b struct {
		Enabled *bool `json:"enabled"`
	}
	if !readJSON(w, r, 1<<10, &b) {
		return
	}
	if b.Enabled == nil {
		writeErrField(w, 422, "validation", "enabled is required.", "enabled")
		return
	}
	rv, err := s.d.Actions.SetRuleEnabled(r.Context(), id, *b.Enabled, s.actor(r, se))
	if err != nil {
		s.writeActionErr(w, "rule enabled", err)
		return
	}
	writeJSON(w, 200, rv)
}

// ---- protected (dashboard.md §11.3, §11.8) ----

// protErr maps a ProtectedSource error.
func (s *Server) protErr(w http.ResponseWriter, what string, err error) {
	var ae *app.ActionError
	switch {
	case errors.As(err, &ae):
		s.writeActionErr(w, what, err)
	case errors.Is(err, os.ErrNotExist), errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "not_found", "No such entry.")
	case errors.Is(err, os.ErrPermission):
		writeErr(w, 403, "protected", "This entry is computed and can't be removed here.")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 503, "unavailable", "Timed out.")
	default:
		writeErr(w, 422, "validation", clip(err.Error(), 200))
	}
}

// protID accepts "pe_12", "ps_12" or "12".
func protID(v string) (int64, bool) {
	if i := strings.LastIndexByte(v, '_'); i >= 0 {
		v = v[i+1:]
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil && n > 0
}

func (s *Server) handleProtected(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.needProtected(w) {
		return
	}
	if !s.d.Protected.Ready() {
		writeErr(w, 503, "computing", "The protected set is still being computed.")
		return
	}
	raw, err := s.d.Protected.List(r.Context())
	if err != nil {
		s.protErr(w, "protected", err)
		return
	}
	s.writeRaw(w, raw)
}

func (s *Server) handleProtectedLink(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.needProtected(w) {
		return
	}
	id, ok := protID(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "not_found", "No such suggestion.")
		return
	}
	var b struct {
		Decision string `json:"decision"`
	}
	if !readJSON(w, r, 1<<10, &b) {
		return
	}
	if b.Decision != "confirm" && b.Decision != "ignore" {
		writeErrField(w, 422, "validation", "decision must be confirm or ignore.", "decision")
		return
	}
	raw, err := s.d.Protected.SetLinkDecision(r.Context(), id, b.Decision)
	if err != nil {
		s.protErr(w, "protected link", err)
		return
	}
	s.writeRaw(w, raw)
}

func (s *Server) handleProtectedAdd(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.needProtected(w) {
		return
	}
	var b struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}
	if !readJSON(w, r, 4<<10, &b) {
		return
	}
	if b.Kind != "bundle" && b.Kind != "path" && b.Kind != "launch_label" {
		writeErrField(w, 422, "validation", "kind must be bundle, path or launch_label.", "kind")
		return
	}
	b.Value = strings.TrimSpace(b.Value)
	if b.Value == "" || len(b.Value) > 1024 || strings.ContainsAny(b.Value, "\x00\n\r") {
		writeErrField(w, 422, "validation", "Enter a value.", "value")
		return
	}
	raw, err := s.d.Protected.AddManual(r.Context(), b.Kind, b.Value)
	if err != nil {
		s.protErr(w, "protected add", err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(201)
	_, _ = w.Write(raw)
	_, _ = w.Write([]byte("\n"))
}

func (s *Server) handleProtectedRemove(w http.ResponseWriter, r *http.Request, _ *session) {
	if !s.needProtected(w) {
		return
	}
	id, ok := protID(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "not_found", "No such entry.")
		return
	}
	if err := s.d.Protected.RemoveManual(r.Context(), id); err != nil {
		s.protErr(w, "protected remove", err)
		return
	}
	w.WriteHeader(204)
}
