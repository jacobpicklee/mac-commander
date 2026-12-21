package tools

// The M4 act tools (tools.md §3, §4, §6). Each builds an app.ProposeRequest, hands it to
// app.Actions (the policy engine and executor) and maps the app.ProposeResult to the
// tools.md envelope. Nothing here decides anything: the registry only validates the call's
// shape, enforces the per-run limits (tools.md §1.9) and translates.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// Common schema fragments ($defs of tools.md §2, inlined).
const (
	reasonProp   = `"reason":{"type":"string","minLength":3,"maxLength":300}`
	incidentProp = `"incident_id":{"type":"string","pattern":"^inc_[0-9A-HJKMNP-TV-Z]{26}$"}`
	bundleDef    = `{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"}`
	labelDef     = `{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$"}`
	pathDef      = `{"type":"string","minLength":2,"maxLength":1024,"pattern":"^(/|~/)"}`
	pidDef       = `{"type":"integer","minimum":2,"maximum":99999}`
	tsDef        = `{"type":"string","format":"date-time"}`
	qtnDef       = `{"type":"string","pattern":"^qtn_[0-9A-HJKMNP-TV-Z]{26}$"}`
)

// actTools returns the M4 act tools, the privileged tool and the batch tool.
func (r *Registry) actTools() []*Tool {
	return []*Tool{
		r.appLaunch(), r.appQuit(), r.appForceQuit(), r.processSignal(), r.storageClean(),
		r.filesTrash(), r.startupDisable(), r.startupEnable(), r.privilegedRun(), r.proposeBatch(),
	}
}

func (r *Registry) act(name, title, tier, desc, schema string) *Tool {
	return &Tool{
		Name: name, Title: title, Tier: tier, Act: true, Description: desc, Schema: json.RawMessage(schema),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) { return r.runAct(ctx, cc, name, a) },
	}
}

func (r *Registry) appLaunch() *Tool {
	return r.act("app_launch", "Launch an app", "T1",
		"Launch an installed app by bundle id. Use when the owner asks to open something or a fix needs an app running. May need approval.",
		`{"type":"object","additionalProperties":false,"required":["bundle_id","reason"],"properties":{
  "bundle_id":`+bundleDef+`,
  "background":{"type":"boolean","default":false,"description":"Do not bring it to the front."},
  `+reasonProp+`,`+incidentProp+`}}`)
}

func (r *Registry) appQuit() *Tool {
	return r.act("app_quit", "Quit an app", "T1",
		"Ask an app to quit normally. Never discards unsaved work: if a save prompt appears, it stops and tells the owner. Use for idle apps and memory pressure. For a hung app use app_force_quit. May need approval.",
		`{"type":"object","additionalProperties":false,"required":["bundle_id","reason"],"properties":{
  "bundle_id":`+bundleDef+`,
  "timeout_s":{"type":"integer","minimum":1,"maximum":30,"default":10},
  `+reasonProp+`,`+incidentProp+`}}`)
}

func (r *Registry) appForceQuit() *Tool {
	return r.act("app_force_quit", "Force-quit an app", "T2",
		"Force-quit an app that is hung or ignored a normal quit. Unsaved work in it is lost. Use only after app_quit failed or the app is not responding. Needs approval.",
		`{"type":"object","additionalProperties":false,"required":["bundle_id","reason"],"properties":{
  "bundle_id":`+bundleDef+`,
  `+reasonProp+`,`+incidentProp+`}}`)
}

func (r *Registry) processSignal() *Tool {
	return r.act("process_signal", "Signal a process", "T2",
		"Send TERM or KILL to one process by pid. Use for a runaway process that has no app to quit. Pass start_time from processes_top or process_inspect. Needs approval. Root-owned processes need privileged_run.",
		`{"type":"object","additionalProperties":false,"required":["pid","start_time","sig","reason"],"properties":{
  "pid":`+pidDef+`,
  "start_time":`+tsDef+`,
  "sig":{"enum":["TERM","KILL"]},
  `+reasonProp+`,`+incidentProp+`}}`)
}

func (r *Registry) storageClean() *Tool {
	return r.act("storage_clean", "Clean storage categories", "T2",
		"Clean categories from storage_reclaimable: the Homebrew cache and regenerable caches (T1), or language and build caches and app leftovers (T2). Protected and blocked items are skipped. Use dry_run first for a plan. May need approval. For snapshots use privileged_run.",
		`{"type":"object","additionalProperties":false,"required":["category_ids","reason"],"properties":{
  "category_ids":{"type":"array","minItems":1,"maxItems":10,"uniqueItems":true,"items":{"enum":`+categoryEnum+`}},
  "item_ids":{"type":"array","maxItems":50,"uniqueItems":true,"items":{"type":"string","pattern":"^it_[0-9a-f]{8}$"},
    "description":"Only these items. Required for app_leftovers (each confirmed by the owner), ml_models, large_old_files, ios_backups."},
  "dry_run":{"type":"boolean","default":false,"description":"Return the plan. Creates no approval."},
  `+reasonProp+`,`+incidentProp+`}}`)
}

func (r *Registry) filesTrash() *Tool {
	return r.act("files_trash", "Move files to the Trash", "T2",
		"Move files or folders under the home folder to the Trash. Use for specific things the owner agreed to remove. It frees no space until the Trash is emptied. Not for caches (storage_clean). Needs approval.",
		`{"type":"object","additionalProperties":false,"required":["paths","reason"],"properties":{
  "paths":{"type":"array","minItems":1,"maxItems":50,"uniqueItems":true,"items":`+pathDef+`},
  `+reasonProp+`,`+incidentProp+`}}`)
}

func (r *Registry) startupDisable() *Tool {
	return r.act("startup_disable", "Disable a startup item", "T2",
		"Stop and disable a user LaunchAgent or login item. The plist is quarantined, not deleted, so it can be restored. Use for orphaned or unwanted startup items. System-level items need privileged_run. Needs approval.",
		`{"type":"object","additionalProperties":false,"required":["label","reason"],"properties":{
  "label":`+labelDef+`,
  "scope":{"enum":["user_agent","login_item"],"default":"user_agent"},
  `+reasonProp+`,`+incidentProp+`}}`)
}

func (r *Registry) startupEnable() *Tool {
	return r.act("startup_enable", "Re-enable a startup item", "T2",
		"Re-enable a startup item. Use to undo a disable the owner regrets. Items Commander disabled are T1; any other item is T2. May need approval.",
		`{"type":"object","additionalProperties":false,"required":["label","reason"],"properties":{
  "label":`+labelDef+`,
  "quarantine_id":`+qtnDef+`,
  `+reasonProp+`,`+incidentProp+`}}`)
}

// ---- privileged_run --------------------------------------------------------------------

// privOps lists the ops (policy.md §5.1, TL-15) with their params: the first list is
// required, the second optional. The published schema is the flat fallback of tools.md §4
// (a params object with every key optional); the per-op rules are enforced here.
var privOps = map[string]struct{ req, opt []string }{
	"daemon_remove":        {[]string{"label"}, nil},
	"leftovers_quarantine": {[]string{"paths"}, nil},
	"snapshot_delete":      {[]string{"name"}, nil},
	"kill_root_process":    {[]string{"pid", "start_us", "sig"}, nil},
	"btm_dump":             {nil, nil},
	"dns_flush":            {nil, nil},
	"quarantine_restore":   {[]string{"quarantine_id"}, []string{"item"}},
}

func (r *Registry) privilegedRun() *Tool {
	t := r.act("privileged_run", "Run a root operation", "T2",
		"Run one of a short fixed list of root operations: remove an orphaned LaunchDaemon, quarantine leftovers under /Library, delete a local snapshot, signal a root process, dump background items, flush DNS, restore from quarantine. The owner types their admin password in the dashboard. Needs approval.",
		`{"type":"object","additionalProperties":false,"required":["op","params","reason"],"properties":{
  "op":{"enum":["daemon_remove","leftovers_quarantine","snapshot_delete","kill_root_process","btm_dump","dns_flush","quarantine_restore"]},
  "params":{"type":"object","additionalProperties":false,"description":"Per op: daemon_remove {label}; leftovers_quarantine {paths}; snapshot_delete {name}; kill_root_process {pid,start_us,sig}; quarantine_restore {quarantine_id,item}; btm_dump and dns_flush {}.","properties":{
    "label":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$"},
    "paths":{"type":"array","minItems":1,"maxItems":20,"uniqueItems":true,"items":{"type":"string","maxLength":1024,"pattern":"^/Library/"}},
    "name":{"type":"string","pattern":"^com\\.apple\\.TimeMachine\\.[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}\\.local$"},
    "pid":`+pidDef+`,
    "start_us":{"type":"integer","minimum":1},
    "sig":{"enum":["TERM","KILL"]},
    "quarantine_id":`+qtnDef+`,
    "item":{"type":"integer","minimum":0}}},
  `+reasonProp+`,`+incidentProp+`}}`)
	return t
}

// checkPrivParams enforces the per-op rules of tools.md §4 on params (pointer prefix ptr).
func checkPrivParams(op string, params M, ptr string) *Error {
	spec, ok := privOps[op]
	if !ok {
		return invalidArg(ptr, "a known op", "op is not one of the privileged operations.")
	}
	for _, k := range spec.req {
		if _, ok := params[k]; !ok {
			return invalidArg(ptr+"/"+k, "required for "+op, k+" is required for "+op+".")
		}
	}
	for k := range params {
		if !slices.Contains(spec.req, k) && !slices.Contains(spec.opt, k) {
			return invalidArg(ptr+"/"+k, "no such parameter for "+op, k+" is not a parameter of "+op+".")
		}
	}
	return nil
}

// ---- building the request --------------------------------------------------------------

// requestKeys are arguments that are not item parameters: they travel in the ProposeRequest.
var requestKeys = map[string]bool{"reason": true, "incident_id": true, "dry_run": true}

// proposedItem turns one tool call's arguments into a catalog item: the tool name (or
// privileged_run.<op>) and its parameters without reason, incident_id, dry_run and without
// values equal to the schema default, so the item is the same whoever proposes it.
func (r *Registry) proposedItem(tool string, a M) (app.ProposedItem, *Error) {
	t := r.byNm[tool]
	if t == nil {
		return app.ProposedItem{}, Errorf("invalid", "not_found", false, "Use one of the listed tools.", M{"what": "tool"}, "There is no tool named %q.", trimForMessage(tool))
	}
	if tool == "privileged_run" {
		op := argString(a, "op")
		params, _ := a["params"].(M)
		if params == nil {
			params = M{}
		}
		if e := checkPrivParams(op, params, "/params"); e != nil {
			return app.ProposedItem{}, e
		}
		raw, err := marshal(params)
		if err != nil {
			return app.ProposedItem{}, errInternal
		}
		return app.ProposedItem{Name: "privileged_run." + op, Params: raw}, nil
	}
	params := M{}
	for k, v := range a {
		if requestKeys[k] {
			continue
		}
		if ps := t.schema.Properties[k]; ps != nil && ps.Default != nil && jsonEqual(ps.Default, v) {
			continue
		}
		params[k] = v
	}
	if tool == "files_trash" {
		for i, p := range argStrings(params, "paths") {
			if hasDotDot(p) {
				return app.ProposedItem{}, invalidArg(fmt.Sprintf("/paths/%d", i), "no .. segments", "Paths may not contain .. segments.")
			}
		}
	}
	raw, err := marshal(params)
	if err != nil {
		return app.ProposedItem{}, errInternal
	}
	return app.ProposedItem{Name: tool, Params: raw}, nil
}

var errInternal = Errorf("failed", "internal", false, "Report to the owner.", nil, "Commander hit an internal error.")

func hasDotDot(p string) bool { return slices.Contains(strings.Split(p, "/"), "..") }

func (r *Registry) proposer(cc *RunState) policy.Proposer {
	ch, _ := policy.ParseChannel(cc.Channel())
	return policy.Proposer{Kind: policy.ByClaude, SessionID: cc.SessionID, RunID: cc.RunID, Unattended: !cc.OwnerStarted, Channel: ch}
}

func incidentFor(cc *RunState, a M) string {
	if cc.IncidentID != "" {
		return cc.IncidentID
	}
	return argString(a, "incident_id")
}

// ---- per-run limits (tools.md §1.9) ---------------------------------------------------

// refusedRepeatsMax is the number of near-identical refused calls that stop a run (TL-07).
const refusedRepeatsMax = 3

func rateLimited(reason, limitName string, lim int, msg string) *Error {
	return Errorf("refused", "rate_limited", false, "Tell the owner the limit for this run was reached and stop proposing.",
		M{"scope": "run", "limit": lim, "reason_code": reason, "limit_name": limitName}, "%s", msg)
}

// admitProposal counts one act-tool proposal against action_proposals_per_run and checks
// open_proposals_per_run. Open proposals the owner has since answered are dropped first.
func (r *Registry) admitProposal(ctx context.Context, cc *RunState) *Error {
	lim := r.d.Cfg.Brain.Limits
	cc.mu.Lock()
	if lim.ActionProposalsPerRun > 0 && cc.proposals >= lim.ActionProposalsPerRun {
		cc.mu.Unlock()
		return rateLimited(string(policyRateRunActions), "action_proposals_per_run", lim.ActionProposalsPerRun,
			fmt.Sprintf("This run has reached its limit of %d action proposals.", lim.ActionProposalsPerRun))
	}
	open := len(cc.open)
	cc.mu.Unlock()
	if lim.OpenProposalsPerRun > 0 && open >= lim.OpenProposalsPerRun {
		r.pruneOpen(ctx, cc)
		cc.mu.Lock()
		open = len(cc.open)
		cc.mu.Unlock()
		if open >= lim.OpenProposalsPerRun {
			return rateLimited(string(policyRateRunPending), "open_proposals_per_run", lim.OpenProposalsPerRun,
				fmt.Sprintf("This run already has %d open proposals waiting for the owner.", open))
		}
	}
	cc.mu.Lock()
	cc.proposals++
	cc.mu.Unlock()
	return nil
}

// Reason codes the registry itself reports (policy.md §2.2 names, verbatim).
const (
	policyRateRunActions policy.ReasonCode = "RATE_RUN_ACTIONS"
	policyRateRunPending policy.ReasonCode = "RATE_RUN_PENDING"
)

// pruneOpen forgets open proposals that are no longer pending.
func (r *Registry) pruneOpen(ctx context.Context, cc *RunState) {
	if r.d.Actions == nil {
		return
	}
	cc.mu.Lock()
	ids := make([]string, 0, len(cc.open))
	for id := range cc.open {
		ids = append(ids, id)
	}
	cc.mu.Unlock()
	for _, id := range ids {
		av, err := r.d.Actions.Approval(ctx, id)
		if err != nil {
			var ae *app.ActionError
			if !errors.As(err, &ae) || ae.Code != "not_found" {
				continue // unknown: keep counting it
			}
		} else if av.Status == "pending" {
			continue
		}
		cc.mu.Lock()
		delete(cc.open, id)
		cc.mu.Unlock()
	}
}

func (cc *RunState) noteOpen(id string) {
	cc.mu.Lock()
	if cc.open == nil {
		cc.open = map[string]bool{}
	}
	cc.open[id] = true
	cc.mu.Unlock()
}

func (cc *RunState) dropOpen(id string) {
	cc.mu.Lock()
	delete(cc.open, id)
	cc.mu.Unlock()
}

// fingerprint identifies a near-identical call: the items without the reason text.
func fingerprint(tool string, items []app.ProposedItem) string {
	h := sha256.New()
	h.Write([]byte(tool))
	for _, it := range items {
		h.Write([]byte{0})
		h.Write([]byte(it.Name))
		h.Write([]byte{0})
		h.Write(it.Params)
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

// noteRefusal counts a refused call. The third near-identical one stops the run (TL-07):
// the call gets rate_limited and later calls are refused as stopped until the owner's next
// message starts a turn.
func (r *Registry) noteRefusal(cc *RunState, fp string, e *Error) *Error {
	if e == nil || e.Kind != "refused" || e.Code == "rate_limited" {
		return e
	}
	cc.mu.Lock()
	if cc.refused == nil {
		cc.refused = map[string]int{}
	}
	cc.refused[fp]++
	n := cc.refused[fp]
	if n >= refusedRepeatsMax {
		cc.stopped = true
	}
	cc.mu.Unlock()
	if n >= refusedRepeatsMax {
		return Errorf("refused", "rate_limited", false, "Stop. Tell the owner what was refused and why; do not try again.",
			M{"scope": "run", "limit": refusedRepeatsMax, "reason_code": string(policyRateRunActions), "limit_name": "refused_repeats"},
			"The same action was refused %d times, so this run is stopped.", n)
	}
	return e
}

// ---- running an act tool ---------------------------------------------------------------

func (r *Registry) runAct(ctx context.Context, cc *RunState, tool string, a M) (*Result, error) {
	if r.d.Actions == nil {
		return nil, NotYet("Acting on the Mac")
	}
	item, perr := r.proposedItem(tool, a)
	if perr != nil {
		return nil, perr
	}
	dry := argBool(a, "dry_run")
	if !dry {
		if e := r.admitProposal(ctx, cc); e != nil {
			return nil, e
		}
	}
	req := app.ProposeRequest{
		Items: []app.ProposedItem{item}, Rationale: argString(a, "reason"),
		Proposer: r.proposer(cc), IncidentID: incidentFor(cc, a), DryRun: dry,
	}
	fp := fingerprint(tool, req.Items)
	res, err := r.d.Actions.Propose(ctx, req)
	if err != nil {
		return nil, r.noteRefusal(cc, fp, actionError(err))
	}
	out, terr := r.proposalResult(cc, tool, res, false)
	if terr != nil {
		return nil, r.noteRefusal(cc, fp, terr)
	}
	return out, nil
}

// proposalResult maps an app.ProposeResult to the tools.md envelope (§1.5, §3.1, §6).
func (r *Registry) proposalResult(cc *RunState, tool string, res app.ProposeResult, batch bool) (*Result, *Error) {
	switch res.Status {
	case app.StatusRefused:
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
			return nil, Errorf("refused", "not_allowed", false, "Tell the owner it was refused.", M{"reason_code": "E_REFUSED"}, "Commander refused this action.")
		}
		return nil, r.refusalError(ref)
	case app.StatusPendingApproval:
		return r.pendingResult(cc, res, batch)
	case app.StatusDryRun:
		return r.planResult(res), nil
	case app.StatusDone, app.StatusRunning, app.StatusPartial:
		return r.doneResult(res, tool, batch)
	}
	r.d.Log.Error("tools: unknown propose status", "status", safeWord(res.Status))
	return nil, Errorf("failed", "internal", false, "Report to the owner.", nil, "Commander returned an unknown result for %s.", tool)
}

func safeWord(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' {
			return r
		}
		return '?'
	}, s)
}

// toolOf splits a catalog name into the MCP tool and its op: privileged_run.<op>.
func toolOf(name string) (tool, op string) {
	if rest, ok := strings.CutPrefix(name, "privileged_run."); ok {
		return "privileged_run", rest
	}
	return name, ""
}

func channelsOf(av *app.ApprovalView) []any {
	out := make([]any, 0, len(av.ApproveChannels))
	for _, c := range av.ApproveChannels {
		out = append(out, c)
	}
	return out
}

func (r *Registry) pendingResult(cc *RunState, res app.ProposeResult, batch bool) (*Result, *Error) {
	av := res.Approval
	if av == nil || (av.ApprovalID == "" && res.ApprovalID == "") {
		return nil, Errorf("failed", "internal", false, "Report to the owner.", nil, "Commander did not return the approval.")
	}
	id := av.ApprovalID
	if id == "" {
		id = res.ApprovalID
	}
	n := len(av.Items)
	if n == 0 {
		n = len(res.Items)
	}
	title := SanitizeString(av.Title, r.home, 200)
	data := M{
		"status": "pending_approval", "approval_id": id, "summary": title,
		"expires_at": isoUTC(av.Expires), "tier": av.Tier, "local_only": av.LocalOnly,
		"needs_password": av.NeedsPassword, "channels": channelsOf(av), "items": n, "next_step": "end_turn",
	}
	if res.Deduplicated {
		data["deduplicated"] = true
	}
	var un []any
	if batch {
		sums := make([]any, 0, len(av.Items))
		for _, it := range av.Items {
			tool, op := toolOf(it.Action)
			s := M{"index": it.Index, "tool": tool, "tier": it.Tier, "summary": SanitizeString(it.Label, r.home, 120)}
			if op != "" {
				s["op"] = op
			}
			if len(it.Untrusted) > 0 {
				s["untrusted"] = stringMap(it.Untrusted)
			}
			sums = append(sums, s)
		}
		data["item_summaries"] = sums
		data["refused"] = r.refusedList(res)
	} else {
		for _, it := range av.Items {
			if len(it.Untrusted) > 0 {
				un = append(un, stringMap(it.Untrusted))
			}
		}
	}
	cc.noteOpen(id)
	out := &Result{Data: data, Summary: "proposed: " + title}
	if len(un) == 1 {
		out.Untrusted = un[0]
	} else if len(un) > 1 {
		out.Untrusted = M{"items": un}
	}
	return out, nil
}

func stringMap(m map[string]string) M {
	out := make(M, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// refusedList lists the items of a batch that were dropped, with code and reason_code.
func (r *Registry) refusedList(res app.ProposeResult) []any {
	out := []any{}
	for _, it := range res.Items {
		if it.Refusal == nil {
			continue
		}
		tool, op := toolOf(it.Action)
		e := r.refusalError(it.Refusal)
		x := M{"index": it.Index, "tool": tool, "code": e.Code, "message": e.Message}
		if rc, ok := e.Details["reason_code"]; ok {
			x["reason_code"] = rc
		}
		if op != "" {
			x["op"] = op
		}
		out = append(out, x)
	}
	return out
}

func undoData(u app.UndoView) M {
	m := M{"available": u.Available, "needs_password": u.Password}
	if u.Recipe != "" {
		m["recipe"] = u.Recipe
	}
	if u.ValidUntil != nil {
		m["expires_at"] = isoUTC(*u.ValidUntil)
	} else {
		m["expires_at"] = nil
	}
	return m
}

func (r *Registry) planResult(res app.ProposeResult) *Result {
	data := M{"status": "plan"}
	if len(res.Items) == 1 && len(res.Items[0].Plan) > 0 {
		if doc, err := decodeDoc(res.Items[0].Plan); err == nil {
			if m, ok := doc.(M); ok {
				for k, v := range m {
					if k != "status" {
						data[k] = v
					}
				}
				return &Result{Data: SplitUntrusted(data, r.home).(M), Summary: "dry run"}
			}
		}
	}
	items := []any{}
	for _, it := range res.Items {
		tool, op := toolOf(it.Action)
		x := M{"index": it.Index, "tool": tool}
		if op != "" {
			x["op"] = op
		}
		if len(it.Plan) > 0 {
			if doc, err := decodeDoc(it.Plan); err == nil {
				x["plan"] = doc
			}
		}
		if it.Refusal != nil {
			x["refused"] = M{"code": it.Refusal.Code, "reason_code": string(it.Refusal.Reason)}
		}
		items = append(items, x)
	}
	data["items"] = items
	return &Result{Data: SplitUntrusted(data, r.home).(M), Summary: "dry run", ListPath: []string{"items"}}
}

// doneResult shapes done, running and partial (tools.md §3.1).
func (r *Registry) doneResult(res app.ProposeResult, tool string, batch bool) (*Result, *Error) {
	status := res.Status
	av := res.Approval
	summary := tool
	if av != nil && av.Title != "" {
		summary = SanitizeString(av.Title, r.home, 200)
	}
	data := M{"status": status, "summary": summary}
	if res.ActionID != "" {
		data["action_id"] = res.ActionID
	}
	if !batch && len(res.Items) == 1 {
		it := res.Items[0]
		if it.ActionID != "" && res.ActionID == "" {
			data["action_id"] = it.ActionID
		}
		if (it.State == policy.ItemFailed || it.State == policy.ItemStale) && it.Refusal != nil {
			return nil, r.refusalError(it.Refusal)
		}
		if len(it.Result) > 0 {
			if doc, err := decodeDoc(it.Result); err == nil {
				data["result"] = doc
			}
		}
		if av != nil {
			u := av.Undo
			if len(av.Items) > 0 {
				u = av.Items[0].Undo
			}
			data["undo"] = undoData(u)
		}
		if status == app.StatusRunning {
			data["note"] = "Started. The outcome arrives as an event; end your turn."
		}
		return &Result{Data: data, Summary: summary}, nil
	}
	items := make([]any, 0, len(res.Items))
	for _, it := range res.Items {
		t, op := toolOf(it.Action)
		x := M{"index": it.Index, "tool": t, "state": string(it.State)}
		if op != "" {
			x["op"] = op
		}
		if it.ActionID != "" {
			x["action_id"] = it.ActionID
		}
		if len(it.Result) > 0 {
			if doc, err := decodeDoc(it.Result); err == nil {
				x["result"] = doc
			}
		}
		if it.Refusal != nil {
			e := r.refusalError(it.Refusal)
			x["error"] = M{"code": e.Code, "message": e.Message, "reason_code": e.Details["reason_code"]}
		}
		if av != nil && it.Index < len(av.Items) && av.Items[it.Index].Index == it.Index {
			ai := av.Items[it.Index]
			x["undo"] = undoData(ai.Undo)
			if len(ai.Untrusted) > 0 {
				x["untrusted"] = stringMap(ai.Untrusted)
			}
		}
		items = append(items, x)
	}
	data["items"] = items
	if batch {
		data["refused"] = r.refusedList(res)
	}
	return &Result{Data: data, Summary: summary, ListPath: []string{"items"}}, nil
}

// ---- errors ----------------------------------------------------------------------------

// codeKind is the kind column of tools.md §1.4.
var codeKind = map[string]string{
	"invalid_argument": "invalid", "cursor_invalid": "invalid", "not_found": "invalid", "ambiguous": "invalid",
	"stale_ref": "invalid", "invalid_state": "invalid", "pid_reused": "invalid",
	"t3_forbidden": "refused", "protected": "refused", "paused": "refused", "rate_limited": "refused",
	"privileged_locked": "refused", "not_allowed": "refused", "not_answerable": "refused", "screenshots_disabled": "refused",
	"permission_missing": "unavailable", "helper_unavailable": "unavailable", "screen_locked": "unavailable",
	"secure_input": "unavailable", "app_not_running": "unavailable", "busy": "unavailable", "not_supported": "unavailable",
	"timeout": "failed", "exec_failed": "failed", "stale": "failed", "internal": "failed",
}

var codeRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,39}$`)

var codeHint = map[string]string{
	"t3_forbidden":      "Do not look for another route to the same effect. Tell the owner this is something Commander never does.",
	"protected":         "Tell the owner what is protected and why. Do not stop or clean it another way.",
	"paused":            "Commander is paused. Tell the owner; they can resume it from the dashboard.",
	"rate_limited":      "Tell the owner the limit for this run was reached.",
	"privileged_locked": "Admin actions are locked after wrong passwords. Tell the owner.",
	"not_allowed":       "Do not retry with another tool. Tell the owner what is not allowed.",
	"invalid_argument":  "Fix the argument and retry once.",
	"not_found":         "Check the id or name with an Observe tool, then retry once.",
	"ambiguous":         "Pick one of the matches by id and retry once.",
	"app_not_running":   "The app is not running. Tell the owner.",
	"pid_reused":        "The process changed. Look it up again before proposing.",
	"busy":              "Another action is in progress. Retry later.",
	"stale":             "State changed since the proposal. Verify with an Observe tool and report.",
}

// refusalError maps an app.Refusal to a tool error (tools.md §1.4, §1.6). The refusal's
// code decides kind; details.reason_code is the policy reason.
func (r *Registry) refusalError(f *app.Refusal) *Error {
	code := f.Code
	kind, ok := codeKind[code]
	if !ok {
		kind = "refused"
		if !codeRe.MatchString(code) {
			code = "not_allowed"
		}
	}
	details := M{}
	for k, v := range f.Details {
		details[k] = v
	}
	if f.Reason != "" {
		details["reason_code"] = string(f.Reason)
	}
	if f.Overridable {
		details["overridable"] = "dashboard_only"
	}
	sanitizeTree(details, r.home, false)
	hint := codeHint[code]
	if hint == "" {
		switch kind {
		case "unavailable":
			hint = "Tell the owner what is missing, or retry later."
		case "failed":
			hint = "Read the details, report to the owner and verify state with an Observe tool."
		default:
			hint = "Tell the owner. Do not retry or look for another way."
		}
	}
	msg := SanitizeString(f.Message, r.home, 300)
	if msg == "" {
		msg = "Commander refused this action."
	}
	return &Error{Kind: kind, Code: code, Message: msg, Retryable: f.Retryable, Hint: hint, Details: details}
}

// actionError maps a failed Actions call (an *app.ActionError, or anything else).
func actionError(err error) *Error {
	var ae *app.ActionError
	if !errors.As(err, &ae) {
		return Errorf("failed", "internal", false, "Report to the owner.", nil, "Commander hit an internal error.")
	}
	d := M{}
	for k, v := range ae.Details {
		d[k] = v
	}
	if ae.Reason != "" {
		d["reason_code"] = string(ae.Reason)
	}
	msg := SanitizeString(ae.Message, "", 300)
	switch ae.Code {
	case "paused":
		return &Error{Kind: "refused", Code: "paused", Message: msg, Hint: codeHint["paused"], Details: d}
	case "privileged_locked":
		return &Error{Kind: "refused", Code: "privileged_locked", Message: msg, Hint: codeHint["privileged_locked"], Details: d}
	case "validation":
		return &Error{Kind: "invalid", Code: "invalid_argument", Message: msg, Retryable: true, Hint: codeHint["invalid_argument"], Details: d}
	case "not_found":
		return &Error{Kind: "invalid", Code: "not_found", Message: msg, Hint: codeHint["not_found"], Details: d}
	case "busy":
		return &Error{Kind: "unavailable", Code: "busy", Message: msg, Retryable: true, Hint: codeHint["busy"], Details: d}
	case "already_answered", "invalid_state", "expired":
		return &Error{Kind: "invalid", Code: "invalid_state", Message: msg, Hint: "The approval is already decided or is not yours.", Details: d}
	}
	r := &Error{Kind: "failed", Code: "internal", Message: msg, Hint: "Report to the owner.", Details: d}
	if r.Message == "" {
		r.Message = "Commander could not complete the request."
	}
	return r
}

// ---- propose_batch ---------------------------------------------------------------------

// batchTools are the tools a batch may hold in this version of Commander (the M4 catalog).
var batchTools = []string{"app_launch", "app_quit", "app_force_quit", "process_signal", "storage_clean",
	"files_trash", "startup_disable", "startup_enable", "privileged_run"}

func (r *Registry) proposeBatch() *Tool {
	enum, _ := json.Marshal(batchTools)
	t := r.act("propose_batch", "Propose a batch of actions", "T2",
		"Propose several actions as one approval card the owner can approve in full or per item. Use for related actions, for example quitting several idle apps or cleaning several categories. Each item is checked like a normal call.",
		`{"type":"object","additionalProperties":false,"required":["title","reason","items"],"properties":{
  "title":{"type":"string","minLength":3,"maxLength":80},
  `+reasonProp+`,`+incidentProp+`,
  "on_error":{"enum":["continue","stop"],"default":"continue"},
  "strict":{"type":"boolean","default":false,"description":"Reject the whole batch if any item is refused."},
  "items":{"type":"array","minItems":1,"description":"1 to 25 items.","items":{"type":"object","additionalProperties":false,"required":["tool","args"],"properties":{
    "tool":{"enum":`+string(enum)+`},
    "args":{"type":"object","description":"That tool's arguments, validated against that tool's own schema."}}}}}}`)
	t.Run = func(ctx context.Context, cc *RunState, a M) (*Result, error) { return r.runBatch(ctx, cc, a) }
	return t
}

// runBatch validates each item against its own tool's schema, then proposes them as one
// request (TL-16).
func (r *Registry) runBatch(ctx context.Context, cc *RunState, a M) (*Result, error) {
	if r.d.Actions == nil {
		return nil, NotYet("Acting on the Mac")
	}
	raw, _ := a["items"].([]any)
	if lim := r.d.Cfg.Brain.Limits.BatchItems; lim > 0 && len(raw) > lim {
		return nil, Errorf("invalid", "invalid_argument", true, fmt.Sprintf("Send at most %d items; split the rest into another batch.", lim),
			M{"pointer": "/items", "expected": fmt.Sprintf("at most %d items", lim), "reason_code": "E_BATCH_TOO_LARGE"},
			"A proposal can hold at most %d items.", lim)
	}
	reason, incident := argString(a, "reason"), incidentFor(cc, a)
	var items []app.ProposedItem
	privileged, plain := false, false
	for i, x := range raw {
		it, _ := x.(M)
		tool := argString(it, "tool")
		args, _ := it["args"].(M)
		ptr := fmt.Sprintf("/items/%d/args", i)
		t := r.byNm[tool]
		if t == nil || !t.Act || tool == "propose_batch" {
			return nil, invalidArg(fmt.Sprintf("/items/%d/tool", i), "an act tool", "That tool cannot be part of a batch.")
		}
		if args == nil {
			args = M{}
		}
		if _, ok := args["reason"]; !ok {
			args["reason"] = reason // an item's own reason is optional; the batch reason is the default
		}
		if inc := argString(a, "incident_id"); inc != "" {
			if _, ok := args["incident_id"]; !ok {
				args["incident_id"] = inc
			}
		}
		if ve := t.schema.validate(args, ptr); ve != nil {
			return nil, Errorf("invalid", "invalid_argument", true, "Fix the item's arguments and retry once.",
				M{"pointer": ve.Pointer, "expected": ve.Expected}, "%s", ve.Msg)
		}
		if argBool(args, "dry_run") {
			return nil, invalidArg(ptr+"/dry_run", "not allowed inside a batch", "dry_run is not allowed inside a batch.")
		}
		if tool == "privileged_run" {
			privileged = true
		} else {
			plain = true
		}
		pi, e := r.proposedItem(tool, args)
		if e != nil {
			if p, ok := e.Details["pointer"].(string); ok && strings.HasPrefix(p, "/") {
				e.Details["pointer"] = fmt.Sprintf("/items/%d/args%s", i, p)
			}
			return nil, e
		}
		items = append(items, pi)
	}
	if privileged && plain {
		return nil, invalidArg("/items", "only privileged_run items", "A batch with a privileged_run item may hold only privileged_run items.")
	}
	if e := r.admitProposal(ctx, cc); e != nil {
		return nil, e
	}
	req := app.ProposeRequest{Items: items, Rationale: reason, Proposer: r.proposer(cc), IncidentID: incident}
	fp := fingerprint("propose_batch", items)
	if argBool(a, "strict") {
		pv, err := r.d.Actions.Preview(ctx, req)
		if err != nil {
			return nil, r.noteRefusal(cc, fp, actionError(err))
		}
		for _, it := range pv {
			if it.Refusal != nil {
				e := r.refusalError(it.Refusal)
				e.Details["pointer"] = fmt.Sprintf("/items/%d", it.Index)
				e.Details["strict"] = true
				return nil, r.noteRefusal(cc, fp, e)
			}
		}
	}
	res, err := r.d.Actions.Propose(ctx, req)
	if err != nil {
		return nil, r.noteRefusal(cc, fp, actionError(err))
	}
	out, terr := r.proposalResult(cc, "propose_batch", res, true)
	if terr != nil {
		return nil, r.noteRefusal(cc, fp, terr)
	}
	return out, nil
}
