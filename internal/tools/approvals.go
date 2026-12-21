package tools

// approval_status, approval_cancel, rule_propose and protected_check (tools.md §2, §5).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"maccommander/internal/app"
	"maccommander/internal/ids"
)

const approvalIDProp = `{"type":"string","pattern":"^apr_[0-9A-HJKMNP-TV-Z]{26}$"}`

// approvalState maps an ApprovalView status to the tool's state enum.
func approvalState(s string) string {
	switch s {
	case "pending", "approved", "denied", "expired", "cancelled", "running", "done", "partial", "failed":
		return s
	case "superseded":
		return "cancelled"
	}
	return "failed" // stale, refused, anything new
}

func (r *Registry) approvalStatus() *Tool {
	return &Tool{
		Name: "approval_status", Title: "Approval status", Tier: "T0",
		Description: "State of an approval: pending, approved, denied, expired, running, done, failed, with per-item results. Use to check an older approval; new outcomes are delivered to you automatically, so do not poll.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["approval_id"],"properties":{
  "approval_id":` + approvalIDProp + `}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			if r.d.Actions == nil {
				return nil, NotYet("Approval status")
			}
			id := ids.Normalize(argString(a, "approval_id"))
			// TL-03: a repeat call for an approval that was pending in this run does no work.
			cc.mu.Lock()
			seen := cc.statusSeen[id]
			cc.mu.Unlock()
			if seen {
				return &Result{Data: M{"approval_id": id, "state": "pending", "still_pending": true, "next_step": "end_turn"},
					Summary: "approval still pending"}, nil
			}
			av, err := r.d.Actions.Approval(ctx, id)
			if err != nil {
				return nil, actionError(err)
			}
			state := approvalState(av.Status)
			data := M{"approval_id": av.ApprovalID, "state": state}
			if state == "pending" {
				cc.mu.Lock()
				if cc.statusSeen == nil {
					cc.statusSeen = map[string]bool{}
				}
				cc.statusSeen[id] = true
				cc.mu.Unlock()
				data["next_step"] = "end_turn"
			} else {
				cc.dropOpen(id)
			}
			if av.Channels.AnsweredVia != nil {
				data["decided_via"] = *av.Channels.AnsweredVia
			}
			if av.Channels.AnsweredAt != nil {
				data["decided_at"] = isoUTC(*av.Channels.AnsweredAt)
			}
			items := make([]any, 0, len(av.Items))
			undo := av.Undo.Available
			for _, it := range av.Items {
				tool, op := toolOf(it.Action)
				x := M{"index": it.Index, "tool": tool, "state": it.Status}
				if op != "" {
					x["op"] = op
				}
				if len(it.Result) > 0 {
					if doc, err := decodeDoc(it.Result); err == nil {
						x["result"] = doc
					}
				}
				if it.Reason != "" {
					x["reason_code"] = string(it.Reason)
				}
				if it.Error != nil {
					e := r.refusalError(it.Error)
					x["error"] = M{"code": e.Code, "message": e.Message}
				}
				if len(it.Untrusted) > 0 {
					x["untrusted"] = stringMap(it.Untrusted)
				}
				undo = undo || it.Undo.Available
				items = append(items, x)
			}
			data["items"] = items
			data["undo_available"] = undo
			return &Result{Data: data, ListPath: []string{"items"}, Summary: "approval " + state}, nil
		},
	}
}

func (r *Registry) approvalCancel() *Tool {
	return &Tool{
		Name: "approval_cancel", Title: "Withdraw an approval", Tier: "T0", Writes: true,
		Description: "Withdraw a pending approval you proposed, for example because the situation changed. Cannot approve, and cannot cancel one the owner already decided.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["approval_id"],"properties":{
  "approval_id":` + approvalIDProp + `,
  ` + reasonProp + `}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			if r.d.Actions == nil {
				return nil, NotYet("Cancelling an approval")
			}
			id := ids.Normalize(argString(a, "approval_id"))
			p := r.proposer(cc)
			av, err := r.d.Actions.Cancel(ctx, id, app.Actor{Channel: p.Channel}, &p)
			if err != nil {
				return nil, actionError(err)
			}
			cc.dropOpen(id)
			return &Result{Data: M{"approval_id": av.ApprovalID, "state": "cancelled"}, Summary: "approval withdrawn"}, nil
		},
	}
}

// approvedStatus reports whether the owner approved the approval (so it may be cited as
// evidence for a rule).
func approvedStatus(s string) bool {
	return slices.Contains([]string{"approved", "running", "done", "partial"}, s)
}

func (r *Registry) ruleProposeTool() *Tool {
	return &Tool{
		Name: "rule_propose", Title: "Propose a rule", Tier: "T0", Writes: true,
		Description: "Propose an automation rule after the owner approved the same kind of action more than once. It does nothing until the owner accepts it in the dashboard. Not for forbidden, local-only or protected actions.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["rule","rationale","evidence_approval_ids"],"properties":{
  "rule":{"type":"object","additionalProperties":false,"required":["name","effect","match"],"description":"A rule as in the Rules page: name, effect, match, optional trigger, when, limits, notify, expires_at.","properties":{
    "name":{"type":"string","minLength":3,"maxLength":120},
    "effect":{"enum":["auto","ask","deny"]},
    "trigger":{"type":"object"},
    "match":{"type":"object","additionalProperties":false,"required":["action"],"properties":{
      "action":{"type":"string","minLength":1,"maxLength":64},
      "params":{"type":"object","description":"Constraints per parameter: eq, in, prefix, regex, lte, gte, set_eq."},
      "target":{"type":"object"}}},
    "when":{"type":"object","description":"Conditions, for example idle hours or a time window."},
    "limits":{"type":"object","additionalProperties":false,"properties":{"max_per_day":{"type":"integer","minimum":1,"maximum":1000}}},
    "notify":{"enum":["each","summary","none"]},
    "expires_at":{"type":"string","format":"date-time"}}},
  "rationale":{"type":"string","minLength":10,"maxLength":400},
  "evidence_approval_ids":{"type":"array","minItems":2,"maxItems":10,"uniqueItems":true,"items":` + approvalIDProp + `}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			if r.d.Actions == nil {
				return nil, NotYet("Rule proposals")
			}
			rule, _ := a["rule"].(M)
			match, _ := rule["match"].(M)
			action := argString(match, "action")
			// At most 5 proposals are open at a time (tools.md §5, rule_propose).
			rules, err := r.d.Actions.Rules(ctx)
			if err != nil {
				return nil, actionError(err)
			}
			open := 0
			for _, rv := range rules {
				if rv.Status == "proposed" {
					open++
				}
			}
			if open >= 5 {
				return nil, Errorf("refused", "rate_limited", false, "Wait for the owner to accept or reject the open proposals.",
					M{"scope": "day", "limit": 5, "reason_code": "rule.open_proposals"}, "There are already 5 rule proposals waiting for the owner.")
			}
			// At least two prior approved approvals of the same tool must exist (tools.md §5).
			matching := 0
			for i, id := range argStrings(a, "evidence_approval_ids") {
				av, err := r.d.Actions.Approval(ctx, ids.Normalize(id))
				if err != nil {
					var ae *app.ActionError
					if errors.As(err, &ae) && ae.Code == "not_found" {
						return nil, Errorf("invalid", "not_found", false, "Cite only approvals you got from earlier results.",
							M{"what": "approval", "pointer": fmt.Sprintf("/evidence_approval_ids/%d", i)}, "Evidence approval %d does not exist.", i+1)
					}
					return nil, actionError(err)
				}
				if !approvedStatus(av.Status) {
					continue
				}
				for _, it := range av.Items {
					if it.Action == action {
						matching++
						break
					}
				}
			}
			if matching < 2 {
				return nil, Errorf("refused", "not_allowed", false, "Cite at least two approvals the owner approved for the same action.",
					M{"reason_code": "rule.evidence", "allowed": "two or more approved approvals of the same action"},
					"A rule needs at least two approved approvals of %s as evidence.", safeWord(action))
			}
			body, err := marshal(rule)
			if err != nil {
				return nil, err
			}
			rv, err := r.d.Actions.ProposeRule(ctx, body, r.proposer(cc))
			if err != nil {
				var ae *app.ActionError
				if errors.As(err, &ae) && ae.Code == "validation" && ae.Reason != "" {
					e := actionError(err)
					e.Kind, e.Code, e.Retryable = "refused", "not_allowed", false
					return nil, e
				}
				return nil, actionError(err)
			}
			data := M{"rule_id": rv.ID, "status": "proposed",
				"summary":    fmt.Sprintf("Proposed a rule for %s; it is off until the owner accepts it", safeWord(rv.Match.Action)),
				"visible_in": "Rules & Notebook"}
			return &Result{Data: data, Untrusted: M{"name": rv.Name}, Summary: "proposed a rule"}, nil
		},
	}
}

func (r *Registry) protectedCheck() *Tool {
	return &Tool{
		Name: "protected_check", Title: "Protected check", Tier: "T0",
		Description: "Says whether a process, app, file path, launchd label or Homebrew package is protected, and why. Call before proposing to quit, clean, disable or uninstall something you aren't sure about.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["targets"],"properties":{
  "targets":{"type":"array","minItems":1,"maxItems":25,"items":{"type":"object","additionalProperties":false,"required":["kind","value"],"properties":{
    "kind":{"enum":["pid","bundle_id","path","label","brew_package"]},
    "value":{"type":"string","minLength":1,"maxLength":1024}}}}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			if r.d.Protected == nil {
				return nil, NotYet("The protected-set check")
			}
			if !r.d.Protected.Ready() {
				return nil, Errorf("unavailable", "busy", true, "Try again in a few seconds.", M{"retry_after_s": 10}, "The protected set is still being computed.")
			}
			raw, _ := a["targets"].([]any)
			q := make([]app.ProtectedQuery, 0, len(raw))
			for _, x := range raw {
				m, _ := x.(M)
				q = append(q, app.ProtectedQuery{Kind: argString(m, "kind"), Value: argString(m, "value")})
			}
			out, err := r.d.Protected.Check(ctx, q)
			if err != nil {
				return nil, Errorf("unavailable", "busy", true, "Try again later.", nil, "The protected-set check could not run right now.")
			}
			doc, err := decodeDoc(out)
			if err != nil {
				return nil, err
			}
			m, ok := doc.(M)
			if !ok {
				return nil, errors.New("protected check: unexpected result")
			}
			// Names and labels in the answer came from outside: they go under untrusted.
			data := SplitUntrusted(m, r.home).(M)
			return &Result{Data: data, ListPath: []string{"results"}, Summary: fmt.Sprintf("checked %d targets", len(q))}, nil
		},
	}
}
