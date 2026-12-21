package tools

import (
	"context"
	"encoding/json"

	"maccommander/internal/ids"
)

func (r *Registry) notifyUser() *Tool {
	return &Tool{
		Name: "notify_user", Title: "Notify the owner", Tier: "T0",
		Description: "Send the owner a short message on the dashboard and, by severity, Discord. Use for something they should know now that is not a question or approval. Rate-limited; critical needs an open critical incident.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["text"],"properties":{
  "text":{"type":"string","minLength":1,"maxLength":500},
  "severity":{"enum":["info","warn","critical"],"default":"info"},
  "title":{"type":"string","maxLength":80},
  "incident_id":{"type":"string","pattern":"^inc_[0-9A-HJKMNP-TV-Z]{26}$"}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			lim := r.d.Cfg.Brain.Limits.NotifyPerRun
			cc.mu.Lock()
			if lim > 0 && cc.notifies >= lim {
				cc.mu.Unlock()
				return nil, Errorf("refused", "rate_limited", false, "Put it in your reply instead.", M{"scope": "run", "limit": lim, "reason_code": "notify_hour"}, "This run has sent its %d notifications.", lim)
			}
			cc.notifies++
			cc.mu.Unlock()

			sev := argString(a, "severity")
			downgraded := false
			if sev == "critical" {
				// critical only for an open critical incident; otherwise warn (tools.md).
				ok := false
				if inc := argString(a, "incident_id"); inc != "" {
					var n int
					_ = r.d.DB.R.QueryRowContext(ctx, `SELECT count(*) FROM incidents WHERE id = ? AND severity = 'crit'
						AND state NOT IN ('resolved','dismissed')`, ids.Normalize(inc)).Scan(&n)
					ok = n > 0
				}
				if !ok {
					sev, downgraded = "warn", true
				}
			}
			level := map[string]string{"info": "info", "warn": "warn", "critical": "crit"}[sev]
			if level == "" {
				level = "info"
			}
			text := SanitizeString(argString(a, "text"), r.home, 500)
			if t := argString(a, "title"); t != "" {
				text = SanitizeString(t, r.home, 80) + ": " + text
			}
			id := ids.NewAt(ids.Toast, r.d.Now())
			r.d.Bus.Publish("toast", M{"id": id, "level": level, "text": text, "action": nil,
				"source": "claude", "run_id": cc.RunID, "incident_id": nilIfEmpty(argString(a, "incident_id"))})
			return &Result{Data: M{"delivered": []any{"dashboard"}, "held": false, "downgraded": downgraded, "notification_id": id},
				Summary: "notified the owner (" + level + ")"}, nil
		},
	}
}

func (r *Registry) approvalStatus() *Tool {
	return &Tool{
		Name: "approval_status", Title: "Approval status", Tier: "T0",
		Description: "State of an approval: pending, approved, denied, expired, running, done, failed, with per-item results. Use to check an older approval; new outcomes are delivered to you automatically, so do not poll.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["approval_id"],"properties":{
  "approval_id":{"type":"string","pattern":"^apr_[0-9A-HJKMNP-TV-Z]{26}$"}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			return nil, NotYet("Approval status")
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
			return nil, NotYet("The protected-set check")
		},
	}
}
