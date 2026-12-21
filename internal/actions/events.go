package actions

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"
	"unicode"

	"maccommander/internal/ids"
	"maccommander/internal/policy"
)

// Notices reach the owner as `toast` bus events, the dashboard's existing notice shape
// (dashboard.md §6.2):
//
//	{"id":"t_…","level":"info|ok|warn|crit","text":"…","action":{"label":"Undo","href":"#/audit/act_…"},
//	 "notice":"<kind>", …ids}
//
// "notice" names the kind; the extra keys are ids only (approval_id, journal_id, rule_id,
// locked_until). info notices stay in the dashboard; warn and crit ones are also posted to
// Discord by the bot's toast handler, which is what the lockout notice needs (PL-36).
const (
	noticeApprovedDiscord = "approved_from_discord" // info, with Undo for each item that ran
	noticeRuleDiscord     = "rule_created_discord"  // info, with Revoke (U6)
	noticeRuleInvalid     = "rule_invalid"          // warn
	noticeSudoWrong       = "sudo_wrong_password"   // warn: someone may be at the dashboard
	noticeSudoLocked      = "sudo_locked"           // crit
	noticeOverride        = "protected_override"    // info
	noticeT3Block         = "t3_block"              // warn
	noticeInterrupted     = "action_interrupted"    // warn
)

func (s *Service) notice(kind, level, text, actionLabel, href string, extra map[string]any) {
	m := map[string]any{"id": ids.NewAt(ids.Toast, s.d.Now()), "level": level, "text": text, "action": nil, "notice": kind}
	if actionLabel != "" {
		m["action"] = map[string]any{"label": actionLabel, "href": href}
	}
	for k, v := range extra {
		m[k] = v
	}
	s.d.Bus.Publish("toast", m)
}

// publishApproval sends the dashboard's `approval` event with the current view.
func (s *Service) publishApproval(ctx context.Context, kind, id string) {
	v, err := s.view(ctx, id)
	if err != nil {
		return
	}
	s.d.Bus.Publish("approval", map[string]any{"kind": kind, "approval_id": id, "approval": v})
}

// publishActivity mirrors internal/tools publishActivity for executions.
func (s *Service) publishActivity(j *journalRow, p policy.Proposer, title, status, tier string, elapsed time.Duration) {
	actor := "claude"
	switch {
	case j.Approver == "rule" || p.Kind == policy.ByRule:
		actor = "rule"
	case p.Kind == policy.ByOwner:
		actor = "owner"
	}
	var approval any
	if j.ApprovalID != "" {
		approval = j.ApprovalID
	}
	var run any
	if j.RunID != "" {
		run = j.RunID
	}
	s.d.Bus.Publish("activity", map[string]any{"item": map[string]any{
		"id": j.ID, "ts": s.d.Now().UTC().Format(time.RFC3339), "kind": "action", "actor": actor,
		"title": title, "summary": j.Action, "status": status, "tier": tier,
		"duration_ms": elapsed.Milliseconds(), "run_id": run, "incident_id": nil,
		"approval_id": approval, "audit_id": nil, "untrusted": false, "has_detail": true,
	}})
}

// ---------------------------------------------------------------------------- approval_resolved

// resolved is called when every item of an approval is terminal (§4.7). It builds the body
// and coalesces deliveries to one session over 10 s.
func (s *Service) resolved(ctx context.Context, id string) {
	if s.d.Events == nil {
		return
	}
	ap, err := loadApproval(ctx, s.d.DB.R, id)
	if err != nil || ap.SessionID == "" {
		return
	}
	body := s.resolvedBody(ap)
	s.queueEvent(ap.SessionID, body)
}

func (s *Service) queueEvent(session string, body any) {
	s.resolveMu.Lock()
	first := len(s.resolvePending[session]) == 0
	s.resolvePending[session] = append(s.resolvePending[session], body)
	s.resolveMu.Unlock()
	if first {
		time.AfterFunc(s.coalesce, func() { s.flushEvents(session) })
	}
}

func (s *Service) flushEvents(session string) {
	s.resolveMu.Lock()
	bodies := s.resolvePending[session]
	delete(s.resolvePending, session)
	s.resolveMu.Unlock()
	if len(bodies) == 0 || s.d.Events == nil {
		return
	}
	var body any = bodies[0]
	if len(bodies) > 1 {
		// Several approvals finished together: one message with each body (§4.7).
		body = map[string]any{"approvals": bodies}
	}
	ctx, cancel := context.WithTimeout(s.ctx(), 30*time.Second)
	defer cancel()
	if err := s.d.Events.DeliverEvent(ctx, session, "approval_resolved", body); err != nil {
		s.log.Warn("actions.deliver_event", "err", err)
	}
}

type resolvedItem struct {
	Index    int             `json:"index"`
	Action   string          `json:"action"`
	State    string          `json:"state"`
	ActionID string          `json:"action_id,omitempty"`
	Result   json.RawMessage `json:"result,omitempty"`
	Reason   string          `json:"reason,omitempty"`
	Undo     *struct {
		Available bool `json:"available"`
	} `json:"undo,omitempty"`
}

func (s *Service) resolvedBody(ap *approvalRow) map[string]any {
	var items []resolvedItem
	var names []string
	done, total := 0, 0
	for _, it := range ap.Items {
		ri := resolvedItem{Index: it.Idx, Action: it.Action, State: it.State}
		if it.State == string(policy.ItemNotRun) && it.j == nil {
			// never approved: the approval's own end (expired, cancelled, superseded)
			ri.Reason = it.Reason
		}
		if it.j != nil {
			ri.ActionID = it.j.ID
			if len(it.j.ResultJSON) > 0 && json.Valid(it.j.ResultJSON) {
				ri.Result = it.j.ResultJSON
			}
			if it.j.Reason != "" {
				ri.Reason = it.j.Reason
			}
			if it.j.UndoState == "available" {
				ri.Undo = &struct {
					Available bool `json:"available"`
				}{true}
			}
			total++
			if it.j.State == "done" {
				done++
			}
		} else if it.Reason != "" && ri.Reason == "" {
			ri.Reason = it.Reason
		}
		items = append(items, ri)
		keys := make([]string, 0, len(it.disp.Untrusted))
		for k := range it.disp.Untrusted {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := it.disp.Untrusted[k]; v != "" {
				names = append(names, v)
			}
		}
	}
	decision := ap.State
	switch {
	case total > 0 && done == len(ap.Items):
		decision = "approved"
	case total > 0:
		decision = "partial"
	case ap.State == "superseded":
		decision = "cancelled"
	}
	b := map[string]any{"approval_id": ap.ID, "decision": decision, "items": items}
	if ap.AnsweredVia != "" {
		b["decided_via"] = ap.AnsweredVia
	}
	if ap.AnsweredAt > 0 {
		b["decided_at"] = fromMs(ap.AnsweredAt).Format(time.RFC3339)
	}
	if len(names) > 0 {
		b["untrusted"] = map[string]any{"names": names}
	}
	return b
}

// ---------------------------------------------------------------------------- sanitizing

// sanitize cleans an untrusted string for display (tools.md §1.3): control, bidi and
// zero-width characters removed, home as ~, at most max runes.
func sanitize(v, home string, max int) string {
	if home != "" {
		v = strings.ReplaceAll(v, home, "~")
	}
	var b strings.Builder
	n := 0
	for _, r := range v {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || (r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) || r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF || r == 0x200E || r == 0x200F {
			continue
		}
		if n == max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return escapeReserved(b.String())
}

// escapeReserved escapes the reserved tags (PL-24) inside untrusted text.
func escapeReserved(s string) string {
	low := strings.ToLower(s)
	if !strings.Contains(low, "commander_event") && !strings.Contains(low, "owner_message") {
		return s
	}
	return strings.ReplaceAll(s, "<", "&lt;")
}

func sanitizeDisplay(d Display, home string) Display {
	if len(d.Untrusted) > 0 {
		u := make(map[string]string, len(d.Untrusted))
		for k, v := range d.Untrusted {
			u[k] = sanitize(v, home, 512)
		}
		d.Untrusted = u
	}
	// Cards travel to Discord: the owner's home folder is shown as "~" everywhere on them
	// (tools.md §1.8), in identity, detail and every argv element. Privileged argv keeps
	// absolute paths outside home unchanged, since those are what sudo runs.
	tilde := func(x string) string { return tildeHome(x, home) }
	d.Identity, d.Detail, d.Impact = tilde(d.Identity), tilde(d.Detail), tilde(d.Impact)
	if len(d.Argv) > 0 {
		av := make([]string, len(d.Argv))
		for i, x := range d.Argv {
			av[i] = tilde(x)
		}
		d.Argv = av
	}
	if len(d.PrivArgv) > 0 {
		pa := make([][]string, len(d.PrivArgv))
		for i, step := range d.PrivArgv {
			pa[i] = make([]string, len(step))
			for j, x := range step {
				pa[i][j] = tilde(x)
			}
		}
		d.PrivArgv = pa
	}
	return d
}

// tildeHome writes home (and paths under it) as "~", leaving other text alone.
func tildeHome(s, home string) string {
	if home == "" || home == "/" || !strings.Contains(s, home) {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(s, home)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		end := i + len(home)
		if end == len(s) || s[end] == '/' || s[end] == ' ' || s[end] == '"' || s[end] == '\'' {
			b.WriteString(s[:i])
			b.WriteString("~")
		} else {
			b.WriteString(s[:end])
		}
		s = s[end:]
	}
}
