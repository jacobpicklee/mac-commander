package policy

import (
	"strings"
)

// The decision algorithm (policy.md §2.1). Every step can only make the outcome stricter
// than the one before allowed (PL-03): steps 0–4 return early, and step 8 (limits) only
// tightens.

func deny(code ReasonCode, step int, args map[string]string) Decision {
	return Decision{Outcome: Deny, Reason: code, Step: step, Message: message(code, args)}
}

func ask(code ReasonCode, step int, approver ApproverReq, args map[string]string) Decision {
	return Decision{Outcome: NeedsApproval, Reason: code, Step: step, Approver: approver, Message: message(code, args)}
}

func allow(code ReasonCode, step int, args map[string]string) Decision {
	return Decision{Outcome: Allow, Reason: code, Step: step, Message: message(code, args)}
}

func validationDeny(name string, ve *ValidationError) Decision {
	if IsUnknownAction(ve) {
		d := deny(E_UNKNOWN_ACTION, 0, map[string]string{"name": name})
		d.Detail = ve.Code
		return d
	}
	detail := "invalid parameters"
	if ve != nil {
		detail = ve.Message
	}
	d := deny(E_INVALID_PARAMS, 0, map[string]string{"detail": detail})
	if ve != nil {
		d.Detail = ve.Code
		if ve.Pointer != "" {
			d.Detail += " at " + Sanitize(ve.Pointer, MaxMessageArg)
		}
	}
	return d
}

// normalize is step 0 for Decide: the action must exist, its params must re-canonicalize and
// validate, and the fact checks must pass. Name, Params, Hash, Tier and Flags are then set
// from the catalog, whatever the caller put there (PL-02).
func normalize(a *Action, s *State) (*ActionSpec, *Decision) {
	e := envOr(s.Env)
	spec, ok := lookup(a.Name)
	if !ok {
		d := deny(E_UNKNOWN_ACTION, 0, map[string]string{"name": a.Name})
		return nil, &d
	}
	p, ve := prepare(a.Name, a.Params, e)
	if ve != nil {
		d := validationDeny(a.Name, ve)
		return nil, &d
	}
	a.Params, a.Hash = p.Params, p.Hash
	classify(a, e)
	if spec.Check != nil {
		if ve := spec.Check(a.Params, a, e); ve != nil {
			d := validationDeny(a.Name, ve)
			return nil, &d
		}
	}
	return spec, nil
}

func findOverride(ovs []Override, h [32]byte, s *State) bool {
	for _, o := range ovs {
		if o.ActionHash == h && !o.Consumed && s.Now.Before(o.ExpiresAt) {
			return true
		}
	}
	return false
}

// isLocalOnly is §2.4 (U5). The list is code; policy.local_only_extra only adds to it.
func isLocalOnly(a *Action, s *State, lim Limits) bool {
	switch {
	case a.Name == "shell_exec":
		return true
	case a.Flags.LocalOnly, a.Flags.Privileged, a.Flags.StopsProtected:
		return true
	case a.Flags.Destructive && s.Counters.DayBytes+a.Impact.Bytes > lim.DayBytes:
		return true
	case a.Name == "startup_disable" && !a.Facts.CommanderManaged:
		return true
	case contains(s.LocalOnlyExtra, a.Name):
		return true
	case s.Env != nil && contains(s.Env.LocalOnlyExtra, a.Name):
		return true
	}
	return false
}

func ruleName(r *Rule) string {
	if r == nil {
		return ""
	}
	return r.Name
}

// protectedArgs fills PROTECTED's {target} and {reason} from the first hit.
func protectedArgs(h ProtectedHit) map[string]string {
	t := h.Entry
	if t == "" {
		t = firstNonEmpty(h.Target.BundleID, h.Target.Label, h.Target.Path, h.Target.Exe)
	}
	return map[string]string{"target": t, "reason": h.Why}
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func lockTime(s *State) string {
	return s.SudoLockedUntil.In(s.Now.Location()).Format("15:04")
}

// decideTo runs the algorithm up to and including step `last` (4 for a Recheck of an
// owner-approved item, 8 for Decide). When it stops early with nothing decided, done is false.
func decideTo(a Action, p Proposer, s State, last int) (d Decision, done bool, spec *ActionSpec, act Action) {
	// 0. Known action, valid parameters.
	spec, bad := normalize(&a, &s)
	if bad != nil {
		return *bad, true, nil, a
	}
	e := envOr(s.Env)
	lim := s.Limits.withDefaults()

	// 1. Kill switch.
	if s.Paused {
		if a.Tier == T0 && p.Kind == ByOwner {
			return allow(OK_READ, 1, nil), true, spec, a
		}
		return deny(PAUSED, 1, nil), true, spec, a
	}

	// 2. T3, before the T0 fast path.
	if code := t3Check(spec, &a, e, s.Protected); code != "" {
		d := deny(code, 2, nil)
		d.Notify = true
		return d, true, spec, a
	}
	if a.Tier == T0 {
		return allow(OK_READ, 2, nil), true, spec, a
	}

	// 3. Protected set.
	override := false
	var hits []ProtectedHit
	if s.Protected != nil {
		hits = s.Protected.Match(allTargets(spec, &a, e))
	}
	if len(hits) > 0 {
		switch {
		case a.Flags.StopsProtected:
			d := ask(ASK_STOPS_PROTECTED, 3, DashboardOnly, map[string]string{"list": hitList(hits)})
			d.Hits = hits
			return limits(d, &a, p, &s, lim, nil), true, spec, a
		case p.Kind == ByOwner && p.Channel == Dashboard && findOverride(s.Overrides, a.Hash, &s):
			override = true
		default:
			d := deny(PROTECTED, 3, protectedArgs(hits[0]))
			d.Overridable = !a.Flags.Privileged
			d.Detail = hits[0].Why
			d.Hits = hits
			return d, true, spec, a
		}
	}
	if spec.GatedCaches != nil && s.Facts.ProtectedBuildRunning {
		if g := spec.GatedCaches(a.Params, e); len(g) > 0 {
			d := deny(PROTECTED_BUILD, 3, map[string]string{"cache": strings.Join(g, ", ")})
			d.Detail = strings.Join(g, ",")
			return d, true, spec, a
		}
	}
	mark := func(d Decision) Decision {
		if override {
			d.Override, d.Hits = true, hits
		}
		return d
	}

	// 4. Local-only and privileged.
	approver := AnyChannel
	if isLocalOnly(&a, &s, lim) || override {
		approver = DashboardOnly
	}
	if a.Flags.Privileged {
		if s.Now.Before(s.SudoLockedUntil) {
			return deny(SUDO_LOCKED, 4, map[string]string{"time": lockTime(&s)}), true, spec, a
		}
		if p.Kind == ByRule {
			return deny(RULE_PRIVILEGED, 4, nil), true, spec, a
		}
		if last < 8 {
			return mark(Decision{}), false, spec, a
		}
		d := ask(ASK_PRIVILEGED, 4, DashboardOnly, nil)
		d.Password = true
		return mark(limits(d, &a, p, &s, lim, nil)), true, spec, a
	}
	if last < 8 {
		return mark(Decision{}), false, spec, a // Override and Hits tell Recheck an override was used
	}
	if p.Kind == ByOwner && p.Channel == Dashboard && (a.Tier <= T1 || p.Confirmed) && !a.Flags.StopsProtected {
		if approver == DashboardOnly && s.LocalOnlyLoopback && !p.Loopback {
			// policy.local_only_loopback: a local-only click from the tailnet is not its own
			// approval. It becomes a card that only a session on 127.0.0.1 can approve.
			d := ask(ASK_LOCAL_ONLY, 4, DashboardOnly, map[string]string{"loopback": "true"})
			return mark(limits(d, &a, p, &s, lim, nil)), true, spec, a
		}
		return mark(limits(allow(OK_OWNER, 4, nil), &a, p, &s, lim, nil)), true, spec, a // the click is the approval
	}

	// 5. Mode and T1-read.
	if a.Tier == T1Read {
		switch {
		case a.Name == "ui_screenshot" && s.Screenshots == "never":
			return deny(SCREENSHOTS_OFF, 5, nil), true, spec, a
		case !p.Unattended:
			return allow(OK_T1_READ, 5, nil), true, spec, a
		default:
			return mark(limits(ask(ASK_T1_READ, 5, approver, nil), &a, p, &s, lim, nil)), true, spec, a
		}
	}
	autoAllowed := s.Mode == Assist || s.Mode == Autopilot
	if p.Kind == ByRule && !autoAllowed {
		return deny(OBSERVE_NO_RULES, 5, nil), true, spec, a // U19
	}

	// 6. Rules: deny beats ask beats auto.
	m := matchRules(spec, &a, p, &s)
	switch {
	case m.Deny != nil:
		d := deny(RULE_DENY, 6, map[string]string{"rule": m.Deny.Name})
		d.RuleID = m.Deny.ID
		return d, true, spec, a
	case m.Ask != nil:
		d := ask(ASK_RULE, 6, approver, map[string]string{"rule": m.Ask.Name})
		d.RuleID = m.Ask.ID
		return mark(limits(d, &a, p, &s, lim, nil)), true, spec, a
	case m.Auto != nil:
		var d Decision
		switch {
		case !autoAllowed:
			d = ask(ASK_OBSERVE, 6, approver, nil)
		case approver == DashboardOnly:
			d = ask(ASK_LOCAL_ONLY, 6, approver, nil) // §6.4 forbids such rules; defence in depth
		case a.Name == "power" && s.Facts.ProtectedRunning:
			d = ask(ASK_SLEEP_PROTECTED, 6, approver, nil)
		default:
			d = allow(OK_RULE, 6, map[string]string{"rule": m.Auto.Name})
			d.Notify = true
		}
		d.RuleID = m.Auto.ID
		return mark(limits(d, &a, p, &s, lim, m.Auto)), true, spec, a
	}

	// 7. Tier defaults.
	switch {
	case a.Tier == T1 && s.Mode == Autopilot && approver == AnyChannel:
		d = allow(OK_AUTOPILOT, 7, nil)
		d.Notify = true
	case s.Mode == Observe:
		d = ask(ASK_OBSERVE, 7, approver, nil)
	case approver == DashboardOnly:
		d = ask(ASK_LOCAL_ONLY, 7, approver, nil)
	default:
		d = ask(ASK_TIER, 7, approver, nil)
	}

	// 8. Rate limits.
	return mark(limits(d, &a, p, &s, lim, nil)), true, spec, a
}

func hitList(hits []ProtectedHit) string {
	parts := make([]string, 0, len(hits))
	for i, h := range hits {
		if i == 5 {
			break
		}
		parts = append(parts, protectedArgs(h)["target"])
	}
	return strings.Join(parts, ", ")
}

func decide(a Action, p Proposer, s State) Decision {
	d, _, _, _ := decideTo(a, p, s, 8)
	return d
}

// recheck is §4.5: steps 1–4 with the current State for owner-approved items (the owner
// already decided mode and rules), all of Decide for automatic ones. A protected hit at this
// point is STALE_PROTECTED (PI-35), unless a valid override for this hash allowed it; then
// the result has Override set and the executor must use that override up as it starts.
func recheck(a Action, p Proposer, s State, automatic bool) Decision {
	if automatic {
		d := decide(a, p, s)
		return staleProtected(d)
	}
	d, done, _, _ := decideTo(a, p, s, 4)
	if done {
		return staleProtected(d)
	}
	r := allow(OK_RECHECK, 4, nil)
	r.Override, r.Hits = d.Override, d.Hits
	return r
}

func staleProtected(d Decision) Decision {
	if d.Outcome == Deny && d.Reason == PROTECTED {
		nd := deny(STALE_PROTECTED, d.Step, nil)
		nd.Detail, nd.Hits = d.Detail, d.Hits
		return nd
	}
	return d
}
