package policy

import "strconv"

// Step 8 (§2.3). Counters are inputs the executor derives from the journal. A limit only
// tightens a decision: Allow → NeedsApproval, anything → Deny, AnyChannel → DashboardOnly.

// withDefaults fills zero limits with the spec defaults, and never lets the 20 GB total be
// raised (POL-02; config refuses it too).
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.BatchItems <= 0 {
		l.BatchItems = d.BatchItems
	}
	if l.RunActions <= 0 {
		l.RunActions = d.RunActions
	}
	if l.RunPending <= 0 {
		l.RunPending = d.RunPending
	}
	if l.DayAuto <= 0 {
		l.DayAuto = d.DayAuto
	}
	if l.HourKills <= 0 {
		l.HourKills = d.HourKills
	}
	if l.DayBytes <= 0 || l.DayBytes > d.DayBytes {
		l.DayBytes = d.DayBytes
	}
	if l.PrivilegedInFlight <= 0 {
		l.PrivilegedInFlight = d.PrivilegedInFlight
	}
	return l
}

// CheckBatch is the per-proposal item cap (E_BATCH_TOO_LARGE). It returns nil when n fits.
func CheckBatch(n int, l Limits) *Decision {
	l = l.withDefaults()
	if n <= l.BatchItems {
		return nil
	}
	d := deny(E_BATCH_TOO_LARGE, 0, map[string]string{"n": strconv.Itoa(l.BatchItems)})
	return &d
}

func nArg(i int) map[string]string { return map[string]string{"n": strconv.Itoa(i)} }

// tightenAsk turns an Allow into a NeedsApproval with code, keeping the approver.
func tightenAsk(d Decision, code ReasonCode, args map[string]string) Decision {
	nd := ask(code, 8, d.Approver, args)
	nd.RuleID, nd.Hits, nd.Override = d.RuleID, d.Hits, d.Override
	return nd
}

func limits(d Decision, a *Action, p Proposer, s *State, lim Limits, rule *Rule) Decision {
	if d.Outcome == Deny {
		return d
	}
	ownerDashboard := p.Kind == ByOwner && p.Channel == Dashboard

	// One privileged batch at a time.
	if a.Flags.Privileged && s.Counters.PrivilegedInFlight >= lim.PrivilegedInFlight {
		return deny(BUSY_PRIVILEGED, 8, nil)
	}

	// PL-11: the owner's dashboard clicks count towards nothing else. The 20 GB total still
	// counts, but a dashboard approval may go past it (PL-10).
	if ownerDashboard {
		return d
	}

	// Automatic actions (a rule or Autopilot).
	if d.Outcome == Allow && (d.Reason == OK_RULE || d.Reason == OK_AUTOPILOT) {
		switch {
		case s.Counters.DayAuto >= lim.DayAuto:
			d = tightenAsk(d, RATE_DAY_AUTO, nArg(lim.DayAuto))
		case rule != nil && s.Counters.RuleFiresToday[rule.ID] >= maxPerDay(rule):
			d = tightenAsk(d, RATE_RULE, map[string]string{"rule": rule.Name, "n": strconv.Itoa(s.Counters.RuleFiresToday[rule.ID])})
		case a.Flags.Kills && s.Counters.HourKills >= lim.HourKills:
			d = tightenAsk(d, RATE_HOUR_KILLS, nil)
		}
	}

	// PL-10: deletions over the rolling 24 h total, this item included, are dashboard-only.
	if a.Flags.Destructive && s.Counters.DayBytes+a.Impact.Bytes > lim.DayBytes {
		switch {
		case d.Outcome == Allow:
			d = tightenAsk(d, LOCAL_BYTES, nil)
			d.Approver = DashboardOnly
		case d.Reason == ASK_PRIVILEGED:
			d.Approver = DashboardOnly // already dashboard and password
		default:
			nd := ask(LOCAL_BYTES, 8, DashboardOnly, nil)
			nd.RuleID, nd.Hits, nd.Override = d.RuleID, d.Hits, d.Override
			d = nd
		}
	}

	// Per-run caps, for runs of Claude or a playbook (last: RATE_RUN_PENDING depends on
	// whether the item ends up as a card).
	if p.Kind == ByClaude || p.Kind == ByPlaybook {
		if s.Counters.RunActions >= lim.RunActions {
			return deny(RATE_RUN_ACTIONS, 8, nArg(lim.RunActions))
		}
		if d.Outcome == NeedsApproval && s.Counters.RunPending >= lim.RunPending {
			return deny(RATE_RUN_PENDING, 8, nArg(lim.RunPending))
		}
	}
	return d
}
