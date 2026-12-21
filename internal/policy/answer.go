package policy

// CheckAnswer (§3 answer-channel table, §4.3, PL-12, PL-21). It decides which items one
// answer may approve or deny before the compare-and-swap; it does not see who answered first
// (the CAS does) or whether a Discord user is the owner (the Discord layer drops non-owners
// silently, DSC-01).
//
// Codes for a refused answer:
//   - STALE_CARD: the answer carries an older CardRev, or the card was superseded.
//   - EXPIRED: the answer came at or after ExpiresAt, or the approval expired.
//   - ALREADY_ANSWERED: the approval is approved, denied or cancelled.
//   - BAD_ITEM: an item index that the card does not have.
//   - WRONG_CHANNEL: an approve from a channel that may not approve a named item (Discord on a
//     dashboard-only item; a Tailscale dashboard request with local_only_loopback; any channel
//     other than the dashboard or Discord; a non-dashboard approve of a deletion that takes the
//     rolling 24 h total, State.Counters.DayBytes plus what this answer approves, past the
//     limit, PL-10).
//   - PAUSED_NO_APPROVE: approve or always-allow while paused. Deny always works (PL-12).
//   - SUDO_PASSWORD_REQUIRED: a dashboard approve of a privileged item that did not come
//     through the sudo endpoint after a successful preflight (Answer.PasswordVerified false).
//     It is its own code, not WRONG_CHANNEL, because the channel is right and only the step is
//     missing; the dashboard shows the password field.
//   - ALWAYS_ALLOW_REFUSED: "Always allow" for more than one item, or for an item whose action
//     no automatic rule may cover (ask-only, local-only, privileged; PI-18).
//
// "Approve all" (empty Items) skips items this channel may not approve: they stay pending and
// are listed in Skipped (PL-21). Naming such an item explicitly refuses the whole answer.

func refuse(code ReasonCode, args map[string]string) AnswerCheck {
	return AnswerCheck{Code: code, Message: message(code, args)}
}

func itemDashboardOnly(it *ApprovalItem) bool {
	return it.Decision.Approver == DashboardOnly || it.Flags.LocalOnly || it.Flags.Privileged || it.Decision.Password
}

func itemPrivileged(it *ApprovalItem) bool { return it.Flags.Privileged || it.Decision.Password }

// approvable says whether this channel may approve the item, and if not, why.
func approvable(it *ApprovalItem, ans *Answer, s *State) (ReasonCode, map[string]string) {
	if ans.Channel != Dashboard && ans.Channel != Discord {
		return WRONG_CHANNEL, nil
	}
	if itemDashboardOnly(it) {
		if ans.Channel != Dashboard {
			return WRONG_CHANNEL, nil
		}
		if s.LocalOnlyLoopback && !ans.Loopback {
			return WRONG_CHANNEL, map[string]string{"loopback": "true"}
		}
	}
	if itemPrivileged(it) && !ans.PasswordVerified {
		return SUDO_PASSWORD_REQUIRED, nil
	}
	return "", nil
}

func checkAnswer(ap Approval, ans Answer, s State) AnswerCheck {
	at := ans.At
	if at.IsZero() {
		at = s.Now
	}
	switch ap.State {
	case ApprovalPending:
	case ApprovalExpired:
		return refuse(EXPIRED, nil)
	case ApprovalSuperseded:
		return refuse(STALE_CARD, nil)
	default:
		return refuse(ALREADY_ANSWERED, map[string]string{"state": string(ap.State)})
	}
	if ans.CardRev != 0 && ans.CardRev != ap.CardRev {
		return refuse(STALE_CARD, nil) // DSC-12
	}
	if !ap.ExpiresAt.IsZero() && !at.Before(ap.ExpiresAt) {
		return refuse(EXPIRED, nil)
	}
	byIdx := make(map[int]*ApprovalItem, len(ap.Items))
	for i := range ap.Items {
		byIdx[ap.Items[i].Index] = &ap.Items[i]
	}
	for _, i := range ans.Items {
		if _, ok := byIdx[i]; !ok {
			return refuse(BAD_ITEM, nArg(i))
		}
	}
	// The items this answer is about: the named ones, or every pending one.
	var items []*ApprovalItem
	if len(ans.Items) > 0 {
		seen := map[int]bool{}
		for _, i := range ans.Items {
			if !seen[i] {
				seen[i] = true
				items = append(items, byIdx[i])
			}
		}
	} else {
		for i := range ap.Items {
			items = append(items, &ap.Items[i])
		}
	}
	var out AnswerCheck

	switch ans.Verdict {
	case DenyVerdict:
		// PL-12, U11: deny works from every channel the owner answers on, even while paused.
		if ans.Channel != Dashboard && ans.Channel != Discord && ans.Channel != MenuBar {
			return refuse(WRONG_CHANNEL, nil)
		}
		for _, it := range items {
			if it.State == ItemPending {
				out.Deny = append(out.Deny, it.Index)
			} else {
				out.Skipped = append(out.Skipped, it.Index)
			}
		}
		return out

	case Approve, AlwaysAllow:
		if s.Paused {
			return refuse(PAUSED_NO_APPROVE, nil)
		}
		if ans.Verdict == AlwaysAllow {
			if len(items) != 1 {
				return refuse(ALWAYS_ALLOW_REFUSED, map[string]string{"name": "several items"})
			}
			it := items[0]
			spec, ok := lookup(it.Action)
			// startup_enable is automatic only for items Commander disabled, which are T1 (U31).
			if !ok || spec.Ruleable != RuleAuto || itemDashboardOnly(it) || it.Tier == T3 ||
				(it.Action == "startup_enable" && it.Tier != T1) {
				return refuse(ALWAYS_ALLOW_REFUSED, map[string]string{"name": it.Action})
			}
		}
		explicit := len(ans.Items) > 0
		lim := s.Limits.withDefaults()
		var acc int64 // bytes this answer approves so far
		check := func(it *ApprovalItem) (ReasonCode, map[string]string) {
			if code, args := approvable(it, &ans, &s); code != "" {
				return code, args
			}
			// PL-10, PI-24: the 20 GB total is re-counted now, not taken from the card. Cards
			// proposed one after another each fit, but approving them all from Discord would
			// not; past the total only the dashboard may approve.
			if ans.Channel != Dashboard && it.Flags.Destructive && s.Counters.DayBytes+acc+it.ImpactBytes > lim.DayBytes {
				return WRONG_CHANNEL, nil
			}
			return "", nil
		}
		for _, it := range items {
			if it.State != ItemPending || it.Decision.Outcome != NeedsApproval {
				out.Skipped = append(out.Skipped, it.Index)
				continue
			}
			if code, args := check(it); code != "" {
				if explicit {
					return refuse(code, args)
				}
				out.Skipped = append(out.Skipped, it.Index) // PL-21: stays pending
				continue
			}
			out.Approve = append(out.Approve, it.Index)
			if it.Flags.Destructive {
				acc += it.ImpactBytes
			}
		}
		if len(out.Approve) == 0 && len(out.Skipped) > 0 && !explicit {
			// Nothing this channel may approve: say why, using the first pending item.
			for _, it := range items {
				if it.State == ItemPending {
					if code, args := check(it); code != "" {
						r := refuse(code, args)
						r.Skipped = out.Skipped
						return r
					}
				}
			}
		}
		return out
	}
	return refuse(E_INVALID_PARAMS, map[string]string{"detail": "unknown verdict"})
}
