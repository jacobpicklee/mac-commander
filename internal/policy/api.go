package policy

import (
	"encoding/json"
	"time"
)

// The exported entry points other packages build against. Their signatures are fixed; the
// bodies live in catalog.go, decide.go, answer.go and rules.go.
//
// Proposal pipeline (internal/actions):
//
//	a, verr := policy.Prepare(name, rawParams, env) // step 0: known action, canonical, valid
//	resolver fills a.Targets, a.Impact, a.Preconds, a.Facts      (I/O, internal/actions/ops)
//	d := policy.Decide(a, proposer, state)                       // steps 1–8; also classifies
//	policy.Classify(&a, env)                                     // a.Tier, a.Flags for storage
//
// Execution (§4.5): policy.Recheck(a, proposer, state) re-runs steps 1–4 for owner-approved
// items, or all of Decide for automatic ones.

// Lookup returns the catalog entry for an action name.
func Lookup(name string) (*ActionSpec, bool) { return lookup(name) }

// Names lists every catalog action, sorted.
func Names() []string { return names() }

// Prepare is step 0: it checks the action exists, canonicalizes the parameters (sorted keys,
// NFC, no control characters), validates them with the catalog and sets Name, Params and Hash.
// Tier and Flags are left for Classify, because they may depend on resolved facts.
func Prepare(name string, params json.RawMessage, e *Env) (Action, *ValidationError) {
	return prepare(name, params, e)
}

// Classify sets a.Tier and a.Flags from the catalog (PL-02). Decide calls it too.
func Classify(a *Action, e *Env) { classify(a, e) }

// Decide is the decision algorithm (§2). Pure.
func Decide(a Action, p Proposer, s State) Decision { return decide(a, p, s) }

// Recheck is the execution-time check (§4.5): steps 1–4 for owner-approved items, the whole of
// Decide when automatic is true (rule, Autopilot).
func Recheck(a Action, p Proposer, s State, automatic bool) Decision {
	return recheck(a, p, s, automatic)
}

// AnswerCheck is CheckAnswer's verdict for one answer.
type AnswerCheck struct {
	Approve []int      // item indexes this answer approves
	Deny    []int      // item indexes this answer denies
	Skipped []int      // pending items the channel may not approve (stay pending)
	Code    ReasonCode // non-empty: the whole answer is refused (STALE_CARD, EXPIRED, WRONG_CHANNEL, PAUSED_NO_APPROVE, …)
	Message string
}

// CheckAnswer applies the channel, pause, expiry and card-revision rules of §3 and §4.3 to an
// answer, before the compare-and-swap. Pure.
func CheckAnswer(ap Approval, ans Answer, s State) AnswerCheck { return checkAnswer(ap, ans, s) }

// RuleContext is what rule validation may look at.
type RuleContext struct {
	Now        time.Time
	Env        *Env
	Protected  ProtectedView
	Existing   []Rule // for RULE_E_DUPLICATE
	CreatedVia string // dashboard | discord | claude | installer
	Accepting  bool   // an owner Accept of a Claude proposal
}

// RuleError is a §6.4 validation failure.
type RuleError struct {
	Code    string `json:"code"` // RULE_E_*
	Message string `json:"message"`
}

func (e *RuleError) Error() string { return e.Code + ": " + e.Message }

// ParseRule decodes a rule body with DisallowUnknownFields, drops server-set fields (id,
// provenance, version) and validates it (§6.4). It returns the normalized rule.
func ParseRule(body json.RawMessage, c RuleContext) (Rule, *RuleError) { return parseRule(body, c) }

// ValidateRule re-validates a stored rule (on load, on accept, §6.4).
func ValidateRule(r Rule, c RuleContext) *RuleError { return validateRule(r, c) }

// ExactRule builds the narrowest rule for an approved action (§6.3, Discord "Always allow").
func ExactRule(a Action, now time.Time, via string) (Rule, *RuleError) { return exactRule(a, now, via) }

// Message returns the §2.2 user-facing message for a code, with placeholders filled from
// args and escaped (bidi and control characters stripped, reserved tags escaped).
func Message(code ReasonCode, args map[string]string) string { return message(code, args) }

// RefusalCode maps a deny reason to the tools.md §1.4 error code (t3_forbidden, protected,
// paused, rate_limited, privileged_locked, not_allowed, invalid_argument).
func RefusalCode(code ReasonCode) string { return refusalCode(code) }
