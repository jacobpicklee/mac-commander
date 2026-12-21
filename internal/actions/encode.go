package actions

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"maccommander/internal/policy"
)

// The policy enums marshal as strings but have no unmarshalers, so what the executor stores
// (action_json, decision_json, undo_json, proposer_json) goes through these mirror types.
// Params are kept byte for byte: the action hash is recomputed from them before each run.

type storedAction struct {
	Name     string                `json:"name"`
	Params   json.RawMessage       `json:"params"`
	Tier     string                `json:"tier"`
	Flags    policy.Flags          `json:"flags"`
	Targets  []policy.Target       `json:"targets,omitempty"`
	Impact   policy.Impact         `json:"impact"`
	Preconds []policy.Precondition `json:"preconds,omitempty"`
	Facts    policy.ItemFacts      `json:"facts"`
}

func toStoredAction(a policy.Action) storedAction {
	return storedAction{Name: a.Name, Params: a.Params, Tier: a.Tier.String(), Flags: a.Flags,
		Targets: a.Targets, Impact: a.Impact, Preconds: a.Preconds, Facts: a.Facts}
}

func (s storedAction) action() (policy.Action, error) {
	t, ok := policy.ParseTier(s.Tier)
	if !ok {
		return policy.Action{}, errors.New("actions: stored action has an unknown tier")
	}
	a := policy.Action{Name: s.Name, Params: s.Params, Tier: t, Flags: s.Flags, Targets: s.Targets,
		Impact: s.Impact, Preconds: s.Preconds, Facts: s.Facts}
	a.Hash = policy.HashOf(a.Name, a.Params)
	return a, nil
}

// marshalNoEscape marshals without HTML escaping, so canonical params stay byte-identical.
func marshalNoEscape(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return []byte("null")
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

func encodeAction(a policy.Action) []byte { return marshalNoEscape(toStoredAction(a)) }

func decodeAction(b []byte) (policy.Action, error) {
	var s storedAction
	if err := json.Unmarshal(b, &s); err != nil {
		return policy.Action{}, err
	}
	return s.action()
}

type storedDecision struct {
	Outcome     string                `json:"outcome"`
	Reason      policy.ReasonCode     `json:"reason"`
	Message     string                `json:"message"`
	Detail      string                `json:"detail,omitempty"`
	Approver    string                `json:"approver"`
	Password    bool                  `json:"password,omitempty"`
	Overridable bool                  `json:"overridable,omitempty"`
	RuleID      string                `json:"rule_id,omitempty"`
	Step        int                   `json:"step"`
	Notify      bool                  `json:"notify,omitempty"`
	Hits        []policy.ProtectedHit `json:"hits,omitempty"`
}

func encodeDecision(d policy.Decision) []byte {
	return marshalNoEscape(storedDecision{Outcome: d.Outcome.String(), Reason: d.Reason, Message: d.Message,
		Detail: d.Detail, Approver: d.Approver.String(), Password: d.Password, Overridable: d.Overridable,
		RuleID: d.RuleID, Step: d.Step, Notify: d.Notify, Hits: d.Hits})
}

func decodeDecision(b []byte) policy.Decision {
	var s storedDecision
	if len(b) == 0 || json.Unmarshal(b, &s) != nil {
		return policy.Decision{Outcome: policy.Deny}
	}
	d := policy.Decision{Reason: s.Reason, Message: s.Message, Detail: s.Detail, Password: s.Password,
		Overridable: s.Overridable, RuleID: s.RuleID, Step: s.Step, Notify: s.Notify, Hits: s.Hits}
	switch s.Outcome {
	case "allow":
		d.Outcome = policy.Allow
	case "needs_approval":
		d.Outcome = policy.NeedsApproval
	default:
		d.Outcome = policy.Deny
	}
	if s.Approver == "dashboard" {
		d.Approver = policy.DashboardOnly
	}
	return d
}

type storedProposer struct {
	Kind       string `json:"kind"`
	SessionID  string `json:"session_id,omitempty"`
	RunID      string `json:"run_id,omitempty"`
	Unattended bool   `json:"unattended,omitempty"`
	PlaybookID string `json:"playbook_id,omitempty"`
	RuleID     string `json:"rule_id,omitempty"`
	Channel    string `json:"channel"`
	Confirmed  bool   `json:"confirmed,omitempty"`
}

func encodeProposer(p policy.Proposer) []byte {
	return marshalNoEscape(storedProposer{Kind: p.Kind.String(), SessionID: p.SessionID, RunID: p.RunID,
		Unattended: p.Unattended, PlaybookID: p.PlaybookID, RuleID: p.RuleID, Channel: p.Channel.String(),
		Confirmed: p.Confirmed})
}

func parseProposerKind(s string) policy.ProposerKind {
	switch s {
	case "playbook":
		return policy.ByPlaybook
	case "rule":
		return policy.ByRule
	case "owner":
		return policy.ByOwner
	}
	return policy.ByClaude
}

func decodeProposer(b []byte) policy.Proposer {
	var s storedProposer
	if len(b) == 0 || json.Unmarshal(b, &s) != nil {
		return policy.Proposer{Kind: policy.ByClaude}
	}
	ch, _ := policy.ParseChannel(s.Channel)
	return policy.Proposer{Kind: parseProposerKind(s.Kind), SessionID: s.SessionID, RunID: s.RunID,
		Unattended: s.Unattended, PlaybookID: s.PlaybookID, RuleID: s.RuleID, Channel: ch, Confirmed: s.Confirmed}
}

type storedUndo struct {
	Kind        policy.UndoKind `json:"kind"`
	Inverse     *storedAction   `json:"inverse,omitempty"`
	ValidUntil  time.Time       `json:"valid_until"`
	Password    bool            `json:"password,omitempty"`
	Approximate bool            `json:"approximate,omitempty"`
	Note        string          `json:"note,omitempty"`
}

func encodeUndo(u *policy.UndoRecipe) []byte {
	if u == nil {
		return nil
	}
	s := storedUndo{Kind: u.Kind, ValidUntil: u.ValidUntil, Password: u.Password, Approximate: u.Approximate, Note: u.Note}
	if u.Inverse != nil {
		sa := toStoredAction(*u.Inverse)
		s.Inverse = &sa
	}
	return marshalNoEscape(s)
}

func decodeUndo(b []byte) (*policy.UndoRecipe, error) {
	if len(b) == 0 {
		return nil, nil
	}
	var s storedUndo
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	u := &policy.UndoRecipe{Kind: s.Kind, ValidUntil: s.ValidUntil, Password: s.Password, Approximate: s.Approximate, Note: s.Note}
	if s.Inverse != nil {
		a, err := s.Inverse.action()
		if err != nil {
			return nil, err
		}
		u.Inverse = &a
	}
	return u, nil
}

func encodeDisplay(d Display) []byte { return marshalNoEscape(d) }

func decodeDisplay(b []byte) Display {
	var d Display
	if len(b) > 0 {
		_ = json.Unmarshal(b, &d)
	}
	return d
}

// ms and fromMs convert between time.Time and the stored unix milliseconds.
func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMs(v int64) time.Time { return time.UnixMilli(v).UTC() }
