package app

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"maccommander/internal/policy"
	"maccommander/internal/secret"
)

// This file is the M4 contract between the policy engine and executor (internal/actions,
// which implements Actions), the protected set (internal/protected, which implements
// ProtectedSource) and their consumers: the MCP tools, the dashboard, Discord and the brain.
// Change it additively only.

// Actor is who answers or clicks: the owner, through one channel.
type Actor struct {
	Channel  policy.Channel // Dashboard | Discord | Internal
	ID       string         // dashboard session id or Discord user id
	Loopback bool           // dashboard: reached 127.0.0.1 directly, not through Tailscale Serve
}

// ProposedItem is one requested action, as the caller wrote it.
type ProposedItem struct {
	Name   string          `json:"name"`   // catalog name: app_quit, privileged_run.daemon_remove, …
	Params json.RawMessage `json:"params"` // validated against the catalog; never trusted
}

// ProposeRequest asks for one action or a batch (tools.md §6, policy.md §1 Proposal).
type ProposeRequest struct {
	Items      []ProposedItem
	Rationale  string // model or owner text, shown as such and never parsed
	Proposer   policy.Proposer
	IncidentID string
	Actor      Actor // for owner proposals: where the click came from
	DryRun     bool  // validate, decide and plan; run nothing (policy.md §8.2)
}

// Result statuses.
const (
	StatusDone            = "done"
	StatusPendingApproval = "pending_approval"
	StatusRunning         = "running"
	StatusPartial         = "partial"
	StatusRefused         = "refused"
	StatusDryRun          = "dry_run"
)

// ProposeResult is the immediate answer to a proposal.
type ProposeResult struct {
	Status       string        `json:"status"` // done | pending_approval | running | partial | refused | dry_run
	ApprovalID   string        `json:"approval_id,omitempty"`
	Approval     *ApprovalView `json:"approval,omitempty"`
	Deduplicated bool          `json:"deduplicated,omitempty"` // TL-05
	ActionID     string        `json:"action_id,omitempty"`    // act_… when one item ran or is running
	Items        []ItemResult  `json:"items"`
	// Refusal is set when Status is refused (every item was refused before any approval was
	// made, tools.md §1.6). The first item's refusal decides a single-item proposal.
	Refusal *Refusal `json:"refusal,omitempty"`
}

// ItemResult is one item's immediate outcome.
type ItemResult struct {
	Index    int              `json:"index"`
	Action   string           `json:"action"`
	State    policy.ItemState `json:"state"` // pending | done | failed | running | stale | …
	ActionID string           `json:"action_id,omitempty"`
	Result   json.RawMessage  `json:"result,omitempty"`  // daemon-produced data only
	Refusal  *Refusal         `json:"refusal,omitempty"` // this item was refused
	Plan     json.RawMessage  `json:"plan,omitempty"`    // dry run: exact argv, paths, estimated bytes
}

// Refusal is a policy or validation refusal, shaped for tools.md §1.4 and the HTTP API.
type Refusal struct {
	Code        string            `json:"code"`   // tools.md §1.4: t3_forbidden | protected | paused | rate_limited | privileged_locked | not_allowed | invalid_argument | not_found | ambiguous | app_not_running | …
	Reason      policy.ReasonCode `json:"reason"` // policy.md §2.2 name
	Message     string            `json:"message"`
	Retryable   bool              `json:"retryable,omitempty"`
	Overridable bool              `json:"overridable,omitempty"` // PROTECTED: the owner may override once in the dashboard
	Details     map[string]any    `json:"details,omitempty"`     // ids and codes only
}

// AnswerRequest is the owner's approve or deny of an approval. A privileged approve goes
// through AnswerSudo instead.
type AnswerRequest struct {
	ApprovalID string
	Verdict    policy.Verdict // approve | deny | always_allow
	Items      []int          // nil: every pending item the channel may approve (approve) or every pending item (deny)
	CardRev    int            // the card revision the owner saw; 0 = current (dashboard GET just before)
	Actor      Actor
	// RuleDraft is the dashboard's edited rule for "Always allow…" (policy.Rule JSON). Empty
	// from Discord: Discord makes only the exact-match 7-day rule (§4.4).
	RuleDraft json.RawMessage
	// Override approves a PROTECTED refusal once (dashboard only; the web layer checks step-up).
	Override bool
}

// ApprovalFilter selects approvals for lists.
type ApprovalFilter struct {
	Status string // "pending" | "all"
	Cursor string
	Limit  int
}

// ActionError is a typed failure of an Actions call. Code maps to HTTP in the dashboard
// (dashboard.md §11.4) and to ephemeral replies in Discord.
type ActionError struct {
	Code     string // already_answered | stale_card | expired | paused | local_only | wrong_password | privileged_locked | not_admin | sudo_timeout | busy | validation | not_found | undo_unavailable | already_undone | invalid_state
	Reason   policy.ReasonCode
	Message  string
	Approval *ApprovalView  // the current approval, when there is one
	Details  map[string]any // attempts_left, until, …
}

func (e *ActionError) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Actions is the policy engine and executor, as the rest of commanderd sees it.
type Actions interface {
	// Propose decides each item, then runs the allowed ones, makes one approval card for the
	// ones that need approval, or refuses (policy.md §2). Used by the MCP tools, the
	// dashboard's owner clicks, Discord slash commands, rules and playbooks.
	Propose(ctx context.Context, req ProposeRequest) (ProposeResult, error)
	// Preview runs Decide without creating, running or auditing anything, so a UI can show
	// whether a button would run, ask or be refused.
	Preview(ctx context.Context, req ProposeRequest) ([]ItemResult, error)
	// Answer records an approve or deny. First answer wins (§4.2); a privileged approve
	// returns ActionError{Code:"validation"}: it needs AnswerSudo.
	Answer(ctx context.Context, req AnswerRequest) (ApprovalView, error)
	// AnswerSudo approves a privileged approval with the admin password (dashboard only,
	// policy.md §5.3). The buffer is zeroed before it returns, on every path.
	AnswerSudo(ctx context.Context, req AnswerRequest, pw *secret.Buffer) (ApprovalView, error)
	// Cancel withdraws a pending approval (approval_cancel, or the owner).
	Cancel(ctx context.Context, approvalID string, by Actor, proposer *policy.Proposer) (ApprovalView, error)
	Approval(ctx context.Context, approvalID string) (ApprovalView, error)
	Approvals(ctx context.Context, f ApprovalFilter) (items []ApprovalView, next string, err error)
	// Undo proposes the inverse of a finished journal row as an owner action (§7). A
	// privileged undo comes back pending_approval and is approved through AnswerSudo.
	Undo(ctx context.Context, journalID string, by Actor) (ProposeResult, error)
	// SudoStatus is the wrong-password counter and lockout (PL-36).
	SudoStatus() SudoStatus

	// Rules (§6). ProposeRule stores Claude's rule disabled (POL-03).
	ProposeRule(ctx context.Context, body json.RawMessage, p policy.Proposer) (RuleView, error)
	Rules(ctx context.Context) ([]RuleView, error)
	SaveRule(ctx context.Context, body json.RawMessage, by Actor) (RuleView, error) // dashboard create or edit
	AcceptRule(ctx context.Context, ruleID string, edits json.RawMessage, by Actor) (RuleView, error)
	RejectRule(ctx context.Context, ruleID string, by Actor) error
	SetRuleEnabled(ctx context.Context, ruleID string, enabled bool, by Actor) (RuleView, error)
}

// SudoStatus is the privileged lockout state.
type SudoStatus struct {
	Failures    int       `json:"failures"`
	LockedUntil time.Time `json:"locked_until"`
	NotAdmin    bool      `json:"not_admin,omitempty"`
}

// ApprovalView is the approval object of dashboard.md §11.4, also used by Discord cards and
// the approval_status tool. Every string is daemon-composed except the fields under
// Untrusted, which the renderers escape.
type ApprovalView struct {
	ApprovalID  string             `json:"approval_id"`
	Kind        string             `json:"kind"`   // action_batch | protected_override | power | t1_read
	Status      string             `json:"status"` // pending | approved | running | done | failed | denied | expired | stale | refused | cancelled | superseded | partial
	Title       string             `json:"title"`
	Source      string             `json:"source"` // claude | playbook | rule | you
	Reason      string             `json:"reason"` // the proposer's rationale (model text: render as such)
	Tier        string             `json:"tier"`   // highest item tier
	Privileged  bool               `json:"privileged"`
	LocalOnly   bool               `json:"local_only"`
	CardRev     int                `json:"card_rev"`
	Created     time.Time          `json:"created"`
	Expires     time.Time          `json:"expires"`
	IncidentID  string             `json:"incident_id,omitempty"`
	RunID       string             `json:"session,omitempty"`
	Impact      string             `json:"impact,omitempty"` // daemon-composed sentence
	ImpactBytes int64              `json:"impact_bytes,omitempty"`
	Undo        UndoView           `json:"undo"`
	Channels    ChannelsView       `json:"channels"`
	Items       []ApprovalItemView `json:"items"`
	// PrivilegedOps lists, per privileged item, the exact argv that will run under sudo.
	PrivilegedOps [][]string `json:"privileged_ops,omitempty"`
	// ProtectedStops lists protected processes a power card would stop (DB-23).
	ProtectedStops []policy.ProtectedHit `json:"protected_stops,omitempty"`
	Refusal        *Refusal              `json:"refusal,omitempty"`
	AlwaysAllow    *AlwaysAllowView      `json:"always_allow,omitempty"`
	// ApproveChannels lists where the owner can approve: ["dashboard","discord"] or ["dashboard"].
	ApproveChannels []string `json:"approve_channels"`
	NeedsPassword   bool     `json:"needs_password"`
}

// ApprovalItemView is one row of a card.
type ApprovalItemView struct {
	ID       string            `json:"id"` // "i<index>", what the dashboard sends back
	Index    int               `json:"index"`
	Action   string            `json:"action"`
	Tier     string            `json:"tier"`
	Label    string            `json:"label"`    // daemon-composed ("Quit app", "Move to Trash")
	Identity string            `json:"identity"` // bundle id, realpath or label (escaped by renderers)
	Detail   string            `json:"detail"`   // "pid 612 · started 02:10"
	EstBytes int64             `json:"est_bytes,omitempty"`
	Argv     []string          `json:"argv"` // exact parameters as an array, never a shell string
	Params   json.RawMessage   `json:"params"`
	Status   string            `json:"status"`   // item state
	Approver string            `json:"approver"` // any | dashboard
	Reason   policy.ReasonCode `json:"reason,omitempty"`
	Result   json.RawMessage   `json:"result,omitempty"`
	Error    *Refusal          `json:"error,omitempty"`
	ActionID string            `json:"action_id,omitempty"`
	Undo     UndoView          `json:"undo"`
	// Untrusted holds names that came from outside (app names, file names), sanitized.
	Untrusted map[string]string `json:"untrusted,omitempty"`
}

// UndoView says whether and how an action can be undone.
type UndoView struct {
	Available  bool       `json:"available"`
	Recipe     string     `json:"recipe,omitempty"` // "Put Back from the Trash", "Cannot be undone"
	ValidUntil *time.Time `json:"valid_until,omitempty"`
	Password   bool       `json:"password,omitempty"`
}

// ChannelsView is where the card went and who answered.
type ChannelsView struct {
	Discord     string     `json:"discord"` // sent | not_sent | info_only
	AnsweredVia *string    `json:"answered_via"`
	AnsweredBy  *string    `json:"answered_by"`
	AnsweredAt  *time.Time `json:"answered_at"`
}

// AlwaysAllowView offers "Always allow…" with a draft rule.
type AlwaysAllowView struct {
	Offered bool            `json:"offered"`
	Draft   json.RawMessage `json:"draft,omitempty"` // policy.Rule JSON
}

// RuleView is a stored rule with its status.
type RuleView struct {
	policy.Rule
	Status        string     `json:"status"` // proposed | active | disabled | rejected | expired | invalid
	InvalidReason string     `json:"invalid_reason,omitempty"`
	FiresTotal    int        `json:"fires_total"`
	LastFiredAt   *time.Time `json:"last_fired_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// ProtectedQuery is one protected_check target (tools.md §2).
type ProtectedQuery struct {
	Kind  string `json:"kind"` // pid | bundle_id | path | label | brew_package
	Value string `json:"value"`
}

// ProtectedSource is the protected set (observe.md §8).
type ProtectedSource interface {
	// View is a cheap immutable snapshot for policy.Decide.
	View() policy.ProtectedView
	// Ready is false until the first computation finished; act tools wait or refuse.
	Ready() bool
	// Running reports whether any protected process runs; BuildRunning whether one runs a build tool.
	Running() bool
	BuildRunning() bool
	// Check answers protected_check (tools.md §2) as its data object.
	Check(ctx context.Context, q []ProtectedQuery) (json.RawMessage, error)
	// List is GET /api/protected (dashboard.md §11.8).
	List(ctx context.Context) (json.RawMessage, error)
	SetLinkDecision(ctx context.Context, id int64, decision string) (json.RawMessage, error) // confirm | ignore
	AddManual(ctx context.Context, kind, value string) (json.RawMessage, error)              // bundle | path | launch_label
	RemoveManual(ctx context.Context, id int64) error
	// Refresh recomputes now (after an install, a project change, or an owner edit).
	Refresh(ctx context.Context) error
}

// EventSink delivers daemon facts to a Claude session as one <commander_event> (policy.md
// §4.7, tools.md TL-04). The brain manager implements it.
type EventSink interface {
	DeliverEvent(ctx context.Context, sessionID, kind string, body any) error
}
