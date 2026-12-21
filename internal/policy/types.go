// Package policy is Commander's pure safety engine (docs/spec/policy.md): the static action
// catalog, Decide, rule matching and validation, and answer checks. Nothing in this package
// does I/O, reads a clock or holds mutable globals (PL-01). Time arrives in State.Now; every
// fact about the Mac arrives already resolved, in State.Facts and Action fields that the
// daemon's resolver (internal/actions) filled in.
//
// This file holds the shared types that internal/actions, internal/protected, internal/tools,
// internal/web and internal/discord build against. Change it additively only.
package policy

import (
	"crypto/sha256"
	"encoding/json"
	"time"
)

// ---------------------------------------------------------------------------- enums

// Tier is an action's risk tier (SPEC §7.1).
type Tier uint8

const (
	T0     Tier = iota // read
	T1Read             // reads that need an owner-started session (ui_* reads; shelved with M5)
	T1                 // safe, reversible
	T2                 // consequential
	T3                 // forbidden
)

func (t Tier) String() string {
	switch t {
	case T0:
		return "T0"
	case T1Read:
		return "T1-read"
	case T1:
		return "T1"
	case T2:
		return "T2"
	case T3:
		return "T3"
	}
	return "T?"
}

func (t Tier) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

// ParseTier is the inverse of String.
func ParseTier(s string) (Tier, bool) {
	for _, t := range []Tier{T0, T1Read, T1, T2, T3} {
		if t.String() == s {
			return t, true
		}
	}
	return 0, false
}

// Mode is the autonomy mode. Paused is State.Paused, not a Mode (§8).
type Mode uint8

const (
	Observe Mode = iota
	Assist
	Autopilot
)

func (m Mode) String() string { return [...]string{"observe", "assist", "autopilot"}[m] }

// ParseMode maps the stored names ("observe" | "assist" | "autopilot").
func ParseMode(s string) (Mode, bool) {
	switch s {
	case "observe":
		return Observe, true
	case "assist":
		return Assist, true
	case "autopilot":
		return Autopilot, true
	}
	return Observe, false
}

// Channel is where a proposal or an answer came from.
type Channel uint8

const (
	Internal Channel = iota
	Dashboard
	Discord
	MenuBar
	PauseFile
)

func (c Channel) String() string {
	return [...]string{"internal", "dashboard", "discord", "menubar", "pausefile"}[c]
}

func (c Channel) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// ParseChannel is the inverse of String.
func ParseChannel(s string) (Channel, bool) {
	for c := Internal; c <= PauseFile; c++ {
		if c.String() == s {
			return c, true
		}
	}
	return Internal, false
}

// Outcome is what Decide returns.
type Outcome uint8

const (
	Deny Outcome = iota
	Allow
	NeedsApproval
)

func (o Outcome) String() string { return [...]string{"deny", "allow", "needs_approval"}[o] }

func (o Outcome) MarshalJSON() ([]byte, error) { return json.Marshal(o.String()) }

// ApproverReq says which channels may approve an item.
type ApproverReq uint8

const (
	AnyChannel ApproverReq = iota
	DashboardOnly
)

func (a ApproverReq) String() string { return [...]string{"any", "dashboard"}[a] }

func (a ApproverReq) MarshalJSON() ([]byte, error) { return json.Marshal(a.String()) }

// ReasonCode is a name from policy.md §2.2, verbatim ("OK_READ", "PROTECTED", "STALE_FILE", …).
type ReasonCode string

// ---------------------------------------------------------------------------- actions

// Params is a canonical JSON object: sorted keys, no insignificant whitespace (audit.Canonical).
// Catalog entries decode it into their own typed struct with DisallowUnknownFields.
type Params = json.RawMessage

// Flags are computed by the catalog from the parameters (PL-02).
type Flags struct {
	LocalOnly      bool `json:"local_only,omitempty"`      // approval only in the dashboard (POL-02, §2.4)
	Privileged     bool `json:"privileged,omitempty"`      // runs through sudo (§5); implies LocalOnly
	StopsProtected bool `json:"stops_protected,omitempty"` // power restart/shutdown/logout (U8)
	Destructive    bool `json:"destructive,omitempty"`     // removes data even if recoverable (Trash, clean)
	Kills          bool `json:"kills,omitempty"`           // force quit, signal: counts towards the hourly kill limit
	Egress         bool `json:"egress,omitempty"`          // can send data off the Mac
}

// TargetKind says what a Target identifies.
type TargetKind string

const (
	TargetApp        TargetKind = "app"
	TargetProcess    TargetKind = "process"
	TargetPath       TargetKind = "path"
	TargetLaunchItem TargetKind = "launch_item"
	TargetSnapshot   TargetKind = "snapshot"
	TargetCategory   TargetKind = "category" // storage_clean category id
	TargetSetting    TargetKind = "setting"
	TargetURL        TargetKind = "url"
)

// Target is one thing an action touches, resolved by the daemon before Decide.
type Target struct {
	Kind     TargetKind `json:"kind"`
	BundleID string     `json:"bundle_id,omitempty"`
	TeamID   string     `json:"team_id,omitempty"`
	PID      int32      `json:"pid,omitempty"`
	StartUS  int64      `json:"start_us,omitempty"` // process start time, µs since the epoch (PROC_PIDTBSDINFO)
	Exe      string     `json:"exe,omitempty"`      // executable realpath of a process or app
	Path     string     `json:"path,omitempty"`     // realpath
	Label    string     `json:"label,omitempty"`    // launchd label
	Domain   string     `json:"domain,omitempty"`   // launchd domain: "gui/501" | "system"
	ID       string     `json:"id,omitempty"`       // category id, snapshot name, setting name
}

// Impact is the estimated effect, for cards and limits.
type Impact struct {
	Bytes          int64   `json:"bytes,omitempty"`           // bytes deleted or moved to the Trash (PL-10)
	FootprintBytes int64   `json:"footprint_bytes,omitempty"` // memory freed by quitting
	PIDs           []int32 `json:"pids,omitempty"`
}

// Precondition is one identity captured at proposal time and checked again before running
// (§4.5). Only internal/actions interprets Data; policy stores and hashes nothing from it.
type Precondition struct {
	Kind string          `json:"kind"` // process | app | file | dir | launch | snapshot | setting
	Ref  string          `json:"ref"`  // what it identifies, for display: pid, path, label
	Data json.RawMessage `json:"data"` // the captured identity
}

// ItemFacts are per-item facts the resolver found. The catalog's Tier and Flags functions may
// read them; a caller can never set them.
type ItemFacts struct {
	// CommanderManaged: for startup_enable, Commander's own quarantine holds the item (it
	// disabled it), so enabling is T1 (U31). For startup_disable, Commander restored or
	// created the item, so disabling is not local-only (§2.4).
	CommanderManaged bool `json:"commander_managed,omitempty"`
	// Running: the app or process exists right now.
	Running bool `json:"running,omitempty"`
	// RootOwned: the process or file belongs to root.
	RootOwned bool `json:"root_owned,omitempty"`
	// PlatformBinary: an Apple platform binary (/System, /usr/libexec, Apple-signed).
	PlatformBinary bool `json:"platform_binary,omitempty"`
	// OrphanChecked: privileged daemon_remove and leftovers_quarantine passed the orphan check
	// (no installed app with the helper's team id or bundle-id prefix).
	OrphanChecked bool `json:"orphan_checked,omitempty"`
}

// Action is one thing to do. Name and Params come from the caller. Hash, Tier and Flags are
// set by Normalize from the catalog (PL-02). Targets, Impact, Preconds and Facts are set by the
// daemon's resolver before Decide.
type Action struct {
	Name   string `json:"name"`
	Params Params `json:"params"`

	Hash  [32]byte `json:"-"`
	Tier  Tier     `json:"tier"`
	Flags Flags    `json:"flags"`

	Targets  []Target       `json:"targets,omitempty"`
	Impact   Impact         `json:"impact"`
	Preconds []Precondition `json:"preconds,omitempty"`
	Facts    ItemFacts      `json:"facts"`
}

// HashOf is SHA-256 over name || 0x00 || canonical params. params must already be canonical.
func HashOf(name string, params Params) [32]byte {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0})
	h.Write(params)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ValidationError is a pure parameter check failure (step 0, E_INVALID_PARAMS).
type ValidationError struct {
	Code    string `json:"code"`              // stable detail code, e.g. "label.apple", "path.relative"
	Pointer string `json:"pointer,omitempty"` // JSON pointer into params
	Message string `json:"message"`           // one plain sentence; no untrusted text over 80 chars
}

func (e *ValidationError) Error() string { return e.Code + ": " + e.Message }

// RuleScope says whether rules may cover an action (§6.4).
type RuleScope uint8

const (
	RuleNone RuleScope = iota
	RuleAskOnly
	RuleAuto
)

// UndoKind names an undo recipe (§7).
type UndoKind string

const (
	UndoNone           UndoKind = "none"
	UndoRelaunch       UndoKind = "relaunch"        // app_quit → app_launch
	UndoQuit           UndoKind = "quit"            // app_launch → app_quit
	UndoPutBack        UndoKind = "put_back"        // files_trash, storage_clean T2 Trash moves
	UndoRestorePlist   UndoKind = "restore_plist"   // startup_disable
	UndoDisable        UndoKind = "disable"         // startup_enable → startup_disable
	UndoRestoreSetting UndoKind = "restore_setting" // system_set
	UndoPrivRestore    UndoKind = "priv_restore"    // privileged quarantine → quarantine_restore
	UndoReinstall      UndoKind = "reinstall"       // brew uninstall
)

// UndoRecipe is stored with a finished journal row. Inverse goes through Decide again as an
// Owner proposal (§7).
type UndoRecipe struct {
	Kind        UndoKind  `json:"kind"`
	Inverse     *Action   `json:"inverse,omitempty"`
	ValidUntil  time.Time `json:"valid_until"`
	Password    bool      `json:"password,omitempty"`    // PRV-04
	Approximate bool      `json:"approximate,omitempty"` // e.g. brew reinstall gets a newer version
	Note        string    `json:"note,omitempty"`
}

// ActionSpec is the static catalog entry, one per tool or privileged op. Code, never config.
type ActionSpec struct {
	Name        string                                  // "app_quit", "privileged_run.daemon_remove"
	Tier        func(p Params, a *Action, e *Env) Tier  // a carries resolved Facts and Targets
	Flags       func(p Params, a *Action, e *Env) Flags //
	Validate    func(p Params, e *Env) *ValidationError // pure; runs before the resolver too
	Ruleable    RuleScope
	IdentParams []string // params an automatic rule must pin (§6.4)
	Undo        UndoKind
	Idempotent  bool // safe to run again after a crash (§4.6)
	// Summary is a short daemon-composed title for a card ("Quit 1 app", "Move 3 items to the
	// Trash"). It never contains untrusted text; names go in the card's untrusted fields.
	Summary func(p Params, a *Action) string

	// Added by the policy engine (additive).

	// ParamNames are the JSON names the params struct accepts (rule constraints may name only
	// these, plus the pseudo-parameter "bytes" = Impact.Bytes).
	ParamNames []string
	// PathParams are the params that hold paths ("paths"); rule prefixes on them are compared
	// against realpaths.
	PathParams []string
	// Check is the fact-dependent part of step 0: it runs in Decide after the resolver filled
	// a.Facts and a.Targets (orphan check, root-owned, platform binary, realpath scope).
	// Returns E_INVALID_PARAMS details. Nil: nothing to check.
	Check func(p Params, a *Action, e *Env) *ValidationError
	// RuleableFor narrows Ruleable for one concrete action (storage_clean app_leftovers,
	// startup items Commander did or didn't manage). Nil: Ruleable.
	RuleableFor func(p Params, a *Action) RuleScope
	// ParamTargets derives targets from the parameters alone (bundle id, label, expanded
	// paths, pid, categories). Decide checks them together with the resolver's a.Targets, so a
	// resolver that forgets a target can't open a hole (PL-02).
	ParamTargets func(p Params, e *Env) []Target
	// GatedCaches lists the chosen categories that are refused while a protected build runs
	// (PROTECTED_BUILD). Nil for actions without gated caches.
	GatedCaches func(p Params, e *Env) []string
}

// ---------------------------------------------------------------------------- proposals

// ProposerKind says who proposed.
type ProposerKind uint8

const (
	ByClaude ProposerKind = iota
	ByPlaybook
	ByRule
	ByOwner
)

func (k ProposerKind) String() string { return [...]string{"claude", "playbook", "rule", "owner"}[k] }

func (k ProposerKind) MarshalJSON() ([]byte, error) { return json.Marshal(k.String()) }

// Proposer is who asks for an action.
type Proposer struct {
	Kind       ProposerKind `json:"kind"`
	SessionID  string       `json:"session_id,omitempty"`
	RunID      string       `json:"run_id,omitempty"`
	Unattended bool         `json:"unattended,omitempty"` // session not started by the owner (triage, digest)
	PlaybookID string       `json:"playbook_id,omitempty"`
	RuleID     string       `json:"rule_id,omitempty"`
	Channel    Channel      `json:"channel"`             // for Owner: where the click came from
	Confirmed  bool         `json:"confirmed,omitempty"` // Owner: the UI confirm step was passed (T2)
	// Loopback is for Owner on the dashboard: the click reached 127.0.0.1 directly, not through
	// Tailscale Serve. With policy.local_only_loopback a local-only click from the tailnet is
	// not its own approval (§2.4, AUTH-21).
	Loopback bool `json:"loopback,omitempty"`
}

// Decision is Decide's output.
type Decision struct {
	Outcome     Outcome     `json:"outcome"`
	Reason      ReasonCode  `json:"reason"`
	Message     string      `json:"message"`          // the §2.2 message, placeholders filled and escaped
	Detail      string      `json:"detail,omitempty"` // machine detail; never secrets or raw untrusted text
	Approver    ApproverReq `json:"approver"`
	Password    bool        `json:"password,omitempty"`    // privileged: dashboard card with a password field
	Overridable bool        `json:"overridable,omitempty"` // protected refusal the owner may override once
	RuleID      string      `json:"rule_id,omitempty"`
	Step        int         `json:"step"`
	Notify      bool        `json:"notify,omitempty"`
	// Hits lists protected matches (step 3), for PROTECTED refusals and power cards.
	Hits []ProtectedHit `json:"hits,omitempty"`
	// Override is set when a valid one-time protected override for this exact hash allowed
	// the action past step 3; the executor consumes it when the action runs.
	Override bool `json:"override,omitempty"`
}

// ---------------------------------------------------------------------------- approvals

// ApprovalState is the aggregate state of an approval (§4.1).
type ApprovalState string

const (
	ApprovalPending    ApprovalState = "pending"
	ApprovalApproved   ApprovalState = "approved"
	ApprovalDenied     ApprovalState = "denied"
	ApprovalExpired    ApprovalState = "expired"
	ApprovalSuperseded ApprovalState = "superseded"
	ApprovalCancelled  ApprovalState = "cancelled"
)

// ItemState is one item's state (§4.1). Values match approval_items.state.
type ItemState string

const (
	ItemPending     ItemState = "pending"
	ItemApproved    ItemState = "approved"
	ItemDenied      ItemState = "denied"
	ItemQueued      ItemState = "queued"
	ItemHeld        ItemState = "held"
	ItemRunning     ItemState = "running"
	ItemDone        ItemState = "done"
	ItemFailed      ItemState = "failed"
	ItemStale       ItemState = "stale"
	ItemInterrupted ItemState = "interrupted"
	ItemNotRun      ItemState = "not_run"
)

// Terminal reports whether an item can change no more.
func (s ItemState) Terminal() bool {
	switch s {
	case ItemDenied, ItemDone, ItemFailed, ItemStale, ItemInterrupted, ItemNotRun:
		return true
	}
	return false
}

// Verdict is the owner's answer.
type Verdict string

const (
	Approve     Verdict = "approve"
	DenyVerdict Verdict = "deny"
	AlwaysAllow Verdict = "always_allow"
)

// Approval is what CheckAnswer looks at.
type Approval struct {
	ID        string         `json:"id"`
	State     ApprovalState  `json:"state"`
	Items     []ApprovalItem `json:"items"`
	CardRev   int            `json:"card_rev"`
	CreatedAt time.Time      `json:"created_at"`
	ExpiresAt time.Time      `json:"expires_at"`
	Version   int64          `json:"version"`
}

// ApprovalItem is one item of an approval.
type ApprovalItem struct {
	Index      int       `json:"index"`
	Action     string    `json:"action"`
	ActionHash [32]byte  `json:"-"`
	Tier       Tier      `json:"tier"`
	Flags      Flags     `json:"flags"`
	Decision   Decision  `json:"decision"`
	State      ItemState `json:"state"`
	// ImpactBytes is the item's Impact.Bytes. CheckAnswer adds it to the rolling 24 h total
	// for answers from outside the dashboard (PL-10): the total can grow after the card was made.
	ImpactBytes int64 `json:"impact_bytes,omitempty"`
}

// Answer is one owner answer to an approval.
type Answer struct {
	Verdict          Verdict   `json:"verdict"`
	Items            []int     `json:"items"` // empty = every pending item the channel may approve
	Channel          Channel   `json:"channel"`
	ActorID          string    `json:"actor_id"` // dashboard session id or Discord user id
	Loopback         bool      `json:"loopback"` // dashboard request reached 127.0.0.1 without Tailscale Serve
	CardRev          int       `json:"card_rev"`
	At               time.Time `json:"at"`
	PasswordVerified bool      `json:"password_verified,omitempty"` // set only by the sudo endpoint after preflight
}

// ---------------------------------------------------------------------------- state

// CategoryInfo is a storage_clean category's static class (observe.md §7.1, U4, U36).
type CategoryInfo struct {
	Tier Tier // T1 or T2; categories with no tier are report-only and refused
	Gate bool // language or build cache: refused while a protected build runs (PROTECTED_BUILD)
}

// Env is the static environment: who and where.
type Env struct {
	Home string
	UID  int
	// CommanderPaths are Commander's own folders, binaries and bundle (T3_SELF), realpaths.
	CommanderPaths []string
	// CommanderLabels are Commander's launchd labels; CommanderBundleIDs its bundle ids.
	CommanderLabels    []string
	CommanderBundleIDs []string
	// SensitivePaths is the built-in denylist plus policy.sensitive_paths_extra, absolute,
	// "~" expanded; entries may end in "/*" or contain one "*" component (tools.md §1.11).
	SensitivePaths []string
	// Categories maps storage_clean category ids to their class.
	Categories map[string]CategoryInfo
	// LocalOnlyExtra mirrors State.LocalOnlyExtra (policy.local_only_extra) so rule
	// validation, which sees only Env, can refuse automatic rules for those actions.
	LocalOnlyExtra []string
}

// ProtectedHit is one protected-set match (observe.md §8, PRO-02).
type ProtectedHit struct {
	Target Target `json:"target"`
	Why    string `json:"why"`   // t3_tree | running_from_project | installed_build | descendant | ancestor | runtime_dependency | toolchain | manual | always
	Entry  string `json:"entry"` // daemon-composed display text: "compAIny server: running from a project"
}

// ProtectedView is a pure lookup over the current protected set.
type ProtectedView interface {
	// Match returns every target that is protected, or whose ancestor or descendant process
	// is (U12). Path targets match when the path is equal to, inside, or an ancestor of a
	// protected path.
	Match(targets []Target) []ProtectedHit
}

// ProtectedPathLister is optionally implemented by a ProtectedView. When it is, t3Check
// refuses a delete or move of a path that is an ancestor of a protected path with
// T3_PATH_SCOPE (policy.md §10.1) instead of the overridable PROTECTED.
type ProtectedPathLister interface {
	ProtectedPaths() []string // realpaths of protected folders
}

// Override is a one-time protected override (dashboard only, bound to one hash, 10 min).
type Override struct {
	ActionHash [32]byte
	ExpiresAt  time.Time
	Consumed   bool
}

// Facts are machine-wide facts, gathered before each Decide.
type Facts struct {
	IdleHours             map[string]float64 // bundle id → hours since it was last frontmost
	ProtectedRunning      bool               // any protected process is running (power ops, U31)
	ProtectedBuildRunning bool               // a protected process is running a build tool (§6.7)
	DiskFreePct           float64
	DiskFreeGB            float64
	SwapGB                float64
	MemoryPressure        string // normal | warn | critical
	OwnerActive           bool   // keyboard or mouse input in the last 10 min
	ScreenLocked          bool
}

// Counters come from the journal (§2.3).
type Counters struct {
	RunActions         int            // actions executed in the proposing run
	RunPending         int            // open proposals of the proposing run
	DayAuto            int            // automatic actions in the rolling 24 h
	HourKills          int            // automatic force quits and signals in the last hour
	DayBytes           int64          // bytes deleted in the rolling 24 h (PL-10)
	RuleFiresToday     map[string]int // rule id → fires in the rolling 24 h
	PrivilegedInFlight int
}

// Limits are the [policy.limits] values (§2.3).
type Limits struct {
	BatchItems         int   // 25
	RunActions         int   // 20
	RunPending         int   // 5
	DayAuto            int   // 50
	HourKills          int   // 5
	DayBytes           int64 // 20e9
	PrivilegedInFlight int   // 1
}

// DefaultLimits are the spec defaults.
func DefaultLimits() Limits {
	return Limits{BatchItems: 25, RunActions: 20, RunPending: 5, DayAuto: 50, HourKills: 5, DayBytes: 20_000_000_000, PrivilegedInFlight: 1}
}

// State is everything else Decide may look at, built by the caller before each call.
type State struct {
	Now               time.Time
	Paused            bool
	Mode              Mode
	Env               *Env
	Protected         ProtectedView
	Overrides         []Override
	Rules             []Rule // active only
	Facts             Facts
	Counters          Counters
	Limits            Limits
	Screenshots       string // never | on_request | dialogs
	SudoLockedUntil   time.Time
	LocalOnlyExtra    []string // policy.local_only_extra
	LocalOnlyLoopback bool     // policy.local_only_loopback
}

// ---------------------------------------------------------------------------- rules

// Rule is a stored automation rule (§6.1). Its JSON is the rule_propose input schema and the
// PUT /api/rules body. Server-set fields (id, provenance, version) are ignored on input.
type Rule struct {
	ID         string          `json:"id,omitempty"`
	Name       string          `json:"name"`
	Effect     string          `json:"effect"` // auto | ask | deny
	Trigger    json.RawMessage `json:"trigger,omitempty"`
	Match      RuleMatch       `json:"match"`
	When       json.RawMessage `json:"when,omitempty"` // condition tree; parsed by this package
	Limits     *RuleLimits     `json:"limits,omitempty"`
	Notify     string          `json:"notify,omitempty"` // each | summary | none
	ExpiresAt  *time.Time      `json:"expires_at"`
	Enabled    bool            `json:"enabled"`
	Provenance *RuleProvenance `json:"provenance,omitempty"`
	Version    int             `json:"version,omitempty"`
}

// RuleMatch selects actions.
type RuleMatch struct {
	Action string                `json:"action"` // exact name; "*" only with effect deny
	Params map[string]Constraint `json:"params,omitempty"`
	Target map[string]Constraint `json:"target,omitempty"` // bundle_id | team_id | path_prefix | label
}

// Constraint is one parameter constraint; exactly one field is set (§6.1).
type Constraint struct {
	Eq     json.RawMessage   `json:"eq,omitempty"`
	In     []json.RawMessage `json:"in,omitempty"`
	Prefix *string           `json:"prefix,omitempty"`
	Regex  *string           `json:"regex,omitempty"`
	Lte    *float64          `json:"lte,omitempty"`
	Gte    *float64          `json:"gte,omitempty"`
	SetEq  []string          `json:"set_eq,omitempty"`
}

// RuleLimits caps a rule.
type RuleLimits struct {
	MaxPerDay int `json:"max_per_day,omitempty"` // default 10
}

// RuleProvenance is server-set.
type RuleProvenance struct {
	Source     string     `json:"source"` // approval | settings | claude_proposal
	ApprovalID string     `json:"approval_id,omitempty"`
	SessionID  string     `json:"session_id,omitempty"`
	CreatedVia string     `json:"created_via"` // dashboard | discord | claude | installer
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
}
