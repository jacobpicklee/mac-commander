// Package actions is Commander's executor (policy.md §4–§9): it takes proposals, resolves
// them, asks policy.Decide, keeps approvals and the journal, runs approved actions with exact
// parameters, records undo recipes, and writes the audit log. It implements app.Actions.
//
// The I/O for each action (finding the app, capturing file identities, quitting, moving to
// the Trash, sudo) lives in internal/actions/ops, behind the Op interface below. main wires
// ops into New.
package actions

import (
	"context"
	"encoding/json"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
)

// Display is what a card shows for one item. Every field is daemon-composed except
// Untrusted, whose values are sanitized names that came from outside.
type Display struct {
	Label     string            // "Quit app", "Move to Trash", "Remove orphaned root helper"
	Identity  string            // bundle id, realpath or launchd label
	Detail    string            // "pid 612 · started 02:10 · 1.1 GB"
	Argv      []string          // the exact parameters as an array: ["app_quit","com.spotify.client"]
	PrivArgv  [][]string        // privileged ops: every argv that will run under sudo, in order
	Impact    string            // "graceful quit; unsaved work is never discarded"
	Untrusted map[string]string // {"name":"Spotify"}
}

// ProbeResult says whether a started action took effect (crash recovery, §4.6).
type ProbeResult uint8

const (
	ProbeUnknown ProbeResult = iota
	ProbeDone
	ProbeNotDone
)

// Outcome is what Run returns on success (or partial success).
type Outcome struct {
	Result     json.RawMessage    // daemon-produced data: {"freed_bytes":…,"trash_path":"~/.Trash/…"}
	Undo       *policy.UndoRecipe // nil: cannot be undone
	FreedBytes int64
	Partial    bool // some sub-steps failed; Result says which
}

// Sudo runs privileged steps with the owner's password (policy.md §5). The executor obtains
// one per privileged batch after a successful preflight and zeroes the password afterwards.
type Sudo interface {
	// Run executes one allowlisted argv as root with a per-step timeout. stdout is capped;
	// stderr is scrubbed of the password. An authentication failure mid-batch returns
	// ErrSudoAuth (§5.5).
	Run(ctx context.Context, argv []string, timeout time.Duration) (SudoResult, error)
}

// SudoResult is one privileged step's result.
type SudoResult struct {
	ExitCode int
	Stdout   []byte // capped (2 MB for btm_dump, 64 KiB otherwise)
	Stderr   string // scrubbed, at most 4 KiB
}

// RunContext is handed to Op.Run.
type RunContext struct {
	JournalID  string
	ApprovalID string
	Now        func() time.Time
	// Sudo is set only for privileged actions, after a successful preflight.
	Sudo Sudo
	// Step persists progress of a multi-step action (journal.step) before the next step runs,
	// and returns an error if the executor must stop here (pause, PL-40).
	Step func(n int) error
}

// Op is the I/O side of one catalog action.
type Op interface {
	// Resolve fills a.Targets, a.Impact, a.Preconds and a.Facts from the live Mac and returns
	// the card display. A failure is a refusal (not_found, ambiguous, app_not_running,
	// not_allowed with a reason such as an orphan check that failed).
	Resolve(ctx context.Context, a *policy.Action) (Display, *app.Refusal)
	// Check re-checks a's captured preconditions now (§4.5). "" means all hold; otherwise a
	// STALE_* reason and a short daemon-composed detail. A no-op success (the app already
	// quit) is reported by Run, not here.
	Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string)
	// Plan is the dry run (§8.2): the exact argv, paths and estimated bytes, as JSON.
	Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error)
	// Run performs the action with exactly a's parameters.
	Run(ctx context.Context, a *policy.Action, rc RunContext) (Outcome, error)
	// Probe reports whether a started action took effect, after a crash.
	Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) ProbeResult
}

// Ops is the set of Op implementations, keyed by catalog name, plus the sudo runner.
type Ops interface {
	Op(name string) (Op, bool)
	// Preflight checks the password with `sudo -k -S -p '' -- /usr/bin/true` (§5.3, §5.5) and,
	// on success, returns a Sudo bound to pw. The caller zeroes pw when the batch ends.
	Preflight(ctx context.Context, pw *secret.Buffer) (Sudo, PreflightResult)
	// Facts gathers the machine-wide policy facts (idle hours per app, disk, memory, owner
	// activity) cheaply from the collectors.
	Facts(ctx context.Context) policy.Facts
}

// PreflightResult classifies a preflight (§5.5).
type PreflightResult uint8

const (
	PreflightOK PreflightResult = iota
	PreflightBadPassword
	PreflightNotAdmin
	PreflightTimeout
	PreflightError
	// PreflightNoPassword: `sudo -n -k -- /usr/bin/true` succeeded, so sudo on this Mac needs
	// no password and can't confirm the owner. The password was not used; nothing is counted.
	PreflightNoPassword
)
