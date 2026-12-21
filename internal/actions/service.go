package actions

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/policy"
	"maccommander/internal/storage"
)

// ErrSudoAuth is what a privileged Op.Run returns when sudo rejected the password in the
// middle of a batch (policy.md §5.5): the executor stops, marks the rest not_run and counts
// a wrong password.
var ErrSudoAuth = errors.New("actions: sudo authentication failed")

// ErrSudoTimeout is what a privileged Op.Run returns when a step ran past its timeout
// (policy.md §5.6): sudo got SIGTERM, then SIGKILL 3 s later; the root child may still run.
var ErrSudoTimeout = errors.New("actions: sudo step timed out")

// ErrPaused is what RunContext.Step returns when Commander was paused: the action must stop
// at this step boundary (PL-40).
var ErrPaused = errors.New("actions: paused")

const (
	runWaitDefault  = 25 * time.Second // tools.md §1.5: allowed calls return running after 25 s
	approvedGrace   = 10 * time.Minute // PL-20
	overrideTTL     = 10 * time.Minute
	privBatchMax    = 5 * time.Minute // §5.6
	sudoLockFor     = 15 * time.Minute
	sudoMaxFails    = 3
	sudoNotAdminFor = time.Hour        // a "not in sudoers" verdict is re-asked after this
	resolveCoalesce = 10 * time.Second // §4.7
	sweepEvery      = 15 * time.Second
	discordRuleTTL  = 7 * 24 * time.Hour
)

// Service is the policy pipeline and executor. It implements app.Actions.
type Service struct {
	d   app.Deps
	ops Ops
	aw  *audit.Writer
	log *slog.Logger
	env *policy.Env

	normalQ chan *job
	privSem chan struct{} // one privileged batch in flight

	privRunning atomic.Int32

	proposeMu sync.Mutex // serialises decide + insert, so counters, dedup and supersede agree
	sudoMu    sync.Mutex // serialises the wrong-password counter
	// sudoHoldUntil (unix ms) locks admin actions in memory when a wrong password could not
	// be saved, so the counter never fails open (see holdSudo).
	sudoHoldUntil atomic.Int64

	resolveMu      sync.Mutex
	resolvePending map[string][]any // session id → approval_resolved bodies waiting to be coalesced

	runCtx   atomic.Pointer[context.Context]
	runWait  time.Duration // how long Propose waits for allowed items (25 s)
	coalesce time.Duration // approval_resolved coalescing window (10 s)
}

var _ app.Actions = (*Service)(nil)

// New builds the service. ops is the I/O layer (internal/actions/ops); aw the audit writer.
func New(d app.Deps, ops Ops, aw *audit.Writer) (*Service, error) {
	if d.DB == nil || d.Cfg == nil || d.Bus == nil || d.State == nil {
		return nil, errors.New("actions: missing dependencies")
	}
	if ops == nil {
		return nil, errors.New("actions: no ops")
	}
	if aw == nil {
		aw = audit.New(d.DB, d.Now, d.Paths.Home)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	log := d.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Service{d: d, ops: ops, aw: aw, log: log.With("component", "actions"),
		normalQ: make(chan *job, 256), privSem: make(chan struct{}, 1),
		resolvePending: map[string][]any{}, runWait: runWaitDefault, coalesce: resolveCoalesce}
	s.env = buildEnv(d)
	return s, nil
}

// ctx returns the daemon context once Run started, for work that must outlive a request.
func (s *Service) ctx() context.Context {
	if p := s.runCtx.Load(); p != nil {
		return *p
	}
	return context.Background()
}

// Run recovers the journal (§4.6), then runs the normal-item worker, the expiry sweeper and
// the pause watcher until ctx is done.
func (s *Service) Run(ctx context.Context) error {
	s.runCtx.Store(&ctx)
	modeOnly := func(t string) bool { return t == "mode" }
	sub, _, _ := s.d.Bus.Subscribe(16, 0, modeOnly)
	defer func() { s.d.Bus.Unsubscribe(sub) }()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.worker(ctx)
	}()
	defer wg.Wait()
	if err := s.recover(ctx); err != nil {
		s.log.Error("actions.recover", "err", err)
	}

	wasPaused := app.Paused(s.d)
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case _, ok := <-sub.C:
			if !ok {
				// Fell behind the bus: resubscribe and re-check the mode.
				sub, _, _ = s.d.Bus.Subscribe(16, 0, modeOnly)
			}
			p := app.Paused(s.d)
			if p && !wasPaused {
				s.onPause(ctx)
			} else if !p && wasPaused {
				s.onResume(ctx)
			}
			wasPaused = p
		case <-t.C:
			s.sweep(ctx)
			if p := app.Paused(s.d); p != wasPaused {
				if p {
					s.onPause(ctx)
				} else {
					s.onResume(ctx)
				}
				wasPaused = p
			}
		}
	}
}

// ---------------------------------------------------------------------------- env

// commanderLabels are Commander's launchd labels and bundle ids (U13).
var commanderLabels = []string{"com.maccommander.commanderd", "com.maccommander.helper"}

// builtinSensitive is the code-defined sensitive-path denylist (tools.md §1.11, SPEC §10.1),
// relative to the home folder.
var builtinSensitive = []string{
	".ssh", ".gnupg", ".aws", ".netrc", ".docker/config.json", ".config/gh", ".claude*", ".env*",
	"Library/Keychains", "Library/Cookies", "Library/Safari", "Library/Mail", "Library/Messages",
	"Pictures/Photos Library.photoslibrary",
	"Library/Application Support/1Password", "Library/Application Support/Bitwarden",
	"Library/Application Support/KeePassXC", "Library/Application Support/LastPass",
	"Library/Application Support/Dashlane",
	"Library/Group Containers/2BUA8C4S2C.com.1password", "Library/Group Containers/*.com.1password",
	"Library/Group Containers/*.com.bitwarden.desktop",
	"Library/Application Support/Google/Chrome", "Library/Application Support/Firefox/Profiles",
	"Library/Application Support/BraveSoftware", "Library/Application Support/Microsoft Edge",
	"Library/Application Support/Arc",
	"Library/Application Support/MacCommander",
}

func realOr(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

func expandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

func buildEnv(d app.Deps) *policy.Env {
	home := d.Paths.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	e := &policy.Env{Home: home, UID: os.Getuid(), CommanderLabels: commanderLabels, CommanderBundleIDs: commanderLabels}
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" {
			return
		}
		for _, v := range []string{filepath.Clean(p), realOr(p)} {
			if !seen[v] {
				seen[v] = true
				e.CommanderPaths = append(e.CommanderPaths, v)
			}
		}
	}
	add(d.Paths.Root)
	add(d.Paths.Logs)
	add(filepath.Join(home, "Applications", "MacCommander"))
	for _, l := range commanderLabels {
		add(filepath.Join(home, "Library", "LaunchAgents", l+".plist"))
	}
	if exe, err := os.Executable(); err == nil {
		exe = realOr(exe)
		add(exe)
		if i := strings.Index(exe, ".app/Contents/"); i > 0 {
			add(exe[:i+4])
		}
	}
	for _, rel := range builtinSensitive {
		e.SensitivePaths = append(e.SensitivePaths, filepath.Join(home, rel))
	}
	if d.Cfg != nil {
		for _, p := range d.Cfg.Policy.SensitivePathsExtra {
			e.SensitivePaths = append(e.SensitivePaths, expandHome(p, home))
		}
		e.LocalOnlyExtra = append([]string(nil), d.Cfg.Policy.LocalOnlyExtra...)
	}
	e.Categories = map[string]policy.CategoryInfo{}
	for id, c := range storage.CategoryClasses() {
		t, ok := policy.ParseTier(c.Tier)
		if !ok {
			continue // report-only: storage_clean refuses it
		}
		e.Categories[id] = policy.CategoryInfo{Tier: t, Gate: c.Gate}
	}
	return e
}

// ---------------------------------------------------------------------------- config helpers

func (s *Service) ttl() time.Duration {
	if t := s.d.Cfg.Policy.ApprovalTTL.Duration; t > 0 {
		return t
	}
	return 30 * time.Minute
}

func (s *Service) batchLimit() int {
	if n := s.d.Cfg.Brain.Limits.BatchItems; n > 0 {
		return n
	}
	return policy.DefaultLimits().BatchItems
}

func (s *Service) limits() policy.Limits {
	l := policy.DefaultLimits()
	c := s.d.Cfg
	if c.Brain.Limits.BatchItems > 0 {
		l.BatchItems = c.Brain.Limits.BatchItems
	}
	if c.Policy.Limits.ActionsPerRun > 0 {
		l.RunActions = c.Policy.Limits.ActionsPerRun
	}
	if c.Brain.Limits.OpenProposalsPerRun > 0 {
		l.RunPending = c.Brain.Limits.OpenProposalsPerRun
	}
	if c.Policy.Limits.AutoActionsPerDay > 0 {
		l.DayAuto = c.Policy.Limits.AutoActionsPerDay
	}
	if c.Policy.Limits.AutoKillsPerHour > 0 {
		l.HourKills = c.Policy.Limits.AutoKillsPerHour
	}
	if b := c.Policy.Limits.BytesPerDayWithoutDashboard.Bytes; b > 0 {
		l.DayBytes = b
	}
	l.PrivilegedInFlight = 1
	return l
}

func (s *Service) dashboardURL(frag string) string {
	base := strings.TrimRight(s.d.Cfg.Dashboard.PublicURL, "/")
	return base + "/" + frag
}

func errf(code string, reason policy.ReasonCode, format string, a ...any) *app.ActionError {
	return &app.ActionError{Code: code, Reason: reason, Message: fmt.Sprintf(format, a...)}
}
