// Package ops is the I/O side of Commander's M4 actions (policy.md §4.5–§5, §7; tools.md §3,
// §4). It implements actions.Ops: for each catalog action it resolves targets and captures
// preconditions, re-checks them, builds the dry-run plan, runs the action with exactly the
// approved parameters, and probes after a crash. It also runs sudo for the privileged ops.
//
// Everything Run needs is captured by Resolve into the action's Preconds, so a journaled
// action can be re-checked and run after a restart without resolving again. Nothing here
// keeps a cache: a Resolve reads at most one storage scan's rows.
//
// No parameter ever reaches a shell (PL-31): every external command is an absolute binary and
// an argv built from validated fields by a fixed template.
package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"

	"maccommander/internal/actions"
	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// Options makes every external path injectable. Zero fields take the real defaults.
type Options struct {
	// Binaries run directly or under sudo. All absolute.
	Sudo        string // /usr/bin/sudo
	Launchctl   string // /bin/launchctl
	Open        string // /usr/bin/open (fallback launcher)
	Tmutil      string // /usr/bin/tmutil
	Brew        string // /opt/homebrew/bin/brew, else /usr/local/bin/brew
	Mkdir       string // /bin/mkdir
	Mv          string // /bin/mv
	Kill        string // /bin/kill
	True        string // /usr/bin/true (sudo preflight)
	Sfltool     string // /usr/bin/sfltool
	Dscacheutil string // /usr/bin/dscacheutil
	Killall     string // /usr/bin/killall
	// Tools maps a cache tool name (go, npm, pnpm, yarn, bun, uv, pip3, poetry, xcrun) to an
	// absolute path. A name that is absent is looked up in fixed folders; "" means "not
	// installed" (the folder contents are deleted instead).
	Tools map[string]string

	// QuarantineRoot is the root-owned quarantine (policy.md §5.2).
	QuarantineRoot string // /Library/Application Support/MacCommander/quarantine
	// UserRoot is Commander's data folder; the user quarantine and the privileged manifests
	// live under UserRoot/quarantine.
	UserRoot string // d.Paths.Root
	Home     string // d.Paths.Home
	// LibraryRoot is /Library. Tests point it at a sandbox; the mirrored quarantine layout
	// keeps "Library/…" relative to it.
	LibraryRoot  string
	LaunchAgents string // Home/Library/LaunchAgents
	UID          int    // os.Getuid()

	KillGrace        time.Duration // SIGKILL this long after SIGTERM (§5.6): 3 s
	PreflightTimeout time.Duration // §5.6: 10 s
	QuitPoll         time.Duration // how often a quit is checked: 100 ms
}

// Set implements actions.Ops.
type Set struct {
	d   app.Deps
	o   Options
	ops map[string]actions.Op

	// System hooks; tests replace them.
	proc      func(pid int32) (procIdent, bool)
	appPIDs   func(bundleID string) []int32
	appName   func(pid int32) string
	appPath   func(bundleID string) string
	terminate func(pid int32, force bool) bool
	launch    func(bundleID string, activate bool) (int32, error)
	trash     func(path string) (string, error)
	codesign  func(path string) signInfo
	signal    func(pid int, sig syscall.Signal) error
	idle      func() float64
	locked    func() (bool, bool)
	freeBytes func(path string) int64
	// rootUID is the owner privileged files must have: 0, except in sandboxed tests.
	rootUID int
}

var _ actions.Ops = (*Set)(nil)

// New builds the op set.
func New(d app.Deps, opt Options) (*Set, error) {
	def := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	def(&opt.Sudo, "/usr/bin/sudo")
	def(&opt.Launchctl, "/bin/launchctl")
	def(&opt.Open, "/usr/bin/open")
	def(&opt.Tmutil, "/usr/bin/tmutil")
	if opt.Brew == "" {
		opt.Brew = firstExisting("/opt/homebrew/bin/brew", "/usr/local/bin/brew")
	}
	def(&opt.Mkdir, "/bin/mkdir")
	def(&opt.Mv, "/bin/mv")
	def(&opt.Kill, "/bin/kill")
	def(&opt.True, "/usr/bin/true")
	def(&opt.Sfltool, "/usr/bin/sfltool")
	def(&opt.Dscacheutil, "/usr/bin/dscacheutil")
	def(&opt.Killall, "/usr/bin/killall")
	def(&opt.QuarantineRoot, "/Library/Application Support/MacCommander/quarantine")
	def(&opt.UserRoot, d.Paths.Root)
	def(&opt.Home, d.Paths.Home)
	def(&opt.LibraryRoot, "/Library")
	if opt.Home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		opt.Home = h
	}
	if opt.UserRoot == "" {
		return nil, errors.New("ops: no data folder")
	}
	def(&opt.LaunchAgents, filepath.Join(opt.Home, "Library", "LaunchAgents"))
	if opt.UID == 0 {
		opt.UID = os.Getuid()
	}
	if opt.KillGrace <= 0 {
		opt.KillGrace = 3 * time.Second
	}
	if opt.PreflightTimeout <= 0 {
		opt.PreflightTimeout = 10 * time.Second
	}
	if opt.QuitPoll <= 0 {
		opt.QuitPoll = 100 * time.Millisecond
	}
	for _, p := range []string{opt.Sudo, opt.Launchctl, opt.Open, opt.Tmutil, opt.Mkdir, opt.Mv, opt.Kill, opt.True,
		opt.Sfltool, opt.Dscacheutil, opt.Killall, opt.QuarantineRoot, opt.UserRoot, opt.Home, opt.LibraryRoot, opt.LaunchAgents} {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("ops: %q is not an absolute path", p)
		}
	}
	if opt.Brew != "" && !filepath.IsAbs(opt.Brew) {
		return nil, fmt.Errorf("ops: %q is not an absolute path", opt.Brew)
	}
	for k, v := range opt.Tools {
		if v != "" && !filepath.IsAbs(v) {
			return nil, fmt.Errorf("ops: tool %s: %q is not an absolute path", k, v)
		}
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	s := &Set{d: d, o: opt,
		proc: sysProc, appPIDs: sysAppPIDs, appName: sysAppName, appPath: sysAppPath, terminate: sysTerminate,
		launch:   func(b string, act bool) (int32, error) { return sysLaunch(b, act, 15*time.Second) },
		trash:    sysTrash,
		codesign: sysCodesign,
		signal:   syscall.Kill,
		idle:     sysIdleSeconds, locked: sysScreenLocked, freeBytes: statfsFree,
	}
	s.ops = map[string]actions.Op{
		"app_launch":      &appOp{s: s, kind: opLaunch},
		"app_quit":        &appOp{s: s, kind: opQuit},
		"app_force_quit":  &appOp{s: s, kind: opForceQuit},
		"process_signal":  &signalOp{s: s},
		"files_trash":     &trashOp{s: s},
		"files_put_back":  &putBackOp{s: s},
		"storage_clean":   &cleanOp{s: s},
		"startup_disable": &startupOp{s: s, enable: false},
		"startup_enable":  &startupOp{s: s, enable: true},
	}
	for _, op := range privOps {
		s.ops[PrivPrefix+op] = &privOp{s: s, op: op}
	}
	return s, nil
}

// PrivPrefix is the catalog prefix of privileged ops.
const PrivPrefix = "privileged_run."

// Op returns the implementation of a catalog action.
func (s *Set) Op(name string) (actions.Op, bool) {
	op, ok := s.ops[name]
	return op, ok
}

// Names lists the actions this set implements, for wiring checks.
func (s *Set) Names() []string {
	out := make([]string, 0, len(s.ops))
	for k := range s.ops {
		out = append(out, k)
	}
	return out
}

func (s *Set) now() time.Time { return s.d.Now() }

// ---------------------------------------------------------------------------- helpers

func refuse(code string, reason policy.ReasonCode, msg string, details map[string]any) *app.Refusal {
	return &app.Refusal{Code: code, Reason: reason, Message: msg, Details: details}
}

func invalid(msg string) *app.Refusal {
	return refuse("invalid_argument", "E_INVALID_PARAMS", msg, nil)
}

// decode reads params leniently: the catalog has already validated them strictly.
func decode(p policy.Params, v any) *app.Refusal {
	if len(p) == 0 {
		p = []byte("{}")
	}
	if err := json.Unmarshal(p, v); err != nil {
		return invalid("The parameters could not be read.")
	}
	return nil
}

// decodePriv reads a privileged op's params. The item's params are the tool's arguments
// without op, so the op's own fields sit under "params"; a flat object is accepted too.
func decodePriv(p policy.Params, v any) *app.Refusal {
	var outer struct {
		Params json.RawMessage `json:"params"`
	}
	if len(p) > 0 && json.Unmarshal(p, &outer) == nil && len(outer.Params) > 0 && string(outer.Params) != "null" {
		return decode(outer.Params, v)
	}
	return decode(p, v)
}

func precond(kind, ref string, v any) policy.Precondition {
	b, _ := json.Marshal(v)
	return policy.Precondition{Kind: kind, Ref: ref, Data: b}
}

// preconds decodes every precondition of kind into a fresh T.
func preconds[T any](a *policy.Action, kind string) ([]T, error) {
	var out []T
	for _, p := range a.Preconds {
		if p.Kind != kind {
			continue
		}
		var v T
		if err := json.Unmarshal(p.Data, &v); err != nil {
			return nil, fmt.Errorf("precondition %s: %w", kind, err)
		}
		out = append(out, v)
	}
	return out, nil
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

// inverse builds an undo action. Params are marshalled from a map, so keys come out sorted
// (canonical for policy.Prepare).
func inverse(name string, params map[string]any) *policy.Action {
	return &policy.Action{Name: name, Params: mustJSON(params)}
}

// tildePath shows a home path as ~/… for cards.
func (s *Set) tildePath(p string) string {
	if p == s.o.Home {
		return "~"
	}
	if strings.HasPrefix(p, s.o.Home+"/") {
		return "~" + p[len(s.o.Home):]
	}
	return p
}

// sanitize makes an outside string safe to show: no control or bidi characters, at most n
// runes. Renderers escape it again.
func sanitize(v string, n int) string {
	var b strings.Builder
	i := 0
	for _, r := range v {
		if i >= n {
			b.WriteString("…")
			break
		}
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteRune(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r), r == '\u200b', r == '\ufeff', r == '\u2028', r == '\u2029':
			continue
		default:
			b.WriteRune(r)
		}
		i++
	}
	return b.String()
}

func clip(v string, n int) string { return sanitize(v, n) }

// fmtBytes is a short decimal size ("1.1 GB").
func fmtBytes(n int64) string {
	const k = 1000
	switch {
	case n < k:
		return fmt.Sprintf("%d B", n)
	case n < k*k:
		return fmt.Sprintf("%.0f KB", float64(n)/k)
	case n < k*k*k:
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	default:
		return fmt.Sprintf("%.1f GB", float64(n)/(k*k*k))
	}
}

func isoMS(us int64) string {
	return time.UnixMicro(us).UTC().Format("2006-01-02T15:04:05.000Z")
}

func firstExisting(ps ...string) string {
	for _, p := range ps {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func statfsFree(path string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}

// sleepCtx waits d or until ctx ends; false when ctx ended.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// alive reports whether the exact process (pid + start time) still runs.
func (s *Set) alive(pid int32, startUS int64) bool {
	p, ok := s.proc(pid)
	return ok && !p.Zombie && p.StartUS == startUS
}

// footprint looks a process up in the collector's latest rows.
func (s *Set) footprint(pid int32, startUS int64) int64 {
	if s.d.State == nil {
		return 0
	}
	rows, _ := s.d.State.Procs()
	for i := range rows {
		if int32(rows[i].PID) == pid && (rows[i].StartUS == 0 || rows[i].StartUS == startUS) {
			return int64(rows[i].Mem)
		}
	}
	return 0
}

// platformPath is true for executables that are part of macOS.
func platformPath(exe string) bool {
	for _, p := range []string{"/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/bin/", "/sbin/", "/Library/Apple/"} {
		if strings.HasPrefix(exe, p) {
			return true
		}
	}
	return false
}
