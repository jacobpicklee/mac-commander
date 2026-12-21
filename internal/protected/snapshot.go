package protected

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"maccommander/internal/policy"
)

// member is one protected thing and why. Members are immutable once they are in a snapshot.
type member struct {
	Why       string // t3_tree | running_from_project | … | always
	Source    string // dashboard grouping: t3_project | t3_worktree | the why codes
	Kind      string // path | process | bundle | launch_label
	Name      string // display name, sanitized
	Ref       string // path, bundle id, label or "pid N"
	Reason    string // one daemon-composed sentence
	Strength  string // rule | strong | dependency | suggested | manual
	FileOnly  bool   // protects the file, not processes that run the same executable
	ID        int64  // protected_entries row, 0 when not stored
	Confirmed bool   // a suggested link the owner confirmed
	Removable bool   // manual entries only
	PID       int32
	Start     int64
	Evidence  []string
}

func (m *member) entry() string { return m.Name + ": " + m.Reason }

type pidMember struct {
	start int64
	m     *member
}

// snapshot is the whole protected set at one moment. It is never modified after it is
// published, so readers need no lock (View is one atomic load).
type snapshot struct {
	rev  int64
	at   time.Time
	home string
	sig  uint64

	trees    []string // norm paths of the T3 and compAIny trees
	paths    map[string]*member
	pathKeys []string // sorted keys of paths, for the "ancestor of a protected path" test
	labels   map[string]*member
	bundles  map[string]*member
	pids     map[int32]*pidMember

	suggested []*member // links waiting for the owner
	members   []*member // everything that protects, in display order
	running   bool      // a non-always protected process runs
	build     bool      // a protected process runs a build tool
}

// bundlePrefixes are Commander's own ids: com.maccommander.* labels and bundles are always
// protected.
const commanderPrefix = "com.maccommander."

var alwaysBundles = map[string]string{
	"com.apple.finder":                       "Finder",
	"com.apple.dock":                         "Dock",
	"com.apple.loginwindow":                  "loginwindow",
	"com.apple.systemuiserver":               "SystemUIServer",
	"com.apple.controlcenter":                "Control Center",
	"com.apple.notificationcenterui":         "Notification Center",
	"com.apple.windowserver":                 "WindowServer",
	"com.apple.coreservices.uiagent":         "CoreServicesUIAgent",
	"com.apple.universalaccessd":             "universalaccessd",
	"com.apple.windowmanager":                "WindowManager",
	"com.apple.spotlight":                    "Spotlight",
	"com.apple.notificationcenter":           "Notification Center",
	"com.apple.coreservices.launchservicesd": "launchservicesd",
}

func alwaysMember(name, ref, kind string) *member {
	return &member{Why: WhyAlways, Source: WhyAlways, Kind: kind, Name: name, Ref: ref,
		Reason: "macOS essential or Commander itself", Strength: "rule"}
}

// ---------------------------------------------------------------------------- lookup

func (s *snapshot) pathHit(p string, procOnly bool) *member {
	np := norm(p)
	if np == "" || np == "." {
		return nil
	}
	for q := np; ; {
		if m := s.paths[q]; m != nil && !(procOnly && m.FileOnly) {
			return m
		}
		d := filepath.Dir(q)
		if d == q || d == "." {
			break
		}
		q = d
	}
	if procOnly {
		return nil
	}
	// A path that contains a protected path: moving or cleaning it takes the member along.
	// The strongest reason among the contained paths is reported.
	pre := np + "/"
	if np == "/" {
		pre = "/"
	}
	var best *member
	for i := sort.SearchStrings(s.pathKeys, pre); i < len(s.pathKeys) && strings.HasPrefix(s.pathKeys[i], pre); i++ {
		if m := s.paths[s.pathKeys[i]]; best == nil || rank(m.Why) < rank(best.Why) {
			best = m
		}
	}
	return best
}

func (s *snapshot) bundleHit(id string) *member {
	l := strings.ToLower(id)
	if l == "" {
		return nil
	}
	if strings.HasPrefix(l, commanderPrefix) {
		return alwaysMember("Commander", id, "bundle")
	}
	return s.bundles[l]
}

func (s *snapshot) labelHit(label string) *member {
	l := strings.ToLower(label)
	if l == "" {
		return nil
	}
	if strings.HasPrefix(l, commanderPrefix) {
		return alwaysMember("Commander", label, "launch_label")
	}
	return s.labels[l]
}

func (s *snapshot) underTree(p string) bool {
	np := norm(p)
	for _, t := range s.trees {
		if underNorm(np, t) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------- view

// view is the policy.ProtectedView over one snapshot. Match also looks at the live process
// table, so a process that started after the last poll is still protected while its
// ancestors are (PS-02).
type view struct {
	snap  *snapshot
	procs ProcSource
	uid   int32
}

var _ policy.ProtectedView = (*view)(nil)

// Match implements policy.ProtectedView.
func (v *view) Match(targets []policy.Target) []policy.ProtectedHit {
	var out []policy.ProtectedHit
	for _, t := range targets {
		if m := v.matchOne(t); m != nil {
			out = append(out, policy.ProtectedHit{Target: t, Why: m.Why, Entry: m.entry()})
		}
	}
	return out
}

func (v *view) matchOne(t policy.Target) *member {
	s := v.snap
	switch t.Kind {
	case policy.TargetApp:
		if m := s.bundleHit(t.BundleID); m != nil {
			return m
		}
		if t.PID != 0 {
			if m := v.processHit(t.PID, t.StartUS); m != nil {
				return m
			}
		}
		for _, p := range []string{t.Exe, t.Path} {
			if p != "" {
				if m := s.pathHit(p, true); m != nil {
					return m
				}
			}
		}
	case policy.TargetProcess:
		if t.PID != 0 {
			if m := v.processHit(t.PID, t.StartUS); m != nil {
				return m
			}
		}
		if t.Exe != "" {
			if m := s.pathHit(t.Exe, true); m != nil {
				return m
			}
		}
	case policy.TargetPath:
		return v.pathMatch(t.Path)
	case policy.TargetLaunchItem:
		if m := s.labelHit(t.Label); m != nil {
			return m
		}
		if t.Path != "" {
			if m := v.pathMatch(t.Path); m != nil {
				return m
			}
		}
		if t.Exe != "" {
			if m := s.pathHit(t.Exe, true); m != nil {
				return m
			}
		}
	}
	return nil
}

// pathMatch checks the path as given and, when it is a symlink, where it leads: both the
// lexical and the real path count (observe.md §8.5).
func (v *view) pathMatch(p string) *member {
	if p == "" {
		return nil
	}
	if m := v.snap.pathHit(p, false); m != nil {
		return m
	}
	if real, err := filepath.EvalSymlinks(p); err == nil && real != p {
		return v.snap.pathHit(real, false)
	}
	return nil
}

// processHit decides one process identity. A zero start matches by pid alone (the safe side);
// a start time that differs from the snapshot's or from the live process means another
// process now owns the pid, and the old entry does not apply.
func (v *view) processHit(pid int32, start int64) *member {
	s := v.snap
	if pid <= 1 {
		return alwaysMember("launchd", "pid "+strconv.Itoa(int(pid)), "process")
	}
	if pm := s.pids[pid]; pm != nil && (start == 0 || pm.start == start) {
		return pm.m
	}
	if v.procs == nil {
		return nil
	}
	// Live walk: the process itself, then its ppid chain, each read fresh.
	cur, ok := v.procs.One(pid)
	if !ok || (start != 0 && cur.StartUS != start) {
		return nil
	}
	first := true
	for hops := 0; hops < 48 && ok; hops++ {
		if cur.PID <= 1 || cur.Comm == "launchd" || cur.Comm == "loginwindow" {
			return nil
		}
		if pm := s.pids[cur.PID]; pm != nil && pm.start == cur.StartUS {
			if first {
				return pm.m
			}
			if seedLike(pm.m.Why) {
				return v.derived(cur, WhyDescendant, "child of a protected process")
			}
		} else if cur.UID == v.uid {
			if why, reason := v.liveSeed(cur.PID); why != "" {
				if !first {
					why, reason = WhyDescendant, "child of a protected process"
				}
				return v.derived(cur, why, reason)
			}
		}
		first = false
		cur, ok = v.procs.One(cur.PPID)
	}
	return nil
}

// liveSeed reads the exe and cwd of a pid the snapshot has not seen.
func (v *view) liveSeed(pid int32) (why, reason string) {
	for _, p := range []string{v.procs.Exe(pid), v.procs.Cwd(pid)} {
		if p == "" {
			continue
		}
		if w, r := classifyPath(v.snap.home, p, v.snap.trees); w != "" {
			return w, r
		}
	}
	return "", ""
}

func (v *view) derived(p Proc, why, reason string) *member {
	return &member{Why: why, Source: why, Kind: "process", Name: clean(p.Comm, v.snap.home, 64),
		Ref: "pid " + strconv.Itoa(int(p.PID)), Reason: reason, Strength: "strong", PID: p.PID, Start: p.StartUS}
}

// classifyPath says whether an exe or cwd places a process in the T3 trees.
func classifyPath(home, p string, trees []string) (why, reason string) {
	np := norm(p)
	for _, t := range trees {
		if !underNorm(np, t) {
			continue
		}
		if proj := clean(projectOf(home, p), home, 48); proj != "" {
			if strings.Contains(np, "/.t3/projects/") || strings.Contains(np, "/.t3/worktrees/") {
				return WhyRunning, "running from the " + proj + " project"
			}
			return WhyT3Tree, "running from the " + proj + " files"
		}
		return WhyT3Tree, "running from the T3 or compAIny folders"
	}
	return "", ""
}

// projectOf names the project a (normalized or real) path belongs to: the folder under
// ~/.t3/projects, the project of a worktree, "compainy" for ~/.compainy, "T3 Code" for other
// ~/.t3 folders. The name keeps the case of the path when the path is not lower-cased.
func projectOf(home, p string) string {
	lh := strings.ToLower(home)
	lp := strings.ToLower(p)
	for _, pre := range []string{lh + "/.t3/projects/", lh + "/.t3/worktrees/"} {
		if strings.HasPrefix(lp, pre) {
			rest := p[len(pre):]
			if i := strings.IndexByte(rest, '/'); i >= 0 {
				rest = rest[:i]
			}
			return rest
		}
	}
	if underNorm(lp, lh+"/.compainy") {
		return "compainy"
	}
	if underNorm(lp, lh+"/.t3") {
		return "T3 Code"
	}
	return ""
}

func (s *snapshot) String() string {
	return fmt.Sprintf("snapshot rev=%d members=%d pids=%d", s.rev, len(s.members), len(s.pids))
}
