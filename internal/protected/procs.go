package protected

import (
	"context"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// The process part of the set (observe.md §8.3): which processes run from a protected tree,
// their descendants and ancestors, and what they connect to. The table is read every 15 s;
// only new pids (and, once a minute, every same-uid pid) get their exe and cwd read again.

// pcEntry is the cached knowledge about one (pid, start).
type pcEntry struct {
	p       Proc
	exe     string
	cwd     string
	argv    []string
	argvSet bool
	round   int // the scan round that last read exe and cwd
}

// alwaysComm are the macOS essentials, by p_comm (16 characters).
var alwaysComm = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range []string{"WindowServer", "loginwindow", "Finder", "Dock", "SystemUIServer", "launchd", "kernel_task",
		"coreservicesd", "launchservicesd", "ControlCenter", "NotificationCenter", "UserEventAgent", "cfprefsd",
		"distnoted", "mds", "mds_stores", "fseventsd", "logd", "syslogd", "notifyd", "configd", "powerd",
		"diskarbitrationd", "opendirectoryd", "securityd", "trustd", "tccd", "coreauthd", "WindowManager",
		"universalaccessd", "Spotlight", "sharingd", "mDNSResponder", "bluetoothd", "airportd", "usernoted",
		"coreduetd", "runningboardd", "lsd", "pboard", "AirPlayXPCHelper", "commanderd", "Commander"} {
		m[truncComm(n)] = true
	}
	return m
}()

// buildTools are processes that are a build whatever their arguments are.
var buildTools = map[string]bool{"cargo": true, "rustc": true, "rustdoc": true, "cc": true, "c++": true, "clang": true,
	"clang++": true, "gcc": true, "g++": true, "ld": true, "ld64": true, "lld": true, "ld.lld": true, "compile": true,
	"link": true, "cgo": true, "asm": true, "swift-build": true, "swift-frontend": true, "swiftc": true,
	"swift-driver": true, "xcodebuild": true, "make": true, "ninja": true, "cmake": true, "tsc": true,
	"esbuild": true, "clang-cache": true, "cargo-clippy": true, "clippy-driver": true, "trunk": true, "wasm-opt": true}

// argvBuildTools are builds only for some subcommands: bun and node servers must not count.
var argvBuildTools = map[string]map[string]bool{
	"go":   {"build": true, "install": true, "test": true, "generate": true, "vet": true},
	"bun":  {"build": true, "install": true, "add": true, "i": true},
	"npm":  {"build": true, "install": true, "ci": true, "i": true},
	"pnpm": {"build": true, "install": true, "i": true, "add": true},
	"yarn": {"build": true, "install": true, "add": true},
	"uv":   {"sync": true, "pip": true, "build": true},
	"pip":  {"install": true},
	"pip3": {"install": true},
}

type procRes struct {
	mem        map[int32]*pidMember
	apps       map[string]*appRef // norm app path → ref
	toolchains map[string]*member // norm exe path → member
	tailscale  bool
	running    bool
	build      bool
}

type appRef struct {
	path string
	m    *member
}

// scanProcs refreshes the process cache from the table. It returns the live list.
func (s *Set) scanProcs() ([]Proc, error) {
	list, err := s.procs.List()
	if err != nil {
		return nil, err
	}
	s.round++
	full := s.round%4 == 0 || s.firstScan
	s.firstScan = false
	next := make(map[int32]*pcEntry, len(list))
	for _, p := range list {
		e := s.pc[p.PID]
		if e != nil && (e.p.StartUS != p.StartUS || e.p.Comm != p.Comm) {
			e = nil // a new process, or the same one after exec
		}
		if e == nil {
			e = &pcEntry{p: p, round: -1}
		} else {
			e.p = p
		}
		if p.UID == s.uid && p.PID > 1 && (e.round < 0 || full) {
			e.exe, e.cwd = s.procs.Exe(p.PID), s.procs.Cwd(p.PID)
			e.round = s.round
		}
		next[p.PID] = e
	}
	s.pc = next
	return list, nil
}

func (e *pcEntry) name() string {
	if e.exe != "" {
		// Versioned binaries ("2.1.353") are better known by their process name.
		if b := filepath.Base(e.exe); b != "" && (b[0] < '0' || b[0] > '9' || e.p.Comm == "") {
			return b
		}
	}
	return e.p.Comm
}

// classify computes every process member from the cache, the last snapshot's tombstones and
// the dependency list.
func (s *Set) classify(prev *snapshot, ctx context.Context) *procRes {
	fs := s.fs
	res := &procRes{mem: map[int32]*pidMember{}, apps: map[string]*appRef{}, toolchains: map[string]*member{}}
	home := s.home
	trees := s.treesNorm
	put := func(pid int32, e *pcEntry, why, source, reason string) *pidMember {
		if old := res.mem[pid]; old != nil && rank(old.m.Why) <= rank(why) {
			return old
		}
		m := &member{Why: why, Source: source, Kind: "process", Name: clean(e.name(), home, 64), Ref: "pid " + strconv.Itoa(int(pid)),
			Reason: reason, Strength: "strong", PID: pid, Start: e.p.StartUS}
		if why == WhyT3Tree {
			m.Strength = "rule"
		}
		pm := &pidMember{start: e.p.StartUS, m: m}
		res.mem[pid] = pm
		return pm
	}

	// 1. always: macOS essentials and Commander itself.
	for pid, e := range s.pc {
		if pid <= 1 || (s.self > 0 && pid == s.self) || alwaysComm[truncComm(e.p.Comm)] {
			put(pid, e, WhyAlways, WhyAlways, "macOS essential or Commander itself")
		}
	}

	// 2. seeds: exe or cwd inside a protected tree, an installed build, a protected label's program.
	strongBuild := map[string]*build{}
	if fs != nil {
		for i := range fs.builds {
			strongBuild[norm(fs.builds[i].Real)] = &fs.builds[i]
		}
	}
	progLabel := map[string]*labelLink{}
	var labelByName map[string]*labelLink
	if fs != nil {
		labelByName = map[string]*labelLink{}
		for i := range fs.labels {
			l := &fs.labels[i]
			labelByName[strings.ToLower(l.Label)] = l
			if l.ProgramReal != "" {
				progLabel[norm(l.ProgramReal)] = l
			}
		}
	}
	for pid, e := range s.pc {
		if pid <= 1 || e.p.UID != s.uid || res.mem[pid] != nil {
			continue
		}
		var found bool
		for _, path := range []string{e.exe, e.cwd} {
			if path == "" {
				continue
			}
			if why, reason := classifyPath(home, path, trees); why != "" {
				put(pid, e, why, why, reason)
				found = true
				break
			}
		}
		if found || e.exe == "" {
			continue
		}
		ne := norm(e.exe)
		if b := strongBuild[ne]; b != nil {
			put(pid, e, WhyInstalled, WhyInstalled, "running the installed build of the "+clean(b.Project, home, 48)+" project")
		} else if l := progLabel[ne]; l != nil {
			put(pid, e, WhyInstalled, WhyInstalled, "program of the "+clean(l.Label, home, 64)+" launch agent")
		}
	}
	// the process a protected launch agent runs, from the label to pid map
	if s.opt.LabelPIDs != nil && labelByName != nil {
		for label, pid := range s.opt.LabelPIDs(ctx) {
			if l := labelByName[strings.ToLower(label)]; l != nil && pid > 1 {
				if e := s.pc[pid]; e != nil && res.mem[pid] == nil {
					put(pid, e, l.Why, l.Why, "run by the "+clean(l.Label, home, 64)+" launch agent")
				}
			}
		}
	}
	// 3. tombstones: members of the last snapshot that are still alive with the same identity
	// stay protected after their parent exits and they are re-parented (§8.5).
	if prev != nil {
		for pid, pm := range prev.pids {
			e := s.pc[pid]
			if e == nil || e.p.StartUS != pm.start || res.mem[pid] != nil || !seedLike(pm.m.Why) || pm.m.Why == WhyManual {
				continue
			}
			res.mem[pid] = pm
		}
	}

	// 4. descendants and ancestors.
	children := map[int32][]int32{}
	for pid, e := range s.pc {
		children[e.p.PPID] = append(children[e.p.PPID], pid)
	}
	var queue []int32
	for pid, pm := range res.mem {
		if seedLike(pm.m.Why) && pm.m.Why != WhyManual {
			queue = append(queue, pid)
		}
	}
	sort.Slice(queue, func(i, j int) bool { return queue[i] < queue[j] })
	visited := map[int32]bool{}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if visited[pid] {
			continue
		}
		visited[pid] = true
		parent := s.pc[pid]
		for _, c := range children[pid] {
			ce := s.pc[c]
			if ce == nil || c <= 1 {
				continue
			}
			if res.mem[c] == nil {
				put(c, ce, WhyDescendant, WhyDescendant, "started by protected "+clean(parent.name(), home, 48))
			}
			queue = append(queue, c)
		}
	}
	climbed := map[int32]bool{}
	var protectedPids []int32
	for pid := range res.mem {
		protectedPids = append(protectedPids, pid)
	}
	sort.Slice(protectedPids, func(i, j int) bool { return protectedPids[i] < protectedPids[j] })
	for _, pid := range protectedPids {
		pm := res.mem[pid]
		if !seedLike(pm.m.Why) || pm.m.Why == WhyManual {
			continue
		}
		child := s.pc[pid]
		for cur := child.p.PPID; ; {
			e := s.pc[cur]
			if e == nil || cur <= 1 || e.p.Comm == "launchd" || e.p.Comm == "loginwindow" || climbed[cur] {
				break
			}
			if old := res.mem[cur]; old != nil && old.m.Why != WhyAncestor {
				break // already protected for a stronger reason; its own climb covers its parents
			}
			climbed[cur] = true
			put(cur, e, WhyAncestor, WhyAncestor, "started protected "+clean(child.name(), home, 48))
			child = e
			cur = e.p.PPID
		}
	}

	// 5. runtime dependencies found by the socket pass (still alive, same identity).
	for _, d := range s.deps {
		e := s.pc[d.pid]
		if e == nil || e.p.StartUS != d.start || res.mem[d.pid] != nil {
			continue
		}
		put(d.pid, e, WhyDependency, WhyDependency, d.reason)
	}

	// Ancestors and dependencies are protected processes too: apps and toolchains below look
	// at all of them.
	protectedPids = protectedPids[:0]
	for pid := range res.mem {
		protectedPids = append(protectedPids, pid)
	}
	sort.Slice(protectedPids, func(i, j int) bool { return protectedPids[i] < protectedPids[j] })

	// 6. apps: a protected process inside X.app protects the app and its other processes.
	appOf := map[int32]string{}
	for pid, e := range s.pc {
		if e.exe != "" {
			if a := enclosingApp(e.exe); a != "" {
				appOf[pid] = a
			}
		}
	}
	for _, pid := range protectedPids {
		pm := res.mem[pid]
		a := appOf[pid]
		if a == "" || pm.m.Why == WhyAlways || pm.m.Why == WhyManual || underAny(norm(a), trees) {
			continue
		}
		why, source := WhyDependency, WhyDependency
		reason := "app of protected " + clean(pm.m.Name, home, 48)
		if pm.m.Why == WhyAncestor {
			why, source, reason = WhyAncestor, WhyAncestor, "app that started a protected process"
		}
		na := norm(a)
		if old := res.apps[na]; old != nil && rank(old.m.Why) <= rank(why) {
			continue
		}
		res.apps[na] = &appRef{path: a, m: &member{Why: why, Source: source, Kind: "bundle", Name: clean(strings.TrimSuffix(filepath.Base(a), ".app"), home, 64),
			Ref: a, Reason: reason, Strength: "strong"}}
	}
	// Tailscale Serve: a Serve target owned by a protected process protects Tailscale.
	if fs != nil && len(fs.servePorts) > 0 {
		s.tailscaleDeps(ctx, res, fs.servePorts, put)
	}
	// Manual bundles: protect their running processes too.
	if len(s.manualBundles) > 0 {
		for _, a := range appOf {
			if mm := s.manualBundles[strings.ToLower(s.bids.id(a))]; mm != nil {
				if na := norm(a); res.apps[na] == nil || rank(res.apps[na].m.Why) > rank(WhyManual) {
					res.apps[na] = &appRef{path: a, m: mm}
				}
			}
		}
	}
	if len(res.apps) > 0 {
		for pid, e := range s.pc {
			a := appOf[pid]
			if a == "" || res.mem[pid] != nil {
				continue
			}
			if ref := res.apps[norm(a)]; ref != nil {
				m := *ref.m
				m.Kind, m.Ref, m.PID, m.Start = "process", "pid "+strconv.Itoa(int(pid)), pid, e.p.StartUS
				m.Name = clean(e.name(), home, 64)
				res.mem[pid] = &pidMember{start: e.p.StartUS, m: &m}
			}
		}
	}

	// 7. toolchains: executables that protected processes run from outside the trees.
	for _, pid := range protectedPids {
		pm := res.mem[pid]
		e := s.pc[pid]
		if pm.m.Why == WhyAlways || pm.m.Why == WhyAncestor || e == nil || e.exe == "" || appOf[pid] != "" || systemExe(e.exe) {
			continue
		}
		ne := norm(e.exe)
		if underAny(ne, trees) || res.toolchains[ne] != nil || len(res.toolchains) >= 64 {
			continue
		}
		res.toolchains[ne] = &member{Why: WhyToolchain, Source: WhyToolchain, Kind: "path", Name: clean(filepath.Base(e.exe), home, 64),
			Ref: e.exe, Reason: "run by protected " + clean(pm.m.Name, home, 48), Strength: "dependency", FileOnly: true}
	}

	// 8. running and build facts.
	for pid, pm := range res.mem {
		switch pm.m.Why {
		case WhyAlways, WhyManual:
			continue
		}
		res.running = true
		if pm.m.Why == WhyAncestor || pm.m.Why == WhyDependency {
			continue
		}
		if s.isBuild(s.pc[pid]) {
			res.build = true
		}
	}
	return res
}

// isBuild says whether a process is a build tool, reading argv only for the few names where
// the executable alone is not enough (bun serves as well as builds).
func (s *Set) isBuild(e *pcEntry) bool {
	if e == nil {
		return false
	}
	name := e.name()
	if buildTools[name] || buildTools[e.p.Comm] {
		return true
	}
	sub, ok := argvBuildTools[name]
	if !ok {
		if sub, ok = argvBuildTools[e.p.Comm]; !ok {
			return false
		}
	}
	if !e.argvSet {
		e.argv, e.argvSet = s.procs.Args(e.p.PID), true
	}
	for i := 1; i < len(e.argv) && i <= 3; i++ {
		if sub[e.argv[i]] {
			return true
		}
		if strings.HasPrefix(e.argv[i], "-") {
			continue
		}
		if e.argv[i] == "run" && i+1 < len(e.argv) && e.argv[i+1] == "build" {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------- dependencies

type dep struct {
	pid    int32
	start  int64
	reason string
}

var systemSocketPrefixes = []string{"/var/run/", "/private/var/run/", "/var/db/", "/private/var/db/", "/System/", "/usr/", "/Library/"}

// depPass looks at the sockets of the protected pids only and records the listeners they
// connect to (client to server only). It also follows Unix sockets to the process that owns
// the bound path.
func (s *Set) depPass(ctx context.Context, protected map[int32]*pidMember) []dep {
	var listeners []Listener
	if s.opt.Listeners != nil {
		listeners = s.opt.Listeners(ctx)
	}
	byPort := map[int][]Listener{}
	for _, l := range listeners {
		byPort[l.Port] = append(byPort[l.Port], l)
	}
	var out []dep
	seen := map[int32]bool{}
	addOwner := func(pid int32, reason string) {
		e := s.pc[pid]
		if e == nil || seen[pid] || protected[pid] != nil || e.p.UID != s.uid || pid <= 1 {
			return
		}
		if e.exe == "" || systemExe(e.exe) {
			return
		}
		seen[pid] = true
		out = append(out, dep{pid: pid, start: e.p.StartUS, reason: reason})
	}
	type peer struct{ path, who string }
	var peers []peer
	pids := make([]int32, 0, len(protected))
	for pid, pm := range protected {
		switch pm.m.Why {
		case WhyAlways, WhyManual, WhyDependency:
			continue
		}
		if e := s.pc[pid]; e != nil && e.p.UID == s.uid {
			pids = append(pids, pid)
		}
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	for _, pid := range pids {
		who := clean(s.pc[pid].name(), s.home, 48)
		for _, sk := range s.procs.Sockets(pid) {
			if sk.TCP {
				if !sk.Est || !sk.Local || sk.FPort == 0 {
					continue
				}
				for _, l := range byPort[int(sk.FPort)] {
					if e := s.pc[l.PID]; e != nil && l.Exe != "" && e.exe != "" && !sameExe(l.Exe, e.exe) {
						continue // the pid was reused since the ports inventory
					}
					addOwner(l.PID, "protected "+who+" connects to it on port "+strconv.Itoa(int(sk.FPort)))
				}
				continue
			}
			if sk.Peer != "" && !isSystemSocket(sk.Peer) && !underAny(norm(sk.Peer), s.treesNorm) {
				peers = append(peers, peer{sk.Peer, who})
			}
		}
	}
	if len(peers) > 0 {
		want := map[string]string{}
		for _, p := range peers {
			want[p.path] = p.who
		}
		scanned := 0
		for pid, e := range s.pc {
			if e.p.UID != s.uid || protected[pid] != nil || pid <= 1 || e.exe == "" || systemExe(e.exe) {
				continue
			}
			if scanned++; scanned > 600 {
				break
			}
			for _, sk := range s.procs.Sockets(pid) {
				if sk.TCP || sk.Bound == "" {
					continue
				}
				if who, ok := want[sk.Bound]; ok {
					addOwner(pid, "protected "+who+" connects to its socket")
					break
				}
			}
		}
	}
	return out
}

func sameExe(a, b string) bool { return norm(a) == norm(b) || filepath.Base(a) == filepath.Base(b) }

func isSystemSocket(p string) bool {
	if strings.Contains(p, "com.apple.") {
		return true
	}
	for _, pre := range systemSocketPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// tailscaleDeps protects Tailscale when a Serve target is a port that a protected process
// listens on.
func (s *Set) tailscaleDeps(ctx context.Context, res *procRes, ports []int, put func(int32, *pcEntry, string, string, string) *pidMember) {
	if s.opt.Listeners == nil {
		return
	}
	owned := false
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	for _, l := range s.opt.Listeners(ctx) {
		if want[l.Port] {
			if pm := res.mem[l.PID]; pm != nil && pm.m.Why != WhyAlways && pm.m.Why != WhyDependency {
				owned = true
				break
			}
		}
	}
	if !owned {
		return
	}
	res.tailscale = true
	reason := "Tailscale Serve proxies to a protected server"
	for pid, e := range s.pc {
		low := strings.ToLower(e.p.Comm)
		if (strings.HasPrefix(low, "io.tailscale") || low == "tailscaled" || low == "tailscale" ||
			strings.Contains(e.exe, "/Tailscale.app/")) && res.mem[pid] == nil {
			put(pid, e, WhyDependency, WhyDependency, reason)
		}
	}
	app := "/Applications/Tailscale.app"
	if isDir(app) {
		res.apps[norm(app)] = &appRef{path: app, m: &member{Why: WhyDependency, Source: WhyDependency, Kind: "bundle", Name: "Tailscale",
			Ref: app, Reason: reason, Strength: "dependency"}}
	}
}
