// Package protected computes and serves Commander's protected set (SPEC §6.7, observe.md §8):
// the T3 and compAIny trees, the processes that run from them, their descendants and ancestors,
// installed builds linked to projects, runtime dependencies, macOS essentials, Commander
// itself and the owner's manual entries.
//
// A Set implements app.ProtectedSource and, through View, policy.ProtectedView. It has two
// cadences: the process part (a few milliseconds, every 15 s, only new pids are examined) and
// the filesystem part (project manifests, installed builds, plists and MCP files, every 5
// minutes and on Refresh). Readers never lock: View is one atomic pointer load.
package protected

import (
	"context"
	"encoding/json"
	"hash/fnv"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

const (
	defaultProcEvery = 15 * time.Second
	defaultFullEvery = 5 * time.Minute
	depEveryRounds   = 4 // the socket pass runs every 4th process tick (60 s)
	eventCoalesce    = 5 * time.Second
)

var _ app.ProtectedSource = (*Set)(nil)

// Set is the protected set.
type Set struct {
	d    app.Deps
	opt  Options
	log  *slog.Logger
	now  func() time.Time
	home string

	procs ProcSource
	uid   int32
	self  int32

	snap  atomic.Pointer[snapshot]
	ready atomic.Bool

	passMu sync.Mutex // one filesystem pass (and persistence) at a time
	fc     *fsCaches
	bids   *bundleCache

	mu            sync.Mutex // guards everything below
	fs            *fsResult
	pc            map[int32]*pcEntry
	round         int
	firstScan     bool
	deps          []dep
	treesNorm     []string
	manual        []manualRow
	manualBundles map[string]*member
	suggRows      map[string]suggRow // kind\x00key → stored row
	compIDs       map[string]int64   // kind\x00key → id of a stored computed row
	extra         []*member          // protected_extra from config
	rev           int64
	persisted     map[string]persistedInfo
	loadedRows    []row

	refreshCh chan struct{}

	pubMu   sync.Mutex
	pubAt   time.Time
	pubDue  bool
	pubTmr  *time.Timer
	lastPub int64
}

// bundleCache maps .app folders to bundle ids. It is small and shared by both passes.
type bundleCache struct {
	mu sync.Mutex
	m  map[string]string
}

func (b *bundleCache) id(app string) string {
	b.mu.Lock()
	if id, ok := b.m[app]; ok {
		b.mu.Unlock()
		return id
	}
	b.mu.Unlock()
	id := readBundleID(app)
	b.mu.Lock()
	if len(b.m) > 512 {
		b.m = map[string]string{}
	}
	b.m[app] = id
	b.mu.Unlock()
	return id
}

func (b *bundleCache) reset() {
	b.mu.Lock()
	b.m = map[string]string{}
	b.mu.Unlock()
}

// New builds the protected set on the real process table. It reads the last known set from
// the database, so Match answers (fail-closed) before the first pass has finished.
func New(d app.Deps) (*Set, error) {
	opt := Options{}
	s, err := NewWith(d, opt)
	if err != nil {
		return nil, err
	}
	if d.Inventory != nil {
		s.opt.Listeners = s.inventoryListeners
		s.opt.LabelPIDs = s.inventoryLabelPIDs
	}
	s.opt.ServePorts = defaultServePorts
	return s, nil
}

// NewWith is New with parts replaced, for tests. Nil functions in opt mean "none" (no
// listeners, no Serve ports, no label pids); a nil Procs means the real process table.
func NewWith(d app.Deps, opt Options) (*Set, error) {
	s := &Set{d: d, opt: opt, log: d.Log, now: d.Now, home: opt.Home, procs: opt.Procs, uid: opt.UID, self: opt.Self,
		fc: newFSCaches(), bids: &bundleCache{m: map[string]string{}}, pc: map[int32]*pcEntry{}, firstScan: true,
		suggRows: map[string]suggRow{}, compIDs: map[string]int64{}, persisted: map[string]persistedInfo{}, manualBundles: map[string]*member{},
		refreshCh: make(chan struct{}, 1)}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.home == "" {
		s.home = d.Paths.Home
	}
	if s.home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		s.home = h
	}
	if s.procs == nil {
		s.procs = newRealProcs()
	}
	if s.uid == 0 && opt.UID == 0 {
		s.uid = int32(os.Getuid())
	}
	if s.self == 0 {
		s.self = int32(os.Getpid())
	} else if s.self < 0 {
		s.self = 0
	}
	if s.opt.Exe == "" {
		if exe, err := os.Executable(); err == nil {
			if real, err := filepath.EvalSymlinks(exe); err == nil {
				exe = real
			}
			s.opt.Exe = exe
		}
	}
	if d.Cfg != nil {
		for _, e := range d.Cfg.Policy.ProtectedExtra {
			s.extra = append(s.extra, s.extraMembers(e)...)
		}
	}
	s.setTrees(nil)
	if err := s.loadRows(context.Background()); err != nil {
		s.log.Warn("protected: loading stored entries failed", "err", err)
	}
	s.mu.Lock()
	s.rebuildLocked(context.Background(), false)
	s.mu.Unlock()
	return s, nil
}

// ---------------------------------------------------------------------------- run loop

// Run computes the set and keeps it current until ctx ends.
func (s *Set) Run(ctx context.Context) error {
	procEvery, fullEvery := defaultProcEvery, defaultFullEvery
	if s.opt.ProcEvery > 0 {
		procEvery = time.Duration(s.opt.ProcEvery)
	}
	if s.opt.FullEvery > 0 {
		fullEvery = time.Duration(s.opt.FullEvery)
	}
	if err := s.Compute(ctx); err != nil && ctx.Err() == nil {
		s.log.Warn("protected: first pass failed", "err", err)
	}
	pt, ft := time.NewTicker(procEvery), time.NewTicker(fullEvery)
	defer pt.Stop()
	defer ft.Stop()
	defer s.stopPublish()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-pt.C:
			s.procTick(ctx)
		case <-ft.C:
			s.refreshFull(ctx)
		case <-s.refreshCh:
			s.refreshFull(ctx)
		}
	}
}

func (s *Set) refreshFull(ctx context.Context) {
	if err := s.Compute(ctx); err != nil && ctx.Err() == nil {
		s.log.Warn("protected: pass failed", "err", err)
	}
}

// procTick is the cheap 15 s pass.
func (s *Set) procTick(ctx context.Context) {
	s.mu.Lock()
	if _, err := s.scanProcs(); err != nil {
		s.mu.Unlock()
		s.log.Warn("protected: process table", "err", err)
		return
	}
	s.rebuildLocked(ctx, s.round%depEveryRounds == 0)
	s.mu.Unlock()
}

// Compute runs a full pass now: filesystem, processes, sockets, persistence. The first
// completed pass makes Ready true.
func (s *Set) Compute(ctx context.Context) error {
	s.passMu.Lock()
	defer s.passMu.Unlock()
	s.bids.reset()
	fs := s.scanFS(ctx)
	if err := s.persist(ctx, fs); err != nil {
		s.log.Warn("protected: storing entries failed", "err", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fs = fs
	s.setTrees(fs)
	if _, err := s.scanProcs(); err != nil {
		return err
	}
	s.rebuildLocked(ctx, true)
	s.ready.Store(true)
	return nil
}

// Refresh recomputes now (app.ProtectedSource).
func (s *Set) Refresh(ctx context.Context) error { return s.Compute(ctx) }

// Ready is false until the first pass has finished.
func (s *Set) Ready() bool { return s.ready.Load() }

// View returns the current immutable snapshot as a policy.ProtectedView.
func (s *Set) View() policy.ProtectedView { return s.view() }

func (s *Set) view() *view { return &view{snap: s.snap.Load(), procs: s.procs, uid: s.uid} }

// Running reports whether any protected process runs (macOS essentials and Commander do not
// count: they always run).
func (s *Set) Running() bool { return s.snap.Load().running }

// BuildRunning reports whether a protected process, or one of its descendants, runs a build
// tool (cargo, rustc, go build, bun build, xcodebuild, a compiler or linker, …).
func (s *Set) BuildRunning() bool { return s.snap.Load().build }

// ---------------------------------------------------------------------------- assembly

func (s *Set) setTrees(fs *fsResult) {
	var out []string
	if fs != nil {
		out = normAll(fs.trees)
	} else if s.d.Cfg == nil || s.d.Cfg.Policy.ProtectT3Projects {
		out = normAll([]string{filepath.Join(s.home, ".t3"), filepath.Join(s.home, ".compainy")})
	}
	s.treesNorm = out
}

// rebuildLocked recomputes the snapshot from the stored inputs. depPass also runs the socket
// graph. The caller holds s.mu.
func (s *Set) rebuildLocked(ctx context.Context, depPass bool) {
	prev := s.snap.Load()
	res := s.classify(prev, ctx)
	if depPass && len(s.pc) > 0 {
		s.deps = s.depPass(ctx, res.mem)
		res = s.classify(prev, ctx)
	}
	sn := s.buildSnapshot(res, prev)
	s.snap.Store(sn)
	if prev != nil && prev.sig != sn.sig {
		s.publish(sn)
	}
}

func (s *Set) buildSnapshot(res *procRes, prev *snapshot) *snapshot {
	home := s.home
	sn := &snapshot{at: s.now(), home: home, trees: s.treesNorm,
		paths: map[string]*member{}, labels: map[string]*member{}, bundles: map[string]*member{}, pids: res.mem}
	var all []*member
	addPath := func(p string, m *member) {
		if p == "" {
			return
		}
		k := norm(p)
		if old := sn.paths[k]; old != nil && (rank(old.Why) < rank(m.Why) || (rank(old.Why) == rank(m.Why) && !old.FileOnly)) {
			return
		}
		sn.paths[k] = m
	}
	addBoth := func(lex, real string, m *member) {
		addPath(lex, m)
		if real != "" && real != lex {
			addPath(real, m)
		}
	}
	addLabel := func(l string, m *member) {
		if l = strings.ToLower(l); l != "" {
			if old := sn.labels[l]; old == nil || rank(old.Why) > rank(m.Why) {
				sn.labels[l] = m
			}
		}
	}
	addBundle := func(id string, m *member) {
		if id = strings.ToLower(id); id != "" {
			if old := sn.bundles[id]; old == nil || rank(old.Why) > rank(m.Why) {
				sn.bundles[id] = m
			}
		}
	}

	// always: macOS essentials and Commander itself.
	ess := alwaysMember("macOS essentials", "Finder, Dock, WindowServer, loginwindow, SystemUIServer, launchd", "path")
	ess.Reason = "macOS essential"
	for _, app := range []string{"Finder", "Dock", "SystemUIServer", "loginwindow", "ControlCenter", "NotificationCenter"} {
		addPath("/System/Library/CoreServices/"+app+".app", ess)
	}
	addPath("/sbin/launchd", ess)
	for id, name := range alwaysBundles {
		m := alwaysMember(name, id, "bundle")
		m.Reason = "macOS essential"
		addBundle(id, m)
	}
	cmd := alwaysMember("Commander", "com.maccommander.*", "launch_label")
	cmd.Reason = "Commander itself"
	for _, p := range []string{s.d.Paths.Root, s.d.Paths.Logs, s.opt.Exe, "/Applications/Commander.app", filepath.Join(home, "Applications", "Commander.app")} {
		if p != "" {
			addPath(p, cmd)
		}
	}
	if s.fs != nil {
		for _, p := range s.fs.alwaysPlists {
			addPath(p, cmd)
		}
	}
	all = append(all, ess, cmd)
	if s.self > 0 {
		if e := s.pc[s.self]; e != nil {
			sn.pids[s.self] = &pidMember{start: e.p.StartUS, m: &member{Why: WhyAlways, Source: WhyAlways, Kind: "process", Name: "commanderd",
				Ref: "pid " + strconv.Itoa(int(s.self)), Reason: "Commander itself", Strength: "rule", PID: s.self, Start: e.p.StartUS}}
		}
	}

	if fs := s.fs; fs != nil {
		treeMember := map[string]*member{}
		for _, t := range fs.trees {
			real := realOrSame(t)
			m := treeMember[real]
			if m == nil {
				name := "T3 data"
				if strings.HasSuffix(real, ".compainy") {
					name = "compAIny data"
				}
				m = &member{Why: WhyT3Tree, Source: WhyT3Tree, Kind: "path", Name: name, Ref: t, ID: s.compIDs["t3\x00"+real],
					Reason: "everything under " + clean(t, home, 128) + " is protected", Strength: "rule"}
				treeMember[real] = m
				all = append(all, m)
			}
			addPath(t, m)
		}
		for _, r := range fs.roots {
			m := &member{Why: WhyT3Tree, Source: "t3_project", Kind: "path", Name: clean(r.Name, home, 96), Ref: r.Path,
				Reason: "T3 project", Strength: "rule", ID: s.compIDs[r.Kind+"\x00"+r.Real]}
			if r.Kind == "worktree" {
				m.Source, m.Reason = "t3_worktree", "T3 worktree of the "+clean(r.Project, home, 48)+" project"
			}
			addBoth(r.Path, r.Real, m)
			all = append(all, m)
		}
		for _, b := range fs.builds {
			m := &member{Why: WhyInstalled, Source: WhyInstalled, Kind: "path", Name: clean(filepath.Base(b.Path), home, 64), Ref: b.Path,
				Reason: b.Reason, Strength: b.Strength, Evidence: evidenceOf(b.Hash), ID: s.compIDs["binary\x00"+b.Real]}
			addBoth(b.Path, b.Real, m)
			all = append(all, m)
		}
		for _, l := range fs.labels {
			m := &member{Why: l.Why, Source: l.Why, Kind: "launch_label", Name: clean(l.Label, home, 96), Ref: l.Label, Reason: l.Reason, Strength: l.Strength, ID: s.compIDs["launch_label\x00"+l.Label]}
			addLabel(l.Label, m)
			addPath(l.Plist, m)
			all = append(all, m)
		}
		if len(fs.trees) > 0 { // the T3 LaunchAgent is protected even when its plist is not found
			if sn.labels["com.t3tools.t3code.service"] == nil {
				m := &member{Why: WhyT3Tree, Source: WhyT3Tree, Kind: "launch_label", Name: "com.t3tools.t3code.service", Ref: "com.t3tools.t3code.service",
					Reason: "T3 Code launch agent", Strength: "rule"}
				addLabel(m.Ref, m)
				all = append(all, m)
			}
		}
		for _, sg := range fs.sugg {
			row := s.suggRows[sg.Kind+"\x00"+sg.Key]
			if row.Decision == "ignored" {
				continue
			}
			why := WhyDependency
			if sg.Kind == "binary" {
				why = WhyInstalled
			}
			m := &member{Why: why, Source: why, Kind: map[string]string{"binary": "path", "bundle": "bundle", "path": "path"}[sg.Kind],
				Name: sg.Name, Ref: sg.Key, Reason: sg.Reason, Strength: "suggested", ID: row.ID, Evidence: sg.Evidence}
			if row.Decision == "confirmed" {
				m.Strength, m.Confirmed = "strong", true
				switch sg.Kind {
				case "bundle":
					addBundle(sg.Key, m)
				default:
					addPath(sg.Key, m)
				}
				all = append(all, m)
				continue
			}
			sn.suggested = append(sn.suggested, m)
		}
	}
	for _, m := range s.extra {
		switch m.Kind {
		case "path":
			addPath(m.Ref, m)
		case "bundle":
			addBundle(m.Ref, m)
			addLabel(m.Ref, m)
		}
		all = append(all, m)
	}
	for _, mr := range s.manual {
		m := mr.member(home)
		switch mr.Kind {
		case "path":
			addPath(mr.Key, m)
		case "bundle":
			if bm := s.manualBundles[strings.ToLower(mr.Key)]; bm != nil {
				m = bm
			}
			addBundle(mr.Key, m)
		case "launch_label":
			addLabel(mr.Key, m)
		}
		all = append(all, m)
	}
	for _, m := range res.toolchains {
		if sn.pathHit(m.Ref, true) != nil {
			continue // already protected for a stronger reason (an installed build, a tree)
		}
		addPath(m.Ref, m)
		all = append(all, m)
	}
	for _, a := range res.apps {
		addPath(a.path, a.m)
		if id := s.bids.id(a.path); id != "" {
			addBundle(id, a.m)
		}
		all = append(all, a.m)
	}
	sn.running, sn.build = res.running, res.build

	pidList := make([]int32, 0, len(sn.pids))
	for pid := range sn.pids {
		pidList = append(pidList, pid)
	}
	sort.Slice(pidList, func(i, j int) bool { return pidList[i] < pidList[j] })
	for _, pid := range pidList {
		all = append(all, sn.pids[pid].m)
	}
	// Loaded rows stand in until the first pass has produced the live inputs.
	if s.fs == nil {
		s.addLoadedRows(sn, &all, addPath, addLabel)
	}
	sort.Slice(sn.suggested, func(i, j int) bool { return sn.suggested[i].Ref < sn.suggested[j].Ref })
	sn.members = dedupe(all)
	sort.SliceStable(sn.members, func(i, j int) bool {
		a, b := sn.members[i], sn.members[j]
		if a.Why != b.Why {
			return rank(a.Why) < rank(b.Why)
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
	sn.pathKeys = make([]string, 0, len(sn.paths))
	for k := range sn.paths {
		sn.pathKeys = append(sn.pathKeys, k)
	}
	sort.Strings(sn.pathKeys)

	h := fnv.New64a()
	for _, m := range sn.members {
		h.Write([]byte(m.Why + "|" + m.Kind + "|" + m.Ref + "|" + strconv.FormatInt(m.Start, 10) + "|" + m.Strength + "\n"))
	}
	for _, m := range sn.suggested {
		h.Write([]byte("s|" + m.Ref + "\n"))
	}
	sn.sig = h.Sum64()
	if prev != nil && prev.sig == sn.sig {
		sn.rev = prev.rev
	} else {
		s.rev++
		sn.rev = s.rev
	}
	return sn
}

func realOrSame(p string) string {
	if rp, err := filepath.EvalSymlinks(p); err == nil {
		return rp
	}
	return p
}

func evidenceOf(hash string) []string {
	if hash == "" {
		return nil
	}
	return []string{"sha256 " + hash}
}

func dedupe(ms []*member) []*member {
	seen := map[*member]bool{}
	out := ms[:0:0]
	for _, m := range ms {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// ---------------------------------------------------------------------------- events

// publish tells the dashboard the set changed, at most once per 5 s (SSE `protected`).
func (s *Set) publish(sn *snapshot) {
	if s.d.Bus == nil {
		return
	}
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	s.pubDue = true
	wait := eventCoalesce - s.now().Sub(s.pubAt)
	if wait <= 0 {
		s.fireLocked()
		return
	}
	if s.pubTmr == nil {
		s.pubTmr = time.AfterFunc(wait, func() {
			s.pubMu.Lock()
			defer s.pubMu.Unlock()
			if s.pubDue {
				s.fireLocked()
			}
		})
	}
}

func (s *Set) fireLocked() {
	s.pubDue = false
	s.pubAt = s.now()
	if s.pubTmr != nil {
		s.pubTmr.Stop()
		s.pubTmr = nil
	}
	sn := s.snap.Load()
	s.d.Bus.Publish("protected", map[string]any{"rev": sn.rev, "count": len(sn.members)})
}

func (s *Set) stopPublish() {
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	if s.pubTmr != nil {
		s.pubTmr.Stop()
		s.pubTmr = nil
	}
}

// ---------------------------------------------------------------------------- inventory adapters

func (s *Set) inventoryListeners(ctx context.Context) []Listener {
	raw, err := s.d.Inventory.Section(ctx, "ports")
	if err != nil {
		return nil
	}
	var doc struct {
		Items []struct {
			Port int    `json:"port"`
			PID  int32  `json:"pid"`
			Exe  string `json:"exe"`
		} `json:"items"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	out := make([]Listener, 0, len(doc.Items))
	for _, it := range doc.Items {
		if it.Port > 0 && it.PID > 1 {
			out = append(out, Listener{Port: it.Port, PID: it.PID, Exe: it.Exe})
		}
	}
	return out
}

func (s *Set) inventoryLabelPIDs(ctx context.Context) map[string]int32 {
	raw, err := s.d.Inventory.Section(ctx, "startup")
	if err != nil {
		return nil
	}
	var doc struct {
		Items []struct {
			Label string `json:"label"`
			PID   int32  `json:"pid"`
		} `json:"items"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	out := map[string]int32{}
	for _, it := range doc.Items {
		if it.Label != "" && it.PID > 1 {
			out[it.Label] = it.PID
		}
	}
	return out
}

// extraMembers turns one policy.protected_extra entry into members: a path, or an id that is
// matched as both a bundle id and a launchd label.
func (s *Set) extraMembers(e string) []*member {
	e = strings.TrimSpace(e)
	if e == "" {
		return nil
	}
	mk := func(kind string) *member {
		return &member{Why: WhyManual, Source: WhyManual, Kind: kind, Name: clean(e, s.home, 96), Ref: e,
			Reason: "listed in the config file (policy.protected_extra)", Strength: "manual"}
	}
	if strings.HasPrefix(e, "/") || strings.HasPrefix(e, "~") {
		m := mk("path")
		m.Ref = s.expand(e)
		return []*member{m}
	}
	return []*member{mk("bundle")}
}
