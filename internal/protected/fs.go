package protected

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"maccommander/internal/sysutil"
)

// The filesystem part of the set (observe.md §8.1, §8.2): project roots and their manifests,
// installed builds, LaunchAgent plists and MCP configuration. It runs every 5 minutes and on
// Refresh. Nothing walks ~/.t3: it reads two folder levels and a handful of named files.

const (
	maxRoots     = 600
	maxCandBins  = 400
	maxPlists    = 400
	maxMCPFile   = 256 << 10
	maxClaudeCfg = 8 << 20
	maxScript    = 16 << 10
	maxHashBytes = 512 << 20
)

type root struct {
	Path, Real, Name, Kind, Project string // Kind: project | worktree
	dirs                            []string
}

type build struct {
	Path, Real, Reason, Project, Strength, Hash string
}

type labelLink struct {
	Label, Plist, ProgramReal, Why, Reason, Strength string
}

type sugg struct {
	Kind, Key, Name, Reason string // Kind: binary | bundle | path
	Evidence                []string
	ID                      int64
	Decision                string
}

type fsResult struct {
	at           time.Time
	roots        []root
	trees        []string // lexical and real paths of the T3 and compAIny folders that exist
	builds       []build
	labels       []labelLink
	sugg         []*sugg
	servePorts   []int
	listeners    []Listener
	plistPaths   []string
	alwaysPlists []string // Commander's own launch agents
}

// ---- caches (guarded by Set.passMu: one filesystem pass at a time) ----

type fileSig struct {
	mtime time.Time
	size  int64
}

type manifestEntry struct {
	sig     fileSig
	names   []string
	members []string
}

type plistInfo struct {
	Label, Program, WorkDir string
	Args                    []string
}

type plistEntry struct {
	sig  fileSig
	info plistInfo
	ok   bool
}

type hashEntry struct {
	sig fileSig
	sum string
}

type mcpSrv struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
	URL     string   `json:"url"`
	// env is deliberately not declared: it is never decoded, stored or logged.
}

type mcpEntry struct {
	sig  fileSig
	srvs map[string]mcpSrv
}

type fsCaches struct {
	manifests map[string]manifestEntry
	plists    map[string]plistEntry
	hashes    map[string]hashEntry
	mcp       map[string]mcpEntry
	claudeCfg mcpEntry
	claudeSig fileSig
	claudeSrv map[string]map[string]mcpSrv // project path ("" = global) → servers
}

func newFSCaches() *fsCaches {
	return &fsCaches{manifests: map[string]manifestEntry{}, plists: map[string]plistEntry{}, hashes: map[string]hashEntry{},
		mcp: map[string]mcpEntry{}}
}

func sigOf(fi os.FileInfo) fileSig { return fileSig{fi.ModTime(), fi.Size()} }

// ---------------------------------------------------------------------------- the pass

func (s *Set) scanFS(ctx context.Context) *fsResult {
	home := s.home
	r := &fsResult{at: s.now()}
	if s.d.Cfg == nil || s.d.Cfg.Policy.ProtectT3Projects {
		for _, t := range []string{filepath.Join(home, ".t3"), filepath.Join(home, ".compainy")} {
			if fi, err := os.Stat(t); err == nil && fi.IsDir() {
				r.trees = append(r.trees, t)
				if real, err := filepath.EvalSymlinks(t); err == nil && real != t {
					r.trees = append(r.trees, real)
				}
			}
		}
		r.roots = s.findRoots(home)
	}
	treeNorm := normAll(r.trees)

	// Identities per root, from manifests (§8.2).
	ident := map[string][]int{} // identity name → root indexes
	for i := range r.roots {
		names := map[string]bool{}
		s.fc.scanDir(r.roots[i].Real, 0, names, &r.roots[i].dirs)
		if len(names) == 0 { // a folder of sub-projects: look one level down, once
			s.fc.scanChildren(r.roots[i].Real, names, &r.roots[i].dirs)
		}
		for n := range names {
			ident[n] = append(ident[n], i)
		}
	}

	// Listeners help to resolve MCP urls; one call serves the whole pass.
	if s.opt.Listeners != nil {
		r.listeners = s.opt.Listeners(ctx)
	}

	s.scanBuilds(ctx, r, ident, treeNorm)
	s.scanPlists(r, treeNorm)
	s.scanMCP(r, treeNorm)
	if s.opt.ServePorts != nil {
		r.servePorts = s.opt.ServePorts(ctx)
	}
	sort.Slice(r.sugg, func(i, j int) bool {
		if r.sugg[i].Kind != r.sugg[j].Kind {
			return r.sugg[i].Kind < r.sugg[j].Kind
		}
		return r.sugg[i].Key < r.sugg[j].Key
	})
	return r
}

func normAll(ps []string) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, norm(p))
	}
	return out
}

func underAny(np string, roots []string) bool {
	for _, r := range roots {
		if underNorm(np, r) {
			return true
		}
	}
	return false
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func (s *Set) findRoots(home string) []root {
	var out []root
	add := func(p, name, kind, project string) {
		if len(out) >= maxRoots {
			return
		}
		real := p
		if rp, err := filepath.EvalSymlinks(p); err == nil {
			real = rp
		}
		out = append(out, root{Path: p, Real: real, Name: name, Kind: kind, Project: project})
	}
	pdir := filepath.Join(home, ".t3", "projects")
	if es, err := os.ReadDir(pdir); err == nil {
		for _, e := range es {
			p := filepath.Join(pdir, e.Name())
			if isDir(p) {
				add(p, e.Name(), "project", e.Name())
			}
		}
	}
	wdir := filepath.Join(home, ".t3", "worktrees")
	if es, err := os.ReadDir(wdir); err == nil {
		for _, e := range es {
			pp := filepath.Join(wdir, e.Name())
			if !isDir(pp) {
				continue
			}
			ws, err := os.ReadDir(pp)
			if err != nil {
				continue
			}
			for _, w := range ws {
				p := filepath.Join(pp, w.Name())
				if isDir(p) {
					add(p, e.Name()+"/"+w.Name(), "worktree", e.Name())
				}
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------- manifests

var skipDirs = map[string]bool{"node_modules": true, "target": true, "dist": true, ".git": true, "vendor": true, "build": true, ".venv": true, "venv": true}

type cargoToml struct {
	Package struct {
		Name string `toml:"name"`
	} `toml:"package"`
	Bin []struct {
		Name string `toml:"name"`
	} `toml:"bin"`
	Workspace struct {
		Members []string `toml:"members"`
	} `toml:"workspace"`
}

type pyproject struct {
	Project struct {
		Name string `toml:"name"`
	} `toml:"project"`
	Tool struct {
		Poetry struct {
			Name string `toml:"name"`
		} `toml:"poetry"`
	} `toml:"tool"`
}

// scanDir collects the identities of the manifests in dir and, for workspaces, of their
// members, down to a depth of 3 (§8.5).
func (c *fsCaches) scanDir(dir string, depth int, names map[string]bool, dirs *[]string) {
	if depth > 3 || len(*dirs) > 120 {
		return
	}
	found := false
	var members []string
	if m, ok := c.manifest(filepath.Join(dir, "Cargo.toml"), func(b []byte) ([]string, []string) {
		var ct cargoToml
		_, _ = toml.Decode(string(b), &ct)
		var ns []string
		if ct.Package.Name != "" {
			if _, err := os.Stat(filepath.Join(dir, "src", "main.rs")); err == nil {
				ns = append(ns, ct.Package.Name)
			}
		}
		for _, b := range ct.Bin {
			ns = append(ns, b.Name)
		}
		if es, err := os.ReadDir(filepath.Join(dir, "src", "bin")); err == nil {
			for _, e := range es {
				if n := strings.TrimSuffix(e.Name(), ".rs"); n != e.Name() || e.IsDir() {
					ns = append(ns, n)
				}
			}
		}
		if ct.Package.Name != "" {
			ns = append(ns, ct.Package.Name) // the crate itself identifies the project
		}
		return ns, ct.Workspace.Members
	}); ok {
		found = true
		addNames(names, m.names)
		members = append(members, m.members...)
	}
	if m, ok := c.manifest(filepath.Join(dir, "package.json"), func(b []byte) ([]string, []string) {
		var pj struct {
			Name       string          `json:"name"`
			Bin        json.RawMessage `json:"bin"`
			Workspaces json.RawMessage `json:"workspaces"`
		}
		_ = json.Unmarshal(b, &pj)
		var ns, ws []string
		ns = append(ns, npmName(pj.Name))
		var one string
		var many map[string]string
		if json.Unmarshal(pj.Bin, &one) == nil && one != "" {
			ns = append(ns, npmName(pj.Name))
		} else if json.Unmarshal(pj.Bin, &many) == nil {
			for k := range many {
				ns = append(ns, k)
			}
		}
		var arr []string
		var obj struct {
			Packages []string `json:"packages"`
		}
		if json.Unmarshal(pj.Workspaces, &arr) == nil {
			ws = arr
		} else if json.Unmarshal(pj.Workspaces, &obj) == nil {
			ws = obj.Packages
		}
		return ns, ws
	}); ok {
		found = true
		addNames(names, m.names)
		members = append(members, m.members...)
	}
	if m, ok := c.manifest(filepath.Join(dir, "go.mod"), func(b []byte) ([]string, []string) {
		for _, ln := range strings.Split(string(b), "\n") {
			if f := strings.Fields(ln); len(f) == 2 && f[0] == "module" {
				return []string{filepath.Base(strings.Trim(f[1], `"`))}, nil
			}
		}
		return nil, nil
	}); ok {
		found = true
		addNames(names, m.names)
	}
	if m, ok := c.manifest(filepath.Join(dir, "pyproject.toml"), func(b []byte) ([]string, []string) {
		var py pyproject
		_, _ = toml.Decode(string(b), &py)
		return []string{py.Project.Name, py.Tool.Poetry.Name}, nil
	}); ok {
		found = true
		addNames(names, m.names)
	}
	if found {
		*dirs = append(*dirs, dir)
	}
	for _, pat := range members {
		if strings.Contains(pat, "..") || filepath.IsAbs(pat) {
			continue
		}
		matches, _ := filepath.Glob(filepath.Join(dir, pat))
		if len(matches) > 64 {
			matches = matches[:64]
		}
		for _, m := range matches {
			if isDir(m) {
				c.scanDir(m, depth+1, names, dirs)
			}
		}
	}
}

func (c *fsCaches) scanChildren(dir string, names map[string]bool, dirs *[]string) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	n := 0
	for _, e := range es {
		if !e.IsDir() || skipDirs[e.Name()] || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if n++; n > 60 {
			return
		}
		c.scanDir(filepath.Join(dir, e.Name()), 1, names, dirs)
	}
}

func npmName(n string) string {
	if i := strings.LastIndexByte(n, '/'); i >= 0 {
		n = n[i+1:]
	}
	return n
}

func addNames(set map[string]bool, ns []string) {
	for _, n := range ns {
		if n = strings.TrimSpace(n); n != "" && len(n) <= 128 {
			set[n] = true
		}
	}
}

// manifest reads one manifest through the mtime cache.
func (c *fsCaches) manifest(path string, parse func([]byte) ([]string, []string)) (manifestEntry, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() > 1<<20 {
		delete(c.manifests, path)
		return manifestEntry{}, false
	}
	if e, ok := c.manifests[path]; ok && e.sig == sigOf(fi) {
		return e, true
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return manifestEntry{}, false
	}
	n, m := parse(b)
	e := manifestEntry{sig: sigOf(fi), names: n, members: m}
	c.manifests[path] = e
	return e, true
}

// ---------------------------------------------------------------------------- installed builds

type crates2 struct {
	Installs map[string]struct {
		Bins []string `json:"bins"`
	} `json:"installs"`
}

func (s *Set) scanBuilds(ctx context.Context, r *fsResult, ident map[string][]int, trees []string) {
	home := s.home
	// Candidates: files in ~/.local/bin and ~/.cargo/bin.
	var cands []string
	for _, d := range []string{filepath.Join(home, ".local", "bin"), filepath.Join(home, ".cargo", "bin")} {
		es, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range es {
			if !e.IsDir() && len(cands) < maxCandBins {
				cands = append(cands, filepath.Join(d, e.Name()))
			}
		}
	}
	// .crates2.json: crates installed from a local path (strong).
	pathBins := map[string]string{} // bin name → source folder
	if b, err := os.ReadFile(filepath.Join(home, ".cargo", ".crates2.json")); err == nil && len(b) < 4<<20 {
		var c2 crates2
		if json.Unmarshal(b, &c2) == nil {
			for key, in := range c2.Installs {
				i, j := strings.IndexByte(key, '('), strings.LastIndexByte(key, ')')
				if i < 0 || j < i {
					continue
				}
				src := key[i+1 : j]
				if !strings.HasPrefix(src, "path+file://") {
					continue
				}
				p := strings.TrimPrefix(src, "path+file://")
				if k := strings.IndexByte(p, '#'); k >= 0 {
					p = p[:k]
				}
				if u, err := url.PathUnescape(p); err == nil {
					p = u
				}
				for _, bn := range in.Bins {
					pathBins[bn] = p
				}
			}
		}
	}
	have := map[string]bool{}
	addBuild := func(b build) {
		k := norm(b.Real)
		if have[k] {
			return
		}
		have[k] = true
		r.builds = append(r.builds, b)
	}
	for _, cand := range cands {
		real := cand
		if rp, err := filepath.EvalSymlinks(cand); err == nil {
			real = rp
		}
		name := filepath.Base(cand)
		fi, err := os.Stat(real)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		// a. the binary lives, or links, inside a protected tree
		if underAny(norm(real), trees) {
			proj := projectOf(home, real)
			addBuild(build{Path: cand, Real: real, Project: proj, Strength: "strong",
				Reason: "links into the " + clean(proj, home, 48) + " files"})
			continue
		}
		// b. cargo installed it from a local project path
		if src, ok := pathBins[name]; ok {
			if srcReal, err := filepath.EvalSymlinks(src); err == nil {
				src = srcReal
			}
			if underAny(norm(src), trees) {
				proj := projectOf(home, src)
				addBuild(build{Path: cand, Real: real, Project: proj, Strength: "strong",
					Reason: "installed by cargo from the " + clean(proj, home, 48) + " project"})
				continue
			}
		}
		// c. same bytes as a build output of a project (strong); same name only (suggested)
		idx := ident[name]
		if len(idx) == 0 {
			continue
		}
		matched := false
		for _, ri := range idx {
			rt := r.roots[ri]
			if out, ok := s.fc.matchOutput(real, fi, name, rt); ok {
				addBuild(build{Path: cand, Real: real, Project: rt.Project, Strength: "strong", Hash: out,
					Reason: "installed from the " + clean(rt.Project, home, 48) + " project's build"})
				matched = true
				break
			}
		}
		if !matched {
			rt := r.roots[idx[0]]
			r.sugg = append(r.sugg, &sugg{Kind: "binary", Key: real, Name: name,
				Reason:   "has the name of the " + clean(rt.Project, home, 48) + " project's program but is not a copy of its build",
				Evidence: []string{"name match: " + clean(name, home, 64)}})
		}
	}
}

// matchOutput looks for a build output of rt named name with the same SHA-256 as the file.
func (c *fsCaches) matchOutput(real string, fi os.FileInfo, name string, rt root) (string, bool) {
	dirs := rt.dirs
	if len(dirs) == 0 {
		dirs = []string{rt.Real}
	}
	var sum string
	for _, d := range dirs {
		for _, rel := range []string{"target/release", "target/debug", "dist", "bin", "build"} {
			p := filepath.Join(d, rel, name)
			ofi, err := os.Stat(p)
			if err != nil || !ofi.Mode().IsRegular() || ofi.Size() != fi.Size() {
				continue
			}
			if sum == "" {
				sum = c.hash(real, fi)
				if sum == "" {
					return "", false
				}
			}
			if c.hash(p, ofi) == sum {
				return sum, true
			}
		}
	}
	return "", false
}

func (c *fsCaches) hash(path string, fi os.FileInfo) string {
	if e, ok := c.hashes[path]; ok && e.sig == sigOf(fi) {
		return e.sum
	}
	if fi.Size() > maxHashBytes {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if len(c.hashes) > 256 {
		c.hashes = map[string]hashEntry{}
	}
	c.hashes[path] = hashEntry{sigOf(fi), sum}
	return sum
}

// ---------------------------------------------------------------------------- plists

var interpreters = map[string]bool{"sh": true, "bash": true, "zsh": true, "env": true, "bun": true, "node": true,
	"python": true, "python3": true, "perl": true, "ruby": true, "osascript": true, "dash": true, "fish": true, "deno": true}

func (s *Set) scanPlists(r *fsResult, trees []string) {
	home := s.home
	dir := filepath.Join(home, "Library", "LaunchAgents")
	es, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	strong := map[string]*build{}
	for i := range r.builds {
		if r.builds[i].Strength == "strong" {
			strong[norm(r.builds[i].Real)] = &r.builds[i]
		}
	}
	live := map[string]bool{}
	n := 0
	for _, e := range es {
		if !strings.HasSuffix(e.Name(), ".plist") || e.IsDir() {
			continue
		}
		if n++; n > maxPlists {
			break
		}
		p := filepath.Join(dir, e.Name())
		live[p] = true
		info, ok := s.fc.plist(p)
		if !ok || info.Label == "" {
			continue
		}
		r.plistPaths = append(r.plistPaths, p)
		ll := labelLink{Label: info.Label, Plist: p, Strength: "strong"}
		prog := info.Program
		if prog == "" && len(info.Args) > 0 {
			prog = info.Args[0]
		}
		if filepath.IsAbs(prog) && !interpreters[filepath.Base(prog)] && !systemExe(prog) {
			if rp, err := filepath.EvalSymlinks(prog); err == nil {
				prog = rp
			}
			ll.ProgramReal = prog
		}
		lower := strings.ToLower(info.Label)
		switch {
		case strings.HasPrefix(lower, commanderPrefix):
			r.alwaysPlists = append(r.alwaysPlists, p) // matched by prefix; only the file is added
			continue
		case strings.HasPrefix(lower, "com.t3tools.t3code."):
			ll.Why, ll.Reason, ll.Strength = WhyT3Tree, "T3 Code launch agent", "rule"
		default:
			if ref := s.plistTreeRef(info, trees); ref != "" {
				ll.Why = WhyInstalled
				ll.Reason = "launch agent for the " + clean(projectOf(home, ref), home, 48) + " project"
			} else if b := strong[norm(ll.ProgramReal)]; b != nil && ll.ProgramReal != "" {
				ll.Why = WhyInstalled
				ll.Reason = "launch agent for the " + clean(b.Project, home, 48) + " project's installed build"
			}
		}
		if ll.Why != "" {
			r.labels = append(r.labels, ll)
		}
	}
	for k := range s.fc.plists {
		if !live[k] {
			delete(s.fc.plists, k)
		}
	}
}

func (c *fsCaches) plist(path string) (plistInfo, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > 256<<10 {
		return plistInfo{}, false
	}
	if e, ok := c.plists[path]; ok && e.sig == sigOf(fi) {
		return e.info, e.ok
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return plistInfo{}, false
	}
	m, err := sysutil.ParsePlistDict(b)
	e := plistEntry{sig: sigOf(fi)}
	if err == nil {
		e.ok = true
		// Only these four keys are kept: EnvironmentVariables and the rest are dropped here.
		e.info = plistInfo{Label: sysutil.Str(m, "Label"), Program: sysutil.Str(m, "Program"), WorkDir: sysutil.Str(m, "WorkingDirectory")}
		for _, a := range sysutil.Arr(m, "ProgramArguments") {
			if s, ok := a.(string); ok {
				e.info.Args = append(e.info.Args, s)
			}
		}
	}
	c.plists[path] = e
	return e.info, e.ok
}

// plistTreeRef returns the first path in the plist, or in a script it runs, that lies inside
// a protected tree (§8.2). "" when there is none.
func (s *Set) plistTreeRef(info plistInfo, trees []string) string {
	check := func(p string) bool { return p != "" && underAny(norm(s.expand(p)), trees) }
	for _, p := range append([]string{info.Program, info.WorkDir}, info.Args...) {
		if check(p) {
			return s.expand(p)
		}
		// "--db=/path" style arguments
		if i := strings.IndexByte(p, '='); i > 0 && check(p[i+1:]) {
			return s.expand(p[i+1:])
		}
	}
	args := info.Args
	if len(args) >= 2 && interpreters[filepath.Base(args[0])] {
		for _, a := range args[1:] {
			if !filepath.IsAbs(a) {
				continue
			}
			fi, err := os.Stat(a)
			if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxScript {
				continue
			}
			b, err := os.ReadFile(a)
			if err != nil {
				continue
			}
			if ref := s.treeRefInText(string(b), trees); ref != "" {
				return ref
			}
		}
	}
	return ""
}

// treeRefInText finds a path inside a protected tree in script text, after "~/" and "$HOME/"
// are written out.
func (s *Set) treeRefInText(text string, trees []string) string {
	text = strings.NewReplacer("~/", s.home+"/", "${HOME}/", s.home+"/", "$HOME/", s.home+"/").Replace(text)
	lt := asciiLower(text) // same length as text, unlike strings.ToLower
	for _, t := range trees {
		i := strings.Index(lt, t)
		for i >= 0 {
			end := i + len(t)
			for end < len(text) && !strings.ContainsRune(" \t\r\n\"';&|)(<>`", rune(text[end])) {
				end++
			}
			ref := text[i:end]
			if underAny(norm(ref), trees) {
				return ref
			}
			next := strings.Index(lt[i+1:], t)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	return ""
}

func (s *Set) expand(p string) string {
	if p == "~" {
		return s.home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(s.home, p[2:])
	}
	return p
}

// ---------------------------------------------------------------------------- MCP

var genericRunners = map[string]bool{"npx": true, "node": true, "bun": true, "bunx": true, "uvx": true, "uv": true,
	"python": true, "python3": true, "deno": true, "pnpm": true, "yarn": true, "npm": true, "docker": true,
	"sh": true, "bash": true, "zsh": true, "env": true, "cargo": true, "go": true}

func (s *Set) scanMCP(r *fsResult, trees []string) {
	have := map[string]bool{}
	for _, x := range r.sugg {
		have[x.Kind+"\x00"+x.Key] = true
	}
	add := func(x *sugg) {
		if k := x.Kind + "\x00" + x.Key; !have[k] {
			have[k] = true
			r.sugg = append(r.sugg, x)
		}
	}
	doneProj := map[string]bool{}
	for _, rt := range r.roots {
		if doneProj[rt.Real] {
			continue
		}
		doneProj[rt.Real] = true
		srvs := s.fc.mcpFile(filepath.Join(rt.Real, ".mcp.json"))
		for name, srv := range srvs {
			s.mcpSuggest(name, srv, rt.Project, trees, r.listeners, add)
		}
	}
	for path, srvs := range s.fc.claudeConfig(filepath.Join(s.home, ".claude.json")) {
		proj := "your Claude config"
		if path != "" {
			if !underAny(norm(path), trees) {
				continue
			}
			proj = projectOf(s.home, path)
		}
		for name, srv := range srvs {
			s.mcpSuggest(name, srv, proj, trees, r.listeners, add)
		}
	}
}

func (c *fsCaches) mcpFile(path string) map[string]mcpSrv {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() > maxMCPFile {
		delete(c.mcp, path)
		return nil
	}
	if e, ok := c.mcp[path]; ok && e.sig == sigOf(fi) {
		return e.srvs
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var f struct {
		Servers map[string]mcpSrv `json:"mcpServers"`
	}
	_ = json.Unmarshal(b, &f)
	c.mcp[path] = mcpEntry{sigOf(fi), f.Servers}
	return f.Servers
}

// claudeConfig reads the mcpServers of the user's Claude config, global and per project.
func (c *fsCaches) claudeConfig(path string) map[string]map[string]mcpSrv {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > maxClaudeCfg {
		c.claudeSrv, c.claudeSig = nil, fileSig{}
		return nil
	}
	if c.claudeSrv != nil && c.claudeSig == sigOf(fi) {
		return c.claudeSrv
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var f struct {
		Servers  map[string]mcpSrv `json:"mcpServers"`
		Projects map[string]struct {
			Servers map[string]mcpSrv `json:"mcpServers"`
		} `json:"projects"`
	}
	_ = json.Unmarshal(b, &f)
	out := map[string]map[string]mcpSrv{}
	if len(f.Servers) > 0 {
		out[""] = f.Servers
	}
	for p, pr := range f.Projects {
		if len(pr.Servers) > 0 {
			out[p] = pr.Servers
		}
	}
	c.claudeSrv, c.claudeSig = out, sigOf(fi)
	return out
}

// mcpSuggest turns one MCP server entry into a suggested dependency: weak evidence, shown to
// the owner, not protecting until confirmed.
func (s *Set) mcpSuggest(name string, srv mcpSrv, project string, trees []string, ls []Listener, add func(*sugg)) {
	home := s.home
	label := clean(name, home, 40)
	why := "MCP server \"" + label + "\" of " + clean(project, home, 48)
	prog := s.mcpProgram(srv)
	exeOf := func(p string) {
		real := p
		if rp, err := filepath.EvalSymlinks(p); err == nil {
			real = rp
		}
		if systemExe(real) || underAny(norm(real), trees) {
			return
		}
		if app := enclosingApp(real); app != "" {
			id := s.bids.id(app)
			if id == "" {
				add(&sugg{Kind: "path", Key: app, Name: clean(filepath.Base(app), home, 64), Reason: why + " runs this app"})
				return
			}
			add(&sugg{Kind: "bundle", Key: id, Name: clean(strings.TrimSuffix(filepath.Base(app), ".app"), home, 64), Reason: why + " runs this app"})
			return
		}
		add(&sugg{Kind: "binary", Key: real, Name: clean(filepath.Base(real), home, 64), Reason: why + " runs this program"})
	}
	if prog != "" {
		exeOf(prog)
	}
	if srv.URL != "" {
		if u, err := url.Parse(srv.URL); err == nil {
			h := u.Hostname()
			if h == "localhost" || h == "127.0.0.1" || h == "::1" {
				if port, err := strconv.Atoi(u.Port()); err == nil {
					for _, l := range ls {
						if l.Port == port && l.Exe != "" && filepath.IsAbs(l.Exe) {
							exeOf(l.Exe)
							break
						}
					}
				}
			}
		}
	}
}

// mcpProgram finds the program an MCP entry runs: its command, or for a generic runner such
// as npx or node, the first absolute path in its args.
func (s *Set) mcpProgram(srv mcpSrv) string {
	cmd := s.expand(srv.Command)
	if cmd != "" && !genericRunners[filepath.Base(cmd)] {
		if filepath.IsAbs(cmd) {
			return cmd
		}
		if !strings.ContainsRune(cmd, '/') {
			for _, d := range []string{".local/bin", ".cargo/bin"} {
				if p := filepath.Join(s.home, d, cmd); fileExists(p) {
					return p
				}
			}
		}
		return ""
	}
	for _, a := range srv.Args {
		a = s.expand(a)
		if filepath.IsAbs(a) && fileExists(a) {
			return a
		}
	}
	return ""
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// readBundleID reads CFBundleIdentifier of an .app.
func readBundleID(app string) string {
	if b, err := os.ReadFile(filepath.Join(app, "Contents", "Info.plist")); err == nil && len(b) < 1<<20 {
		if m, err := sysutil.ParsePlistDict(b); err == nil {
			return sysutil.Str(m, "CFBundleIdentifier")
		}
	}
	return ""
}

// defaultServePorts asks the tailscale CLI which local ports Serve proxies to. It runs in the
// 5-minute pass only, when the CLI exists, and any failure means "no ports".
func defaultServePorts(ctx context.Context) []int {
	var bin string
	for _, p := range []string{"/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"} {
		if fileExists(p) {
			bin = p
			break
		}
	}
	if bin == "" {
		return nil
	}
	res := sysutil.Run(ctx, sysutil.Cmd{Name: bin, Args: []string{"serve", "status", "--json"}, Timeout: 4 * time.Second, MaxOut: 256 << 10})
	if res.Err != nil {
		return nil
	}
	return parseServePorts(res.Out)
}

// parseServePorts extracts the loopback ports of every Serve proxy target.
func parseServePorts(b []byte) []int {
	var doc struct {
		TCP map[string]struct {
			TCPForward string `json:"TCPForward"`
		} `json:"TCP"`
		Web map[string]struct {
			Handlers map[string]struct {
				Proxy string `json:"Proxy"`
			} `json:"Handlers"`
		} `json:"Web"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	set := map[int]bool{}
	port := func(hostport string) {
		hostport = strings.TrimPrefix(strings.TrimPrefix(hostport, "http://"), "https://")
		if i := strings.IndexByte(hostport, '/'); i >= 0 {
			hostport = hostport[:i]
		}
		i := strings.LastIndexByte(hostport, ':')
		if i < 0 {
			return
		}
		h := strings.Trim(hostport[:i], "[]")
		if h != "127.0.0.1" && h != "localhost" && h != "::1" {
			return
		}
		if p, err := strconv.Atoi(hostport[i+1:]); err == nil && p > 0 && p < 65536 {
			set[p] = true
		}
	}
	for _, t := range doc.TCP {
		port(t.TCPForward)
	}
	for _, w := range doc.Web {
		for _, h := range w.Handlers {
			port(h.Proxy)
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
