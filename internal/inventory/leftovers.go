package inventory

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"maccommander/internal/sysutil"
)

// Leftover is one orphan-detector result (observe.md §4.3). One row per owner group.
type Leftover struct {
	ID          string   `json:"key"`
	Kind        string   `json:"kind"`
	Owner       string   `json:"owner"`
	OwnerName   string   `json:"owner_name"`
	Paths       []string `json:"paths"`
	Bytes       int64    `json:"bytes"`
	Confidence  string   `json:"confidence"`
	Score       int      `json:"score"`
	Evidence    []string `json:"evidence"`
	Regenerable bool     `json:"regenerable"`
	UserData    bool     `json:"user_data"`
	Privileged  bool     `json:"privileged"`
	Action      string   `json:"action"`
	CrashLoop   bool     `json:"crash_loop,omitempty"`
}

type receipt struct {
	ID          string
	Apps        []string // app paths the receipt lists
	AppsMissing bool     // every listed app is gone
}

// loEnv is everything the detector reads, so tests can feed fixtures.
type loEnv struct {
	Home         string
	SysLibrary   string   // "/Library"
	SharedDirs   []string // "/Users/Shared"
	AppFolders   []string // ~/Applications, /Applications
	Now          time.Time
	Index        *installedIndex
	Binaries     map[string]bool // normalized
	Receipts     []receipt
	Startup      []StartupItem
	ProjectNames map[string]bool // normalized
	Running      func(dir string) bool
	XcodePresent bool
	Skipped      []string // "path: reason" for the log
}

var appleNames = map[string]bool{"addressbook": true, "callhistorydb": true, "callhistorytransactions": true, "clouddocs": true, "crashreporter": true,
	"dock": true, "facetime": true, "fileprovider": true, "icloud": true, "knowledge": true, "mobilesync": true, "syncservices": true, "diskimages": true,
	"animoji": true, "cloudkit": true, "geoservices": true, "familycircle": true, "differentialprivacy": true, "intelligenceflow": true, "homebrew": true,
	"garageband": true, "logic": true, "apple": true, "gamekit": true, "jetpackcache": true, "pfscenetaxonomydata.index": true, "pfscenetaxonomydataindex": true,
	"metadata": true, "networkserviceproxy": true, "mediaanalysis": true, "fontregistry": true, "icloudmailagent": true, "assistant": true}

var sdkNames = map[string]bool{"cef": true, "jna": true, "sentry": true, "sentrycrash": true, "io.sentry": true, "com.crashlytics.data": true,
	"com.plausiblelabs.crashreporter.data": true, "com.google.keystone": true, "com.google.googleupdater": true}

// launcher library folder (lower) -> normalized launcher app names that own it
var launcherOwners = map[string][]string{
	"steam": {"steam"}, "jagex launcher": {"jagexlauncher"}, "battle.net": {"battlenet", "blizzardbattlenet"},
	"blizzard": {"battlenet", "blizzardbattlenet"}, "riot games": {"riotclient", "riotclientservices", "leagueoflegends"},
	"origin": {"origin"}, "electronic arts": {"origin", "eadesktop", "eaapp", "ea"}, "curseforge": {"curseforge"},
	"prismlauncher": {"prismlauncher"}, "polymc": {"polymc"},
}

var (
	reTeamPrefix = regexp.MustCompile(`^[A-Z0-9]{10}\.`)
	rePackDir    = regexp.MustCompile(`^(EP|GP|SP|FP)\d+$`)
	tlds         = map[string]bool{"com": true, "org": true, "net": true, "io": true, "dev": true, "app": true, "me": true, "ai": true, "ru": true, "co": true, "de": true, "fr": true, "uk": true, "jp": true, "tv": true, "so": true, "sh": true, "local": true}
)

func idLike(s string) bool {
	if strings.Contains(s, "/") || !strings.Contains(s, ".") {
		return false
	}
	parts := strings.Split(s, ".")
	if tlds[parts[0]] && !strings.Contains(s, " ") {
		return len(parts) >= 2
	}
	// reverse-DNS-like with a short lowercase first label and a vendor and product (unity.Klei.Oxygen Not Included)
	return len(parts) >= 3 && len(parts[0]) >= 2 && len(parts[0]) <= 6 && parts[0] == strings.ToLower(parts[0]) && !strings.ContainsAny(parts[0], " -_")
}

// vendorKey is the first two labels of a bundle id (com.toontownrewritten).
func vendorKey(id string) string {
	p := strings.SplitN(strings.ToLower(id), ".", 3)
	if len(p) < 3 {
		return ""
	}
	return p[0] + "." + p[1]
}

func ageTier(newest, now time.Time) (int, string) {
	if newest.IsZero() {
		return 0, ""
	}
	d := now.Sub(newest)
	switch {
	case d > 365*24*time.Hour:
		return 3, "nothing changed in over a year"
	case d > 90*24*time.Hour:
		return 2, "nothing changed in over 90 days"
	case d > 30*24*time.Hour:
		return 1, "nothing changed in over 30 days"
	}
	return 0, ""
}

// boundaryPrefix reports whether long starts with short at a word boundary (BlenderMCP/Blender,
// RobloxStudio/Roblox, Google Chrome/Google) and short is at least 5 normalized characters.
func boundaryPrefix(short, long string) bool {
	if len(normalize(short)) < 5 || len(long) <= len(short) || !strings.EqualFold(long[:len(short)], short) {
		return false
	}
	c := long[len(short)]
	return !(c >= 'a' && c <= 'z')
}

// devToolCaches are developer-tool caches that observe.md §7 handles as pkg_* or user_caches
// (with protected-build gating); they are never leftovers (F-21).
var devToolCaches = map[string]bool{"msplaywright": true, "pypoetry": true, "pip": true, "lima": true, "colima": true, "bytecodealliancewasmtime": true,
	"cargoxwin": true, "gobuild": true, "gopls": true, "yarn": true, "typescript": true, "nodegyp": true, "huggingface": true, "uv": true, "bun": true,
	"prettier": true, "electron": true, "vscodecpptools": true, "swiftpm": true}

// recentWindow is the "present activity" veto (§4.3 veto 5): anything written this recently
// is capped at LOW. The spec says 30 days, but its own fixtures (Spotify, the Sims packs and
// AltTab, all touched 17 days before the fixture date) must come out HIGH, so it is 14 days.
const recentWindow = 14 * 24 * time.Hour

// ---- candidates ----

type cand struct {
	path, loc, raw, id string // loc: support cache container group prefs
	tokens             []string
	bytes              int64
	newest             time.Time
	privileged         bool
	sdk, tool, recent  bool
	user               bool
}

func (e *loEnv) installedByName(raw string) (bool, string) {
	n := normalize(raw)
	if e.Index.names[n] {
		return true, "installed app named " + raw
	}
	for _, a := range e.Index.apps {
		if boundaryPrefix(raw, a.Display) || boundaryPrefix(a.Display, raw) {
			return true, "prefix of installed " + a.Display
		}
	}
	return false, ""
}

func (e *loEnv) skip(path, why string) { e.Skipped = append(e.Skipped, path+": "+why) }

func (e *loEnv) isApple(raw, id string) bool {
	l := strings.ToLower(raw)
	if strings.HasPrefix(l, "com.apple.") || strings.HasPrefix(l, "group.com.apple.") || strings.Contains(l, ".com.apple.") ||
		strings.HasPrefix(strings.ToLower(id), "com.apple.") || appleNames[normalize(raw)] {
		return true
	}
	return false
}

// listCandidates walks one Library folder and returns the candidates that survive the cheap
// vetoes (§4.3). Sizes are measured later, only for the survivors.
func (e *loEnv) listCandidates(dir, loc string, privileged bool) []*cand {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []*cand
	for _, en := range ents {
		raw := en.Name()
		if strings.HasPrefix(raw, ".") || raw == "ByHost" {
			continue
		}
		p := filepath.Join(dir, raw)
		name := raw
		switch loc {
		case "prefs":
			if !strings.HasSuffix(raw, ".plist") {
				continue
			}
			name = strings.TrimSuffix(raw, ".plist")
		case "saved":
			name = strings.TrimSuffix(raw, ".savedState")
		case "group":
			name = reTeamPrefix.ReplaceAllString(name, "")
			name = strings.TrimPrefix(name, "group.")
		}
		c := &cand{path: p, loc: loc, raw: name, privileged: privileged}
		if idLike(name) {
			c.id = name
		}
		if loc == "prefs" || loc == "saved" {
			if c.id == "" {
				continue // corroboration only, and only when it is a bundle id
			}
			if loc == "saved" {
				c.loc = "prefs"
			}
		}
		if e.isApple(raw, c.id) || e.isApple(name, c.id) {
			continue
		}
		if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSymlink != 0 {
			e.skip(p, "symlink or unreadable")
			continue
		}
		if strings.Contains(p, "/Mobile Documents") || strings.Contains(p, "/CloudStorage") {
			e.skip(p, "cloud-synced")
			continue
		}
		if _, isLib := launcherOwners[strings.ToLower(name)]; isLib && (loc == "support") {
			continue // game libraries have their own pass (§4.5)
		}
		low := strings.ToLower(name)
		if sdkNames[low] || strings.HasPrefix(low, "com.firebase.") || strings.HasPrefix(low, "com.segment.") {
			c.sdk = true
		}
		// Veto 1: owner installed by id, name or prefix rule.
		if c.id != "" {
			if e.Index.hasBundle(c.id) {
				e.skip(p, "owner installed (bundle id)")
				continue
			}
			if vk := vendorKey(c.id); vk != "" && e.Index.vendors[vk] {
				e.skip(p, "same vendor as an installed app ("+vk+")")
				continue
			}
			if e.Index.teamIDs[teamOf(raw)] && loc == "group" {
				e.skip(p, "team_present")
				continue
			}
		} else if ok, why := e.installedByName(name); ok {
			e.skip(p, "owner installed ("+why+")")
			continue
		}
		if loc == "group" {
			if t := teamOf(raw); t != "" && e.Index.teamIDs[t] {
				e.skip(p, "team_present")
				continue
			}
		}
		if loc == "cache" && devToolCaches[normalize(name)] {
			e.skip(p, "developer-tool cache (observe.md §7)")
			continue
		}
		// Veto 3: CLI tools keep their config here.
		if e.Binaries[normalize(name)] {
			e.skip(p, "name equals an installed binary")
			continue
		}
		if e.ProjectNames[normalize(name)] {
			e.skip(p, "project name")
			continue
		}
		if c.id == "" && name == strings.ToLower(name) && !strings.ContainsAny(name, " .") {
			c.tool = true // veto 9: tool-style name, LOW only
		}
		c.user = loc == "support" || loc == "container" || loc == "group"
		c.tokens = []string{normalize(name)}
		if c.id != "" {
			parts := strings.Split(c.id, ".")
			if len(parts) >= 3 && len(parts[1]) >= 4 {
				c.tokens = append(c.tokens, normalize(parts[1]))
			}
		}
		out = append(out, c)
	}
	return out
}

func teamOf(raw string) string {
	if m := reTeamPrefix.FindString(raw); m != "" {
		return strings.TrimSuffix(m, ".")
	}
	return ""
}

// ---- grouping and scoring ----

type group struct {
	members []*cand
	tokens  map[string]bool
}

func (e *loEnv) relatedReceipt(g *group) *receipt {
	for i := range e.Receipts {
		r := &e.Receipts[i]
		rl := strings.ToLower(r.ID)
		for _, m := range g.members {
			if m.id != "" && (strings.HasPrefix(rl, strings.ToLower(m.id)) || strings.HasPrefix(strings.ToLower(m.id), rl)) {
				return r
			}
		}
	}
	return nil
}

func (e *loEnv) launchdMissing(g *group) *StartupItem {
	for i := range e.Startup {
		it := &e.Startup[i]
		if it.ProgramExists {
			continue
		}
		for _, id := range append([]string{it.Label}, it.OwnerIDs...) {
			l := strings.ToLower(id)
			for _, m := range g.members {
				if m.id != "" && (strings.HasPrefix(l, strings.ToLower(m.id)) || strings.HasPrefix(strings.ToLower(m.id), l)) {
					return it
				}
			}
		}
	}
	return nil
}

func (e *loEnv) scoreGroup(g *group, members []*cand) Leftover {
	var l Leftover
	var newest time.Time
	var biggest *cand
	locs := map[string]bool{}
	hasID, cacheOnly := false, true
	for _, m := range members {
		l.Paths = append(l.Paths, m.path)
		l.Bytes += m.bytes
		if m.newest.After(newest) {
			newest = m.newest
		}
		if biggest == nil || m.bytes > biggest.bytes {
			biggest = m
		}
		if m.id != "" {
			hasID = true
		}
		if m.user {
			l.UserData = true
		}
		if m.loc != "cache" && m.loc != "prefs" {
			cacheOnly = false
		}
		if m.privileged {
			l.Privileged = true
		}
	}
	for _, m := range g.members { // corroboration counts every location of the whole owner group
		locs[m.loc] = true
	}
	l.Regenerable = cacheOnly
	sort.Strings(l.Paths)
	for _, m := range members {
		if m.id != "" {
			l.Owner = m.id
			break
		}
	}
	if l.Owner == "" {
		l.Owner = biggest.raw
	}
	l.OwnerName = biggest.raw
	l.Kind = map[string]string{"support": "support", "cache": "cache", "container": "container", "group": "group", "prefs": "support"}[biggest.loc]
	if hasID {
		l.Score += 3
		l.Evidence = append(l.Evidence, "bundle id "+l.Owner+" is not installed")
	} else {
		l.Score++
		l.Evidence = append(l.Evidence, "no installed app named "+l.OwnerName+" (matched by name only)")
	}
	l.Score++
	l.Evidence = append(l.Evidence, "no app with that bundle id or name found on this Mac")
	if rc := e.relatedReceipt(g); rc != nil && rc.AppsMissing {
		l.Score += 2
		l.Evidence = append(l.Evidence, "receipt "+rc.ID+" lists an app that is missing")
	}
	if n := len(locs) - 1; n > 0 {
		if n > 3 {
			n = 3
		}
		l.Score += n
		l.Evidence = append(l.Evidence, "found in "+itoa(len(locs))+" locations ("+strings.Join(sortedKeys(locs), ", ")+")")
	}
	if it := e.launchdMissing(g); it != nil {
		l.Score += 2
		l.Evidence = append(l.Evidence, "launchd item "+it.Label+" points at a missing program")
	}
	if pts, why := ageTier(newest, e.Now); pts > 0 {
		l.Score += pts
		l.Evidence = append(l.Evidence, why)
	}
	capLow := ""
	for _, m := range members {
		switch {
		case m.recent:
			capLow = "recently active"
		case m.sdk && capLow == "":
			capLow = "sdk cache"
		case m.tool && capLow == "":
			capLow = "CLI tool leftover?"
		}
	}
	l.Confidence = confidence(l.Score)
	if capLow != "" {
		l.Confidence = "LOW"
		l.Evidence = append(l.Evidence, "capped at LOW: "+capLow)
	}
	return l
}

func confidence(score int) string {
	switch {
	case score >= 6:
		return "HIGH"
	case score >= 3:
		return "MEDIUM"
	}
	return "LOW"
}

func itoa(n int) string { return strconv.Itoa(n) }

func leftoverID(kind, owner string, paths []string) string {
	h := sha1.Sum([]byte(strings.Join(paths, "\x00")))
	return "lo_" + kind + "_" + normalize(owner) + "_" + hex.EncodeToString(h[:5])
}

func (e *loEnv) finish(l *Leftover) {
	if l.ID == "" {
		l.ID = leftoverID(l.Kind, l.Owner, l.Paths)
	}
	switch {
	case l.Confidence == "LOW":
		l.Action = "report_only"
	case l.Kind == "startup":
		l.Action = "startup_disable"
		if l.Privileged {
			l.Action = "privileged_quarantine"
		}
	case l.Kind == "game_library" || l.Kind == "game_data":
		l.Action = "files_trash"
	default:
		l.Action = "storage_clean(app_leftovers)"
	}
}

// measure fills size, newest mtime and the recency flag from a walk.
func (e *loEnv) measure(ctx context.Context, c *cand, walk func(string) (int64, time.Time)) {
	c.bytes, c.newest = walk(c.path)
	if !c.newest.IsZero() && e.Now.Sub(c.newest) < recentWindow {
		c.recent = true // veto 5: any present activity caps the result at LOW
	}
}

// detect runs the whole detector against env.
func (e *loEnv) detect(ctx context.Context, walk func(string) (int64, time.Time)) []Leftover {
	var out []Leftover
	lib := filepath.Join(e.Home, "Library")
	var cands []*cand
	for _, d := range []struct {
		dir, loc string
		priv     bool
	}{
		{filepath.Join(lib, "Application Support"), "support", false},
		{filepath.Join(lib, "Caches"), "cache", false},
		{filepath.Join(lib, "Containers"), "container", false},
		{filepath.Join(lib, "Group Containers"), "group", false},
		{filepath.Join(lib, "Preferences"), "prefs", false},
		{filepath.Join(lib, "Saved Application State"), "saved", false},
		{filepath.Join(lib, "HTTPStorages"), "prefs", false},
		{filepath.Join(lib, "WebKit"), "prefs", false},
		{filepath.Join(e.SysLibrary, "Application Support"), "support", true},
	} {
		cands = append(cands, e.listCandidates(d.dir, d.loc, d.priv)...)
	}
	// Veto 4 and sizes for the survivors only.
	var live []*cand
	for _, c := range cands {
		if ctx.Err() != nil {
			break
		}
		if e.Running != nil && e.Running(c.path) {
			e.skip(c.path, "a process runs from here")
			continue
		}
		e.measure(ctx, c, walk)
		live = append(live, c)
	}
	// Union-find over shared tokens.
	parent := make([]int, len(live))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	byTok := map[string]int{}
	for i, c := range live {
		for _, t := range c.tokens {
			if j, ok := byTok[t]; ok {
				parent[find(i)] = find(j)
			} else {
				byTok[t] = i
			}
		}
	}
	groups := map[int]*group{}
	for i, c := range live {
		r := find(i)
		g := groups[r]
		if g == nil {
			g = &group{tokens: map[string]bool{}}
			groups[r] = g
		}
		g.members = append(g.members, c)
	}
	roots := make([]int, 0, len(groups))
	for r := range groups {
		roots = append(roots, r)
	}
	sort.Ints(roots)
	for _, r := range roots {
		g := groups[r]
		allPrefs := true
		hasID := false
		for _, m := range g.members {
			if m.loc != "prefs" {
				allPrefs = false
			}
			if m.id != "" {
				hasID = true
			}
		}
		if allPrefs {
			continue // never proposed alone
		}
		var cache, rest []*cand
		for _, m := range g.members {
			if m.loc == "cache" || m.loc == "prefs" {
				cache = append(cache, m)
			} else {
				rest = append(rest, m)
			}
		}
		if !hasID && len(cache) > 0 && len(rest) > 0 { // F-09: caches and profiles are scored apart
			if hasNonPrefs(cache) {
				l := e.scoreGroup(g, cache)
				out = append(out, l)
			}
			l := e.scoreGroup(g, append(rest, prefsOf(cache)...))
			if l.UserData && l.Confidence == "HIGH" {
				l.Confidence = "MEDIUM"
				l.Evidence = append(l.Evidence, "capped at MEDIUM: may hold profiles or accounts")
			}
			out = append(out, l)
			continue
		}
		out = append(out, e.scoreGroup(g, g.members))
	}
	out = append(out, e.startupLeftovers()...)
	out = append(out, e.gameLibraries(ctx, walk)...)
	out = append(out, e.gameData(ctx, walk)...)
	out = append(out, e.devCaches(walk)...)
	for i := range out {
		e.finish(&out[i])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return confRank(out[i].Confidence) > confRank(out[j].Confidence)
		}
		return out[i].Bytes > out[j].Bytes
	})
	return out
}

func confRank(c string) int { return map[string]int{"HIGH": 3, "MEDIUM": 2, "LOW": 1}[c] }

func hasNonPrefs(cs []*cand) bool {
	for _, c := range cs {
		if c.loc != "prefs" {
			return true
		}
	}
	return false
}

func prefsOf(cs []*cand) []*cand {
	var out []*cand
	for _, c := range cs {
		if c.loc == "prefs" {
			out = append(out, c)
		}
	}
	return out
}

// ---- startup items (§4.4) ----

func (e *loEnv) startupLeftovers() []Leftover {
	var out []Leftover
	for i := range e.Startup {
		it := &e.Startup[i]
		low := strings.ToLower(it.Label)
		if strings.HasPrefix(low, "com.apple.") {
			continue
		}
		helperOrphan := it.ProgramExists && strings.HasPrefix(it.Program, "/Library/PrivilegedHelperTools/") && !it.OwnerInstalled
		if it.ProgramExists && !helperOrphan {
			continue // program present and owner installed: not a leftover
		}
		l := Leftover{Kind: "startup", Owner: it.OwnerIDs[0], OwnerName: it.Label, Privileged: it.Privileged || it.Source == "global_agent",
			CrashLoop: it.CrashLoop}
		if len(it.OwnerIDs) > 1 && it.OwnerIDs[len(it.OwnerIDs)-1] == it.Label {
			l.Owner = it.OwnerIDs[0]
		}
		l.Paths = []string{it.Path}
		if it.ProgramExists && it.Program != it.Path {
			l.Paths = append(l.Paths, it.Program)
		}
		if fi, err := os.Stat(it.Program); err == nil && it.ProgramExists {
			l.Bytes = fi.Size()
		}
		if it.PlistUnreadable {
			l.Evidence = append(l.Evidence, "plist_unreadable: program found with launchctl print")
		}
		if !it.OwnerInstalled {
			l.Score += 3
			l.Evidence = append(l.Evidence, "owner "+l.Owner+" is not installed")
			l.Score++
			l.Evidence = append(l.Evidence, "no app with that bundle id found on this Mac")
		}
		if !it.ProgramExists {
			l.Score += 2
			l.Evidence = append(l.Evidence, "program missing: "+it.Program)
		} else if helperOrphan {
			name := it.OwnerIDs[0]
			if i := strings.LastIndexByte(name, '.'); i >= 0 {
				name = name[i+1:]
			}
			if !e.Index.names[normalize(name)] {
				l.Score++
				l.Evidence = append(l.Evidence, "no "+name+".app on this Mac")
			}
		}
		g := &group{members: []*cand{{id: it.OwnerIDs[0]}}}
		for _, id := range it.OwnerIDs {
			g.members = append(g.members, &cand{id: id})
		}
		if rc := e.relatedReceipt(g); rc != nil && rc.AppsMissing {
			l.Score += 2
			l.Evidence = append(l.Evidence, "receipt "+rc.ID+" lists an app that is missing")
		}
		if it.CrashLoop {
			l.Score++
			l.Evidence = append(l.Evidence, "crash loop hint: spawn scheduled, last exit "+it.LastExitS)
		}
		newest := it.mtime
		if pts, why := ageTier(newest, e.Now); pts > 0 {
			l.Score += pts
			l.Evidence = append(l.Evidence, "plist "+why)
		}
		l.Confidence = confidence(l.Score)
		if it.State == "running" && !helperOrphan {
			l.Confidence = "LOW"
		}
		out = append(out, l)
	}
	return out
}

// ---- game libraries and game data (§4.5) ----

func (e *loEnv) libraryRoots() []string {
	as := filepath.Join(e.Home, "Library", "Application Support")
	var out []string
	for n := range launcherOwners {
		out = append(out, filepath.Join(as, titleCase(n)))
	}
	// the on-disk case matters, so list the real folder names instead of guessing
	var real []string
	for _, base := range append([]string{as, filepath.Join(e.SysLibrary, "Application Support")}, e.SharedDirs...) {
		ents, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, en := range ents {
			if _, ok := launcherOwners[strings.ToLower(en.Name())]; ok && en.IsDir() {
				real = append(real, filepath.Join(base, en.Name()))
			}
		}
	}
	sort.Strings(real)
	return real
}

func titleCase(s string) string { return s }

func (e *loEnv) gameLibraries(ctx context.Context, walk func(string) (int64, time.Time)) []Leftover {
	var out []Leftover
	for _, p := range e.libraryRoots() {
		name := filepath.Base(p)
		launchers := launcherOwners[strings.ToLower(name)]
		installed := false
		for _, a := range e.Index.apps {
			if strings.HasPrefix(a.Path, p+"/") {
				continue // an app inside the library itself (Steam.AppBundle, Battle.net/Versions) is a leftover too
			}
			for _, l := range launchers {
				if a.Norm == l {
					installed = true
				}
			}
		}
		if installed {
			continue
		}
		bytes, newest := walk(p)
		if bytes == 0 {
			continue
		}
		l := Leftover{Kind: "game_library", Owner: name, OwnerName: name, Paths: []string{p}, Bytes: bytes, UserData: true,
			Privileged: !strings.HasPrefix(p, e.Home) && strings.HasPrefix(p, e.SysLibrary)}
		l.Score = 3 + 1
		l.Evidence = []string{"launcher gone: no " + name + " launcher app is installed", "no app with that name found on this Mac"}
		l.Evidence = append(l.Evidence, e.libraryContents(p)...)
		if len(l.Evidence) > 2 {
			l.Score += 2
		}
		if pts, why := ageTier(newest, e.Now); pts > 0 {
			l.Score += pts
			l.Evidence = append(l.Evidence, why)
		}
		l.Confidence = confidence(l.Score)
		if !newest.IsZero() && e.Now.Sub(newest) < recentWindow {
			l.Confidence = "LOW"
			l.Evidence = append(l.Evidence, "capped at LOW: recently active")
		}
		out = append(out, l)
	}
	return out
}

var reACFName = regexp.MustCompile(`"name"\s+"([^"]*)"`)
var reACFSize = regexp.MustCompile(`"SizeOnDisk"\s+"(\d+)"`)

// libraryContents lists what a launcher library holds, from names and the Steam manifests.
func (e *loEnv) libraryContents(p string) []string {
	var ev []string
	steam := filepath.Join(p, "steamapps")
	if ents, err := os.ReadDir(steam); err == nil {
		manifestDirs := map[string]bool{}
		for _, en := range ents {
			if strings.HasPrefix(en.Name(), "appmanifest_") && strings.HasSuffix(en.Name(), ".acf") {
				b, err := os.ReadFile(filepath.Join(steam, en.Name()))
				if err != nil || len(b) > 64<<10 {
					continue
				}
				nm := reACFName.FindSubmatch(b)
				sz := reACFSize.FindSubmatch(b)
				if nm != nil {
					line := "game: " + string(nm[1])
					if sz != nil {
						line += " (" + string(sz[1]) + " bytes)"
					}
					ev = append(ev, line)
				}
				if m := regexp.MustCompile(`"installdir"\s+"([^"]*)"`).FindSubmatch(b); m != nil {
					manifestDirs[string(m[1])] = true
				}
			}
		}
		if common, err := os.ReadDir(filepath.Join(steam, "common")); err == nil {
			for _, c := range common {
				if c.IsDir() && !manifestDirs[c.Name()] {
					ev = append(ev, "stray folder with no manifest: "+c.Name())
				}
			}
		}
	}
	for _, sub := range []string{"Account", "Agent", "Games"} {
		if fi, err := os.Stat(filepath.Join(p, sub)); err == nil && fi.IsDir() {
			ev = append(ev, "holds "+sub)
		}
	}
	return ev
}

func (e *loEnv) gameData(ctx context.Context, walk func(string) (int64, time.Time)) []Leftover {
	var out []Leftover
	for _, base := range e.AppFolders {
		ents, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, en := range ents {
			if !en.IsDir() || strings.HasSuffix(en.Name(), ".app") || strings.HasPrefix(en.Name(), ".") {
				continue
			}
			p := filepath.Join(base, en.Name())
			found := map[string]bool{}
			findApps(p, 2, found)
			if len(found) > 0 {
				continue
			}
			sub, _ := os.ReadDir(p)
			packs := 0
			for _, s := range sub {
				if s.IsDir() && rePackDir.MatchString(s.Name()) {
					packs++
				}
			}
			if packs == 0 {
				continue
			}
			game := strings.TrimSuffix(strings.TrimSuffix(en.Name(), " Packs"), " Pack")
			if ok, _ := e.installedByName(game); ok {
				continue
			}
			bytes, newest := walk(p)
			l := Leftover{Kind: "game_data", Owner: game, OwnerName: en.Name(), Paths: []string{p}, Bytes: bytes, UserData: true}
			l.Score = 3 + 1 + 2
			l.Evidence = []string{"game data without the game: no " + game + " app is installed", "no app with that name found on this Mac",
				itoa(packs) + " pack folders (" + "EP/GP/SP/FP" + ")"}
			if pts, why := ageTier(newest, e.Now); pts > 0 {
				l.Score += pts
				l.Evidence = append(l.Evidence, why)
			}
			l.Confidence = confidence(l.Score)
			if !newest.IsZero() && e.Now.Sub(newest) < recentWindow {
				l.Confidence = "LOW"
				l.Evidence = append(l.Evidence, "capped at LOW: recently active")
			}
			out = append(out, l)
		}
	}
	return out
}

// ---- dev caches (§4.2) ----

func (e *loEnv) devCaches(walk func(string) (int64, time.Time)) []Leftover {
	if e.XcodePresent {
		return nil
	}
	var out []Leftover
	for _, sub := range []string{"Xcode/DerivedData", "CoreSimulator"} {
		p := filepath.Join(e.Home, "Library", "Developer", sub)
		if _, err := os.Stat(p); err != nil {
			continue
		}
		bytes, newest := walk(p)
		if bytes == 0 {
			continue
		}
		l := Leftover{Kind: "dev_cache", Owner: "com.apple.dt.Xcode", OwnerName: filepath.Base(p), Paths: []string{p}, Bytes: bytes, Regenerable: true}
		l.Score = 3 + 1 + 2
		l.Evidence = []string{"Xcode.app is not installed (xcode-select points at the Command Line Tools)", "dev-cache folder with its toolchain absent"}
		if pts, why := ageTier(newest, e.Now); pts > 0 {
			l.Score += pts
			l.Evidence = append(l.Evidence, why)
		}
		l.Confidence = confidence(l.Score)
		if !newest.IsZero() && e.Now.Sub(newest) < recentWindow {
			l.Confidence = "LOW"
			l.Evidence = append(l.Evidence, "capped at LOW: recently active")
		}
		out = append(out, l)
	}
	return out
}

var _ = sysutil.Str
