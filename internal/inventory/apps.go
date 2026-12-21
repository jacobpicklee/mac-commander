package inventory

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"maccommander/internal/sysutil"
)

type appInfo struct {
	Key        string `json:"key"`
	BundleID   string `json:"bundle_id"`
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	Build      string `json:"build,omitempty"`
	Path       string `json:"path"`
	System     bool   `json:"system,omitempty"`
	Source     string `json:"source"`
	TeamID     string `json:"team_id,omitempty"`
	Signer     string `json:"signer,omitempty"`
	Unsigned   bool   `json:"unsigned,omitempty"`
	Writable   bool   `json:"unexpected_location,omitempty"` // IV-07
	SizeBytes  int64  `json:"size_bytes,omitempty"`
	LastUsed   string `json:"last_used,omitempty"`
	Quarantine bool   `json:"quarantine,omitempty"`
}

type codesignInfo struct {
	stamp    int64
	team     string
	signer   string
	unsigned bool
}

// installedIndex is the "installed-owner universe" of observe.md §4.1, built from the apps scan.
type installedIndex struct {
	bundleIDs map[string]bool // lower-cased
	names     map[string]bool // normalized
	teamIDs   map[string]bool
	vendors   map[string]bool // first two bundle-id labels of installed non-system apps
	apps      []indexApp
}

type indexApp struct {
	Norm, Display, Path, BundleID string
	System                        bool
}

func normalize(s string) string {
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".app")
	var b strings.Builder
	for _, r := range s {
		switch r {
		case ' ', '-', '_', '.':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func newIndex(apps []appInfo) *installedIndex {
	ix := &installedIndex{bundleIDs: map[string]bool{}, names: map[string]bool{}, teamIDs: map[string]bool{}, vendors: map[string]bool{}}
	for _, a := range apps {
		if !a.System {
			if vk := vendorKey(a.BundleID); vk != "" {
				ix.vendors[vk] = true
			}
		}
		if a.BundleID != "" {
			ix.bundleIDs[strings.ToLower(a.BundleID)] = true
		}
		if a.TeamID != "" {
			ix.teamIDs[a.TeamID] = true
		}
		base := strings.TrimSuffix(filepath.Base(a.Path), ".app")
		for _, n := range []string{base, a.Name} {
			if n != "" {
				ix.names[normalize(n)] = true
			}
		}
		ix.apps = append(ix.apps, indexApp{Norm: normalize(base), Display: base, Path: a.Path, BundleID: a.BundleID, System: a.System})
	}
	return ix
}

// hasBundle reports whether id, or an id that is its dot-prefix or extension, is installed.
func (ix *installedIndex) hasBundle(id string) bool {
	id = strings.ToLower(id)
	if ix.bundleIDs[id] {
		return true
	}
	for b := range ix.bundleIDs {
		if strings.HasPrefix(id, b+".") || strings.HasPrefix(b, id+".") {
			return true
		}
	}
	return false
}

func (s *Scanner) index(ctx context.Context) *installedIndex {
	s.mu.Lock()
	ix := s.idx
	s.mu.Unlock()
	if ix != nil {
		return ix
	}
	// Load from the newest stored apps snapshot; scan if there is none.
	var body string
	if err := s.d.DB.R.QueryRowContext(ctx, `SELECT body FROM inventory_snapshots WHERE section='apps' AND body IS NOT NULL ORDER BY ts DESC LIMIT 1`).Scan(&body); err == nil {
		var doc struct {
			Items []appInfo `json:"items"`
		}
		if jsonUnmarshal([]byte(body), &doc) == nil && len(doc.Items) > 0 {
			ix = newIndex(doc.Items)
		}
	}
	if ix == nil {
		apps, err := s.collectApps(ctx)
		if err != nil {
			return newIndex(nil)
		}
		ix = newIndex(apps)
	}
	s.mu.Lock()
	s.idx = ix
	s.mu.Unlock()
	return ix
}

// findApps lists .app bundles below root without descending into bundles (bounded).
func findApps(root string, maxDepth int, out map[string]bool) {
	var walk func(dir string, depth int)
	count := 0
	walk = func(dir string, depth int) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			if count++; count > 4000 {
				return
			}
			p := filepath.Join(dir, e.Name())
			if strings.HasSuffix(e.Name(), ".app") {
				if e.IsDir() {
					out[p] = true
				}
				continue
			}
			if e.IsDir() && depth < maxDepth && !strings.HasPrefix(e.Name(), ".") {
				walk(p, depth+1)
			}
		}
	}
	walk(root, 1)
}

func isSystemPath(p string) bool {
	return strings.HasPrefix(p, "/System/") || strings.HasPrefix(p, "/Library/Apple/") || strings.HasPrefix(p, "/usr/")
}

var launcherLibs = []string{"Steam", "Jagex Launcher", "Battle.net", "Riot Games", "Origin", "Electronic Arts", "CurseForge", "PrismLauncher", "PolyMC"}

func (s *Scanner) discoverApps(ctx context.Context) map[string]bool {
	paths := map[string]bool{}
	home := s.d.Paths.Home
	findApps("/Applications", 2, paths)
	findApps(filepath.Join(home, "Applications"), 2, paths)
	findApps("/System/Applications", 2, paths)
	findApps("/Users/Shared", 4, paths)
	// Self-contained launchers keep the app inside their data folder (Toontown, Corporate Clash).
	as := filepath.Join(home, "Library", "Application Support")
	if ents, err := os.ReadDir(as); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				findApps(filepath.Join(as, e.Name()), 1, paths)
			}
		}
	}
	findApps(filepath.Join(as, "Steam", "steamapps", "common"), 4, paths)
	findApps(filepath.Join(as, "Jagex Launcher", "Games"), 4, paths)
	// Spotlight as a cross-check (observe.md §3.3).
	r := run(ctx, 10*time.Second, "/usr/bin/mdfind", `kMDItemContentType == "com.apple.application-bundle"`)
	for _, ln := range strings.Split(string(r.Out), "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasSuffix(ln, ".app") || strings.Contains(ln, ".app/") || strings.Contains(ln, "/.Trash/") ||
			strings.Contains(ln, "/Contents/") || strings.Contains(ln, ".framework/") || strings.Contains(ln, ".AppBundle/") || strings.HasPrefix(ln, "/private/") || strings.HasPrefix(ln, "/Library/Developer/") || strings.Contains(ln, "/Library/Developer/") {
			continue
		}
		if isSystemPath(ln) && !strings.HasPrefix(ln, "/System/Applications/") {
			continue
		}
		paths[ln] = true
	}
	return paths
}

var (
	reTeam      = regexp.MustCompile(`(?m)^TeamIdentifier=(\S+)`)
	reAuthority = regexp.MustCompile(`(?m)^Authority=(.+)$`)
)

func (s *Scanner) codesign(ctx context.Context, path string) codesignInfo {
	stamp := int64(0)
	for _, f := range []string{"Contents/_CodeSignature/CodeResources", "Contents/Info.plist"} {
		if fi, err := os.Stat(filepath.Join(path, f)); err == nil {
			stamp = fi.ModTime().UnixNano()
			break
		}
	}
	s.mu.Lock()
	c, ok := s.csCache[path]
	s.mu.Unlock()
	if ok && c.stamp == stamp {
		return c
	}
	r := sysutil.Run(ctx, sysutil.Cmd{Name: "/usr/bin/codesign", Args: []string{"-dvv", path}, Timeout: 10 * time.Second})
	c = codesignInfo{stamp: stamp}
	if r.TimedOut {
		return c // not cached: try again next time
	}
	txt := string(r.Stderr)
	if strings.Contains(txt, "not signed at all") {
		c.unsigned = true
	}
	if m := reTeam.FindStringSubmatch(txt); m != nil && m[1] != "not" {
		c.team = m[1]
	}
	if m := reAuthority.FindStringSubmatch(txt); m != nil {
		c.signer = strings.TrimSpace(m[1])
	}
	s.mu.Lock()
	s.csCache[path] = c
	s.mu.Unlock()
	return c
}

func (s *Scanner) bundleSize(ctx context.Context, path string) int64 {
	var stamp int64
	if fi, err := os.Stat(filepath.Join(path, "Contents", "Info.plist")); err == nil {
		stamp = fi.ModTime().UnixMilli()
	}
	var b, m int64
	err := s.d.DB.R.QueryRowContext(ctx, `SELECT bytes, dir_mtime_ms FROM storage_size_cache WHERE path=?`, path).Scan(&b, &m)
	if err == nil && m == stamp {
		return b
	}
	var res sysutil.WalkResult
	sysutil.InBackground(func() {
		res, _ = sysutil.DirSize(ctx, path, sysutil.WalkOpt{Deadline: time.Now().Add(20 * time.Second)})
	})
	if !res.Partial {
		_, _ = s.d.DB.W.ExecContext(ctx, `INSERT INTO storage_size_cache(path,bytes,dir_mtime_ms,scanned_at) VALUES(?,?,?,?)
			ON CONFLICT(path) DO UPDATE SET bytes=excluded.bytes, dir_mtime_ms=excluded.dir_mtime_ms, scanned_at=excluded.scanned_at`,
			path, res.Bytes, stamp, s.now().UnixMilli())
	}
	return res.Bytes
}

func readInfoPlist(path string) (map[string]any, error) {
	f := filepath.Join(path, "Contents", "Info.plist")
	fi, err := os.Stat(f)
	if err != nil {
		return nil, err
	}
	if fi.Size() > 4<<20 {
		return nil, os.ErrInvalid
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	return sysutil.ParsePlistDict(b)
}

// collectApps scans the app folders (observe.md §3.3) and refreshes the installed index.
func (s *Scanner) collectApps(ctx context.Context) ([]appInfo, error) {
	paths := s.discoverApps(ctx)
	_, caskApp := s.brewSnapshot(ctx)
	var apps []appInfo
	home := s.d.Paths.Home
	for _, p := range sortedKeys(paths) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pl, err := readInfoPlist(p)
		if err != nil {
			continue
		}
		a := appInfo{Path: p, BundleID: sysutil.Str(pl, "CFBundleIdentifier"), Version: sysutil.Str(pl, "CFBundleShortVersionString"), Build: sysutil.Str(pl, "CFBundleVersion")}
		a.Name = sysutil.Str(pl, "CFBundleDisplayName")
		if a.Name == "" {
			a.Name = sysutil.Str(pl, "CFBundleName")
		}
		if a.Name == "" {
			a.Name = strings.TrimSuffix(filepath.Base(p), ".app")
		}
		a.System = isSystemPath(p) || strings.HasPrefix(a.BundleID, "com.apple.")
		switch {
		case a.System:
			a.Source = "system"
		default:
			if _, err := os.Stat(filepath.Join(p, "Contents", "_MASReceipt", "receipt")); err == nil {
				a.Source = "app_store"
			} else if tok, ok := caskApp[filepath.Base(p)]; ok {
				a.Source = "cask:" + tok
			} else if lib := launcherOf(p, home); lib != "" {
				a.Source = "launcher:" + lib
			} else {
				a.Source = "direct"
			}
			a.Writable = strings.HasPrefix(p, "/Users/Shared/") || strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/private/tmp/")
			cs := s.codesign(ctx, p)
			a.TeamID, a.Signer, a.Unsigned = cs.team, cs.signer, cs.unsigned
			a.SizeBytes = s.bundleSize(ctx, p)
			if sz, err := unix.Getxattr(p, "com.apple.quarantine", nil); err == nil && sz > 0 {
				a.Quarantine = true
			}
		}
		apps = append(apps, a)
	}
	// Keys: the bundle id, or the path when the id is missing or shared by several copies.
	count := map[string]int{}
	for _, a := range apps {
		count[a.BundleID]++
	}
	for i := range apps {
		if apps[i].BundleID == "" || count[apps[i].BundleID] > 1 {
			apps[i].Key = apps[i].BundleID + "@" + apps[i].Path
		} else {
			apps[i].Key = apps[i].BundleID
		}
	}
	s.fillLastUsed(ctx, apps)
	ix := newIndex(apps)
	s.mu.Lock()
	s.idx = ix
	s.mu.Unlock()
	return apps, nil
}

func launcherOf(p, home string) string {
	as := filepath.Join(home, "Library", "Application Support") + "/"
	if strings.HasPrefix(p, as) {
		rest := strings.TrimPrefix(p, as)
		return strings.SplitN(rest, "/", 2)[0]
	}
	if strings.HasPrefix(p, "/Users/Shared/") {
		return strings.SplitN(strings.TrimPrefix(p, "/Users/Shared/"), "/", 2)[0]
	}
	return ""
}

// fillLastUsed asks Spotlight for kMDItemLastUsedDate of every non-system app in one call.
func (s *Scanner) fillLastUsed(ctx context.Context, apps []appInfo) {
	var idx []int
	args := []string{"-raw", "-name", "kMDItemLastUsedDate"}
	for i, a := range apps {
		if !a.System {
			idx = append(idx, i)
			args = append(args, a.Path)
		}
	}
	if len(idx) == 0 {
		return
	}
	r := run(ctx, 15*time.Second, "/usr/bin/mdls", args...)
	if r.Err != nil {
		return
	}
	vals := bytes.Split(r.Out, []byte{0})
	for n, i := range idx {
		if n >= len(vals) {
			break
		}
		v := strings.TrimSpace(string(vals[n]))
		if v == "" || v == "(null)" {
			continue
		}
		if t, err := time.Parse("2006-01-02 15:04:05 -0700", v); err == nil {
			apps[i].LastUsed = t.UTC().Format(time.RFC3339)
		}
	}
}

var _ = sql.ErrNoRows
var _ = sort.Strings
