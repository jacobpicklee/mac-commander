package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"maccommander/internal/sysutil"
)

// StartupItem is one launchd plist or privileged helper (observe.md §3.4).
type StartupItem struct {
	Key             string   `json:"key"`
	Label           string   `json:"label"`
	Source          string   `json:"source"` // user_agent | global_agent | daemon | helper
	Path            string   `json:"path"`
	Program         string   `json:"program,omitempty"`
	Args            []string `json:"args,omitempty"`
	Script          string   `json:"script,omitempty"`
	RunAtLoad       bool     `json:"run_at_load,omitempty"`
	KeepAlive       bool     `json:"keep_alive,omitempty"`
	WorkDir         string   `json:"working_directory,omitempty"`
	AssocIDs        []string `json:"associated_bundle_ids,omitempty"`
	StartInterval   int      `json:"start_interval,omitempty"`
	WatchPaths      []string `json:"watch_paths,omitempty"`
	Sockets         []string `json:"sockets,omitempty"`
	PlistHash       string   `json:"plist_hash,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	OwnerUID        int      `json:"owner_uid"`
	MTime           string   `json:"mtime,omitempty"`
	PlistUnreadable bool     `json:"plist_unreadable,omitempty"`

	// Runtime (launchctl print) — volatile.
	State     string `json:"state,omitempty"`
	PID       int    `json:"pid,omitempty"`
	Runs      int    `json:"runs,omitempty"`
	LastExit  *int   `json:"last_exit,omitempty"`
	LastExitS string `json:"last_exit_text,omitempty"`
	CrashLoop bool   `json:"crash_loop,omitempty"`

	// Orphan check inputs (§3.4).
	ProgramExists  bool     `json:"program_exists"`
	OwnerApp       string   `json:"owner_app,omitempty"`
	OwnerIDs       []string `json:"owner_ids,omitempty"`
	OwnerInstalled bool     `json:"owner_installed"`
	Privileged     bool     `json:"privileged,omitempty"`

	mtime time.Time
}

var interpreters = map[string]bool{"sh": true, "bash": true, "zsh": true, "env": true, "bun": true, "node": true, "python": true, "python3": true, "perl": true, "ruby": true, "osascript": true, "dash": true, "fish": true}

// launchRuntime is what `launchctl print` told us.
type launchRuntime struct {
	Found     bool
	State     string
	Program   string
	PID       int
	Runs      int
	LastExit  *int
	LastExitS string
}

// parseLaunchctlPrint reads the top-level (one tab) lines of `launchctl print`.
func parseLaunchctlPrint(txt string) launchRuntime {
	var r launchRuntime
	for _, ln := range strings.Split(txt, "\n") {
		if !strings.HasPrefix(ln, "\t") || strings.HasPrefix(ln, "\t\t") {
			continue
		}
		t := strings.TrimSpace(ln)
		k, v, ok := strings.Cut(t, " = ")
		if !ok {
			continue
		}
		switch k {
		case "state":
			r.State, r.Found = v, true
		case "program":
			r.Program = v
		case "pid":
			r.PID, _ = strconv.Atoi(v)
		case "runs":
			r.Runs, _ = strconv.Atoi(v)
		case "last exit code":
			r.LastExitS = v
			if n, err := strconv.Atoi(strings.SplitN(v, ":", 2)[0]); err == nil {
				r.LastExit = &n
			}
		}
	}
	return r
}

var reIdent = regexp.MustCompile(`identifier\s+"?([A-Za-z0-9._-]+)"?`)

// helperOwners reads SMAuthorizedClients from the helper's embedded Info.plist.
func helperOwners(ctx context.Context, bin string) []string {
	r := run(ctx, 5*time.Second, "/bin/launchctl", "plist", "__TEXT,__info_plist", bin)
	txt := string(r.Out)
	i := strings.Index(txt, "SMAuthorizedClients")
	if i < 0 {
		return nil
	}
	var out []string
	for _, m := range reIdent.FindAllStringSubmatch(txt[i:], -1) {
		out = append(out, m[1])
	}
	return out
}

func (s *Scanner) launchctl(ctx context.Context, source, label string) launchRuntime {
	domain := "system/" + label
	if source == "user_agent" || source == "global_agent" {
		domain = fmt.Sprintf("gui/%d/%s", os.Getuid(), label)
	}
	r := run(ctx, 4*time.Second, "/bin/launchctl", "print", domain)
	if r.TimedOut || r.Err != nil {
		return launchRuntime{}
	}
	return parseLaunchctlPrint(string(r.Out))
}

// collectStartup scans the plist folders and helper directory (observe.md §3.4).
func (s *Scanner) collectStartup(ctx context.Context) ([]StartupItem, error) {
	ix := s.index(ctx)
	home := s.d.Paths.Home
	roots := []struct{ dir, source string }{
		{filepath.Join(home, "Library", "LaunchAgents"), "user_agent"},
		{"/Library/LaunchAgents", "global_agent"},
		{"/Library/LaunchDaemons", "daemon"},
	}
	var items []StartupItem
	referenced := map[string]bool{}
	for _, root := range roots {
		ents, err := os.ReadDir(root.dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !strings.HasSuffix(e.Name(), ".plist") || e.IsDir() {
				continue
			}
			it := s.readStartupPlist(ctx, filepath.Join(root.dir, e.Name()), root.source, ix)
			if it.Program != "" {
				referenced[it.Program] = true
			}
			items = append(items, it)
		}
	}
	if ents, err := os.ReadDir("/Library/PrivilegedHelperTools"); err == nil {
		for _, e := range ents {
			p := filepath.Join("/Library/PrivilegedHelperTools", e.Name())
			if e.IsDir() || referenced[p] {
				continue
			}
			it := StartupItem{Key: "helper:" + e.Name(), Label: e.Name(), Source: "helper", Path: p, Program: p, ProgramExists: true, Privileged: true}
			if fi, err := os.Lstat(p); err == nil {
				fillFileMeta(&it, fi)
			}
			it.OwnerIDs = helperOwners(ctx, p)
			finishOwner(&it, ix)
			items = append(items, it)
		}
	}
	return items, nil
}

func fillFileMeta(it *StartupItem, fi os.FileInfo) {
	it.Mode = fmt.Sprintf("%04o", fi.Mode().Perm())
	it.mtime = fi.ModTime()
	it.MTime = fi.ModTime().UTC().Format(time.RFC3339)
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		it.OwnerUID = int(st.Uid)
	}
}

func (s *Scanner) readStartupPlist(ctx context.Context, path, source string, ix *installedIndex) StartupItem {
	base := strings.TrimSuffix(filepath.Base(path), ".plist")
	it := StartupItem{Key: base, Label: base, Source: source, Path: path, Privileged: source == "daemon"}
	if fi, err := os.Stat(path); err == nil {
		fillFileMeta(&it, fi)
	}
	var plist map[string]any
	b, err := os.ReadFile(path)
	if err == nil {
		sum := sha256.Sum256(b)
		it.PlistHash = hex.EncodeToString(sum[:8])
		plist, err = sysutil.ParsePlistDict(b)
	}
	if err != nil {
		it.PlistUnreadable = true
	}
	if plist != nil {
		if l := sysutil.Str(plist, "Label"); l != "" {
			it.Label, it.Key = l, l
		}
		it.Program = sysutil.Str(plist, "Program")
		for _, a := range sysutil.Arr(plist, "ProgramArguments") {
			if str, ok := a.(string); ok {
				it.Args = append(it.Args, str)
			}
		}
		if it.Program == "" && len(it.Args) > 0 {
			it.Program = it.Args[0]
		}
		it.RunAtLoad = sysutil.Bool(plist, "RunAtLoad")
		switch ka := plist["KeepAlive"].(type) {
		case bool:
			it.KeepAlive = ka
		case map[string]any:
			it.KeepAlive = true
		}
		it.WorkDir = sysutil.Str(plist, "WorkingDirectory")
		for _, a := range sysutil.Arr(plist, "AssociatedBundleIdentifiers") {
			if str, ok := a.(string); ok {
				it.AssocIDs = append(it.AssocIDs, str)
			}
		}
		it.StartInterval = int(sysutil.Int(plist, "StartInterval"))
		for _, a := range sysutil.Arr(plist, "WatchPaths") {
			if str, ok := a.(string); ok {
				it.WatchPaths = append(it.WatchPaths, str)
			}
		}
		for k := range sysutil.Dict(plist, "Sockets") { // names only
			it.Sockets = append(it.Sockets, k)
		}
		sortStrings(it.Sockets)
		if base := filepath.Base(it.Program); interpreters[base] {
			for _, a := range it.Args[min(1, len(it.Args)):] {
				if strings.HasPrefix(a, "/") {
					it.Script = a
					break
				}
			}
		}
	}
	// Runtime state; works unprivileged even when the plist is unreadable (NordVPN helper).
	rt := s.launchctl(ctx, source, it.Label)
	it.State, it.PID, it.Runs, it.LastExit, it.LastExitS = rt.State, rt.PID, rt.Runs, rt.LastExit, rt.LastExitS
	if it.Program == "" {
		it.Program = rt.Program
	}
	if strings.HasPrefix(it.State, "spawn scheduled") && it.LastExit != nil && *it.LastExit != 0 {
		it.CrashLoop = true
	}
	it.ProgramExists = it.Program != "" && fileExists(it.Program) && (it.Script == "" || fileExists(it.Script))

	// Owner: associated ids, the app containing the program, a helper's SMAuthorizedClients, the label.
	it.OwnerIDs = append(it.OwnerIDs, it.AssocIDs...)
	if app := enclosingApp(it.Program); app != "" {
		if pl, err := readInfoPlist(app); err == nil {
			if id := sysutil.Str(pl, "CFBundleIdentifier"); id != "" {
				it.OwnerIDs = append(it.OwnerIDs, id)
			}
		}
		it.OwnerApp = app
	}
	if strings.HasPrefix(it.Program, "/Library/PrivilegedHelperTools/") && it.ProgramExists {
		it.OwnerIDs = append(it.OwnerIDs, helperOwners(ctx, it.Program)...)
	}
	it.OwnerIDs = append(it.OwnerIDs, it.Label)
	finishOwner(&it, ix)
	return it
}

func finishOwner(it *StartupItem, ix *installedIndex) {
	seen := map[string]bool{}
	var ids []string
	for _, id := range it.OwnerIDs {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		ids = []string{it.Label}
	}
	it.OwnerIDs = ids
	for _, id := range ids {
		if ix.hasBundle(id) {
			it.OwnerInstalled = true
		}
	}
	if it.OwnerApp != "" && fileExists(it.OwnerApp) {
		it.OwnerInstalled = true
	}
}

func enclosingApp(p string) string {
	if i := strings.Index(p, ".app/"); i >= 0 {
		return p[:i+4]
	}
	return ""
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
