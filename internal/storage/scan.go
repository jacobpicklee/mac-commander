package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"maccommander/internal/sysutil"
)

// row is one storage_items row before it is written.
type row struct {
	Cat       string
	Path      string
	Bytes     int64
	Files     int64
	MTimeMs   int64
	Tier      string
	Protected bool
	Denied    string
	Partial   bool
}

// scan is one measurement pass.
type scan struct {
	a        *Analyzer
	ctx      context.Context
	id       int64
	home     string
	force    bool
	deadline time.Time // whole-scan budget (STO-05: 120 s)
	catEnd   time.Time // per-category budget (30 s)
	skip     []string
	rows     []row
	measured map[string]bool // category ids that produced rows
	paused   bool
}

const (
	scanBudget = 120 * time.Second
	catBudget  = 30 * time.Second
)

func (sc *scan) now() time.Time { return sc.a.now() }

// size measures path, using the size cache (STO-07) unless forced.
func (sc *scan) size(path string) (r sysutil.WalkResult, ok bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return r, false
	}
	mt := fi.ModTime().UnixMilli()
	if !sc.force {
		var b, m, at int64
		err := sc.a.d.DB.R.QueryRowContext(sc.ctx, `SELECT bytes, dir_mtime_ms, scanned_at FROM storage_size_cache WHERE path=?`, path).Scan(&b, &m, &at)
		if err == nil && m == mt {
			age := sc.now().Sub(time.UnixMilli(at))
			if age < 24*time.Hour || (b > 1<<30 && age < 7*24*time.Hour) {
				return sysutil.WalkResult{Bytes: b, Files: 0}, true
			}
		}
	}
	dl := sc.catEnd
	if sc.deadline.Before(dl) {
		dl = sc.deadline
	}
	r, err = sysutil.DirSize(sc.ctx, path, sysutil.WalkOpt{Deadline: dl, Skip: sc.skip})
	if err != nil {
		return r, false
	}
	if !r.Partial && len(path) <= 1024 {
		_, _ = sc.a.d.DB.W.ExecContext(sc.ctx, `INSERT INTO storage_size_cache(path,bytes,dir_mtime_ms,scanned_at) VALUES(?,?,?,?)
			ON CONFLICT(path) DO UPDATE SET bytes=excluded.bytes, dir_mtime_ms=excluded.dir_mtime_ms, scanned_at=excluded.scanned_at`,
			path, r.Bytes, mt, sc.now().UnixMilli())
	}
	return r, true
}

// add measures path and records it under cat. Missing paths are ignored.
func (sc *scan) add(cat, path, tier string) *row {
	if sc.ctx.Err() != nil {
		return nil
	}
	if len(path) > 1024 {
		return nil
	}
	if Sensitive(path) {
		sc.rows = append(sc.rows, row{Cat: cat, Path: path, Denied: "sensitive_path"})
		return &sc.rows[len(sc.rows)-1]
	}
	r, ok := sc.size(path)
	if !ok {
		return nil
	}
	rw := row{Cat: cat, Path: path, Bytes: r.Bytes, Files: r.Files, Tier: tier, Partial: r.Partial}
	if fi, err := os.Lstat(path); err == nil {
		rw.MTimeMs = fi.ModTime().UnixMilli()
	}
	if r.Denied > 0 && r.Bytes == 0 {
		rw.Denied = "needs_full_disk_access"
	}
	sc.rows = append(sc.rows, rw)
	return &sc.rows[len(sc.rows)-1]
}

// children measures every entry of dir that passes keep, under cat.
func (sc *scan) children(cat, dir, tier string, keep func(name string) bool) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if keep != nil && !keep(e.Name()) {
			continue
		}
		if sc.ctx.Err() != nil || time.Now().After(sc.catEnd) || time.Now().After(sc.deadline) {
			return
		}
		sc.add(cat, filepath.Join(dir, e.Name()), tier)
	}
}

func (sc *scan) p(parts ...string) string {
	return filepath.Join(append([]string{sc.home}, parts...)...)
}

// run measures every category in order, flushing rows in batches of 200 (STO-06).
func (sc *scan) run() {
	cache := sc.p("Library", "Caches")
	cacheOwned := map[string]bool{"Homebrew": true, "go-build": true, "cargo-xwin": true, "pip": true, "pypoetry": true, "Yarn": true, "gopls": false}
	leftovers := sc.leftoverPaths()
	steps := []struct {
		id string
		fn func()
	}{
		{"pkg_brew", func() { sc.add("pkg_brew", filepath.Join(cache, "Homebrew"), "T1") }},
		{"pkg_go_build", func() {
			sc.add("pkg_go_build", filepath.Join(cache, "go-build"), "T2")
			sc.add("pkg_go_build", sc.p("go", "pkg", "mod"), "T2")
		}},
		{"pkg_cargo", func() {
			for _, d := range []string{sc.p(".cargo", "registry", "cache"), sc.p(".cargo", "registry", "src"), sc.p(".cargo", "git"), filepath.Join(cache, "cargo-xwin")} {
				sc.add("pkg_cargo", d, "T2")
			}
		}},
		{"pkg_bun", func() { sc.add("pkg_bun", sc.p(".bun", "install", "cache"), "T2") }},
		{"pkg_uv", func() { sc.add("pkg_uv", sc.p(".cache", "uv"), "T2") }},
		{"pkg_pip", func() {
			sc.add("pkg_pip", filepath.Join(cache, "pip"), "T2")
			sc.add("pkg_pip", filepath.Join(cache, "pypoetry"), "T2")
		}},
		{"pkg_npm", func() { sc.add("pkg_npm", sc.p(".npm", "_cacache"), "T2") }},
		{"pkg_pnpm", func() {
			sc.add("pkg_pnpm", sc.p("Library", "pnpm", "store"), "T2")
			sc.add("pkg_pnpm", sc.p(".local", "share", "pnpm", "store"), "T2")
		}},
		{"pkg_yarn", func() { sc.add("pkg_yarn", filepath.Join(cache, "Yarn"), "T2") }},
		{"user_caches", func() {
			sc.children("user_caches", cache, "T1", func(n string) bool {
				l := strings.ToLower(n)
				if strings.HasPrefix(n, ".") || strings.HasPrefix(l, "com.apple.") || cacheOwned[n] || l == "cloudkit" || l == "geoservices" ||
					l == "familycircle" || l == "familycircled" || leftovers[filepath.Join(cache, n)] {
					return false
				}
				return true
			})
			for i := range sc.rows { // dev tools re-download these: T2
				if sc.rows[i].Cat == "user_caches" && (sc.rows[i].Path == filepath.Join(cache, "ms-playwright")) {
					sc.rows[i].Tier = "T2"
				}
			}
		}},
		{"dev_xcode_derived_data", func() { sc.add("dev_xcode_derived_data", sc.p("Library", "Developer", "Xcode", "DerivedData"), "T1") }},
		{"dev_xcode_archives", func() { sc.add("dev_xcode_archives", sc.p("Library", "Developer", "Xcode", "Archives"), "T2") }},
		{"dev_xcode_device_support", func() {
			sc.add("dev_xcode_device_support", sc.p("Library", "Developer", "Xcode", "iOS DeviceSupport"), "T1")
		}},
		{"dev_sim_unavailable", func() { sc.add("dev_sim_unavailable", sc.p("Library", "Developer", "CoreSimulator"), "T1") }},
		{"app_leftovers", sc.appLeftovers},
		{"container_prune", func() {
			if g, _ := filepath.Glob(sc.p("Library", "Group Containers", "*.dev.orbstack")); len(g) > 0 {
				for _, d := range g {
					sc.add("container_prune", d, "T2")
				}
			}
		}},
		{"ml_models", func() {
			for _, d := range []string{sc.p(".cache", "huggingface", "hub"), sc.p(".ollama", "models"), sc.p(".lmstudio", "models")} {
				sc.children("ml_models", d, "T2", nil)
			}
		}},
		{"trash", sc.trash},
		{"old_installers", sc.oldInstallers},
		{"large_old_files", sc.largeOldFiles},
		{"ios_backups", func() {
			dir := sc.p("Library", "Application Support", "MobileSync", "Backup")
			if _, err := os.Stat(dir); err == nil {
				if !probeReadable(dir) {
					sc.rows = append(sc.rows, row{Cat: "ios_backups", Path: dir, Denied: "needs_full_disk_access"})
					return
				}
				sc.children("ios_backups", dir, "T2", nil)
			}
		}},
		{"apfs_snapshots", sc.snapshots},
		{"mail_attachments", func() {
			for _, n := range []string{"Mail", "Messages"} { // report only, never read (SPEC §10.1)
				if _, err := os.Lstat(sc.p("Library", n)); err == nil {
					sc.rows = append(sc.rows, row{Cat: "mail_attachments", Path: sc.p("Library", n), Denied: "sensitive_path"})
				}
			}
		}},
		{"system_data", sc.systemData},
	}
	for _, st := range steps {
		if len(sc.a.Only) > 0 && !contains(sc.a.Only, st.id) {
			continue
		}
		if sc.ctx.Err() != nil || time.Now().After(sc.deadline) {
			break
		}
		if sc.a.underPressure() { // STO-05: pause and record the position
			sc.paused = true
			break
		}
		sc.catEnd = time.Now().Add(catBudget)
		before := len(sc.rows)
		st.fn()
		if len(sc.rows) > before {
			sc.measured[st.id] = true
		}
		sc.flush()
	}
	sc.flush()
}

func (sc *scan) flush() {
	if len(sc.rows) == 0 {
		return
	}
	for start := 0; start < len(sc.rows); start += 200 {
		end := start + 200
		if end > len(sc.rows) {
			end = len(sc.rows)
		}
		tx, err := sc.a.d.DB.W.BeginTx(sc.ctx, nil)
		if err != nil {
			break
		}
		for _, r := range sc.rows[start:end] {
			var tier, denied, mt any
			if r.Tier != "" {
				tier = r.Tier
			}
			if r.Denied != "" {
				denied = r.Denied
			}
			if r.MTimeMs != 0 {
				mt = r.MTimeMs
			}
			if _, err := tx.ExecContext(sc.ctx, `INSERT INTO storage_items(scan_id,category,path,bytes,files,mtime_ms,clean_tier,protected,denied) VALUES(?,?,?,?,?,?,?,?,?)`,
				sc.id, r.Cat, r.Path, r.Bytes, r.Files, mt, tier, b2i(r.Protected), denied); err != nil {
				_ = tx.Rollback()
				sc.rows = sc.rows[:0]
				return
			}
		}
		_ = tx.Commit()
	}
	sc.rows = sc.rows[:0]
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// probeReadable lists dir with a short timeout so a TCC prompt cannot hang the scan (§7.4).
func probeReadable(dir string) bool {
	done := make(chan bool, 1)
	go func() {
		f, err := os.Open(dir)
		if err != nil {
			done <- false
			return
		}
		_, err = f.Readdirnames(1)
		f.Close()
		done <- err == nil || errors.Is(err, os.ErrNotExist) || err.Error() == "EOF"
	}()
	select {
	case ok := <-done:
		return ok
	case <-time.After(3 * time.Second):
		return false
	}
}

// ---- individual categories ----

// leftoverPaths are the paths already reported by app_leftovers, so each byte counts once.
func (sc *scan) leftoverPaths() map[string]bool {
	out := map[string]bool{}
	rows, err := sc.a.d.DB.R.QueryContext(sc.ctx, `SELECT paths_json FROM leftovers WHERE state='active' AND confidence IN ('HIGH','MEDIUM') AND kind <> 'dev_cache'`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var pj string
		var ps []string
		if rows.Scan(&pj) == nil && json.Unmarshal([]byte(pj), &ps) == nil {
			for _, p := range ps {
				out[p] = true
			}
		}
	}
	return out
}

func (sc *scan) appLeftovers() {
	for p := range sc.leftoverPaths() {
		if strings.HasPrefix(p, sc.home) || strings.HasPrefix(p, "/Users/Shared") {
			if strings.HasSuffix(p, ".plist") {
				continue // preference files are corroboration only
			}
			sc.add("app_leftovers", p, "T2")
		}
	}
}

func (sc *scan) trash() {
	dir := sc.p(".Trash")
	if _, err := os.Lstat(dir); err != nil {
		return
	}
	if !probeReadable(dir) {
		sc.rows = append(sc.rows, row{Cat: "trash", Path: dir, Denied: "needs_full_disk_access"})
		return
	}
	sc.add("trash", dir, "T2")
}

func (sc *scan) oldInstallers() {
	if sc.a.SkipProtectedFolders {
		return
	}
	dir := sc.p("Downloads")
	// A process-group-killed probe, because a consent prompt can hang instead of failing (§7.4).
	r := sysutil.Run(sc.ctx, sysutil.Cmd{Name: "/usr/bin/find", Args: []string{dir, "-maxdepth", "1", "-type", "f", "-mtime", "+" + strconv.Itoa(sc.a.d.Cfg.Storage.OldInstallerDays),
		"(", "-name", "*.dmg", "-o", "-name", "*.pkg", "-o", "-name", "*.zip", "-o", "-name", "*.iso", ")"}, Timeout: 8 * time.Second})
	if r.TimedOut {
		sc.rows = append(sc.rows, row{Cat: "old_installers", Path: dir, Denied: "permission_prompt_may_be_pending"})
		return
	}
	for _, ln := range strings.Split(string(r.Out), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			sc.add("old_installers", ln, "T2")
		}
	}
}

func (sc *scan) largeOldFiles() {
	days := sc.a.d.Cfg.Storage.LargeFileIdleDays
	min := int64(sc.a.d.Cfg.Storage.LargeFileMinGB) << 30
	q := "kMDItemFSSize > " + strconv.FormatInt(min, 10) + " && kMDItemFSContentChangeDate < $time.today(-" + strconv.Itoa(days) + ")"
	r := sysutil.Run(sc.ctx, sysutil.Cmd{Name: "/usr/bin/mdfind", Args: []string{"-onlyin", sc.home, q}, Timeout: 15 * time.Second})
	if r.TimedOut {
		sc.rows = append(sc.rows, row{Cat: "large_old_files", Path: sc.home, Denied: "timed_out"})
		return
	}
	lib := sc.p("Library") + "/"
	n := 0
	for _, ln := range strings.Split(string(r.Out), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, lib) || strings.Contains(ln, "/.t3/") || strings.Contains(ln, "/node_modules/") ||
			strings.Contains(ln, "/target/") || strings.Contains(ln, "/.Trash/") || Sensitive(ln) {
			continue
		}
		if n++; n > 100 {
			break
		}
		fi, err := os.Lstat(ln)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		rw := row{Cat: "large_old_files", Path: ln, Bytes: allocated(fi), Files: 1, MTimeMs: fi.ModTime().UnixMilli(), Tier: "T2"}
		sc.rows = append(sc.rows, rw)
	}
}

func allocated(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return fi.Size()
}

func (sc *scan) snapshots() {
	r := sysutil.Run(sc.ctx, sysutil.Cmd{Name: "/usr/bin/tmutil", Args: []string{"listlocalsnapshots", "/"}, Timeout: 10 * time.Second})
	for _, ln := range strings.Split(string(r.Out), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "com.apple.TimeMachine.") {
			sc.rows = append(sc.rows, row{Cat: "apfs_snapshots", Path: ln, Tier: "T2", Protected: false})
		}
	}
}

// systemData explains what sits in the Data volume where it can be measured without root (§7.5).
func (sc *scan) systemData() {
	lib := sc.p("Library")
	if ents, err := os.ReadDir(lib); err == nil {
		for _, e := range ents {
			if sc.ctx.Err() != nil || time.Now().After(sc.catEnd) {
				break
			}
			if strings.HasPrefix(e.Name(), ".") || !e.IsDir() {
				continue
			}
			sc.add("system_data", filepath.Join(lib, e.Name()), "")
		}
	}
	sc.add("system_data", "/Library", "")
	if t := filepath.Dir(strings.TrimSuffix(os.TempDir(), "/")); strings.HasPrefix(t, "/var/folders") || strings.HasPrefix(t, "/private/var/folders") {
		sc.add("system_data", t, "")
	}
	if v, err := unix.SysctlRaw("vm.swapusage"); err == nil && len(v) >= 24 {
		// struct xsw_usage { u64 total; u64 avail; u64 used; ... }
		used := int64(leU64(v[16:24]))
		sc.rows = append(sc.rows, row{Cat: "system_data", Path: "/private/var/vm (swap)", Bytes: used})
	}
}

func leU64(b []byte) uint64 {
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}

var _ = sql.ErrNoRows
var _ = sort.Strings
