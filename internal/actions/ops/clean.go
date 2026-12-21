package ops

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"maccommander/internal/actions"
	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// storage_clean (tools.md §3, observe.md §7). Resolve reads the latest reclaimable scan's
// rows for the asked categories (read-only, one scan's rows at most), checks every item
// against the category's allowlisted roots (STO-08, STO-09) and picks the clean method:
//
//   - delete_contents: regenerating caches; the folder's contents are removed with
//     unlinkat relative to a held descriptor, never following a symlink.
//   - tool: the tool's own clean command, argv from a fixed template (brew cleanup, go
//     clean, npm cache clean, …).
//   - trash: T2 user data (app_leftovers and the like), one Trash move per item.
//
// Report-only and container categories are refused (see notSupported).

// ItemID is the storage item id tools show (tools.md §1.8: "it_" + 8 hex, stable for one scan
// generation): a hash of the category and the path.
func ItemID(category, path string) string {
	h := sha256.Sum256([]byte(category + "\x00" + path))
	return "it_" + hex.EncodeToString(h[:4])
}

type cleanParams struct {
	CategoryIDs []string `json:"category_ids"`
	ItemIDs     []string `json:"item_ids"`
	DryRun      bool     `json:"dry_run"`
}

// cleanItem is one item's precondition (kind "dir" or "file") and its plan.
type cleanItem struct {
	ItemID   string   `json:"item_id"`
	Category string   `json:"category_id"`
	Tier     string   `json:"clean_tier,omitempty"`
	Method   string   `json:"method"` // delete_contents | tool | trash
	Argv     []string `json:"argv,omitempty"`
	ScanSize int64    `json:"scan_bytes"`
	Gated    bool     `json:"gated,omitempty"`
	ID       fileID   `json:"id"`
}

type excluded struct {
	ItemID string `json:"item_id"`
	Bytes  int64  `json:"bytes"`
	Reason string `json:"reason_code"`
}

type cleanPlan struct {
	ScanID   int64      `json:"scan_id"`
	Excluded []excluded `json:"excluded,omitempty"`
}

// gatedCats are refused while a protected build runs (U4, observe.md §7.3).
var gatedCats = map[string]bool{"pkg_go_build": true, "pkg_cargo": true, "pkg_bun": true, "pkg_uv": true, "pkg_pip": true,
	"pkg_npm": true, "pkg_pnpm": true, "pkg_yarn": true}

// needItems are categories where every item must be confirmed by id.
var needItems = map[string]bool{"app_leftovers": true, "ml_models": true, "large_old_files": true, "ios_backups": true}

// trashCats move items to the Trash.
var trashCats = map[string]bool{"app_leftovers": true, "dev_xcode_archives": true, "ml_models": true, "old_installers": true,
	"large_old_files": true, "ios_backups": true}

type cleanOp struct{ s *Set }

func (o *cleanOp) home(parts ...string) string {
	return filepath.Join(append([]string{o.s.homeCanon()}, parts...)...)
}

// roots are the allowlisted roots per category (STO-08), as canonical paths.
func (o *cleanOp) roots(cat string) []string {
	caches := o.home("Library", "Caches")
	switch cat {
	case "pkg_brew", "user_caches", "pkg_pip", "pkg_yarn":
		return []string{caches}
	case "pkg_go_build":
		return []string{filepath.Join(caches, "go-build"), o.home("go", "pkg", "mod")}
	case "pkg_cargo":
		return []string{o.home(".cargo", "registry"), o.home(".cargo", "git"), filepath.Join(caches, "cargo-xwin")}
	case "pkg_bun":
		return []string{o.home(".bun", "install", "cache")}
	case "pkg_uv":
		return []string{o.home(".cache", "uv")}
	case "pkg_npm":
		return []string{o.home(".npm")}
	case "pkg_pnpm":
		return []string{o.home("Library", "pnpm"), o.home(".local", "share", "pnpm", "store")}
	case "dev_xcode_derived_data":
		return []string{o.home("Library", "Developer", "Xcode", "DerivedData")}
	case "dev_xcode_archives":
		return []string{o.home("Library", "Developer", "Xcode", "Archives")}
	case "dev_xcode_device_support":
		return []string{o.home("Library", "Developer", "Xcode", "iOS DeviceSupport")}
	case "dev_sim_unavailable":
		return []string{o.home("Library", "Developer", "CoreSimulator")}
	case "app_leftovers":
		var out []string
		for _, n := range []string{"Application Support", "Caches", "Containers", "Group Containers", "Preferences", "Saved Application State", "HTTPStorages", "WebKit", "Logs"} {
			out = append(out, o.home("Library", n))
		}
		return append(out, o.home("Applications"), "/Users/Shared")
	case "ml_models":
		return []string{o.home(".cache", "huggingface", "hub"), o.home(".ollama", "models"), o.home(".lmstudio", "models")}
	case "old_installers":
		return []string{o.home("Downloads")}
	case "large_old_files":
		return []string{o.home()}
	case "ios_backups":
		return []string{o.home("Library", "Application Support", "MobileSync", "Backup")}
	}
	return nil
}

// neverClean are folders no category may touch (observe.md §7.3).
func (o *cleanOp) neverClean(p string) bool {
	for _, d := range []string{o.home(".t3"), o.home(".compainy"), o.home(".local", "bin"), o.home(".Trash"), o.home("Library", "Keychains")} {
		if within(p, d) {
			return true
		}
	}
	for _, c := range strings.Split(p, "/") {
		if c == "node_modules" || c == "target" {
			return true
		}
	}
	return false
}

// notSupported returns the refusal for a category that storage_clean never cleans.
func notSupported(cat string) *app.Refusal {
	switch cat {
	case "trash":
		return refuse("not_allowed", "", "Empty the Trash with trash_empty.", map[string]any{"reason_code": "storage.use_trash_empty"})
	case "apfs_snapshots":
		return refuse("not_allowed", "", "Local snapshots are deleted with privileged_run snapshot_delete.", map[string]any{"reason_code": "storage.use_privileged"})
	case "mail_attachments", "system_data":
		return refuse("not_allowed", "", "That category is report only.", map[string]any{"reason_code": "storage.report_only"})
	case "container_prune", "container_volumes":
		// Whether the docker CLI starts the OrbStack engine is unverified (observe.md §7.1).
		return refuse("not_supported", "", "Container data can't be cleaned safely yet.", map[string]any{"category_id": cat})
	}
	return nil
}

func (o *cleanOp) tool(name string) string {
	if v, ok := o.s.o.Tools[name]; ok {
		return v
	}
	if name == "brew" {
		return o.s.o.Brew
	}
	cands := []string{"/opt/homebrew/bin/" + name, "/usr/local/bin/" + name}
	switch name {
	case "go":
		cands = append(cands, "/usr/local/go/bin/go")
	case "bun":
		cands = append(cands, filepath.Join(o.s.o.Home, ".bun", "bin", "bun"))
	case "uv":
		cands = append(cands, filepath.Join(o.s.o.Home, ".local", "bin", "uv"), filepath.Join(o.s.o.Home, ".cargo", "bin", "uv"))
	case "xcrun":
		cands = []string{"/usr/bin/xcrun"}
	}
	// /usr/bin/pip3 is not used: without the developer tools it opens an install prompt.
	return firstExisting(cands...)
}

// method picks the clean method and argv for one item (observe.md §7.1).
func (o *cleanOp) method(cat, path string) (string, []string, string) {
	base := filepath.Base(path)
	toolOr := func(name string, args ...string) (string, []string, string) {
		if t := o.tool(name); t != "" {
			return "tool", append([]string{t}, args...), ""
		}
		return "delete_contents", nil, ""
	}
	switch cat {
	case "pkg_brew":
		return toolOr("brew", "cleanup", "--prune=all")
	case "pkg_go_build":
		if base == "mod" {
			if t := o.tool("go"); t != "" {
				return "tool", []string{t, "clean", "-modcache"}, ""
			}
			return "", nil, "tool_missing" // module cache files are read-only; only go clean removes them
		}
		return toolOr("go", "clean", "-cache")
	case "pkg_bun":
		return toolOr("bun", "pm", "cache", "rm")
	case "pkg_uv":
		return toolOr("uv", "cache", "prune")
	case "pkg_pip":
		if base == "pip" {
			return toolOr("pip3", "cache", "purge")
		}
		return "delete_contents", nil, ""
	case "pkg_npm":
		return toolOr("npm", "cache", "clean", "--force")
	case "pkg_pnpm":
		return toolOr("pnpm", "store", "prune")
	case "pkg_yarn":
		return toolOr("yarn", "cache", "clean")
	case "dev_sim_unavailable":
		t := o.tool("xcrun")
		if t == "" {
			return "", nil, "not_supported"
		}
		if r := runCmd(context.Background(), t, []string{"-f", "simctl"}, 10*time.Second); r.ExitCode != 0 {
			return "", nil, "not_supported"
		}
		return "tool", []string{t, "simctl", "delete", "unavailable"}, ""
	}
	if trashCats[cat] {
		return "trash", nil, ""
	}
	return "delete_contents", nil, ""
}

type scanRow struct {
	Path      string
	Bytes     int64
	Files     int64
	Tier      string
	Protected bool
	Denied    string
}

func (o *cleanOp) latestScan(ctx context.Context) (int64, bool) {
	var id int64
	err := o.s.d.DB.R.QueryRowContext(ctx, `SELECT id FROM storage_scans WHERE kind='reclaimable' AND state IN ('complete','paused') ORDER BY started_at DESC LIMIT 1`).Scan(&id)
	return id, err == nil
}

func (o *cleanOp) rows(ctx context.Context, scan int64, cat string) ([]scanRow, error) {
	rs, err := o.s.d.DB.R.QueryContext(ctx, `SELECT path, bytes, files, COALESCE(clean_tier,''), protected, COALESCE(denied,'') FROM storage_items WHERE scan_id=? AND category=? ORDER BY bytes DESC LIMIT 500`, scan, cat)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []scanRow
	for rs.Next() {
		var r scanRow
		var prot int
		if err := rs.Scan(&r.Path, &r.Bytes, &r.Files, &r.Tier, &prot, &r.Denied); err != nil {
			return nil, err
		}
		r.Protected = prot != 0
		out = append(out, r)
	}
	return out, rs.Err()
}

func (o *cleanOp) buildRunning() bool {
	return o.s.d.Protected != nil && o.s.d.Protected.BuildRunning()
}

func (o *cleanOp) Resolve(ctx context.Context, a *policy.Action) (actions.Display, *app.Refusal) {
	var p cleanParams
	if r := decode(a.Params, &p); r != nil {
		return actions.Display{}, r
	}
	if len(p.CategoryIDs) == 0 || len(p.CategoryIDs) > 10 {
		return actions.Display{}, invalid("category_ids must hold 1 to 10 categories.")
	}
	if o.s.d.DB == nil {
		return actions.Display{}, refuse("busy", "", "Storage data is not ready yet.", nil)
	}
	for _, c := range p.CategoryIDs {
		if r := notSupported(c); r != nil {
			return actions.Display{}, r
		}
		if o.roots(c) == nil {
			return actions.Display{}, invalid("Unknown category " + sanitize(c, 40) + ".")
		}
		if needItems[c] && len(p.ItemIDs) == 0 {
			return actions.Display{}, refuse("not_allowed", "", "This category needs item_ids, each confirmed by the owner.", map[string]any{"reason_code": "storage.needs_items"})
		}
	}
	scan, ok := o.latestScan(ctx)
	if !ok {
		return actions.Display{}, refuse("not_found", "", "There is no storage scan yet; run storage_reclaimable.", map[string]any{"what": "scan"})
	}
	want := map[string]bool{}
	for _, id := range p.ItemIDs {
		want[id] = true
	}
	found := map[string]bool{}
	a.Targets, a.Preconds, a.Impact = nil, nil, policy.Impact{}
	plan := cleanPlan{ScanID: scan}
	building := o.buildRunning()
	d := actions.Display{Label: "Clean storage", Argv: append([]string{"storage_clean"}, p.CategoryIDs...), Untrusted: map[string]string{}}
	var items []cleanItem
	trashN := 0
	for _, cat := range p.CategoryIDs {
		rows, err := o.rows(ctx, scan, cat)
		if err != nil {
			return actions.Display{}, refuse("busy", "", "Storage data can't be read right now.", nil)
		}
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetCategory, ID: cat})
		for _, r := range rows {
			iid := ItemID(cat, r.Path)
			if len(want) > 0 && !want[iid] {
				continue
			}
			found[iid] = true
			if r.Denied != "" {
				plan.Excluded = append(plan.Excluded, excluded{iid, r.Bytes, "UNAVAILABLE"})
				continue
			}
			if r.Protected {
				if len(want) > 0 {
					return actions.Display{}, refuse("protected", "PROTECTED", "That item is inside a protected project.", map[string]any{"reason_code": "PROTECTED", "entry": "item " + iid})
				}
				plan.Excluded = append(plan.Excluded, excluded{iid, r.Bytes, "PROTECTED"})
				continue
			}
			gated := gatedCats[cat] || (cat == "user_caches" && r.Tier == "T2")
			if gated && building {
				if len(want) > 0 {
					return actions.Display{}, refuse("protected", "PROTECTED_BUILD", "A protected build is using that cache right now. Try again when it finishes.",
						map[string]any{"reason_code": "PROTECTED_BUILD", "entry": "item " + iid})
				}
				plan.Excluded = append(plan.Excluded, excluded{iid, r.Bytes, "PROTECTED_BUILD"})
				continue
			}
			it, rr := o.item(ctx, cat, iid, r, gated)
			if rr != nil {
				if len(want) > 0 {
					return actions.Display{}, rr
				}
				code := rr.Code
				if rc, ok := rr.Details["reason_code"].(string); ok {
					code = rc
				}
				plan.Excluded = append(plan.Excluded, excluded{iid, r.Bytes, code})
				continue
			}
			items = append(items, it)
		}
	}
	for id := range want {
		if !found[id] {
			return actions.Display{}, refuse("not_found", "", "Unknown item_id; the scan may be stale. Re-run storage_reclaimable.", map[string]any{"what": "item_id"})
		}
	}
	if len(items) == 0 {
		return actions.Display{}, refuse("not_found", "", "Nothing in those categories can be cleaned now.", map[string]any{"what": "items", "excluded": len(plan.Excluded)})
	}
	for i, it := range items {
		kind := "file"
		if it.ID.Type == "dir" {
			kind = "dir"
		}
		a.Preconds = append(a.Preconds, precond(kind, it.ItemID, it))
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetPath, Path: it.ID.Path, ID: it.Category})
		a.Impact.Bytes += it.ScanSize
		if it.Method == "trash" {
			trashN++
		}
		d.Argv = append(d.Argv, it.ItemID)
		if i < 50 {
			d.Untrusted[it.ItemID] = sanitize(o.s.tildePath(it.ID.Path), 300)
		}
	}
	a.Preconds = append(a.Preconds, precond("plan", "storage_clean", plan))
	d.Identity = strings.Join(p.CategoryIDs, ", ")
	d.Detail = fmt.Sprintf("%d item(s) · %s", len(items), fmtBytes(a.Impact.Bytes))
	if len(plan.Excluded) > 0 {
		d.Detail += fmt.Sprintf(" · %d left out", len(plan.Excluded))
	}
	switch {
	case trashN == len(items):
		d.Impact = "moved to the Trash (Put Back works until it is emptied); frees no space until the Trash is emptied"
	case trashN == 0:
		d.Impact = "cache contents are deleted; they regenerate when needed"
	default:
		d.Impact = "caches are deleted (they regenerate); other items go to the Trash"
	}
	return d, nil
}

// item checks one scan row and captures its identity and method.
func (o *cleanOp) item(ctx context.Context, cat, iid string, r scanRow, gated bool) (cleanItem, *app.Refusal) {
	if !filepath.IsAbs(r.Path) {
		return cleanItem{}, refuse("not_allowed", "", "The item path is not absolute.", map[string]any{"reason_code": "storage.path"})
	}
	c, err := canonPath(r.Path)
	if err != nil {
		return cleanItem{}, refuse("not_found", "", "The item no longer exists.", map[string]any{"reason_code": "storage.gone"})
	}
	method, argv, why := o.method(cat, c)
	if why != "" {
		return cleanItem{}, refuse("not_supported", "", "That item can't be cleaned on this Mac.", map[string]any{"reason_code": why})
	}
	inRoot := false
	for _, root := range o.roots(cat) {
		if rc, err := canonDir(root); err == nil {
			root = rc
		}
		if within(c, root) && (method != "trash" || c != root) {
			inRoot = true
		}
	}
	if !inRoot || o.neverClean(c) {
		return cleanItem{}, refuse("t3_forbidden", "T3_PATH_SCOPE", "That path is outside the folders Commander may clean or move.", map[string]any{"reason_code": "T3_PATH_SCOPE"})
	}
	if method == "trash" {
		if _, rr := o.s.homeItem(c); rr != nil && !within(c, "/Users/Shared") {
			return cleanItem{}, rr
		}
		if cat == "app_leftovers" {
			if _, _, ok := o.s.leftoverOwner(ctx, r.Path); !ok {
				return cleanItem{}, refuse("not_found", "", "That leftover is no longer listed.", map[string]any{"reason_code": "storage.stale"})
			}
		}
	}
	id, err := lstatID(c)
	if err != nil {
		return cleanItem{}, refuse("not_found", "", "The item no longer exists.", map[string]any{"reason_code": "storage.gone"})
	}
	if id.Type == "symlink" && method != "trash" {
		return cleanItem{}, refuse("not_allowed", "", "The item is a symlink.", map[string]any{"reason_code": "storage.symlink"})
	}
	if id.UID != o.s.o.UID {
		return cleanItem{}, refuse("not_allowed", "", "The item is not owned by you; root-owned leftovers use privileged_run leftovers_quarantine.",
			map[string]any{"reason_code": "storage.use_privileged"})
	}
	id.Bytes, id.Entries = r.Bytes, r.Files
	return cleanItem{ItemID: iid, Category: cat, Tier: r.Tier, Method: method, Argv: argv, ScanSize: r.Bytes, Gated: gated, ID: id}, nil
}

func cleanItems(a *policy.Action) ([]cleanItem, error) {
	var out []cleanItem
	for _, p := range a.Preconds {
		if p.Kind != "file" && p.Kind != "dir" {
			continue
		}
		var it cleanItem
		if err := json.Unmarshal(p.Data, &it); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, nil
}

func (o *cleanOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	items, err := cleanItems(a)
	if err != nil || len(items) == 0 {
		return "STALE_FILE", "no recorded items"
	}
	building := o.buildRunning()
	for _, it := range items {
		if it.Gated && building {
			return "PROTECTED_BUILD", it.ItemID
		}
		if l := symlinkComponent(it.ID.Path); l != "" {
			return "STALE_FILE", it.ItemID + ": a folder on its path became a symlink"
		}
		if c, err := canonPath(it.ID.Path); err != nil || c != it.ID.Path {
			return "STALE_FILE", it.ItemID + ": its path resolves somewhere else"
		}
		cur, err := lstatID(it.ID.Path)
		if err != nil {
			if it.Method == "trash" {
				return "STALE_FILE", it.ItemID + ": it is gone"
			}
			continue // a cache that vanished needs no cleaning
		}
		if !sameObject(cur, it.ID) || cur.UID != it.ID.UID {
			return "STALE_FILE", it.ItemID + ": a different item is there now"
		}
		if it.Method == "trash" && cur.MtimeNS != it.ID.MtimeNS {
			return "STALE_FILE", it.ItemID + ": it was modified"
		}
		measure(ctx, &cur, 2*time.Second)
		if !cur.SizeUnknown && grew(it.ScanSize, cur.Bytes, 0.10) && cur.Type == "dir" {
			return "STALE_FILE", fmt.Sprintf("%s: it grew from %s to %s", it.ItemID, fmtBytes(it.ScanSize), fmtBytes(cur.Bytes))
		}
		if it.Category == "app_leftovers" {
			if _, _, ok := o.s.leftoverOwner(ctx, it.ID.Path); !ok {
				return "STALE_FILE", it.ItemID + ": the owner app came back or the leftover was dismissed"
			}
		}
	}
	return "", ""
}

func (o *cleanOp) Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error) {
	items, err := cleanItems(a)
	if err != nil {
		return nil, err
	}
	plans, _ := preconds[cleanPlan](a, "plan")
	var out []map[string]any
	var total int64
	for _, it := range items {
		action := map[string]string{"delete_contents": "delete", "tool": "tool_clean", "trash": "trash"}[it.Method]
		m := map[string]any{"item_id": it.ItemID, "category_id": it.Category, "bytes": it.ScanSize, "action": action,
			"untrusted": map[string]string{"path": sanitize(o.s.tildePath(it.ID.Path), 300)}}
		if it.Tier != "" {
			m["clean_tier"] = it.Tier
		}
		if it.Argv != nil {
			m["argv"] = it.Argv
		}
		out = append(out, m)
		total += it.ScanSize
	}
	res := map[string]any{"action": "storage_clean", "bytes": total, "item_count": len(items), "items": out, "excluded": []excluded{}}
	if len(plans) == 1 && plans[0].Excluded != nil {
		res["excluded"] = plans[0].Excluded
	}
	return mustJSON(res), nil
}

type catRes struct {
	Category  string `json:"category_id"`
	Done      int    `json:"items_done"`
	Failed    int    `json:"items_failed"`
	Estimated int64  `json:"estimated_bytes"`
	Trashed   int64  `json:"moved_to_trash_bytes,omitempty"`
}

func (o *cleanOp) Run(ctx context.Context, a *policy.Action, rc actions.RunContext) (actions.Outcome, error) {
	items, err := cleanItems(a)
	if err != nil || len(items) == 0 {
		return actions.Outcome{}, errors.New("storage_clean: no recorded items")
	}
	step := rc.Step
	if step == nil {
		step = func(int) error { return nil }
	}
	now := o.s.now
	if rc.Now != nil {
		now = rc.Now
	}
	before := o.s.freeBytes(o.s.o.Home)
	cats := map[string]*catRes{}
	var order []string
	var done []trashed
	var deletedEst int64
	var errs []string
	ran := map[string]error{} // tool argv already run → its error
	var stopErr error
	for i, it := range items {
		if err := step(i + 1); err != nil {
			stopErr = err
			break
		}
		cr := cats[it.Category]
		if cr == nil {
			cr = &catRes{Category: it.Category}
			cats[it.Category] = cr
			order = append(order, it.Category)
		}
		var err error
		switch it.Method {
		case "trash":
			var t trashed
			t, err = o.s.moveToTrash(it.ID)
			if t.TrashPath != "" {
				done = append(done, t)
				cr.Trashed += it.ScanSize
			}
		case "tool":
			key := strings.Join(it.Argv, "\x00")
			if e, ok := ran[key]; ok {
				err = e
			} else {
				err = o.runTool(ctx, it)
				ran[key] = err
			}
			if err == nil {
				deletedEst += it.ScanSize
			}
		default:
			err = o.deleteContents(it.ID)
			if err == nil {
				deletedEst += it.ScanSize
			}
		}
		if err != nil {
			cr.Failed++
			errs = append(errs, it.ItemID+": "+clip(err.Error(), 120))
		} else {
			cr.Done++
			if it.Method != "trash" {
				cr.Estimated += it.ScanSize
			}
		}
	}
	after := o.s.freeBytes(o.s.o.Home)
	var list []catRes
	failed, ok := 0, 0
	for _, c := range order {
		list = append(list, *cats[c])
		failed += cats[c].Failed
		ok += cats[c].Done
	}
	reclaimed := after - before
	res := map[string]any{"categories": list, "free_before_bytes": before, "free_after_bytes": after, "reclaimed_bytes": reclaimed}
	if len(done) > 0 {
		res["note"] = "Trash moves free no space until trash_empty."
	}
	if len(errs) > 0 {
		res["errors"] = errs
	}
	freed := reclaimed
	if before < 0 || after < 0 || freed <= 0 {
		freed = deletedEst // STO-03 measures; APFS may free lazily, so fall back to the estimate
		res["reclaimed_estimated"] = true
	}
	out := actions.Outcome{Result: mustJSON(res), FreedBytes: freed, Partial: ok > 0 && (failed > 0 || stopErr != nil)}
	if len(done) > 0 {
		out.Undo = putBackUndo(done, now())
	}
	if stopErr != nil {
		return out, stopErr
	}
	if ok == 0 {
		return out, fmt.Errorf("storage_clean: nothing was cleaned")
	}
	return out, nil
}

func (o *cleanOp) runTool(ctx context.Context, it cleanItem) error {
	if len(it.Argv) == 0 || !filepath.IsAbs(it.Argv[0]) {
		return errors.New("bad tool argv")
	}
	env := []string{}
	if it.Category == "pkg_brew" {
		env = append(env, "HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ANALYTICS=1", "HOMEBREW_NO_ENV_HINTS=1")
	}
	r := runTool(ctx, it.Argv[0], it.Argv[1:], 10*time.Minute, env)
	if r.TimedOut {
		return errors.New("timed out")
	}
	if r.ExitCode != 0 {
		return fmt.Errorf("%s exited %d", filepath.Base(it.Argv[0]), r.ExitCode)
	}
	return nil
}

// deleteContents removes everything inside a captured folder (not the folder itself) through
// descriptors: the folder is opened with O_NOFOLLOW and checked to be the captured inode, and
// every entry is removed with unlinkat relative to its parent's descriptor, so a symlink swap
// can't redirect the removal (STO-09).
func (o *cleanOp) deleteContents(id fileID) error {
	if symlinkComponent(id.Path) != "" {
		return errors.New("STALE_FILE: a folder on its path became a symlink")
	}
	if id.Type == "file" {
		cur, err := lstatID(id.Path)
		if err != nil || !sameObject(cur, id) {
			return errors.New("STALE_FILE")
		}
		return unix.Unlink(id.Path)
	}
	fd, err := unix.Open(id.Path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || uint64(st.Dev) != id.Dev || st.Ino != id.Ino {
		return errors.New("STALE_FILE: the folder changed")
	}
	return removeChildren(fd, uint64(st.Dev), 0)
}

// removeChildren removes every entry of the directory open at fd. It never crosses a mount.
func removeChildren(fd int, dev uint64, depth int) error {
	if depth > 256 {
		return errors.New("too deep")
	}
	var firstErr error
	for pass := 0; pass < 1000; pass++ {
		names, err := readNames(fd, 1024)
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return firstErr
		}
		progress := false
		for _, n := range names {
			if err := removeAt(fd, n, dev, depth); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			progress = true
		}
		if !progress {
			return firstErr
		}
	}
	return firstErr
}

func removeAt(dfd int, name string, dev uint64, depth int) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		err := unix.Unlinkat(dfd, name, 0)
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			_ = unix.Fchmod(dfd, 0o700) // read-only cache folders (we own them)
			err = unix.Unlinkat(dfd, name, 0)
		}
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if uint64(st.Dev) != dev {
		return errors.New("crosses a mount")
	}
	cfd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.EACCES) {
			_ = unix.Fchmodat(dfd, name, 0o700, unix.AT_SYMLINK_NOFOLLOW)
			cfd, err = unix.Openat(dfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if err != nil {
			return err
		}
	}
	err = removeChildren(cfd, dev, depth+1)
	unix.Close(cfd)
	if err != nil {
		return err
	}
	err = unix.Unlinkat(dfd, name, unix.AT_REMOVEDIR)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// readNames reads up to n entry names from the start of the directory at fd.
func readNames(fd int, n int) ([]string, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), "dir")
	defer f.Close()
	if _, err := f.Seek(0, 0); err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return slices.DeleteFunc(names, func(s string) bool { return s == "." || s == ".." }), nil
}

func (o *cleanOp) Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) actions.ProbeResult {
	items, err := cleanItems(a)
	if err != nil {
		return actions.ProbeUnknown
	}
	trashGone, trashLeft, caches := 0, 0, 0
	for _, it := range items {
		if it.Method != "trash" {
			caches++
			continue
		}
		if cur, err := lstatID(it.ID.Path); err == nil && sameObject(cur, it.ID) {
			trashLeft++
		} else {
			trashGone++
		}
	}
	switch {
	case trashGone == 0:
		return actions.ProbeNotDone // caches regenerate, so running again is safe
	case trashLeft == 0 && caches == 0:
		return actions.ProbeDone
	}
	return actions.ProbeUnknown
}

var _ = sql.ErrNoRows
