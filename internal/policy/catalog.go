package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The static M4 catalog (brief "Scope decisions for M4"). Code, never config: nothing can add
// an action at run time. Any other name is E_UNKNOWN_ACTION.
//
// Each entry has a typed params struct whose JSON names are the tools.md §3/§4 parameter
// names. The tool-call envelope (reason, incident_id, storage_clean's dry_run, and for
// privileged_run the op and the nested params wrapper) is removed by Prepare before hashing.

// ---------------------------------------------------------------------------- params

// AppLaunchParams is app_launch.
type AppLaunchParams struct {
	BundleID   string `json:"bundle_id"`
	Background bool   `json:"background,omitempty"`
}

// AppQuitParams is app_quit.
type AppQuitParams struct {
	BundleID string `json:"bundle_id"`
	TimeoutS *int   `json:"timeout_s,omitempty"` // 1..30, default 10
}

// AppForceQuitParams is app_force_quit.
type AppForceQuitParams struct {
	BundleID string `json:"bundle_id"`
}

// ProcessSignalParams is process_signal.
type ProcessSignalParams struct {
	PID       int32  `json:"pid"`        // 2..99999
	StartTime string `json:"start_time"` // RFC 3339, ms precision
	Sig       string `json:"sig"`        // TERM | KILL
}

// StorageCleanParams is storage_clean.
type StorageCleanParams struct {
	CategoryIDs []string `json:"category_ids"`       // 1..10, unique
	ItemIDs     []string `json:"item_ids,omitempty"` // ≤ 50, unique, it_<8 hex>
}

// FilesTrashParams is files_trash.
type FilesTrashParams struct {
	Paths []string `json:"paths"` // 1..50, unique, "/…" or "~/…"
}

// FilesPutBackParams is files_put_back: the undo of files_trash and of storage_clean's Trash
// moves (§7, "Put Back"). It is internal: no MCP tool offers it, and it is only ever proposed
// by the owner's Undo, from a journal row's recorded Trash paths.
type FilesPutBackParams struct {
	Items []PutBackItem `json:"items"` // 1..50
}

// PutBackItem is one recorded Trash move.
type PutBackItem struct {
	Original  string `json:"original"`   // where it was, absolute
	TrashPath string `json:"trash_path"` // where the Trash put it, absolute
	Dev       int64  `json:"dev"`
	Ino       int64  `json:"ino"`
}

// StartupDisableParams is startup_disable.
type StartupDisableParams struct {
	Label string `json:"label"`
	Scope string `json:"scope,omitempty"` // user_agent (default) | login_item
}

// StartupEnableParams is startup_enable.
type StartupEnableParams struct {
	Label        string `json:"label"`
	QuarantineID string `json:"quarantine_id,omitempty"`
}

// DaemonRemoveParams is privileged_run.daemon_remove.
type DaemonRemoveParams struct {
	Label string `json:"label"`
}

// LeftoversQuarantineParams is privileged_run.leftovers_quarantine.
type LeftoversQuarantineParams struct {
	Paths []string `json:"paths"` // 1..20, absolute
}

// SnapshotDeleteParams is privileged_run.snapshot_delete.
type SnapshotDeleteParams struct {
	Name string `json:"name"`
}

// KillRootProcessParams is privileged_run.kill_root_process.
type KillRootProcessParams struct {
	PID     int32  `json:"pid"`
	StartUS int64  `json:"start_us"`
	Sig     string `json:"sig"` // TERM | KILL
}

// QuarantineRestoreParams is privileged_run.quarantine_restore.
type QuarantineRestoreParams struct {
	QuarantineID string `json:"quarantine_id"`
	Item         *int   `json:"item,omitempty"`
}

// NoParams is btm_dump and dns_flush.
type NoParams struct{}

// ---------------------------------------------------------------------------- patterns

var (
	bundleIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	labelRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)
	daemonRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$`)
	snapshotRe   = regexp.MustCompile(`^com\.apple\.TimeMachine\.\d{4}-\d{2}-\d{2}-\d{6}\.local$`)
	itemIDRe     = regexp.MustCompile(`^it_[0-9a-f]{8}$`)
	categoryRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)
	quarantineRe = regexp.MustCompile(`^qtn_[0-9A-HJKMNP-TV-Z]{26}$`)
	incidentRe   = regexp.MustCompile(`^inc_[0-9A-HJKMNP-TV-Z]{26}$`)
)

// Categories that storage_clean never takes, with the tool to use instead (tools.md §3).
var storageRedirect = map[string]string{
	"trash":            "storage.use_trash_empty",
	"apfs_snapshots":   "storage.use_privileged",
	"mail_attachments": "storage.report_only",
	"system_data":      "storage.report_only",
}

// Categories whose items must be named, one card line each.
var storageNeedsItems = map[string]bool{"app_leftovers": true, "ml_models": true, "large_old_files": true, "ios_backups": true}

// leftoversRoots are the /Library folders leftovers_quarantine may move from (§5.1).
var leftoversRoots = []string{
	"/Library/Application Support", "/Library/Caches", "/Library/Preferences", "/Library/LaunchAgents",
	"/Library/LaunchDaemons", "/Library/PrivilegedHelperTools", "/Library/Logs",
}

// leftoversForbidden are never touched by leftovers_quarantine (§5.1).
var leftoversForbidden = []string{"/System", "/usr", "/bin", "/sbin", "/Library/Apple", "/Library/Keychains", "/Library/Security"}

// homeTopFolders are too broad for files_trash (tools.md §3 files_trash).
var homeTopFolders = []string{"Desktop", "Documents", "Downloads", "Library", "Movies", "Music", "Pictures", "Public", "Applications"}

// ---------------------------------------------------------------------------- decoding

// DecodeParams strictly decodes canonical params into a params struct (unknown fields are an
// error; integers given with a fraction or exponent are an error).
func DecodeParams(p Params, v any) *ValidationError {
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var te *json.UnmarshalTypeError
		var se *json.SyntaxError
		switch {
		case errors.As(err, &te):
			ptr := "/" + strings.ReplaceAll(te.Field, ".", "/")
			if te.Value == "number" || strings.HasPrefix(te.Value, "number ") {
				return verr("schema.type", ptr, "a number has the wrong type (integers take no fraction or exponent)")
			}
			return verr("schema.type", ptr, "a field has the wrong type")
		case errors.As(err, &se):
			return verr("params.json", "", "the parameters are not valid JSON")
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			f := strings.Trim(strings.TrimPrefix(err.Error(), "json: unknown field "), `"`)
			return verr("schema.unknown_field", "/"+pointerEscape(f), "the parameters hold a field this action does not take")
		}
		return verr("schema.invalid", "", "the parameters do not match this action's schema")
	}
	if dec.More() {
		return verr("params.trailing", "", "there is data after the parameters object")
	}
	return nil
}

// ---------------------------------------------------------------------------- builder

type hooks[P any] struct {
	validate func(p *P, e *Env) *ValidationError
	tier     func(p *P, a *Action, e *Env) Tier
	flags    func(p *P, a *Action, e *Env) Flags
	check    func(p *P, a *Action, e *Env) *ValidationError
	ruleable func(p *P, a *Action) RuleScope
	targets  func(p *P, e *Env) []Target
	gated    func(p *P, e *Env) []string
	summary  func(p *P, a *Action) string
}

func dec[P any](raw Params) (*P, *ValidationError) {
	var v P
	if ve := DecodeParams(raw, &v); ve != nil {
		return nil, ve
	}
	return &v, nil
}

// build turns typed hooks into an ActionSpec. A params decode failure makes Tier T3 and
// Flags maximal: a function that can't read its input fails closed.
func build[P any](s ActionSpec, h hooks[P]) *ActionSpec {
	s.Validate = func(raw Params, e *Env) *ValidationError {
		// encoding/json matches field names case-insensitively; policy (rules, audit) reads
		// the exact keys, so "Bundle_ID" must not reach the struct as bundle_id.
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(raw, &keys); err != nil {
			return verr("params.not_object", "", "the parameters must be a JSON object")
		}
		for k := range keys {
			if !contains(s.ParamNames, k) {
				return verr("schema.unknown_field", "/"+pointerEscape(k), "the parameters hold a field this action does not take")
			}
		}
		p, ve := dec[P](raw)
		if ve != nil {
			return ve
		}
		if h.validate != nil {
			return h.validate(p, envOr(e))
		}
		return nil
	}
	s.Tier = func(raw Params, a *Action, e *Env) Tier {
		p, ve := dec[P](raw)
		if ve != nil {
			return T3
		}
		return h.tier(p, a, envOr(e))
	}
	s.Flags = func(raw Params, a *Action, e *Env) Flags {
		p, ve := dec[P](raw)
		if ve != nil {
			return Flags{LocalOnly: true}
		}
		if h.flags == nil {
			return Flags{}
		}
		return h.flags(p, a, envOr(e))
	}
	if h.check != nil {
		s.Check = func(raw Params, a *Action, e *Env) *ValidationError {
			p, ve := dec[P](raw)
			if ve != nil {
				return ve
			}
			return h.check(p, a, envOr(e))
		}
	}
	if h.ruleable != nil {
		s.RuleableFor = func(raw Params, a *Action) RuleScope {
			p, ve := dec[P](raw)
			if ve != nil {
				return RuleNone
			}
			return h.ruleable(p, a)
		}
	}
	if h.targets != nil {
		s.ParamTargets = func(raw Params, e *Env) []Target {
			p, ve := dec[P](raw)
			if ve != nil {
				return nil
			}
			return h.targets(p, envOr(e))
		}
	}
	if h.gated != nil {
		s.GatedCaches = func(raw Params, e *Env) []string {
			p, ve := dec[P](raw)
			if ve != nil {
				return nil
			}
			return h.gated(p, envOr(e))
		}
	}
	s.Summary = func(raw Params, a *Action) string {
		p, ve := dec[P](raw)
		if ve != nil {
			return s.Name
		}
		return h.summary(p, a)
	}
	return &s
}

func tierConst[P any](t Tier) func(*P, *Action, *Env) Tier {
	return func(*P, *Action, *Env) Tier { return t }
}

func flagsConst[P any](f Flags) func(*P, *Action, *Env) Flags {
	return func(*P, *Action, *Env) Flags { return f }
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// ---------------------------------------------------------------------------- validators

func checkBundleID(ptr, s string) *ValidationError {
	if s == "" {
		return verr("schema.required", ptr, "bundle_id is required")
	}
	if !bundleIDRe.MatchString(s) {
		return verr("bundle_id.pattern", ptr, "bundle_id is not a valid bundle id")
	}
	return nil
}

func checkLabel(ptr, s string) *ValidationError {
	if s == "" {
		return verr("schema.required", ptr, "label is required")
	}
	if !labelRe.MatchString(s) {
		return verr("label.pattern", ptr, "label is not a valid launchd label")
	}
	return nil
}

func checkSig(ptr, s string) *ValidationError {
	if s != "TERM" && s != "KILL" {
		return verr("sig.enum", ptr, "sig must be TERM or KILL")
	}
	return nil
}

func checkPID(ptr string, pid int32) *ValidationError {
	if pid == 0 {
		return verr("schema.required", ptr, "pid is required")
	}
	if pid < 2 || pid > 99999 {
		return verr("pid.range", ptr, "pid must be an integer from 2 to 99999")
	}
	return nil
}

// checkPathInput applies tools.md §1.8 to one input path: "/…" or "~/…", no "." or ".."
// segments, no empty segments, no trailing slash, at most 1024 bytes.
func checkPathInput(ptr, p string) *ValidationError {
	if len(p) < 2 || len(p) > 1024 {
		return verr("path.length", ptr, "a path must be 2 to 1024 bytes long")
	}
	var rest string
	switch {
	case strings.HasPrefix(p, "~/"):
		rest = p[2:]
	case strings.HasPrefix(p, "/"):
		rest = p[1:]
	default:
		return verr("path.relative", ptr, "a path must start with / or ~/")
	}
	if strings.HasSuffix(p, "/") {
		return verr("path.trailing_slash", ptr, "a path must not end in /")
	}
	for _, seg := range strings.Split(rest, "/") {
		switch seg {
		case "..":
			return verr("path.dotdot", ptr, "a path must not contain .. segments")
		case ".", "":
			return verr("path.unclean", ptr, "a path must not contain empty or . segments")
		}
	}
	return nil
}

func checkPaths(ptr string, paths []string, min, max int) *ValidationError {
	if len(paths) < min || len(paths) > max {
		return verr("paths.count", ptr, "paths must hold "+strconv.Itoa(min)+" to "+strconv.Itoa(max)+" entries")
	}
	seen := make(map[string]bool, len(paths))
	for i, p := range paths {
		ip := ptr + "/" + strconv.Itoa(i)
		if ve := checkPathInput(ip, p); ve != nil {
			return ve
		}
		if seen[p] {
			return verr("paths.unique", ip, "a path appears twice")
		}
		seen[p] = true
	}
	return nil
}

// inTrash reports whether p is inside the owner's Trash or a volume's per-user .Trashes.
func inTrash(p, home string) bool {
	if home != "" && under(p, home+"/.Trash") && p != home+"/.Trash" {
		return true
	}
	if rest, ok := strings.CutPrefix(p, "/Volumes/"); ok {
		parts := strings.SplitN(rest, "/", 4) // vol, .Trashes, uid, item
		return len(parts) == 4 && parts[1] == ".Trashes" && parts[2] != "" && parts[3] != ""
	}
	return false
}

// trashScope is files_trash's pure path rule on one absolute path (params or realpath).
func trashScope(ptr, p string, e *Env) *ValidationError {
	home := e.Home
	if home == "" {
		return nil // no home: t3Check refuses every path with T3_PATH_SCOPE
	}
	for _, f := range homeTopFolders {
		if strings.EqualFold(p, home+"/"+f) {
			return verr("path.too_broad", ptr, "that folder is too broad to move to the Trash")
		}
	}
	if underFold(p, home+"/.Trash") {
		return verr("path.in_trash", ptr, "that item is already in the Trash")
	}
	return nil
}

func uniqueStrings(ptr string, xs []string) *ValidationError {
	seen := make(map[string]bool, len(xs))
	for i, x := range xs {
		if seen[x] {
			return verr("schema.unique", ptr+"/"+strconv.Itoa(i), "a value appears twice")
		}
		seen[x] = true
	}
	return nil
}

func pathTargets(paths []string, e *Env) []Target {
	out := make([]Target, 0, len(paths))
	for _, p := range paths {
		out = append(out, Target{Kind: TargetPath, Path: ExpandHome(p, e.Home)})
	}
	return out
}

// ---------------------------------------------------------------------------- entries

func storageTier(p *StorageCleanParams, e *Env) Tier {
	t := T1
	for _, c := range p.CategoryIDs {
		ci, ok := e.Categories[c]
		if !ok || (ci.Tier != T1 && ci.Tier != T2) {
			return T3 // Validate refuses these; fail closed if it was skipped
		}
		if ci.Tier > t {
			t = ci.Tier
		}
	}
	return t
}

func isLeftovers(p *StorageCleanParams) bool {
	for _, c := range p.CategoryIDs {
		if c == "app_leftovers" {
			return true
		}
	}
	return false
}

func privSpec(op string, undo UndoKind, names []string) ActionSpec {
	return ActionSpec{Name: "privileged_run." + op, Ruleable: RuleNone, Undo: undo, ParamNames: names}
}

var privFlags = Flags{Privileged: true, LocalOnly: true}

func newCatalog() map[string]*ActionSpec {
	specs := []*ActionSpec{
		build(ActionSpec{Name: "app_launch", Ruleable: RuleAuto, IdentParams: []string{"bundle_id"}, Undo: UndoQuit, Idempotent: true,
			ParamNames: []string{"bundle_id", "background"}}, hooks[AppLaunchParams]{
			validate: func(p *AppLaunchParams, _ *Env) *ValidationError { return checkBundleID("/bundle_id", p.BundleID) },
			tier:     tierConst[AppLaunchParams](T1),
			targets: func(p *AppLaunchParams, _ *Env) []Target {
				return []Target{{Kind: TargetApp, BundleID: p.BundleID}}
			},
			summary: func(*AppLaunchParams, *Action) string { return "Launch 1 app" },
		}),
		build(ActionSpec{Name: "app_quit", Ruleable: RuleAuto, IdentParams: []string{"bundle_id"}, Undo: UndoRelaunch, Idempotent: true,
			ParamNames: []string{"bundle_id", "timeout_s"}}, hooks[AppQuitParams]{
			validate: func(p *AppQuitParams, _ *Env) *ValidationError {
				if ve := checkBundleID("/bundle_id", p.BundleID); ve != nil {
					return ve
				}
				if p.TimeoutS != nil && (*p.TimeoutS < 1 || *p.TimeoutS > 30) {
					return verr("timeout_s.range", "/timeout_s", "timeout_s must be an integer from 1 to 30")
				}
				return nil
			},
			tier: tierConst[AppQuitParams](T1),
			targets: func(p *AppQuitParams, _ *Env) []Target {
				return []Target{{Kind: TargetApp, BundleID: p.BundleID}}
			},
			summary: func(*AppQuitParams, *Action) string { return "Quit 1 app" },
		}),
		build(ActionSpec{Name: "app_force_quit", Ruleable: RuleAskOnly, IdentParams: []string{"bundle_id"}, Undo: UndoNone,
			ParamNames: []string{"bundle_id"}}, hooks[AppForceQuitParams]{
			validate: func(p *AppForceQuitParams, _ *Env) *ValidationError { return checkBundleID("/bundle_id", p.BundleID) },
			tier:     tierConst[AppForceQuitParams](T2),
			flags:    flagsConst[AppForceQuitParams](Flags{Kills: true}),
			targets: func(p *AppForceQuitParams, _ *Env) []Target {
				return []Target{{Kind: TargetApp, BundleID: p.BundleID}}
			},
			summary: func(*AppForceQuitParams, *Action) string { return "Force quit 1 app (unsaved work is lost)" },
		}),
		build(ActionSpec{Name: "process_signal", Ruleable: RuleAskOnly, IdentParams: []string{"pid", "start_time", "sig"}, Undo: UndoNone,
			ParamNames: []string{"pid", "start_time", "sig"}}, hooks[ProcessSignalParams]{
			validate: func(p *ProcessSignalParams, _ *Env) *ValidationError {
				if ve := checkPID("/pid", p.PID); ve != nil {
					return ve
				}
				if p.StartTime == "" {
					return verr("schema.required", "/start_time", "start_time is required")
				}
				if _, err := time.Parse(time.RFC3339Nano, p.StartTime); err != nil {
					return verr("start_time.format", "/start_time", "start_time must be an RFC 3339 time")
				}
				return checkSig("/sig", p.Sig)
			},
			tier:  tierConst[ProcessSignalParams](T2),
			flags: flagsConst[ProcessSignalParams](Flags{Kills: true}),
			check: func(p *ProcessSignalParams, a *Action, _ *Env) *ValidationError {
				if a.Facts.RootOwned {
					return verr("signal.needs_root", "/pid", "that process belongs to root; use privileged_run kill_root_process")
				}
				return nil
			},
			targets: func(p *ProcessSignalParams, _ *Env) []Target {
				return []Target{{Kind: TargetProcess, PID: p.PID}}
			},
			summary: func(p *ProcessSignalParams, _ *Action) string {
				return "Send " + p.Sig + " to process " + strconv.Itoa(int(p.PID))
			},
		}),
		build(ActionSpec{Name: "storage_clean", Ruleable: RuleAuto, IdentParams: []string{"category_ids"}, Undo: UndoPutBack, Idempotent: true,
			ParamNames: []string{"category_ids", "item_ids"}}, hooks[StorageCleanParams]{
			validate: func(p *StorageCleanParams, e *Env) *ValidationError {
				if len(p.CategoryIDs) < 1 || len(p.CategoryIDs) > 10 {
					return verr("category_ids.count", "/category_ids", "category_ids must hold 1 to 10 entries")
				}
				if ve := uniqueStrings("/category_ids", p.CategoryIDs); ve != nil {
					return ve
				}
				needItems := false
				for i, c := range p.CategoryIDs {
					ptr := "/category_ids/" + strconv.Itoa(i)
					if !categoryRe.MatchString(c) {
						return verr("storage.unknown_category", ptr, "that is not a storage category")
					}
					if code, ok := storageRedirect[c]; ok {
						return verr(code, ptr, "that category is not cleaned by storage_clean")
					}
					ci, ok := e.Categories[c]
					if !ok {
						return verr("storage.unknown_category", ptr, "that is not a storage category")
					}
					if ci.Tier != T1 && ci.Tier != T2 {
						return verr("storage.report_only", ptr, "that category is report-only")
					}
					needItems = needItems || storageNeedsItems[c]
				}
				if len(p.ItemIDs) > 50 {
					return verr("item_ids.count", "/item_ids", "item_ids may hold at most 50 entries")
				}
				if ve := uniqueStrings("/item_ids", p.ItemIDs); ve != nil {
					return ve
				}
				for i, it := range p.ItemIDs {
					if !itemIDRe.MatchString(it) {
						return verr("item_ids.pattern", "/item_ids/"+strconv.Itoa(i), "that is not a storage item id")
					}
				}
				if needItems && len(p.ItemIDs) == 0 {
					return verr("storage.needs_items", "/item_ids", "that category needs item_ids")
				}
				// app_leftovers is confirmed item by item: one item per proposal (§2.1, §6.4).
				if isLeftovers(p) && (len(p.CategoryIDs) != 1 || len(p.ItemIDs) != 1) {
					return verr("storage.leftovers_one_item", "/item_ids", "app_leftovers takes exactly one item per proposal, alone")
				}
				return nil
			},
			tier: func(p *StorageCleanParams, _ *Action, e *Env) Tier { return storageTier(p, e) },
			flags: func(p *StorageCleanParams, _ *Action, e *Env) Flags {
				return Flags{Destructive: true}
			},
			ruleable: func(p *StorageCleanParams, _ *Action) RuleScope {
				if isLeftovers(p) {
					return RuleAskOnly
				}
				return RuleAuto
			},
			targets: func(p *StorageCleanParams, _ *Env) []Target {
				out := make([]Target, 0, len(p.CategoryIDs))
				for _, c := range p.CategoryIDs {
					out = append(out, Target{Kind: TargetCategory, ID: c})
				}
				return out
			},
			gated: func(p *StorageCleanParams, e *Env) []string {
				var out []string
				for _, c := range p.CategoryIDs {
					if e.Categories[c].Gate {
						out = append(out, c)
					}
				}
				return out
			},
			summary: func(p *StorageCleanParams, _ *Action) string {
				if len(p.ItemIDs) > 0 {
					return "Clean " + plural(len(p.ItemIDs), "storage item", "storage items")
				}
				return "Clean " + plural(len(p.CategoryIDs), "storage category", "storage categories")
			},
		}),
		build(ActionSpec{Name: "files_trash", Ruleable: RuleAskOnly, IdentParams: []string{"paths"}, Undo: UndoPutBack,
			ParamNames: []string{"paths"}, PathParams: []string{"paths"}}, hooks[FilesTrashParams]{
			validate: func(p *FilesTrashParams, e *Env) *ValidationError {
				if ve := checkPaths("/paths", p.Paths, 1, 50); ve != nil {
					return ve
				}
				for i, x := range p.Paths {
					if ve := trashScope("/paths/"+strconv.Itoa(i), ExpandHome(x, e.Home), e); ve != nil {
						return ve
					}
				}
				return nil
			},
			tier:  tierConst[FilesTrashParams](T2),
			flags: flagsConst[FilesTrashParams](Flags{Destructive: true}),
			check: func(_ *FilesTrashParams, a *Action, e *Env) *ValidationError {
				for _, t := range a.Targets {
					if t.Kind == TargetPath {
						if ve := trashScope("/paths", t.Path, e); ve != nil {
							return ve
						}
					}
				}
				return nil
			},
			targets: func(p *FilesTrashParams, e *Env) []Target { return pathTargets(p.Paths, e) },
			summary: func(p *FilesTrashParams, _ *Action) string {
				return "Move " + plural(len(p.Paths), "item", "items") + " to the Trash"
			},
		}),
		build(ActionSpec{Name: "files_put_back", Ruleable: RuleNone, Undo: UndoNone, Idempotent: true,
			ParamNames: []string{"items"}}, hooks[FilesPutBackParams]{
			validate: func(p *FilesPutBackParams, e *Env) *ValidationError {
				if len(p.Items) < 1 || len(p.Items) > 50 {
					return verr("items.count", "/items", "items must hold 1 to 50 entries")
				}
				seen := make(map[string]bool, len(p.Items))
				for i, it := range p.Items {
					ptr := "/items/" + strconv.Itoa(i)
					orig, tp := it.Original, it.TrashPath
					for _, x := range []struct{ f, v string }{{"/original", orig}, {"/trash_path", tp}} {
						if ve := checkPaths(ptr+x.f, []string{x.v}, 1, 1); ve != nil {
							return ve
						}
					}
					orig, tp = ExpandHome(orig, e.Home), ExpandHome(tp, e.Home)
					if !inTrash(tp, e.Home) {
						return verr("put_back.trash_path", ptr+"/trash_path", "that is not a path in the Trash")
					}
					if inTrash(orig, e.Home) {
						return verr("put_back.original", ptr+"/original", "the original path is in the Trash")
					}
					if seen[orig] {
						return verr("paths.unique", ptr+"/original", "a path appears twice")
					}
					seen[orig] = true
					if it.Ino <= 0 || it.Dev < 0 {
						return verr("put_back.identity", ptr+"/ino", "the recorded file identity is missing")
					}
				}
				return nil
			},
			tier:  tierConst[FilesPutBackParams](T1),
			flags: flagsConst[FilesPutBackParams](Flags{}),
			targets: func(p *FilesPutBackParams, e *Env) []Target {
				out := make([]Target, 0, len(p.Items))
				for _, it := range p.Items {
					out = append(out, Target{Kind: TargetPath, Path: ExpandHome(it.Original, e.Home)})
				}
				return out
			},
			summary: func(p *FilesPutBackParams, _ *Action) string {
				return "Put back " + plural(len(p.Items), "item", "items") + " from the Trash"
			},
		}),
		build(ActionSpec{Name: "startup_disable", Ruleable: RuleAskOnly, IdentParams: []string{"label"}, Undo: UndoRestorePlist, Idempotent: true,
			ParamNames: []string{"label", "scope"}}, hooks[StartupDisableParams]{
			validate: func(p *StartupDisableParams, _ *Env) *ValidationError {
				if ve := checkLabel("/label", p.Label); ve != nil {
					return ve
				}
				if p.Scope != "" && p.Scope != "user_agent" && p.Scope != "login_item" {
					return verr("scope.enum", "/scope", "scope must be user_agent or login_item")
				}
				return nil
			},
			tier: tierConst[StartupDisableParams](T2),
			flags: func(_ *StartupDisableParams, a *Action, _ *Env) Flags {
				// Local-only unless Commander restored or created the item (§2.4, U5).
				return Flags{LocalOnly: !a.Facts.CommanderManaged}
			},
			ruleable: func(_ *StartupDisableParams, a *Action) RuleScope {
				if a.Facts.CommanderManaged {
					return RuleAskOnly
				}
				return RuleNone
			},
			targets: func(p *StartupDisableParams, e *Env) []Target {
				return []Target{{Kind: TargetLaunchItem, Label: p.Label, Domain: "gui/" + strconv.Itoa(e.UID)}}
			},
			summary: func(*StartupDisableParams, *Action) string { return "Disable 1 startup item" },
		}),
		build(ActionSpec{Name: "startup_enable", Ruleable: RuleAuto, IdentParams: []string{"label"}, Undo: UndoDisable, Idempotent: true,
			ParamNames: []string{"label", "quarantine_id"}}, hooks[StartupEnableParams]{
			validate: func(p *StartupEnableParams, _ *Env) *ValidationError {
				if ve := checkLabel("/label", p.Label); ve != nil {
					return ve
				}
				if p.QuarantineID != "" && !quarantineRe.MatchString(p.QuarantineID) {
					return verr("quarantine_id.pattern", "/quarantine_id", "quarantine_id is not a valid quarantine id")
				}
				return nil
			},
			tier: func(_ *StartupEnableParams, a *Action, _ *Env) Tier {
				if a.Facts.CommanderManaged {
					return T1 // U31: re-enabling what Commander itself disabled
				}
				return T2
			},
			ruleable: func(_ *StartupEnableParams, a *Action) RuleScope {
				if a.Facts.CommanderManaged {
					return RuleAuto
				}
				return RuleNone
			},
			targets: func(p *StartupEnableParams, e *Env) []Target {
				return []Target{{Kind: TargetLaunchItem, Label: p.Label, Domain: "gui/" + strconv.Itoa(e.UID)}}
			},
			summary: func(*StartupEnableParams, *Action) string { return "Re-enable 1 startup item" },
		}),

		// ---- privileged_run ops (§5.1): T2, Privileged, LocalOnly, RuleNone.
		build(privSpec("daemon_remove", UndoPrivRestore, []string{"label"}), hooks[DaemonRemoveParams]{
			validate: func(p *DaemonRemoveParams, _ *Env) *ValidationError {
				if p.Label == "" {
					return verr("schema.required", "/label", "label is required")
				}
				if !daemonRe.MatchString(p.Label) {
					return verr("label.pattern", "/label", "label is not a valid launchd label")
				}
				if strings.HasPrefix(strings.ToLower(p.Label), "com.apple.") {
					return verr("label.apple", "/label", "Apple's own daemons are never removed")
				}
				return nil
			},
			tier:  tierConst[DaemonRemoveParams](T2),
			flags: flagsConst[DaemonRemoveParams](privFlags),
			check: func(_ *DaemonRemoveParams, a *Action, _ *Env) *ValidationError {
				if !a.Facts.OrphanChecked {
					return verr("orphan.check_failed", "/label", "the daemon's app is still installed, or the orphan check did not pass")
				}
				return nil
			},
			targets: func(p *DaemonRemoveParams, _ *Env) []Target {
				return []Target{{Kind: TargetLaunchItem, Label: p.Label, Domain: "system"}}
			},
			summary: func(*DaemonRemoveParams, *Action) string { return "Remove an orphaned root helper" },
		}),
		build(privSpec("leftovers_quarantine", UndoPrivRestore, []string{"paths"}), hooks[LeftoversQuarantineParams]{
			validate: func(p *LeftoversQuarantineParams, _ *Env) *ValidationError {
				if ve := checkPaths("/paths", p.Paths, 1, 20); ve != nil {
					return ve
				}
				for i, x := range p.Paths {
					ptr := "/paths/" + strconv.Itoa(i)
					if !strings.HasPrefix(x, "/") {
						return verr("path.not_absolute", ptr, "leftovers paths must be absolute")
					}
					if ve := leftoversPathRule(ptr, x); ve != nil {
						return ve
					}
				}
				return nil
			},
			tier:  tierConst[LeftoversQuarantineParams](T2),
			flags: flagsConst[LeftoversQuarantineParams](Flags{Privileged: true, LocalOnly: true, Destructive: true}),
			check: func(p *LeftoversQuarantineParams, a *Action, _ *Env) *ValidationError {
				if !a.Facts.OrphanChecked {
					return verr("orphan.check_failed", "/paths", "the vendor's app is still installed, or the orphan check did not pass")
				}
				// Each path must equal its realpath (§5.1): every resolved path target is one of
				// the given paths, byte for byte.
				given := make(map[string]bool, len(p.Paths))
				for _, x := range p.Paths {
					given[x] = true
				}
				for _, t := range a.Targets {
					if t.Kind == TargetPath && !given[t.Path] {
						return verr("path.not_realpath", "/paths", "a path is not its own realpath (a symlink is on the way)")
					}
				}
				return nil
			},
			targets: func(p *LeftoversQuarantineParams, _ *Env) []Target {
				out := make([]Target, 0, len(p.Paths))
				for _, x := range p.Paths {
					out = append(out, Target{Kind: TargetPath, Path: x})
				}
				return out
			},
			summary: func(p *LeftoversQuarantineParams, _ *Action) string {
				return "Quarantine " + plural(len(p.Paths), "leftover item", "leftover items") + " under /Library"
			},
		}),
		build(privSpec("snapshot_delete", UndoNone, []string{"name"}), hooks[SnapshotDeleteParams]{
			validate: func(p *SnapshotDeleteParams, _ *Env) *ValidationError {
				if p.Name == "" {
					return verr("schema.required", "/name", "name is required")
				}
				if strings.HasPrefix(p.Name, "/") {
					// tmutil deletelocalsnapshots <mount point> deletes every snapshot (§5.1).
					return verr("snapshot.mount_point", "/name", "a mount point is never accepted; name one snapshot")
				}
				if !snapshotRe.MatchString(p.Name) {
					return verr("snapshot.pattern", "/name", "name must be a com.apple.TimeMachine.<date>.local snapshot")
				}
				return nil
			},
			tier:  tierConst[SnapshotDeleteParams](T2),
			flags: flagsConst[SnapshotDeleteParams](privFlags),
			targets: func(p *SnapshotDeleteParams, _ *Env) []Target {
				return []Target{{Kind: TargetSnapshot, ID: p.Name}}
			},
			summary: func(*SnapshotDeleteParams, *Action) string {
				return "Delete local Time Machine snapshots of one date"
			},
		}),
		build(privSpec("kill_root_process", UndoNone, []string{"pid", "start_us", "sig"}), hooks[KillRootProcessParams]{
			validate: func(p *KillRootProcessParams, _ *Env) *ValidationError {
				if ve := checkPID("/pid", p.PID); ve != nil {
					return ve
				}
				if p.StartUS < 1 {
					return verr("start_us.range", "/start_us", "start_us must be a positive integer")
				}
				return checkSig("/sig", p.Sig)
			},
			tier:  tierConst[KillRootProcessParams](T2),
			flags: flagsConst[KillRootProcessParams](Flags{Privileged: true, LocalOnly: true, Kills: true}),
			check: func(_ *KillRootProcessParams, a *Action, _ *Env) *ValidationError {
				if !a.Facts.RootOwned {
					return verr("process.not_root", "/pid", "that process is not root-owned; use process_signal")
				}
				if a.Facts.PlatformBinary {
					return verr("process.platform_binary", "/pid", "macOS's own processes are never signalled")
				}
				for _, t := range a.Targets {
					if t.Exe != "" && platformPath(t.Exe) {
						return verr("process.platform_binary", "/pid", "macOS's own processes are never signalled")
					}
				}
				return nil
			},
			targets: func(p *KillRootProcessParams, _ *Env) []Target {
				return []Target{{Kind: TargetProcess, PID: p.PID, StartUS: p.StartUS}}
			},
			summary: func(p *KillRootProcessParams, _ *Action) string {
				return "Send " + p.Sig + " to root process " + strconv.Itoa(int(p.PID))
			},
		}),
		build(privSpec("btm_dump", UndoNone, nil), hooks[NoParams]{
			tier:    tierConst[NoParams](T2),
			flags:   flagsConst[NoParams](privFlags),
			summary: func(*NoParams, *Action) string { return "Read the background-items database (sfltool dumpbtm)" },
		}),
		build(privSpec("dns_flush", UndoNone, nil), hooks[NoParams]{
			tier:    tierConst[NoParams](T2),
			flags:   flagsConst[NoParams](privFlags),
			summary: func(*NoParams, *Action) string { return "Flush the DNS cache" },
		}),
		build(privSpec("quarantine_restore", UndoNone, []string{"quarantine_id", "item"}), hooks[QuarantineRestoreParams]{
			validate: func(p *QuarantineRestoreParams, _ *Env) *ValidationError {
				if p.QuarantineID == "" {
					return verr("schema.required", "/quarantine_id", "quarantine_id is required")
				}
				if !quarantineRe.MatchString(p.QuarantineID) {
					return verr("quarantine_id.pattern", "/quarantine_id", "quarantine_id is not a valid quarantine id")
				}
				if p.Item != nil && *p.Item < 0 {
					return verr("item.range", "/item", "item must be 0 or more")
				}
				return nil
			},
			tier:  tierConst[QuarantineRestoreParams](T2),
			flags: flagsConst[QuarantineRestoreParams](privFlags),
			summary: func(p *QuarantineRestoreParams, _ *Action) string {
				if p.Item != nil {
					return "Restore 1 item from quarantine"
				}
				return "Restore a quarantine batch"
			},
		}),
	}
	m := make(map[string]*ActionSpec, len(specs))
	for _, s := range specs {
		m[s.Name] = s
	}
	return m
}

// leftoversPathRule is §5.1's pure path rule for leftovers_quarantine.
func leftoversPathRule(ptr, p string) *ValidationError {
	for _, f := range leftoversForbidden {
		if under(p, f) {
			return verr("path.forbidden_root", ptr, "that folder belongs to macOS and is never touched")
		}
	}
	for _, r := range leftoversRoots {
		if strings.HasPrefix(p, r+"/") {
			return nil
		}
	}
	return verr("path.not_allowed_root", ptr, "leftovers must be inside an allowed /Library folder")
}

// platformPath reports executables that belong to macOS (§5.1 kill_root_process).
func platformPath(exe string) bool {
	for _, r := range []string{"/System", "/usr/libexec", "/usr/sbin", "/usr/bin", "/bin", "/sbin"} {
		if under(exe, r) {
			return true
		}
	}
	return false
}

func isPrivileged(name string) bool { return strings.HasPrefix(name, "privileged_run.") }

// catalog is the one package-level table (PL-01). It is never written after init.
var catalog = newCatalog()

func lookup(name string) (*ActionSpec, bool) {
	s, ok := catalog[name]
	return s, ok
}

func names() []string {
	out := make([]string, 0, len(catalog))
	for n := range catalog {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// classify is Classify (PL-02): tier and flags come only from the catalog.
func classify(a *Action, e *Env) {
	spec, ok := lookup(a.Name)
	if !ok {
		a.Tier, a.Flags = T3, Flags{}
		return
	}
	a.Tier = spec.Tier(a.Params, a, e)
	a.Flags = spec.Flags(a.Params, a, e)
	if a.Flags.Privileged {
		a.Flags.LocalOnly = true
	}
}

// ruleScope is the action's effective Ruleable.
func ruleScope(spec *ActionSpec, a *Action) RuleScope {
	if spec.RuleableFor != nil {
		return spec.RuleableFor(a.Params, a)
	}
	return spec.Ruleable
}

// truncRunes cuts s to n runes.
func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}
