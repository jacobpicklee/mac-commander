package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/app"
	"maccommander/internal/ids"
	"maccommander/internal/policy"
)

// privileged_run.<op> (policy.md §5.1, tools.md §4). Every argv is built by a fixed template
// from validated fields and daemon-derived paths, at Resolve, and shown on the card
// (Display.PrivArgv). Run rebuilds the argv from the captured facts and refuses to run if it
// differs from what was approved. No shell, glob or `sh -c` anywhere (PL-31).
//
// One quarantine folder <q> per item (policy.md says per batch; each item is resolved on its
// own, so each gets its own q_… folder and qtn_ id).

var privOps = []string{"daemon_remove", "leftovers_quarantine", "snapshot_delete", "kill_root_process", "btm_dump", "dns_flush", "quarantine_restore"}

var (
	privLabelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$`)
	snapshotRe  = regexp.MustCompile(`^com\.apple\.TimeMachine\.([0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6})\.local$`)
)

type privParams struct {
	Label        string   `json:"label"`
	Paths        []string `json:"paths"`
	Name         string   `json:"name"`
	PID          int32    `json:"pid"`
	StartUS      int64    `json:"start_us"`
	Sig          string   `json:"sig"`
	QuarantineID string   `json:"quarantine_id"`
	Item         *int     `json:"item"`
}

// privMove is one file a privileged op moves, with its captured identity.
type privMove struct {
	From    string       `json:"from"`
	To      string       `json:"to"` // the full quarantined (or restored) path
	ID      fileID       `json:"id"`
	TeamID  string       `json:"team_id,omitempty"`
	SHA256  string       `json:"sha256,omitempty"`
	Launchd *launchdInfo `json:"launchd,omitempty"`
	RowID   int64        `json:"row_id,omitempty"` // quarantine_restore
}

// privPlan is the "plan" precondition: everything Run needs, captured at Resolve.
type privPlan struct {
	Op           string     `json:"op"`
	Steps        [][]string `json:"steps"`
	TimeoutsS    []int      `json:"timeouts_s"`
	QuarantineID string     `json:"quarantine_id,omitempty"`
	DirName      string     `json:"dir_name,omitempty"`
	Q            string     `json:"q,omitempty"`
	Moves        []privMove `json:"moves,omitempty"`
	Label        string     `json:"label,omitempty"`
	Program      string     `json:"program,omitempty"`
	Loaded       bool       `json:"loaded,omitempty"`
	PID          int        `json:"pid,omitempty"`
	Snapshot     string     `json:"snapshot,omitempty"`
	Proc         *procPre   `json:"proc,omitempty"`
	Sig          string     `json:"sig,omitempty"`
	Vendor       string     `json:"vendor,omitempty"` // bundle-id prefix used by the orphan check
	Owners       []string   `json:"owners,omitempty"` // leftovers: owner bundle ids
}

type privOp struct {
	s  *Set
	op string
}

func (o *privOp) params(a *policy.Action) (privParams, *app.Refusal) {
	var p privParams
	r := decodePriv(a.Params, &p)
	return p, r
}

func (o *privOp) Resolve(ctx context.Context, a *policy.Action) (actions.Display, *app.Refusal) {
	p, r := o.params(a)
	if r != nil {
		return actions.Display{}, r
	}
	a.Targets, a.Preconds, a.Impact, a.Facts = nil, nil, policy.Impact{}, policy.ItemFacts{}
	var plan privPlan
	var d actions.Display
	switch o.op {
	case "daemon_remove":
		plan, d, r = o.resolveDaemon(ctx, a, p)
	case "leftovers_quarantine":
		plan, d, r = o.resolveLeftovers(ctx, a, p)
	case "snapshot_delete":
		plan, d, r = o.resolveSnapshot(ctx, a, p)
	case "kill_root_process":
		plan, d, r = o.resolveKill(ctx, a, p)
	case "btm_dump":
		plan = privPlan{Steps: [][]string{{o.s.o.Sfltool, "dumpbtm"}}, TimeoutsS: []int{60}}
		d = actions.Display{Label: "Dump background items (read only)", Identity: "sfltool dumpbtm",
			Impact: "reads the Background Task Management list; changes nothing"}
	case "dns_flush":
		plan = privPlan{Steps: [][]string{{o.s.o.Dscacheutil, "-flushcache"}, {o.s.o.Killall, "-HUP", "mDNSResponder"}}, TimeoutsS: []int{30, 30}}
		d = actions.Display{Label: "Flush the DNS cache", Identity: "mDNSResponder", Impact: "name lookups are refetched; nothing else changes"}
	case "quarantine_restore":
		plan, d, r = o.resolveRestore(ctx, a, p)
	default:
		return actions.Display{}, refuse("t3_forbidden", "T3_SUDO", "Admin rights are only used for the actions on the privileged list.", nil)
	}
	if r != nil {
		return actions.Display{}, r
	}
	plan.Op = o.op
	a.Preconds = append(a.Preconds, precond("plan", o.op, plan))
	d.PrivArgv = plan.Steps
	d.Argv = append([]string{"privileged_run", o.op}, d.Argv...)
	if d.Untrusted == nil {
		d.Untrusted = map[string]string{}
	}
	return d, nil
}

// ---------------------------------------------------------------------------- orphan check

// installedApp is the part of an inventory apps item the orphan check reads.
type installedApp struct {
	BundleID string `json:"bundle_id"`
	TeamID   string `json:"team_id"`
	System   bool   `json:"system"`
}

// installedApps reads the inventory's apps section. An error means the check can't run.
func (s *Set) installedApps(ctx context.Context) ([]installedApp, error) {
	if s.d.Inventory == nil {
		return nil, errors.New("inventory not ready")
	}
	raw, err := s.d.Inventory.Section(ctx, "apps")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Status string         `json:"status"`
		Items  []installedApp `json:"items"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Items) == 0 {
		return nil, errors.New("inventory has no apps yet")
	}
	return doc.Items, nil
}

// vendorKey is the first two labels of a bundle id or launchd label, lower case.
func vendorKey(id string) string {
	p := strings.SplitN(strings.ToLower(id), ".", 3)
	if len(p) < 3 {
		return ""
	}
	return p[0] + "." + p[1]
}

// ownerInstalled returns the bundle id of an installed app with the team id or the
// bundle-id prefix, or "".
func ownerInstalled(apps []installedApp, team, vendor string) string {
	for _, ap := range apps {
		b := strings.ToLower(ap.BundleID)
		if team != "" && ap.TeamID == team {
			return ap.BundleID
		}
		if vendor != "" && (b == vendor || strings.HasPrefix(b, vendor+".")) {
			return ap.BundleID
		}
	}
	return ""
}

func (o *privOp) orphanCheck(ctx context.Context, team, vendor string) *app.Refusal {
	apps, err := o.s.installedApps(ctx)
	if err != nil {
		return refuse("busy", "", "The app inventory is not ready, so the orphan check can't run.", map[string]any{"reason_code": "orphan.inventory_unavailable"})
	}
	if bid := ownerInstalled(apps, team, vendor); bid != "" {
		return refuse("not_allowed", "", "An installed app owns this helper, so it is not an orphan.",
			map[string]any{"reason_code": "orphan.owner_installed", "bundle_id": bid})
	}
	return nil
}

// ---------------------------------------------------------------------------- daemon_remove

func (o *privOp) newQuarantine() (qid, dir, q string) {
	now := o.s.now()
	dir = quarantineDirName(now)
	return ids.NewAt(ids.Quarantine, now), dir, filepath.Join(o.s.o.QuarantineRoot, dir)
}

// rootFile checks a root-owned regular file that is not a symlink.
func (s *Set) rootFile(p string) (fileID, string) {
	id, err := lstatID(p)
	switch {
	case err != nil:
		return id, "does not exist"
	case id.Type != "file":
		return id, "is not a regular file"
	case id.UID != s.rootUID:
		return id, "is not owned by root"
	}
	return id, ""
}

// daemonIdentity ties label to plist before anything is planned or run: the plist's own
// Label must be label, and a loaded service must have been loaded from that plist (the
// `path =` of `launchctl print`). Otherwise `bootout system/<label>` would stop a different
// service, or none, while the files of a running one are moved. An unreadable (0700) plist
// is accepted only when launchd reports it as the loaded path. It returns the launchctl
// state, the plist's program ("" if unreadable) and, on a mismatch, a reason code and message.
func (o *privOp) daemonIdentity(ctx context.Context, label, plist string) (ls launchState, program, code, why string) {
	ls = o.s.launchPrint(ctx, "system/"+label)
	plLabel, program, err := plistLabelProgram(plist)
	switch {
	case err == nil && plLabel != label:
		return ls, "", "daemon.label_mismatch", "The plist's own Label is not " + label + ", so it is not that service's plist."
	case err != nil && !ls.Loaded:
		return ls, "", "daemon.label_unverified", "The plist can't be read and the service isn't loaded, so its label can't be checked."
	case ls.Loaded && filepath.Clean(ls.Path) != plist:
		return ls, "", "daemon.path_mismatch", "launchd did not load " + label + " from " + plist + "."
	}
	return ls, program, "", ""
}

// daemonSteps is the §5.1 template for daemon_remove.
func (o *privOp) daemonSteps(label, plist, program, q string) [][]string {
	return [][]string{
		{o.s.o.Launchctl, "bootout", "system/" + label},
		{o.s.o.Mkdir, "-p", filepath.Join(q, "Library", "LaunchDaemons"), filepath.Join(q, "Library", "PrivilegedHelperTools")},
		{o.s.o.Mv, "-n", plist, filepath.Join(q, "Library", "LaunchDaemons") + "/"},
		{o.s.o.Mv, "-n", program, filepath.Join(q, "Library", "PrivilegedHelperTools") + "/"},
	}
}

func (o *privOp) resolveDaemon(ctx context.Context, a *policy.Action, p privParams) (privPlan, actions.Display, *app.Refusal) {
	var plan privPlan
	if !privLabelRe.MatchString(p.Label) || strings.HasPrefix(strings.ToLower(p.Label), "com.apple.") {
		return plan, actions.Display{}, invalid("label is not an allowed launchd label.")
	}
	plist := filepath.Join(o.s.o.LibraryRoot, "LaunchDaemons", p.Label+".plist")
	pid, why := o.s.rootFile(plist)
	if why != "" {
		code := "not_allowed"
		if why == "does not exist" {
			code = "not_found"
		}
		return plan, actions.Display{}, refuse(code, "", "The LaunchDaemon plist "+why+".", map[string]any{"what": "plist"})
	}
	ls, plistProgram, code, why := o.daemonIdentity(ctx, p.Label, plist)
	if code != "" {
		return plan, actions.Display{}, refuse("not_allowed", "", why, map[string]any{"reason_code": code})
	}
	program := ls.Program
	if program == "" {
		program = plistProgram // readable only when the plist is not 0700
	}
	helpers := filepath.Join(o.s.o.LibraryRoot, "PrivilegedHelperTools")
	if program == "" || filepath.Dir(program) != helpers {
		return plan, actions.Display{}, refuse("not_allowed", "", "The helper's program is not directly under /Library/PrivilegedHelperTools.",
			map[string]any{"reason_code": "daemon.program_location"})
	}
	if c, err := canonPath(program); err != nil || c != program {
		return plan, actions.Display{}, refuse("not_allowed", "", "The helper's program path is not its real path.", map[string]any{"reason_code": "daemon.program_symlink"})
	}
	prid, why := o.s.rootFile(program)
	if why != "" {
		return plan, actions.Display{}, refuse("not_allowed", "", "The helper's program "+why+".", map[string]any{"reason_code": "daemon.program"})
	}
	si := o.s.codesign(program)
	vendor := vendorKey(p.Label)
	if r := o.orphanCheck(ctx, si.TeamID, vendor); r != nil {
		return plan, actions.Display{}, r
	}
	a.Facts.OrphanChecked = true
	a.Facts.RootOwned = true
	a.Facts.Running = ls.PID > 0
	a.Facts.PlatformBinary = si.Platform || si.Apple
	qid, dir, q := o.newQuarantine()
	plan = privPlan{QuarantineID: qid, DirName: dir, Q: q, Label: p.Label, Program: program, Loaded: ls.Loaded, PID: ls.PID, Vendor: vendor,
		Steps: o.daemonSteps(p.Label, plist, program, q), TimeoutsS: []int{30, 30, 30, 30},
		Moves: []privMove{
			{From: plist, To: o.s.mirror(q, plist), ID: pid, Launchd: &launchdInfo{Domain: "system", Label: p.Label, WasLoaded: ls.Loaded}},
			{From: program, To: o.s.mirror(q, program), ID: prid, TeamID: si.TeamID, SHA256: fileSHA256(program)},
		}}
	a.Targets = []policy.Target{
		{Kind: policy.TargetLaunchItem, Label: p.Label, Domain: "system", Path: plist, Exe: program, TeamID: si.TeamID, PID: int32(ls.PID)},
		{Kind: policy.TargetPath, Path: plist},
		{Kind: policy.TargetPath, Path: program},
	}
	a.Impact.Bytes = pid.Bytes + prid.Bytes
	a.Preconds = append(a.Preconds, precond("launch", p.Label, plan.Moves[0]))
	det := "not loaded"
	if ls.Loaded {
		det = "loaded"
		if ls.PID > 0 {
			det = fmt.Sprintf("running as root · pid %d", ls.PID)
		}
	}
	det += " · no installed app has its team id"
	if si.TeamID != "" {
		det += " (" + si.TeamID + ")"
	}
	det += " or the " + vendor + " prefix"
	return plan, actions.Display{Label: "Remove orphaned root helper", Identity: p.Label, Detail: det, Argv: []string{p.Label},
		Impact:    "stops the root service and moves its plist and program into Commander's root quarantine; restoring needs the password again",
		Untrusted: map[string]string{"plist": plist, "program": program}}, nil
}

// ---------------------------------------------------------------------------- leftovers_quarantine

var leftoverRoots = []string{"Application Support", "Caches", "Preferences", "LaunchAgents", "LaunchDaemons", "PrivilegedHelperTools", "Logs"}

// leftoverOwner finds the active leftovers row that lists path.
func (s *Set) leftoverOwner(ctx context.Context, path string) (owner, name string, ok bool) {
	if s.d.DB == nil {
		return "", "", false
	}
	var on *string
	err := s.d.DB.R.QueryRowContext(ctx, `SELECT l.owner, l.owner_name FROM leftovers l, json_each(l.paths_json) j
		WHERE l.state='active' AND j.value=? LIMIT 1`, path).Scan(&owner, &on)
	if err != nil {
		return "", "", false
	}
	if on != nil {
		name = *on
	}
	return owner, name, true
}

func normName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r != ' ' && r != '-' && r != '_' && r != '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// nameMatches: the item's name contains the vendor's bundle-id prefix or app name (§5.1).
func nameMatches(path, owner, ownerName string) bool {
	base := strings.ToLower(filepath.Base(path))
	nb := normName(filepath.Base(path))
	if o := strings.ToLower(owner); o != "" && strings.Contains(base, o) {
		return true
	}
	if v := vendorKey(owner); v != "" && strings.Contains(base, v) {
		return true
	}
	if n := normName(ownerName); len(n) >= 3 && strings.Contains(nb, n) {
		return true
	}
	return false
}

func (o *privOp) leftoverPath(ctx context.Context, raw string) (string, *app.Refusal) {
	p := raw
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0) {
		return "", invalid("Each path must be absolute and clean.")
	}
	for _, deny := range []string{"/System", "/usr", "/bin", "/sbin", filepath.Join(o.s.o.LibraryRoot, "Apple"),
		filepath.Join(o.s.o.LibraryRoot, "Keychains"), filepath.Join(o.s.o.LibraryRoot, "Security"),
		filepath.Join(o.s.o.LibraryRoot, "Application Support", "MacCommander"), o.s.o.QuarantineRoot} {
		if within(p, deny) {
			return "", refuse("t3_forbidden", "T3_SYSTEM_PATH", "That is part of macOS or Commander. Commander leaves it alone.", map[string]any{"reason_code": "T3_SYSTEM_PATH"})
		}
	}
	ok := false
	for _, r := range leftoverRoots {
		root := filepath.Join(o.s.o.LibraryRoot, r)
		if within(p, root) && p != root {
			ok = true
		}
	}
	if !ok {
		return "", refuse("t3_forbidden", "T3_PATH_SCOPE", "That path is outside the folders Commander may clean or move.", map[string]any{"reason_code": "T3_PATH_SCOPE"})
	}
	c, err := canonPath(p)
	if err != nil {
		return "", refuse("not_found", "", "That path does not exist.", map[string]any{"what": "path"})
	}
	if c != p {
		return "", refuse("not_allowed", "", "That path is not its real path.", map[string]any{"reason_code": "path.not_realpath"})
	}
	return c, nil
}

func (o *privOp) resolveLeftovers(ctx context.Context, a *policy.Action, p privParams) (privPlan, actions.Display, *app.Refusal) {
	var plan privPlan
	if len(p.Paths) == 0 || len(p.Paths) > 20 {
		return plan, actions.Display{}, invalid("paths must hold 1 to 20 paths.")
	}
	apps, err := o.s.installedApps(ctx)
	if err != nil {
		return plan, actions.Display{}, refuse("busy", "", "The app inventory is not ready, so the orphan check can't run.", map[string]any{"reason_code": "orphan.inventory_unavailable"})
	}
	qid, dir, q := o.newQuarantine()
	plan = privPlan{QuarantineID: qid, DirName: dir, Q: q}
	d := actions.Display{Label: "Quarantine leftovers under /Library", Untrusted: map[string]string{},
		Impact: "moves each item into Commander's root quarantine; restoring needs the password again"}
	seen := map[string]bool{}
	allRoot := true
	for i, raw := range p.Paths {
		c, r := o.leftoverPath(ctx, raw)
		if r != nil {
			return plan, actions.Display{}, r
		}
		if seen[c] {
			return plan, actions.Display{}, invalid("The same path is listed twice.")
		}
		seen[c] = true
		owner, name, ok := o.s.leftoverOwner(ctx, c)
		if !ok {
			return plan, actions.Display{}, refuse("not_allowed", "", "That path is not a known leftover of an uninstalled app.", map[string]any{"reason_code": "leftovers.unknown"})
		}
		if !nameMatches(c, owner, name) {
			return plan, actions.Display{}, refuse("not_allowed", "", "That item's name doesn't match the uninstalled app.", map[string]any{"reason_code": "leftovers.name_mismatch"})
		}
		if bid := ownerInstalled(apps, "", vendorKey(owner)); bid != "" || ownerInstalled(apps, "", strings.ToLower(owner)) != "" {
			return plan, actions.Display{}, refuse("not_allowed", "", "An installed app owns that item, so it is not an orphan.", map[string]any{"reason_code": "orphan.owner_installed"})
		}
		id, err := lstatID(c)
		if err != nil {
			return plan, actions.Display{}, refuse("not_found", "", "That path does not exist.", map[string]any{"what": "path"})
		}
		measure(ctx, &id, 10*time.Second)
		if id.UID != o.s.rootUID {
			allRoot = false
		}
		to := o.s.mirror(q, c)
		plan.Steps = append(plan.Steps, []string{o.s.o.Mkdir, "-p", filepath.Dir(to)}, []string{o.s.o.Mv, "-n", c, to})
		plan.TimeoutsS = append(plan.TimeoutsS, 30, 30)
		mv := privMove{From: c, To: to, ID: id}
		if id.Type == "file" {
			mv.SHA256 = fileSHA256(c)
		}
		plan.Moves = append(plan.Moves, mv)
		if !slices.Contains(plan.Owners, owner) {
			plan.Owners = append(plan.Owners, owner)
		}
		kind := "file"
		if id.Type == "dir" {
			kind = "dir"
		}
		a.Preconds = append(a.Preconds, precond(kind, c, id))
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetPath, Path: c})
		a.Impact.Bytes += id.Bytes
		d.Argv = append(d.Argv, c)
		d.Untrusted[fmt.Sprintf("path%d", i)] = sanitize(c, 300)
	}
	a.Facts.OrphanChecked = true
	a.Facts.RootOwned = allRoot
	d.Identity = p.Paths[0]
	if len(p.Paths) > 1 {
		d.Identity = fmt.Sprintf("%d items under /Library", len(p.Paths))
	}
	d.Detail = fmtBytes(a.Impact.Bytes)
	return plan, d, nil
}

// ---------------------------------------------------------------------------- snapshot_delete

func (s *Set) snapshots(ctx context.Context) ([]string, bool) {
	r := runCmd(ctx, s.o.Tmutil, []string{"listlocalsnapshots", "/"}, 15*time.Second)
	if r.ExitCode != 0 {
		return nil, false
	}
	var out []string
	for _, ln := range strings.Split(string(r.Out), "\n") {
		if ln = strings.TrimSpace(ln); snapshotRe.MatchString(ln) {
			out = append(out, ln)
		}
	}
	return out, true
}

func (o *privOp) resolveSnapshot(ctx context.Context, a *policy.Action, p privParams) (privPlan, actions.Display, *app.Refusal) {
	var plan privPlan
	m := snapshotRe.FindStringSubmatch(p.Name)
	if m == nil {
		return plan, actions.Display{}, invalid("name is not a Time Machine local snapshot name.")
	}
	list, ok := o.s.snapshots(ctx)
	if !ok {
		return plan, actions.Display{}, refuse("busy", "", "The local snapshots can't be listed right now.", nil)
	}
	if !slices.Contains(list, p.Name) {
		return plan, actions.Display{}, refuse("not_found", "", "No local snapshot has that name.", map[string]any{"what": "snapshot"})
	}
	plan = privPlan{Snapshot: p.Name, Steps: [][]string{{o.s.o.Tmutil, "deletelocalsnapshots", m[1]}}, TimeoutsS: []int{180}}
	a.Targets = []policy.Target{{Kind: policy.TargetSnapshot, ID: p.Name}}
	a.Preconds = append(a.Preconds, precond("snapshot", p.Name, map[string]string{"name": p.Name}))
	return plan, actions.Display{Label: "Delete local snapshot", Identity: p.Name, Detail: "date " + m[1], Argv: []string{p.Name},
		Impact: "every local snapshot with that date on every mounted disk is deleted; this can't be undone"}, nil
}

// ---------------------------------------------------------------------------- kill_root_process

func (o *privOp) resolveKill(ctx context.Context, a *policy.Action, p privParams) (privPlan, actions.Display, *app.Refusal) {
	var plan privPlan
	if p.PID < 2 || p.PID > 99999 || p.StartUS < 1 {
		return plan, actions.Display{}, invalid("pid and start_us are required.")
	}
	if _, ok := parseSig(p.Sig); !ok {
		return plan, actions.Display{}, invalid("sig must be TERM or KILL.")
	}
	cur, ok := o.s.proc(p.PID)
	if !ok || cur.Zombie {
		return plan, actions.Display{}, refuse("not_found", "", "No process has that pid.", map[string]any{"what": "pid"})
	}
	if cur.StartUS != p.StartUS {
		return plan, actions.Display{}, refuse("pid_reused", "STALE_PROCESS", "That pid now belongs to a different process.", map[string]any{"current_start_us": cur.StartUS})
	}
	if cur.UID != o.s.rootUID {
		return plan, actions.Display{}, refuse("not_allowed", "", "That process is not root-owned; use process_signal.", map[string]any{"reason_code": "signal.not_root"})
	}
	si := o.s.codesign(cur.Exe)
	a.Facts.Running = true
	a.Facts.RootOwned = true
	a.Facts.PlatformBinary = cur.Exe == "" || platformPath(cur.Exe) || si.Platform || si.Apple
	if a.Facts.PlatformBinary {
		return plan, actions.Display{}, refuse("t3_forbidden", "T3_SYSTEM_PATH", "That is part of macOS. Commander leaves it alone.", map[string]any{"reason_code": "T3_SYSTEM_PATH"})
	}
	pr := procPre{PID: p.PID, StartUS: cur.StartUS, Exe: cur.Exe, UID: cur.UID, TeamID: si.TeamID, Sig: p.Sig}
	plan = privPlan{Proc: &pr, Sig: p.Sig, Steps: [][]string{{o.s.o.Kill, "-s", p.Sig, strconv.Itoa(int(p.PID))}}, TimeoutsS: []int{30}}
	a.Targets = []policy.Target{{Kind: policy.TargetProcess, PID: p.PID, StartUS: cur.StartUS, Exe: cur.Exe, TeamID: si.TeamID}}
	a.Impact = policy.Impact{PIDs: []int32{p.PID}}
	a.Preconds = append(a.Preconds, precond("process", fmt.Sprintf("pid %d", p.PID), pr))
	return plan, actions.Display{Label: "Signal root process", Identity: cur.Exe,
		Detail: fmt.Sprintf("pid %d · root · started %s · %s", p.PID, time.UnixMicro(cur.StartUS).Local().Format("15:04"), p.Sig),
		Argv:   []string{strconv.Itoa(int(p.PID)), strconv.FormatInt(p.StartUS, 10), p.Sig},
		Impact: "the root process is asked to exit (TERM) or killed (KILL)", Untrusted: map[string]string{"name": sanitize(cur.Comm, 40)}}, nil
}

// ---------------------------------------------------------------------------- quarantine_restore

func (o *privOp) resolveRestore(ctx context.Context, a *policy.Action, p privParams) (privPlan, actions.Display, *app.Refusal) {
	var plan privPlan
	if !ids.Valid(ids.Quarantine, p.QuarantineID) {
		return plan, actions.Display{}, invalid("quarantine_id is not a quarantine id.")
	}
	qid := ids.Normalize(p.QuarantineID)
	held, err := o.s.heldItems(ctx, "privileged", qid, "")
	if err != nil {
		return plan, actions.Display{}, refuse("busy", "", "The quarantine records can't be read right now.", nil)
	}
	if p.Item != nil {
		rowID, ok := o.s.itemRow(ctx, qid, *p.Item)
		if !ok {
			return plan, actions.Display{}, refuse("not_found", "", "The quarantine has no item with that index.", map[string]any{"what": "item"})
		}
		held = slices.DeleteFunc(held, func(h heldItem) bool { return h.RowID != rowID })
	}
	if len(held) == 0 {
		return plan, actions.Display{}, refuse("not_found", "", "Nothing in that quarantine is waiting to be restored.", map[string]any{"what": "quarantine_id"})
	}
	plan = privPlan{QuarantineID: qid}
	d := actions.Display{Label: "Restore from the root quarantine", Identity: qid, Argv: []string{qid}, Untrusted: map[string]string{},
		Impact: "puts each file back where it was and loads restored LaunchDaemons"}
	var boots [][]string
	for i, h := range held {
		if why := o.s.restoreCheck(h); why != "" {
			return plan, actions.Display{}, refuse("not_allowed", "", why, map[string]any{"reason_code": "quarantine.restore"})
		}
		id, _ := lstatID(h.Quarantined)
		plan.Steps = append(plan.Steps, []string{o.s.o.Mv, "-n", h.Quarantined, h.Original})
		plan.TimeoutsS = append(plan.TimeoutsS, 30)
		plan.Moves = append(plan.Moves, privMove{From: h.Quarantined, To: h.Original, ID: id, Launchd: h.Launchd, RowID: h.RowID})
		if o.s.bootstrapAfterRestore(h.Launchd, h.Original) {
			boots = append(boots, []string{o.s.o.Launchctl, "bootstrap", "system", h.Original})
		}
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetPath, Path: h.Original})
		a.Preconds = append(a.Preconds, precond("file", h.Original, id))
		d.Untrusted[fmt.Sprintf("path%d", i)] = sanitize(h.Original, 300)
	}
	for _, b := range boots {
		plan.Steps = append(plan.Steps, b)
		plan.TimeoutsS = append(plan.TimeoutsS, 30)
	}
	d.Detail = fmt.Sprintf("%d item(s)", len(held))
	return plan, d, nil
}

// launchdFolders hold what launchd loads or runs as root: a restore there needs root-owned
// content.
var launchdFolders = []string{"LaunchDaemons", "LaunchAgents", "PrivilegedHelperTools"}

// restoreOriginalOK: an original path a restore may write to is absolute, clean, and inside
// one of the /Library folders the privileged quarantine ops take from (daemon_remove's
// LaunchDaemons and PrivilegedHelperTools, and the rest of leftoverRoots), never Commander's
// own folder or the root quarantine.
func (s *Set) restoreOriginalOK(p string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0) {
		return false
	}
	if within(p, filepath.Join(s.o.LibraryRoot, "Application Support", "MacCommander")) || within(p, s.o.QuarantineRoot) {
		return false
	}
	for _, r := range leftoverRoots {
		if root := filepath.Join(s.o.LibraryRoot, r); within(p, root) && p != root {
			return true
		}
	}
	return false
}

func (s *Set) inLaunchdFolder(p string) bool {
	for _, r := range launchdFolders {
		if within(p, filepath.Join(s.o.LibraryRoot, r)) {
			return true
		}
	}
	return false
}

// bootstrapAfterRestore: a restored item is loaded again only if it was a system LaunchDaemon
// plist directly in /Library/LaunchDaemons.
func (s *Set) bootstrapAfterRestore(l *launchdInfo, to string) bool {
	return l != nil && l.Domain == "system" && strings.HasSuffix(to, ".plist") &&
		filepath.Dir(to) == filepath.Join(s.o.LibraryRoot, "LaunchDaemons")
}

// restoreCheck is PRV-04. The paths come from the database, so they are checked here before
// root uses them: the quarantined item is inside the root quarantine, is the inode Commander
// moved, is not a symlink, and is owned by root (in a launchd folder always; elsewhere by root
// or by the owner it had when it was quarantined); the original is inside the allowed folders
// and free.
func (s *Set) restoreCheck(h heldItem) string {
	q := h.Quarantined
	if !filepath.IsAbs(q) || filepath.Clean(q) != q || q == s.o.QuarantineRoot || !within(q, s.o.QuarantineRoot) {
		return "A quarantined path is outside Commander's root quarantine."
	}
	if !s.restoreOriginalOK(h.Original) {
		return "An original path is outside the folders Commander's admin actions take from."
	}
	cur, err := lstatID(q)
	if err != nil {
		return "A quarantined file is missing."
	}
	if cur.Ino != h.Inode || cur.Dev != h.Dev {
		return "A quarantined file is not the one Commander moved."
	}
	if cur.Type == "symlink" {
		return "A quarantined item is a symlink, so it is not restored."
	}
	if cur.UID != s.rootUID && (s.inLaunchdFolder(h.Original) || cur.UID != h.UID) {
		return "A quarantined item is not owned by root, so it is not restored."
	}
	if _, err := os.Lstat(h.Original); err == nil {
		return "Something else is at an original location now."
	}
	if fi, err := os.Stat(filepath.Dir(h.Original)); err != nil || !fi.IsDir() {
		return "An original folder no longer exists."
	}
	return ""
}

// itemRow maps a manifest item index to its quarantine_items row id.
func (s *Set) itemRow(ctx context.Context, qid string, idx int) (int64, bool) {
	if idx < 0 || s.d.DB == nil {
		return 0, false
	}
	var id int64
	err := s.d.DB.R.QueryRowContext(ctx, `SELECT id FROM quarantine_items WHERE quarantine_id=? ORDER BY id LIMIT 1 OFFSET ?`, qid, idx).Scan(&id)
	return id, err == nil
}

// ---------------------------------------------------------------------------- check, plan, probe

func (o *privOp) plan(a *policy.Action) (privPlan, error) {
	ps, err := preconds[privPlan](a, "plan")
	if err != nil {
		return privPlan{}, err
	}
	if len(ps) != 1 || ps[0].Op != o.op {
		return privPlan{}, errors.New("no recorded privileged plan")
	}
	return ps[0], nil
}

func (o *privOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	plan, err := o.plan(a)
	if err != nil {
		return "STALE_LAUNCH", err.Error()
	}
	switch o.op {
	case "daemon_remove":
		if len(plan.Moves) != 2 {
			return "STALE_LAUNCH", "no recorded plan"
		}
		for _, m := range plan.Moves {
			cur, err := lstatID(m.From)
			if err != nil {
				return "STALE_LAUNCH", "the helper's files changed"
			}
			if why := compareID(ctx, m.ID, cur); why != "" || cur.UID != o.s.rootUID || cur.Type != "file" {
				return "STALE_LAUNCH", "the helper's files changed"
			}
		}
		ls, _, code, why := o.daemonIdentity(ctx, plan.Label, plan.Moves[0].From)
		if code != "" {
			return "STALE_LAUNCH", why
		}
		if ls.Loaded != plan.Loaded {
			return "STALE_LAUNCH", "its loaded state changed"
		}
		if ls.Loaded && ls.Program != "" && ls.Program != plan.Program {
			return "STALE_LAUNCH", "its program changed"
		}
		if r := o.orphanCheck(ctx, plan.Moves[1].TeamID, plan.Vendor); r != nil {
			return "STALE_FILE", "the owner app came back or the inventory is unavailable"
		}
	case "leftovers_quarantine":
		apps, err := o.s.installedApps(ctx)
		if err != nil {
			return "STALE_FILE", "the inventory is unavailable"
		}
		for _, ow := range plan.Owners {
			if ownerInstalled(apps, "", vendorKey(ow)) != "" || ownerInstalled(apps, "", strings.ToLower(ow)) != "" {
				return "STALE_FILE", "the owner app came back"
			}
		}
		for _, m := range plan.Moves {
			if why := checkFile(ctx, m.ID); why != "" {
				return "STALE_FILE", m.From + ": " + why
			}
		}
	case "snapshot_delete":
		list, ok := o.s.snapshots(ctx)
		if !ok || !slices.Contains(list, plan.Snapshot) {
			return "STALE_SNAPSHOT", "the snapshot is gone"
		}
	case "kill_root_process":
		if plan.Proc == nil {
			return "STALE_PROCESS", "no recorded process"
		}
		return o.s.checkProc(*plan.Proc)
	case "quarantine_restore":
		held, err := o.s.heldItems(ctx, "privileged", plan.QuarantineID, "")
		if err != nil {
			return "STALE_FILE", "the quarantine records can't be read"
		}
		for _, m := range plan.Moves {
			i := slices.IndexFunc(held, func(h heldItem) bool { return h.RowID == m.RowID })
			if i < 0 {
				return "STALE_FILE", "an item was restored or purged already"
			}
			if why := o.s.restoreCheck(held[i]); why != "" {
				return "STALE_FILE", why
			}
		}
	}
	if plan.Q != "" {
		if _, err := os.Lstat(plan.Q); err == nil {
			return "STALE_FILE", "the quarantine folder exists already"
		}
	}
	return "", ""
}

func (o *privOp) Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error) {
	plan, err := o.plan(a)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"action": PrivPrefix + o.op, "sudo": "sudo -k -S -p '' -- <argv>", "argv": plan.Steps, "timeouts_s": plan.TimeoutsS}
	var est int64
	for _, m := range plan.Moves {
		est += m.ID.Bytes
	}
	if est > 0 {
		out["estimated_bytes"] = est
	}
	if plan.QuarantineID != "" && o.op != "quarantine_restore" {
		out["quarantine_id"], out["dir_name"] = plan.QuarantineID, plan.DirName
	}
	return mustJSON(out), nil
}

// Probe: a privileged action that was started is always interrupted after a crash (§4.6),
// because the password is gone.
func (o *privOp) Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) actions.ProbeResult {
	return actions.ProbeUnknown
}

// rebuild re-derives the argv from the captured plan with the same templates, so Run can't
// execute anything the card did not show.
func (o *privOp) rebuild(plan privPlan, p privParams) ([][]string, error) {
	switch o.op {
	case "daemon_remove":
		if len(plan.Moves) != 2 || p.Label != plan.Label || !privLabelRe.MatchString(p.Label) {
			return nil, errors.New("plan does not match the parameters")
		}
		return o.daemonSteps(plan.Label, plan.Moves[0].From, plan.Moves[1].From, plan.Q), nil
	case "leftovers_quarantine":
		if len(plan.Moves) != len(p.Paths) {
			return nil, errors.New("plan does not match the parameters")
		}
		var st [][]string
		for i, m := range plan.Moves {
			if m.From != p.Paths[i] || m.To != o.s.mirror(plan.Q, m.From) {
				return nil, errors.New("plan does not match the parameters")
			}
			st = append(st, []string{o.s.o.Mkdir, "-p", filepath.Dir(m.To)}, []string{o.s.o.Mv, "-n", m.From, m.To})
		}
		return st, nil
	case "snapshot_delete":
		m := snapshotRe.FindStringSubmatch(p.Name)
		if m == nil || p.Name != plan.Snapshot {
			return nil, errors.New("plan does not match the parameters")
		}
		return [][]string{{o.s.o.Tmutil, "deletelocalsnapshots", m[1]}}, nil
	case "kill_root_process":
		if plan.Proc == nil || plan.Proc.PID != p.PID || plan.Proc.StartUS != p.StartUS || plan.Sig != p.Sig {
			return nil, errors.New("plan does not match the parameters")
		}
		if _, ok := parseSig(p.Sig); !ok {
			return nil, errors.New("bad signal")
		}
		return [][]string{{o.s.o.Kill, "-s", p.Sig, strconv.Itoa(int(p.PID))}}, nil
	case "btm_dump":
		return [][]string{{o.s.o.Sfltool, "dumpbtm"}}, nil
	case "dns_flush":
		return [][]string{{o.s.o.Dscacheutil, "-flushcache"}, {o.s.o.Killall, "-HUP", "mDNSResponder"}}, nil
	case "quarantine_restore":
		if ids.Normalize(p.QuarantineID) != plan.QuarantineID {
			return nil, errors.New("plan does not match the parameters")
		}
		var st, boots [][]string
		for _, m := range plan.Moves {
			if filepath.Clean(m.From) != m.From || m.From == o.s.o.QuarantineRoot || !within(m.From, o.s.o.QuarantineRoot) || !o.s.restoreOriginalOK(m.To) {
				return nil, errors.New("plan does not match the parameters")
			}
			st = append(st, []string{o.s.o.Mv, "-n", m.From, m.To})
			if o.s.bootstrapAfterRestore(m.Launchd, m.To) {
				boots = append(boots, []string{o.s.o.Launchctl, "bootstrap", "system", m.To})
			}
		}
		return append(st, boots...), nil
	}
	return nil, errors.New("unknown privileged op")
}

// ---------------------------------------------------------------------------- run

type stepRes struct {
	N        int    `json:"n"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

func (o *privOp) Run(ctx context.Context, a *policy.Action, rc actions.RunContext) (actions.Outcome, error) {
	if rc.Sudo == nil {
		return actions.Outcome{}, errors.New("privileged: no sudo session")
	}
	p, r := o.params(a)
	if r != nil {
		return actions.Outcome{}, errors.New(r.Message)
	}
	plan, err := o.plan(a)
	if err != nil {
		return actions.Outcome{}, err
	}
	want, err := o.rebuild(plan, p)
	if err != nil || !slices.EqualFunc(want, plan.Steps, slices.Equal[[]string]) || len(plan.TimeoutsS) != len(plan.Steps) {
		return actions.Outcome{}, errors.New("privileged: the argv differs from the approved card; nothing was run")
	}
	for _, st := range plan.Steps {
		if len(st) == 0 || !filepath.IsAbs(st[0]) || !o.s.allowlisted(st[0]) {
			return actions.Outcome{}, ErrNotAllowlisted
		}
	}
	step := rc.Step
	if step == nil {
		step = func(int) error { return nil }
	}
	now := o.s.now
	if rc.Now != nil {
		now = rc.Now
	}
	created := now()
	quarantining := o.op == "daemon_remove" || o.op == "leftovers_quarantine"
	var man manifest
	if quarantining {
		man = manifest{QuarantineID: plan.QuarantineID, DirName: plan.DirName, ApprovalID: rc.ApprovalID,
			CreatedAt: created.UTC().Format(time.RFC3339), Reason: o.reason(plan), State: "planned"}
		for _, m := range plan.Moves {
			it := qItemFrom(m.ID, m.To)
			it.Original, it.TeamID, it.SHA256, it.Launchd = m.From, m.TeamID, m.SHA256, m.Launchd
			man.Items = append(man.Items, it)
		}
		if _, err := o.s.writeManifest(man); err != nil {
			return actions.Outcome{}, fmt.Errorf("privileged: manifest: %v", err)
		}
	}
	// Step 1 of the batch is the preflight; this item's steps are numbered from 2.
	steps := []stepRes{{N: 1, ExitCode: 0}}
	var out []byte
	fail := func(err error) (actions.Outcome, error) {
		res := map[string]any{"op": o.op, "steps": steps}
		if quarantining {
			res["quarantine_id"] = plan.QuarantineID
			man.State = "partial"
			_, _ = o.s.writeManifest(man)
		}
		return actions.Outcome{Result: mustJSON(res), Partial: len(steps) > 1}, err
	}
	for i, argv := range plan.Steps {
		n := i + 2
		if err := step(n); err != nil {
			return fail(err)
		}
		res, err := rc.Sudo.Run(ctx, argv, time.Duration(plan.TimeoutsS[i])*time.Second)
		sr := stepRes{N: n, ExitCode: res.ExitCode}
		if err != nil {
			sr.Error = errCode(err)
			steps = append(steps, sr)
			return fail(err)
		}
		steps = append(steps, sr)
		if res.ExitCode != 0 {
			if o.op == "daemon_remove" && i == 0 && !o.s.launchPrint(ctx, "system/"+plan.Label).Loaded {
				continue // bootout of a service that is already gone counts as success
			}
			steps[len(steps)-1].Error = "exec_failed"
			return fail(fmt.Errorf("privileged: step %d exited %d: %s", n, res.ExitCode, clip(res.Stderr, 200)))
		}
		if o.op == "btm_dump" {
			out = res.Stdout
		}
	}
	return o.finish(ctx, rc, plan, man, steps, out, created)
}

func errCode(err error) string {
	switch {
	case errors.Is(err, ErrSudoAuth):
		return "SUDO_BAD_PASSWORD"
	case errors.Is(err, ErrSudoTimeout):
		return "SUDO_TIMEOUT"
	case errors.Is(err, ErrNotAllowlisted):
		return "T3_SUDO"
	}
	return "exec_failed"
}

func (o *privOp) reason(plan privPlan) string {
	if o.op == "daemon_remove" {
		return "Orphaned LaunchDaemon " + plan.Label + ": no installed app owns it"
	}
	return fmt.Sprintf("Leftovers of an uninstalled app (%d item(s))", len(plan.Moves))
}

// finish post-verifies without root and records the result (§5.7: originals ENOENT,
// quarantined files with the same inodes).
func (o *privOp) finish(ctx context.Context, rc actions.RunContext, plan privPlan, man manifest, steps []stepRes, stdout []byte, created time.Time) (actions.Outcome, error) {
	res := map[string]any{"op": o.op, "steps": steps}
	switch o.op {
	case "daemon_remove", "leftovers_quarantine":
		var bad []string
		for _, m := range plan.Moves {
			if _, err := os.Lstat(m.From); !errors.Is(err, syscall.ENOENT) {
				bad = append(bad, "original still present")
				continue
			}
			if cur, err := lstatID(m.To); err != nil || !sameObject(cur, m.ID) {
				bad = append(bad, "quarantined copy missing or different")
			}
		}
		if o.op == "daemon_remove" {
			res["label"] = plan.Label
			if plan.PID > 0 {
				res["stopped"] = map[string]any{"pid": plan.PID}
			}
			if o.s.launchPrint(ctx, "system/"+plan.Label).Loaded {
				bad = append(bad, "service still loaded")
			}
		}
		res["quarantine_id"] = plan.QuarantineID
		if len(bad) > 0 {
			man.State = "partial"
			_, _ = o.s.writeManifest(man)
			res["verify"] = bad
			return actions.Outcome{Result: mustJSON(res), Partial: true}, fmt.Errorf("privileged: post-verify failed: %s", strings.Join(bad, "; "))
		}
		man.State = "done"
		mp, err := o.s.writeManifest(man)
		if err != nil {
			mp = ""
		}
		b := qBatch{ID: plan.QuarantineID, Kind: "privileged", DirName: plan.DirName, Root: o.s.o.QuarantineRoot, ApprovalID: rc.ApprovalID,
			JournalID: rc.JournalID, Reason: man.Reason, ManifestPath: mp, CreatedAt: created}
		if err := o.s.writeQuarantine(ctx, b, man.Items); err != nil {
			res["restorable"] = false
			return actions.Outcome{Result: mustJSON(res), Partial: true}, fmt.Errorf("privileged: moved, but the quarantine record failed: %v (the manifest at %s lists the files)", err, mp)
		}
		res["restorable"] = true
		res["item"] = 0
		return actions.Outcome{Result: mustJSON(res), Undo: &policy.UndoRecipe{Kind: policy.UndoPrivRestore, Password: true,
			ValidUntil: created.AddDate(10, 0, 0),
			Inverse: inverse(PrivPrefix+"quarantine_restore", map[string]any{
				"params": map[string]any{"quarantine_id": plan.QuarantineID}, "reason": "Undo: restore from Commander's root quarantine."}),
			Note: "Restore from the root quarantine (needs the admin password)."}}, nil
	case "kill_root_process":
		exited := false
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			if !o.s.alive(plan.Proc.PID, plan.Proc.StartUS) {
				exited = true
				break
			}
			if !sleepCtx(ctx, o.s.o.QuitPoll) {
				break
			}
		}
		res["pid"], res["sig"], res["exited"] = plan.Proc.PID, plan.Sig, exited
	case "snapshot_delete":
		list, ok := o.s.snapshots(ctx)
		res["snapshot"] = plan.Snapshot
		res["deleted"] = ok && !slices.Contains(list, plan.Snapshot)
	case "btm_dump":
		res["bytes"] = len(stdout)
		res["entries"] = strings.Count(string(stdout), "UUID:")
	case "quarantine_restore":
		var done []int64
		var bad []string
		for _, m := range plan.Moves {
			if cur, err := lstatID(m.To); err == nil && cur.Ino == m.ID.Ino && cur.Dev == m.ID.Dev {
				done = append(done, m.RowID)
			} else {
				bad = append(bad, "not back at its original path")
			}
		}
		if err := o.s.markRestored(ctx, done); err != nil {
			bad = append(bad, "record update failed")
		}
		o.s.updateManifestRestored(plan.QuarantineID, plan.Moves, done, o.s.now())
		res["quarantine_id"], res["restored"] = plan.QuarantineID, len(done)
		if len(bad) > 0 {
			res["verify"] = bad
			return actions.Outcome{Result: mustJSON(res), Partial: len(done) > 0}, fmt.Errorf("privileged: post-verify failed: %s", strings.Join(bad, "; "))
		}
	}
	return actions.Outcome{Result: mustJSON(res)}, nil
}

// updateManifestRestored notes restored items in the user manifest, if it exists.
func (s *Set) updateManifestRestored(qid string, moves []privMove, done []int64, at time.Time) {
	p := s.manifestPath(qid)
	b, err := readSmall(p, 4<<20)
	if err != nil {
		return
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return
	}
	var restored []string
	for _, mv := range moves {
		if slices.Contains(done, mv.RowID) {
			restored = append(restored, mv.To)
		}
	}
	m["restored"] = append(asStrings(m["restored"]), restored...)
	m["restored_at"] = at.UTC().Format(time.RFC3339)
	out, _ := json.MarshalIndent(m, "", "  ")
	tmp := p + ".tmp"
	if os.WriteFile(tmp, out, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

func asStrings(v any) []string {
	l, _ := v.([]any)
	var out []string
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
