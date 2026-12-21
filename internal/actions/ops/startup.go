package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"maccommander/internal/actions"
	"maccommander/internal/app"
	"maccommander/internal/ids"
	"maccommander/internal/policy"
	"maccommander/internal/sysutil"
)

// startup_disable and startup_enable (tools.md §3) for user LaunchAgents in
// ~/Library/LaunchAgents only. Disable boots the job out and moves its plist into the user
// quarantine; enable moves it back and bootstraps it. Login items return not_supported.

var labelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)

type startupParams struct {
	Label        string `json:"label"`
	Scope        string `json:"scope"`
	QuarantineID string `json:"quarantine_id"`
}

// launchPre is the "launch" precondition (§4.5): label, plist identity, program, loaded state.
type launchPre struct {
	Label   string `json:"label"`
	Domain  string `json:"domain"` // gui/<uid>
	Plist   fileID `json:"plist"`
	SHA256  string `json:"sha256,omitempty"`
	Program string `json:"program"`
	Loaded  bool   `json:"loaded"`
	PID     int    `json:"pid,omitempty"`
	// startup_enable
	Method       string `json:"method,omitempty"` // restore | enable
	QuarantineID string `json:"quarantine_id,omitempty"`
	RowID        int64  `json:"row_id,omitempty"`
	Quarantined  string `json:"quarantined,omitempty"`
}

type launchState struct {
	Loaded  bool
	State   string
	Program string
	Path    string // the plist launchd loaded the service from ("path = …")
	PID     int
}

// launchPrint runs `launchctl print <target>` (no root needed) and reads its top-level lines.
func (s *Set) launchPrint(ctx context.Context, target string) launchState {
	r := runCmd(ctx, s.o.Launchctl, []string{"print", target}, 10*time.Second)
	if r.ExitCode != 0 || r.TimedOut {
		return launchState{}
	}
	return parseLaunchPrint(string(r.Out))
}

func parseLaunchPrint(txt string) launchState {
	st := launchState{Loaded: true}
	for _, ln := range strings.Split(txt, "\n") {
		if !strings.HasPrefix(ln, "\t") || strings.HasPrefix(ln, "\t\t") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(ln), " = ")
		if !ok {
			continue
		}
		switch k {
		case "state":
			st.State = v
		case "program":
			st.Program = v
		case "path":
			st.Path = v
		case "pid":
			st.PID, _ = strconv.Atoi(v)
		}
	}
	return st
}

// plistLabelProgram reads Label and the program (Program or ProgramArguments[0]).
func plistLabelProgram(path string) (label, program string, err error) {
	b, err := readSmall(path, 1<<20)
	if err != nil {
		return "", "", err
	}
	m, err := sysutil.ParsePlistDict(b)
	if err != nil {
		return "", "", err
	}
	program = sysutil.Str(m, "Program")
	if program == "" {
		if args := sysutil.Arr(m, "ProgramArguments"); len(args) > 0 {
			program, _ = args[0].(string)
		}
	}
	return sysutil.Str(m, "Label"), program, nil
}

func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("not a small regular file")
	}
	b := make([]byte, fi.Size())
	_, err = f.ReadAt(b, 0)
	if err != nil && fi.Size() > 0 {
		return nil, err
	}
	return b, nil
}

// findAgent finds the plists in dir whose Label is label (normally <label>.plist).
func findAgent(dir, label string) []string {
	var out []string
	direct := filepath.Join(dir, label+".plist")
	if l, _, err := plistLabelProgram(direct); err == nil && l == label {
		out = append(out, direct)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for i, e := range ents {
		if i > 500 {
			break
		}
		p := filepath.Join(dir, e.Name())
		if p == direct || !strings.HasSuffix(e.Name(), ".plist") || !e.Type().IsRegular() {
			continue
		}
		if l, _, err := plistLabelProgram(p); err == nil && l == label {
			out = append(out, p)
		}
	}
	return out
}

type startupOp struct {
	s      *Set
	enable bool
}

func (o *startupOp) name() string {
	if o.enable {
		return "startup_enable"
	}
	return "startup_disable"
}

func (o *startupOp) domain() string { return "gui/" + strconv.Itoa(o.s.o.UID) }

func (o *startupOp) params(a *policy.Action) (startupParams, *app.Refusal) {
	var p startupParams
	if r := decode(a.Params, &p); r != nil {
		return p, r
	}
	if !labelRe.MatchString(p.Label) {
		return p, invalid("label is not a launchd label.")
	}
	if strings.HasPrefix(strings.ToLower(p.Label), "com.apple.") {
		return p, refuse("t3_forbidden", "T3_SYSTEM_PATH", "That is part of macOS. Commander leaves it alone.", map[string]any{"reason_code": "T3_SYSTEM_PATH"})
	}
	if p.Scope == "" {
		p.Scope = "user_agent"
	}
	return p, nil
}

func (o *startupOp) Resolve(ctx context.Context, a *policy.Action) (actions.Display, *app.Refusal) {
	p, r := o.params(a)
	if r != nil {
		return actions.Display{}, r
	}
	a.Targets, a.Preconds, a.Impact = nil, nil, policy.Impact{}
	if o.enable {
		return o.resolveEnable(ctx, a, p)
	}
	if p.Scope == "login_item" {
		return actions.Display{}, refuse("not_supported", "", "Login items can't be disabled by Commander yet.", nil)
	}
	if p.Scope != "user_agent" {
		return actions.Display{}, invalid("scope must be user_agent or login_item.")
	}
	found := findAgent(o.s.o.LaunchAgents, p.Label)
	switch {
	case len(found) == 0:
		for _, sub := range []string{"LaunchAgents", "LaunchDaemons"} {
			if len(findAgent(filepath.Join(o.s.o.LibraryRoot, sub), p.Label)) > 0 {
				return actions.Display{}, refuse("not_allowed", "", "That item is in /Library and needs privileged_run daemon_remove.",
					map[string]any{"reason_code": "startup.needs_privilege"})
			}
		}
		return actions.Display{}, refuse("not_found", "", "No user LaunchAgent has that label.", map[string]any{"what": "label"})
	case len(found) > 1:
		return actions.Display{}, refuse("ambiguous", "", "More than one LaunchAgent has that label.", map[string]any{"matches": len(found)})
	}
	plist := found[0]
	id, err := lstatID(plist)
	if err != nil || id.Type != "file" {
		return actions.Display{}, refuse("not_allowed", "", "The plist is not a regular file.", map[string]any{"reason_code": "startup.not_regular"})
	}
	if id.UID != o.s.o.UID {
		return actions.Display{}, refuse("not_allowed", "", "The plist is not owned by you; it needs privileged_run.", map[string]any{"reason_code": "startup.needs_privilege"})
	}
	if c, err := canonPath(plist); err != nil || c != plist {
		if err == nil {
			plist = c
			id.Path = c
		}
	}
	_, prog, _ := plistLabelProgram(plist)
	ls := o.s.launchPrint(ctx, o.domain()+"/"+p.Label)
	if ls.Program != "" {
		prog = ls.Program
	}
	pre := launchPre{Label: p.Label, Domain: o.domain(), Plist: id, SHA256: fileSHA256(plist), Program: prog, Loaded: ls.Loaded, PID: ls.PID}
	a.Facts.CommanderManaged = o.s.restoredByCommander(ctx, plist)
	a.Facts.Running = ls.PID > 0
	a.Targets = []policy.Target{
		{Kind: policy.TargetLaunchItem, Label: p.Label, Domain: o.domain(), Path: plist, Exe: prog},
		{Kind: policy.TargetPath, Path: plist},
	}
	if ls.PID > 0 {
		pi, ok := o.s.proc(int32(ls.PID))
		if ok {
			a.Targets[0].PID, a.Targets[0].StartUS = int32(ls.PID), pi.StartUS
			a.Impact.PIDs = []int32{int32(ls.PID)}
			a.Impact.FootprintBytes = o.s.footprint(int32(ls.PID), pi.StartUS)
		}
	}
	a.Preconds = []policy.Precondition{precond("launch", p.Label, pre)}
	state := "not loaded"
	if ls.Loaded {
		state = "loaded"
		if ls.State != "" {
			state += " · " + ls.State
		}
		if ls.PID > 0 {
			state += fmt.Sprintf(" · pid %d", ls.PID)
		}
	}
	return actions.Display{Label: "Disable startup item", Identity: p.Label, Detail: state,
		Argv:      []string{"startup_disable", p.Label},
		Impact:    "stops it now and at login; the plist is kept in Commander's quarantine and can be restored",
		Untrusted: map[string]string{"plist": sanitize(o.s.tildePath(plist), 300), "program": sanitize(o.s.tildePath(prog), 300)}}, nil
}

func (o *startupOp) resolveEnable(ctx context.Context, a *policy.Action, p startupParams) (actions.Display, *app.Refusal) {
	if p.QuarantineID != "" && !ids.Valid(ids.Quarantine, p.QuarantineID) {
		return actions.Display{}, invalid("quarantine_id is not a quarantine id.")
	}
	held, err := o.s.heldItems(ctx, "user_startup", p.QuarantineID, p.Label)
	if err != nil {
		return actions.Display{}, refuse("busy", "", "The quarantine records can't be read right now.", nil)
	}
	d := actions.Display{Label: "Re-enable startup item", Identity: p.Label, Argv: []string{"startup_enable", p.Label}, Untrusted: map[string]string{}}
	var pre launchPre
	switch {
	case len(held) > 1:
		var m []string
		for _, h := range held {
			m = append(m, h.QuarantineID)
		}
		return actions.Display{}, refuse("ambiguous", "", "Several quarantine records have that label; pass quarantine_id.", map[string]any{"matches": m})
	case len(held) == 1:
		h := held[0]
		qid, err := lstatID(h.Quarantined)
		if err != nil || qid.Ino != h.Inode || qid.Dev != h.Dev {
			return actions.Display{}, refuse("not_found", "", "The quarantined plist is missing or was replaced.", map[string]any{"what": "quarantine_item"})
		}
		_, prog, _ := plistLabelProgram(h.Quarantined)
		pre = launchPre{Label: p.Label, Domain: o.domain(), Plist: qid, Program: prog, Method: "restore",
			QuarantineID: h.QuarantineID, RowID: h.RowID, Quarantined: h.Quarantined}
		pre.Plist.Path = h.Original
		a.Facts.CommanderManaged = true
		d.Detail = "restores the plist from Commander's quarantine and loads it"
		d.Untrusted["plist"] = sanitize(o.s.tildePath(h.Original), 300)
		d.Argv = append(d.Argv, h.QuarantineID)
	default:
		if p.QuarantineID != "" {
			return actions.Display{}, refuse("not_found", "", "No held quarantine record matches.", map[string]any{"what": "quarantine_id"})
		}
		found := findAgent(o.s.o.LaunchAgents, p.Label)
		if len(found) != 1 {
			if len(found) > 1 {
				return actions.Display{}, refuse("ambiguous", "", "More than one LaunchAgent has that label.", map[string]any{"matches": len(found)})
			}
			return actions.Display{}, refuse("not_found", "", "No disabled startup item has that label.", map[string]any{"what": "label"})
		}
		ls := o.s.launchPrint(ctx, o.domain()+"/"+p.Label)
		if ls.Loaded {
			return actions.Display{}, refuse("not_allowed", "", "That startup item is already loaded.", map[string]any{"reason_code": "startup.already_loaded"})
		}
		id, err := lstatID(found[0])
		if err != nil || id.Type != "file" || id.UID != o.s.o.UID {
			return actions.Display{}, refuse("not_allowed", "", "The plist is not a regular file you own.", map[string]any{"reason_code": "startup.not_regular"})
		}
		_, prog, _ := plistLabelProgram(found[0])
		pre = launchPre{Label: p.Label, Domain: o.domain(), Plist: id, SHA256: fileSHA256(found[0]), Program: prog, Method: "enable"}
		d.Detail = "enables it in launchd and loads it (Commander did not disable it)"
		d.Untrusted["plist"] = sanitize(o.s.tildePath(found[0]), 300)
	}
	if pre.Program != "" {
		if _, err := os.Stat(pre.Program); err != nil {
			d.Detail += " · its program is missing, so it would fail again"
		}
	}
	d.Untrusted["program"] = sanitize(o.s.tildePath(pre.Program), 300)
	d.Impact = "it starts now and at every login"
	a.Targets = []policy.Target{
		{Kind: policy.TargetLaunchItem, Label: p.Label, Domain: o.domain(), Path: pre.Plist.Path, Exe: pre.Program},
		{Kind: policy.TargetPath, Path: pre.Plist.Path},
	}
	a.Preconds = []policy.Precondition{precond("launch", p.Label, pre)}
	return d, nil
}

func (o *startupOp) pre(a *policy.Action) (launchPre, error) {
	ps, err := preconds[launchPre](a, "launch")
	if err != nil {
		return launchPre{}, err
	}
	if len(ps) != 1 {
		return launchPre{}, errors.New("no recorded startup item")
	}
	return ps[0], nil
}

func (o *startupOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	pre, err := o.pre(a)
	if err != nil {
		return "STALE_LAUNCH", err.Error()
	}
	if o.enable {
		if pre.Program != "" {
			if _, err := os.Stat(pre.Program); err != nil {
				return "STALE_LAUNCH", "program_missing"
			}
		}
		if _, err := os.Lstat(pre.Plist.Path); err == nil && pre.Method == "restore" {
			return "STALE_LAUNCH", "the original path is taken"
		}
		if pre.Method == "restore" {
			cur, err := lstatID(pre.Quarantined)
			if err != nil || cur.Ino != pre.Plist.Ino || cur.Dev != pre.Plist.Dev {
				return "STALE_LAUNCH", "the quarantined plist changed"
			}
			held, err := o.s.heldItems(ctx, "user_startup", pre.QuarantineID, pre.Label)
			if err != nil || len(held) != 1 || held[0].RowID != pre.RowID {
				return "STALE_LAUNCH", "the quarantine record is gone"
			}
			return "", ""
		}
		if why := checkFile(ctx, pre.Plist); why != "" {
			return "STALE_LAUNCH", "plist: " + why
		}
		if o.s.launchPrint(ctx, pre.Domain+"/"+pre.Label).Loaded {
			return "STALE_LAUNCH", "it is loaded already"
		}
		return "", ""
	}
	if why := checkFile(ctx, pre.Plist); why != "" {
		return "STALE_LAUNCH", "plist: " + why
	}
	if pre.SHA256 != "" && fileSHA256(pre.Plist.Path) != pre.SHA256 {
		return "STALE_LAUNCH", "the plist contents changed"
	}
	l, prog, err := plistLabelProgram(pre.Plist.Path)
	if err != nil || l != pre.Label {
		return "STALE_LAUNCH", "the plist's label changed"
	}
	ls := o.s.launchPrint(ctx, pre.Domain+"/"+pre.Label)
	if ls.Program != "" {
		prog = ls.Program
	}
	if prog != pre.Program {
		return "STALE_LAUNCH", "its program changed"
	}
	// Loaded → not loaded is the direction this action goes, so it is not a change that
	// matters; not loaded → loaded is.
	if ls.Loaded && !pre.Loaded {
		return "STALE_LAUNCH", "it was loaded since"
	}
	return "", ""
}

func (o *startupOp) Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error) {
	pre, err := o.pre(a)
	if err != nil {
		return nil, err
	}
	target := pre.Domain + "/" + pre.Label
	var steps [][]string
	if o.enable {
		if pre.Method == "restore" {
			steps = append(steps, []string{"rename", pre.Quarantined, pre.Plist.Path})
		} else {
			steps = append(steps, []string{o.s.o.Launchctl, "enable", target})
		}
		steps = append(steps, []string{o.s.o.Launchctl, "bootstrap", pre.Domain, pre.Plist.Path})
	} else {
		if pre.Loaded {
			steps = append(steps, []string{o.s.o.Launchctl, "bootout", target})
		}
		steps = append(steps, []string{"rename", pre.Plist.Path, filepath.Join(o.s.o.UserRoot, "quarantine", "user", "q_<UTC>_<hex>", "…")})
	}
	return mustJSON(map[string]any{"action": o.name(), "label": pre.Label, "steps": steps}), nil
}

func (o *startupOp) Run(ctx context.Context, a *policy.Action, rc actions.RunContext) (actions.Outcome, error) {
	pre, err := o.pre(a)
	if err != nil {
		return actions.Outcome{}, err
	}
	step := rc.Step
	if step == nil {
		step = func(int) error { return nil }
	}
	now := o.s.now
	if rc.Now != nil {
		now = rc.Now
	}
	if o.enable {
		return o.runEnable(ctx, pre, step, now)
	}
	target := pre.Domain + "/" + pre.Label
	if err := step(1); err != nil {
		return actions.Outcome{}, err
	}
	bootedOut := false
	if pre.Loaded {
		r := runCmd(ctx, o.s.o.Launchctl, []string{"bootout", target}, 30*time.Second)
		if r.ExitCode != 0 && o.s.launchPrint(ctx, target).Loaded {
			return actions.Outcome{}, fmt.Errorf("startup_disable: launchctl bootout exited %d", r.ExitCode)
		}
		bootedOut = true
	}
	if err := step(2); err != nil {
		return actions.Outcome{Result: mustJSON(map[string]any{"label": pre.Label, "booted_out": bootedOut, "moved": false}), Partial: true}, err
	}
	created := now()
	dir := quarantineDirName(created)
	qroot := filepath.Join(o.s.o.UserRoot, "quarantine", "user")
	dest := o.s.mirror(filepath.Join(qroot, dir), pre.Plist.Path)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return actions.Outcome{Partial: bootedOut}, fmt.Errorf("startup_disable: quarantine folder: %v", err)
	}
	cur, err := lstatID(pre.Plist.Path)
	if err != nil || !sameObject(cur, pre.Plist) {
		return actions.Outcome{Partial: bootedOut}, errors.New("STALE_LAUNCH: the plist changed before the move")
	}
	if err := unix.RenamexNp(pre.Plist.Path, dest, unix.RENAME_EXCL); err != nil {
		return actions.Outcome{Partial: bootedOut}, fmt.Errorf("startup_disable: move: %v", err)
	}
	qid := ids.NewAt(ids.Quarantine, created)
	it := qItemFrom(cur, dest)
	it.SHA256 = fileSHA256(dest)
	it.Launchd = &launchdInfo{Domain: pre.Domain, Label: pre.Label, WasLoaded: pre.Loaded}
	b := qBatch{ID: qid, Kind: "user_startup", DirName: dir, Root: qroot, ApprovalID: rc.ApprovalID, JournalID: rc.JournalID,
		Reason: "Disabled startup item " + pre.Label, CreatedAt: created}
	if err := o.s.writeQuarantine(ctx, b, []qItem{it}); err != nil {
		// Keep the records and the files consistent: put the plist back.
		_ = unix.RenamexNp(dest, pre.Plist.Path, unix.RENAME_EXCL)
		return actions.Outcome{Partial: bootedOut}, fmt.Errorf("startup_disable: quarantine record: %v", err)
	}
	return actions.Outcome{
		Result: mustJSON(map[string]any{"label": pre.Label, "scope": "user_agent", "was_loaded": pre.Loaded, "booted_out": bootedOut, "quarantine_id": qid}),
		Undo: &policy.UndoRecipe{Kind: policy.UndoRestorePlist, ValidUntil: created.Add(90 * 24 * time.Hour),
			Inverse: inverse("startup_enable", map[string]any{"label": pre.Label, "quarantine_id": qid, "reason": "Undo: restore the startup item Commander disabled."}),
			Note:    "Restore the plist from Commander's quarantine and load it again."},
	}, nil
}

func (o *startupOp) runEnable(ctx context.Context, pre launchPre, step func(int) error, now func() time.Time) (actions.Outcome, error) {
	if err := step(1); err != nil {
		return actions.Outcome{}, err
	}
	restored := false
	if pre.Method == "restore" {
		if err := unix.RenamexNp(pre.Quarantined, pre.Plist.Path, unix.RENAME_EXCL); err != nil {
			return actions.Outcome{}, fmt.Errorf("startup_enable: move back: %v", err)
		}
		restored = true
		if err := o.s.markRestored(ctx, []int64{pre.RowID}); err != nil {
			_ = unix.RenamexNp(pre.Plist.Path, pre.Quarantined, unix.RENAME_EXCL)
			return actions.Outcome{}, fmt.Errorf("startup_enable: quarantine record: %v", err)
		}
	} else {
		r := runCmd(ctx, o.s.o.Launchctl, []string{"enable", pre.Domain + "/" + pre.Label}, 30*time.Second)
		if r.ExitCode != 0 {
			return actions.Outcome{}, fmt.Errorf("startup_enable: launchctl enable exited %d", r.ExitCode)
		}
	}
	if err := step(2); err != nil {
		return actions.Outcome{Result: mustJSON(map[string]any{"label": pre.Label, "restored": restored, "bootstrapped": false}), Partial: true}, err
	}
	r := runCmd(ctx, o.s.o.Launchctl, []string{"bootstrap", pre.Domain, pre.Plist.Path}, 30*time.Second)
	boot := r.ExitCode == 0 || o.s.launchPrint(ctx, pre.Domain+"/"+pre.Label).Loaded
	res := map[string]any{"label": pre.Label, "restored": restored, "bootstrapped": boot}
	if pre.QuarantineID != "" {
		res["quarantine_id"] = pre.QuarantineID
	}
	out := actions.Outcome{Result: mustJSON(res), Partial: !boot,
		Undo: &policy.UndoRecipe{Kind: policy.UndoDisable, ValidUntil: now().Add(90 * 24 * time.Hour),
			Inverse: inverse("startup_disable", map[string]any{"label": pre.Label, "reason": "Undo: disable the startup item again."}),
			Note:    "Disable it again (the plist goes back to Commander's quarantine)."}}
	if !boot {
		return out, fmt.Errorf("startup_enable: the plist is back but launchctl bootstrap exited %d", r.ExitCode)
	}
	return out, nil
}

func (o *startupOp) Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) actions.ProbeResult {
	pre, err := o.pre(a)
	if err != nil {
		return actions.ProbeUnknown
	}
	if o.enable {
		cur, err := lstatID(pre.Plist.Path)
		if pre.Method == "restore" {
			if err == nil && cur.Ino == pre.Plist.Ino {
				return actions.ProbeDone
			}
			if q, err := lstatID(pre.Quarantined); err == nil && q.Ino == pre.Plist.Ino {
				return actions.ProbeNotDone
			}
			return actions.ProbeUnknown
		}
		if o.s.launchPrint(ctx, pre.Domain+"/"+pre.Label).Loaded {
			return actions.ProbeDone
		}
		return actions.ProbeNotDone
	}
	if cur, err := lstatID(pre.Plist.Path); err == nil && sameObject(cur, pre.Plist) {
		return actions.ProbeNotDone
	}
	held, err := o.s.heldItems(ctx, "user_startup", "", pre.Label)
	if err != nil {
		return actions.ProbeUnknown
	}
	for _, h := range held {
		if h.Original == pre.Plist.Path && h.Inode == pre.Plist.Ino {
			if q, err := lstatID(h.Quarantined); err == nil && q.Ino == pre.Plist.Ino {
				return actions.ProbeDone
			}
		}
	}
	return actions.ProbeUnknown
}
