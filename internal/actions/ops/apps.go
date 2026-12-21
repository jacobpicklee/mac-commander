package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// app_launch, app_quit, app_force_quit (tools.md §3). commanderd uses NSRunningApplication
// terminate / forceTerminate and NSWorkspace directly (U37).
//
// TCC: -[NSRunningApplication terminate] asks LaunchServices to deliver the standard quit
// event on our behalf; it is not an Apple event we send through the Apple Event Manager, so
// it is not subject to the Automation (kTCCServiceAppleEvents) consent that `osascript -e
// 'tell app "X" to quit'` needs. forceTerminate is a signal (SIGKILL) to a same-user
// process. Neither needs Accessibility. This was checked by reasoning and the AppKit
// documentation only; the live test (MC_LIVE=1) quits a Calculator instance it launched.

type appKind uint8

const (
	opLaunch appKind = iota
	opQuit
	opForceQuit
)

var bundleRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type appParams struct {
	BundleID   string `json:"bundle_id"`
	Background bool   `json:"background"`
	TimeoutS   int    `json:"timeout_s"`
}

// appPre is the "app" precondition: one running instance (§4.5), or for app_launch the
// bundle's LaunchServices path.
type appPre struct {
	BundleID string `json:"bundle_id"`
	PID      int32  `json:"pid,omitempty"`
	StartUS  int64  `json:"start_us,omitempty"`
	Exe      string `json:"exe,omitempty"`
	Path     string `json:"path,omitempty"` // app_launch: the bundle path
	TeamID   string `json:"team_id,omitempty"`
}

type appOp struct {
	s    *Set
	kind appKind
}

func (o *appOp) name() string {
	return [...]string{"app_launch", "app_quit", "app_force_quit"}[o.kind]
}

func (o *appOp) params(a *policy.Action) (appParams, *app.Refusal) {
	var p appParams
	if r := decode(a.Params, &p); r != nil {
		return p, r
	}
	if !bundleRe.MatchString(p.BundleID) {
		return p, invalid("bundle_id is not a bundle identifier.")
	}
	if p.TimeoutS <= 0 {
		p.TimeoutS = 10
	}
	if p.TimeoutS > 30 {
		p.TimeoutS = 30
	}
	return p, nil
}

// instances returns the live instances of a bundle id with their identities.
func (o *appOp) instances(bid string) []appPre {
	var out []appPre
	for _, pid := range o.s.appPIDs(bid) {
		pi, ok := o.s.proc(pid)
		if !ok || pi.Zombie {
			continue
		}
		out = append(out, appPre{BundleID: bid, PID: pid, StartUS: pi.StartUS, Exe: pi.Exe})
	}
	return out
}

func (o *appOp) Resolve(ctx context.Context, a *policy.Action) (actions.Display, *app.Refusal) {
	p, r := o.params(a)
	if r != nil {
		return actions.Display{}, r
	}
	insts := o.instances(p.BundleID)
	a.Targets, a.Preconds, a.Impact = nil, nil, policy.Impact{}
	a.Facts.Running = len(insts) > 0
	d := actions.Display{Identity: p.BundleID, Argv: []string{o.name(), p.BundleID}, Untrusted: map[string]string{}}

	if o.kind == opLaunch {
		path := o.s.appPath(p.BundleID)
		if path == "" && len(insts) == 0 {
			return d, refuse("not_found", "", "No installed app has that bundle id.", map[string]any{"what": "bundle_id"})
		}
		si := o.s.codesign(path)
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetApp, BundleID: p.BundleID, Path: path, TeamID: si.TeamID})
		a.Preconds = append(a.Preconds, precond("app", p.BundleID, appPre{BundleID: p.BundleID, Path: path, TeamID: si.TeamID}))
		d.Label = "Launch app"
		if p.Background {
			d.Argv = append(d.Argv, "--background")
			d.Label = "Launch app in the background"
		}
		if len(insts) > 0 {
			d.Detail = "already running · nothing to do"
			d.Untrusted["name"] = sanitize(o.s.appName(insts[0].PID), 80)
		} else {
			d.Detail = "not running"
		}
		d.Impact = "opens the app; quitting it again is the undo"
		if path != "" {
			d.Untrusted["path"] = sanitize(o.s.tildePath(path), 200)
		}
		return d, nil
	}

	if len(insts) == 0 {
		return d, refuse("app_not_running", "", "That app is not running.", map[string]any{"bundle_id": p.BundleID})
	}
	var details []string
	team := ""
	for i, in := range insts {
		if i == 0 && in.Exe != "" {
			team = o.s.codesign(in.Exe).TeamID
		}
		in.TeamID = team
		fp := o.s.footprint(in.PID, in.StartUS)
		a.Impact.FootprintBytes += fp
		a.Impact.PIDs = append(a.Impact.PIDs, in.PID)
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetApp, BundleID: p.BundleID, TeamID: team, PID: in.PID, StartUS: in.StartUS, Exe: in.Exe})
		a.Preconds = append(a.Preconds, precond("app", fmt.Sprintf("pid %d", in.PID), in))
		det := fmt.Sprintf("pid %d · started %s", in.PID, time.UnixMicro(in.StartUS).Local().Format("15:04"))
		if fp > 0 {
			det += " · " + fmtBytes(fp)
		}
		details = append(details, det)
	}
	d.Detail = strings.Join(details, "; ")
	d.Untrusted["name"] = sanitize(o.s.appName(insts[0].PID), 80)
	if o.kind == opQuit {
		d.Label = "Quit app"
		d.Impact = "graceful quit; unsaved work is never discarded"
	} else {
		d.Label = "Force quit app"
		d.Impact = "force quit: unsaved work in it will be lost"
	}
	return d, nil
}

func (o *appOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	pres, err := preconds[appPre](a, "app")
	if err != nil || len(pres) == 0 {
		return "STALE_PROCESS", "no recorded instance"
	}
	if o.kind == opLaunch {
		return "", "" // already running is a no-op success, reported by Run
	}
	for _, pr := range pres {
		cur, ok := o.s.proc(pr.PID)
		if !ok || cur.Zombie {
			continue // already quit: Run reports a no-op
		}
		if cur.StartUS != pr.StartUS {
			continue // the pid was reused by another process: that instance is gone
		}
		if pr.Exe != "" && cur.Exe != "" && cur.Exe != pr.Exe {
			return "STALE_PROCESS", fmt.Sprintf("pid %d now runs a different executable", pr.PID)
		}
		if !containsPID(o.s.appPIDs(pr.BundleID), pr.PID) {
			return "STALE_PROCESS", fmt.Sprintf("pid %d is no longer that app", pr.PID)
		}
	}
	return "", ""
}

func (o *appOp) Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error) {
	p, r := o.params(a)
	if r != nil {
		return nil, fmt.Errorf("%s", r.Message)
	}
	pres, err := preconds[appPre](a, "app")
	if err != nil {
		return nil, err
	}
	plan := map[string]any{"action": o.name(), "bundle_id": p.BundleID}
	switch o.kind {
	case opLaunch:
		plan["method"] = "NSWorkspace openApplicationAtURL"
		plan["activates"] = !p.Background
	case opQuit:
		plan["method"] = "NSRunningApplication terminate"
		plan["timeout_s"] = p.TimeoutS
	case opForceQuit:
		plan["method"] = "NSRunningApplication forceTerminate"
	}
	var inst []map[string]any
	for _, pr := range pres {
		if pr.PID != 0 {
			inst = append(inst, map[string]any{"pid": pr.PID, "start_time": isoMS(pr.StartUS)})
		}
	}
	if inst != nil {
		plan["instances"] = inst
	}
	return mustJSON(plan), nil
}

type instResult struct {
	PID    int32  `json:"pid"`
	Signal string `json:"signal,omitempty"`
	Exited bool   `json:"exited"`
	Skip   string `json:"skipped,omitempty"` // already_quit | pid_reused | refused
}

func (o *appOp) Run(ctx context.Context, a *policy.Action, rc actions.RunContext) (actions.Outcome, error) {
	p, r := o.params(a)
	if r != nil {
		return actions.Outcome{}, fmt.Errorf("%s", r.Message)
	}
	now := o.s.now
	if rc.Now != nil {
		now = rc.Now
	}
	if o.kind == opLaunch {
		return o.runLaunch(ctx, p, now)
	}
	pres, err := preconds[appPre](a, "app")
	if err != nil {
		return actions.Outcome{}, err
	}
	start := time.Now()
	var res []instResult
	var waiting []appPre
	for _, pr := range pres {
		cur, ok := o.s.proc(pr.PID)
		switch {
		case !ok || cur.Zombie:
			res = append(res, instResult{PID: pr.PID, Exited: true, Skip: "already_quit"})
			continue
		case cur.StartUS != pr.StartUS:
			res = append(res, instResult{PID: pr.PID, Exited: true, Skip: "pid_reused"})
			continue
		}
		if !o.s.terminate(pr.PID, o.kind == opForceQuit) {
			if !o.s.alive(pr.PID, pr.StartUS) {
				res = append(res, instResult{PID: pr.PID, Exited: true, Skip: "already_quit"})
				continue
			}
			res = append(res, instResult{PID: pr.PID, Skip: "refused"})
			continue
		}
		waiting = append(waiting, pr)
	}
	timeout := time.Duration(p.TimeoutS) * time.Second
	if o.kind == opForceQuit {
		timeout = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for len(waiting) > 0 && time.Now().Before(deadline) {
		if !sleepCtx(ctx, o.s.o.QuitPoll) {
			break
		}
		next := waiting[:0]
		for _, w := range waiting {
			if o.s.alive(w.PID, w.StartUS) {
				next = append(next, w)
			} else {
				res = append(res, instResult{PID: w.PID, Exited: true})
			}
		}
		waiting = next
	}
	for _, w := range waiting {
		res = append(res, instResult{PID: w.PID, Exited: false})
	}
	quit, still, noop := 0, 0, 0
	for i := range res {
		if o.kind == opForceQuit && res[i].Skip == "" {
			res[i].Signal = "KILL"
		}
		switch {
		case res[i].Skip == "already_quit" || res[i].Skip == "pid_reused":
			noop++
		case res[i].Exited:
			quit++
		default:
			still++
		}
	}
	outcome := "quit"
	switch {
	case quit == 0 && still == 0:
		outcome = "not_running"
	case still > 0:
		outcome = "still_running"
	}
	result := map[string]any{"bundle_id": p.BundleID, "outcome": outcome, "instances": res, "waited_ms": time.Since(start).Milliseconds()}
	if o.kind == opForceQuit {
		result["unsaved_documents"] = "unknown"
	}
	out := actions.Outcome{Result: mustJSON(result), Partial: still > 0 && quit > 0}
	if quit > 0 {
		relaunch := inverse("app_launch", map[string]any{"bundle_id": p.BundleID, "background": true, "reason": "Undo: relaunch the app Commander quit."})
		if o.kind == opQuit {
			out.Undo = &policy.UndoRecipe{Kind: policy.UndoRelaunch, Inverse: relaunch, ValidUntil: now().Add(24 * time.Hour),
				Note: "Relaunch the app. Windows come back only if the app restores them."}
		} else {
			// No undo (§7): a relaunch is offered, but unsaved work is lost.
			out.Undo = &policy.UndoRecipe{Kind: policy.UndoNone, Inverse: relaunch, ValidUntil: now().Add(24 * time.Hour),
				Note: "Cannot be undone: unsaved work is lost. Relaunching the app is offered."}
		}
	}
	if still > 0 && quit == 0 {
		return out, fmt.Errorf("%s: the app did not quit within %s", o.name(), timeout)
	}
	return out, nil
}

func (o *appOp) runLaunch(ctx context.Context, p appParams, now func() time.Time) (actions.Outcome, error) {
	if insts := o.instances(p.BundleID); len(insts) > 0 {
		return actions.Outcome{Result: mustJSON(map[string]any{"bundle_id": p.BundleID, "pid": insts[0].PID,
			"start_time": isoMS(insts[0].StartUS), "already_running": true})}, nil
	}
	pid, err := o.s.launch(p.BundleID, !p.Background)
	if err != nil {
		// Fallback: /usr/bin/open -b <id> [-g], argv only.
		args := []string{"-b", p.BundleID}
		if p.Background {
			args = append([]string{"-g"}, args...)
		}
		if res := runCmd(ctx, o.s.o.Open, args, 20*time.Second); res.ExitCode != 0 {
			return actions.Outcome{}, fmt.Errorf("app_launch: %v; open exited %d", err, res.ExitCode)
		}
	}
	var inst appPre
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		for _, in := range o.instances(p.BundleID) {
			if pid == 0 || in.PID == pid {
				inst = in
			}
		}
		if inst.PID != 0 || !sleepCtx(ctx, 200*time.Millisecond) {
			break
		}
	}
	if inst.PID == 0 {
		return actions.Outcome{}, fmt.Errorf("app_launch: the app did not start")
	}
	return actions.Outcome{
		Result: mustJSON(map[string]any{"bundle_id": p.BundleID, "pid": inst.PID, "start_time": isoMS(inst.StartUS), "already_running": false}),
		Undo: &policy.UndoRecipe{Kind: policy.UndoQuit, ValidUntil: now().Add(24 * time.Hour),
			Inverse: inverse("app_quit", map[string]any{"bundle_id": p.BundleID, "reason": "Undo: quit the app Commander launched."}),
			Note:    "Quit the app again (graceful; never discards unsaved work)."},
	}, nil
}

func (o *appOp) Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) actions.ProbeResult {
	pres, err := preconds[appPre](a, "app")
	if err != nil {
		return actions.ProbeUnknown
	}
	if o.kind == opLaunch {
		if len(pres) > 0 && len(o.instances(pres[0].BundleID)) > 0 {
			return actions.ProbeDone
		}
		return actions.ProbeNotDone
	}
	for _, pr := range pres {
		if o.s.alive(pr.PID, pr.StartUS) {
			return actions.ProbeNotDone
		}
	}
	return actions.ProbeDone
}

func containsPID(l []int32, pid int32) bool {
	for _, p := range l {
		if p == pid {
			return true
		}
	}
	return false
}
