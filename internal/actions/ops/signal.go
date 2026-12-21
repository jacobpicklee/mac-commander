package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"syscall"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/app"
	"maccommander/internal/policy"
)

// process_signal (tools.md §3): TERM or KILL to one same-uid process. Root processes go to
// privileged_run kill_root_process. Not idempotent (§4.6): Probe only says whether the exact
// process is gone.

type signalParams struct {
	PID       int32  `json:"pid"`
	StartTime string `json:"start_time"`
	Sig       string `json:"sig"`
}

// procPre is the "process" precondition (§4.5).
type procPre struct {
	PID     int32  `json:"pid"`
	StartUS int64  `json:"start_us"`
	Exe     string `json:"exe"`
	UID     int    `json:"uid"`
	TeamID  string `json:"team_id,omitempty"`
	Sig     string `json:"sig,omitempty"`
}

type signalOp struct{ s *Set }

func parseSig(s string) (syscall.Signal, bool) {
	switch s {
	case "TERM":
		return syscall.SIGTERM, true
	case "KILL":
		return syscall.SIGKILL, true
	}
	return 0, false
}

func (o *signalOp) params(a *policy.Action) (signalParams, int64, *app.Refusal) {
	var p signalParams
	if r := decode(a.Params, &p); r != nil {
		return p, 0, r
	}
	if p.PID < 2 || p.PID > 99999 {
		return p, 0, invalid("pid must be between 2 and 99999.")
	}
	if _, ok := parseSig(p.Sig); !ok {
		return p, 0, invalid("sig must be TERM or KILL.")
	}
	t, err := time.Parse(time.RFC3339Nano, p.StartTime)
	if err != nil {
		return p, 0, invalid("start_time must be an RFC 3339 time.")
	}
	return p, t.UnixMicro(), nil
}

func (o *signalOp) Resolve(ctx context.Context, a *policy.Action) (actions.Display, *app.Refusal) {
	p, wantUS, r := o.params(a)
	if r != nil {
		return actions.Display{}, r
	}
	cur, ok := o.s.proc(p.PID)
	if !ok || cur.Zombie {
		return actions.Display{}, refuse("not_found", "", "No process has that pid.", map[string]any{"what": "pid"})
	}
	// start_time must match to the millisecond (tools.md process_signal).
	if cur.StartUS/1000 != wantUS/1000 {
		return actions.Display{}, refuse("pid_reused", "STALE_PROCESS", "That pid now belongs to a different process.",
			map[string]any{"current_start_time": isoMS(cur.StartUS)})
	}
	if cur.UID != o.s.o.UID {
		return actions.Display{}, refuse("not_allowed", "", "That process belongs to another user; root processes need privileged_run kill_root_process.",
			map[string]any{"reason_code": "signal.needs_root", "hint": "privileged_run op kill_root_process"})
	}
	si := o.s.codesign(cur.Exe)
	a.Facts.Running = true
	a.Facts.RootOwned = false
	a.Facts.PlatformBinary = si.Platform || platformPath(cur.Exe)
	a.Targets = []policy.Target{{Kind: policy.TargetProcess, PID: p.PID, StartUS: cur.StartUS, Exe: cur.Exe, TeamID: si.TeamID}}
	fp := o.s.footprint(p.PID, cur.StartUS)
	a.Impact = policy.Impact{PIDs: []int32{p.PID}, FootprintBytes: fp}
	a.Preconds = []policy.Precondition{precond("process", fmt.Sprintf("pid %d", p.PID),
		procPre{PID: p.PID, StartUS: cur.StartUS, Exe: cur.Exe, UID: cur.UID, TeamID: si.TeamID, Sig: p.Sig})}
	det := fmt.Sprintf("pid %d · started %s", p.PID, time.UnixMicro(cur.StartUS).Local().Format("15:04"))
	if fp > 0 {
		det += " · " + fmtBytes(fp)
	}
	impact := "asks the process to exit (SIGTERM); unsaved work may be lost"
	label := "Send TERM to process"
	if p.Sig == "KILL" {
		impact = "kills the process at once (SIGKILL); unsaved work is lost"
		label = "Kill process"
	}
	return actions.Display{Label: label, Identity: o.s.tildePath(cur.Exe), Detail: det,
		Argv: []string{"process_signal", fmt.Sprint(p.PID), p.Sig}, Impact: impact,
		Untrusted: map[string]string{"name": sanitize(cur.Comm, 40), "exe": sanitize(o.s.tildePath(cur.Exe), 200)}}, nil
}

// checkProc compares a captured process identity with now.
func (s *Set) checkProc(pr procPre) (policy.ReasonCode, string) {
	cur, ok := s.proc(pr.PID)
	switch {
	case !ok || cur.Zombie:
		return "STALE_PROCESS", fmt.Sprintf("pid %d exited", pr.PID)
	case cur.StartUS != pr.StartUS:
		return "STALE_PROCESS", fmt.Sprintf("pid %d was reused (started %s)", pr.PID, isoMS(cur.StartUS))
	case cur.UID != pr.UID:
		return "STALE_PROCESS", fmt.Sprintf("pid %d changed owner", pr.PID)
	case pr.Exe != "" && cur.Exe != pr.Exe:
		return "STALE_PROCESS", fmt.Sprintf("pid %d runs a different executable", pr.PID)
	}
	return "", ""
}

func (o *signalOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	pres, err := preconds[procPre](a, "process")
	if err != nil || len(pres) != 1 {
		return "STALE_PROCESS", "no recorded process"
	}
	return o.s.checkProc(pres[0])
}

func (o *signalOp) Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error) {
	p, _, r := o.params(a)
	if r != nil {
		return nil, fmt.Errorf("%s", r.Message)
	}
	pres, _ := preconds[procPre](a, "process")
	plan := map[string]any{"action": "process_signal", "pid": p.PID, "sig": p.Sig, "method": "kill(2)"}
	if len(pres) == 1 {
		plan["start_time"] = isoMS(pres[0].StartUS)
		plan["exe"] = pres[0].Exe
	}
	return mustJSON(plan), nil
}

func (o *signalOp) Run(ctx context.Context, a *policy.Action, rc actions.RunContext) (actions.Outcome, error) {
	p, _, r := o.params(a)
	if r != nil {
		return actions.Outcome{}, fmt.Errorf("%s", r.Message)
	}
	pres, err := preconds[procPre](a, "process")
	if err != nil || len(pres) != 1 {
		return actions.Outcome{}, fmt.Errorf("process_signal: no recorded process")
	}
	pr := pres[0]
	// Re-check right before the signal to keep the pid-reuse window as small as possible.
	if code, det := o.s.checkProc(pr); code != "" {
		return actions.Outcome{}, fmt.Errorf("%s: %s", code, det)
	}
	sig, _ := parseSig(p.Sig)
	start := time.Now()
	if err := o.s.signal(int(pr.PID), sig); err != nil {
		if err == syscall.ESRCH {
			return actions.Outcome{Result: mustJSON(map[string]any{"pid": pr.PID, "sig": p.Sig, "exited": true, "waited_ms": 0, "note": "already exited"})}, nil
		}
		return actions.Outcome{}, fmt.Errorf("process_signal: %v", err)
	}
	wait := 5 * time.Second
	if sig == syscall.SIGKILL {
		wait = 2 * time.Second
	}
	exited := false
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
		if !o.s.alive(pr.PID, pr.StartUS) {
			exited = true
			break
		}
		if !sleepCtx(ctx, o.s.o.QuitPoll) {
			break
		}
	}
	return actions.Outcome{Result: mustJSON(map[string]any{"pid": pr.PID, "sig": p.Sig, "exited": exited, "waited_ms": time.Since(start).Milliseconds()})}, nil
}

func (o *signalOp) Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) actions.ProbeResult {
	pres, err := preconds[procPre](a, "process")
	if err != nil || len(pres) != 1 {
		return actions.ProbeUnknown
	}
	if o.s.alive(pres[0].PID, pres[0].StartUS) {
		return actions.ProbeNotDone
	}
	return actions.ProbeDone
}
