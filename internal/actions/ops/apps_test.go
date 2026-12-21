package ops

import (
	"context"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/policy"
	"maccommander/internal/state"
)

// child is a process the test started itself; only it is ever signalled.
type child struct {
	pid  int32
	done chan struct{}
	cmd  *exec.Cmd
}

func spawn(t *testing.T) *child {
	t.Helper()
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &child{pid: int32(cmd.Process.Pid), done: make(chan struct{}), cmd: cmd}
	go func() { _ = cmd.Wait(); close(c.done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-c.done })
	return c
}

// fakeApps makes bundle id → pids come from children the test spawned.
type fakeApps struct {
	mu         sync.Mutex
	pids       map[string][]int32
	terminates []string
}

func (e *tenv) fakeApps(t *testing.T) *fakeApps {
	f := &fakeApps{pids: map[string][]int32{}}
	e.set.appPIDs = func(b string) []int32 {
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []int32
		for _, p := range f.pids[b] {
			if pi, ok := sysProc(p); ok && !pi.Zombie {
				out = append(out, p)
			}
		}
		return out
	}
	e.set.appName = func(int32) string { return "Sleepy\u202e App" }
	e.set.appPath = func(b string) string {
		if b == "com.example.missing" {
			return ""
		}
		return "/Applications/Sleepy.app"
	}
	e.set.terminate = func(pid int32, force bool) bool {
		f.mu.Lock()
		f.terminates = append(f.terminates, strconv.Itoa(int(pid))+":"+strconv.FormatBool(force))
		f.mu.Unlock()
		sig := syscall.SIGTERM
		if force {
			sig = syscall.SIGKILL
		}
		return syscall.Kill(int(pid), sig) == nil
	}
	return f
}

func (f *fakeApps) add(b string, pid int32) {
	f.mu.Lock()
	f.pids[b] = append(f.pids[b], pid)
	f.mu.Unlock()
}

func TestAppQuit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	apps := e.fakeApps(t)
	c := spawn(t)
	apps.add("com.example.sleepy", c.pid)
	pi, _ := sysProc(c.pid)
	e.set.d.State.SetProcs([]state.Proc{{PID: int(c.pid), StartUS: pi.StartUS, Mem: 1_100_000_000}}, time.Now())

	op := e.op("app_quit")
	a := act("app_quit", `{"bundle_id":"com.example.sleepy"}`)
	d := mustResolve(t, op, a)
	if !a.Facts.Running || a.Impact.FootprintBytes != 1_100_000_000 || len(a.Preconds) != 1 || a.Targets[0].StartUS != pi.StartUS {
		t.Fatalf("resolve: %+v %+v", a.Facts, a.Impact)
	}
	if !strings.Contains(d.Detail, "pid "+strconv.Itoa(int(c.pid))) || !strings.Contains(d.Detail, "1.1 GB") || strings.ContainsRune(d.Untrusted["name"], '\u202e') {
		t.Fatalf("display: %+v", d)
	}
	a = roundTrip(t, a)
	if code, _ := op.Check(ctx, a); code != "" {
		t.Fatalf("check: %s", code)
	}
	out, err := op.Run(ctx, a, e.rc(nil))
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Outcome   string       `json:"outcome"`
		Instances []instResult `json:"instances"`
	}
	_ = json.Unmarshal(out.Result, &res)
	if res.Outcome != "quit" || len(res.Instances) != 1 || !res.Instances[0].Exited {
		t.Fatalf("result %s", out.Result)
	}
	if out.Undo == nil || out.Undo.Kind != policy.UndoRelaunch || out.Undo.Inverse.Name != "app_launch" ||
		!strings.Contains(string(out.Undo.Inverse.Params), `"background":true`) || out.Undo.ValidUntil.Sub(time.Now()) < 23*time.Hour {
		t.Fatalf("undo %+v", out.Undo)
	}
	if op.Probe(ctx, a, nil) != actions.ProbeDone {
		t.Fatal("probe")
	}
	// Already quit: a no-op success.
	if code, _ := op.Check(ctx, a); code != "" {
		t.Fatalf("check after quit: %s", code)
	}
	out, err = op.Run(ctx, a, e.rc(nil))
	if err != nil || !strings.Contains(string(out.Result), `"outcome":"not_running"`) || out.Undo != nil {
		t.Fatalf("second run: %v %s", err, out.Result)
	}
	if r := refusal(t, op, act("app_quit", `{"bundle_id":"com.example.sleepy"}`)); r.Code != "app_not_running" {
		t.Fatalf("not running: %+v", r)
	}
}

func TestAppQuitReusedPID(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	apps := e.fakeApps(t)
	c := spawn(t)
	apps.add("com.example.sleepy", c.pid)
	op := e.op("app_quit")
	a := act("app_quit", `{"bundle_id":"com.example.sleepy"}`)
	mustResolve(t, op, a)
	// The recorded start time no longer matches the process at that pid: a different process.
	var pre appPre
	_ = json.Unmarshal(a.Preconds[0].Data, &pre)
	pre.StartUS -= 1_000_000
	a.Preconds[0] = precond("app", "pid", pre)
	out, err := op.Run(ctx, a, e.rc(nil))
	if err != nil || !strings.Contains(string(out.Result), `"pid_reused"`) || len(apps.terminates) != 0 {
		t.Fatalf("reused pid was signalled: %v %s %v", err, out.Result, apps.terminates)
	}
	if exited := !e.set.alive(c.pid, mustStart(t, c.pid)); exited {
		t.Fatal("the unrelated process was stopped")
	}
}

func mustStart(t *testing.T, pid int32) int64 {
	pi, ok := sysProc(pid)
	if !ok {
		t.Fatal("gone")
	}
	return pi.StartUS
}

func TestAppForceQuitAndLaunch(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	apps := e.fakeApps(t)
	c := spawn(t)
	apps.add("com.example.hung", c.pid)
	op := e.op("app_force_quit")
	a := act("app_force_quit", `{"bundle_id":"com.example.hung"}`)
	d := mustResolve(t, op, a)
	if !strings.Contains(d.Impact, "lost") {
		t.Fatalf("impact %q", d.Impact)
	}
	out, err := op.Run(ctx, roundTrip(t, a), e.rc(nil))
	if err != nil || !strings.Contains(string(out.Result), `"signal":"KILL"`) || !strings.Contains(string(out.Result), `"exited":true`) {
		t.Fatalf("force quit: %v %s", err, out.Result)
	}
	if out.Undo == nil || out.Undo.Kind != policy.UndoNone || out.Undo.Inverse == nil {
		t.Fatalf("force quit undo: %+v", out.Undo)
	}
	if apps.terminates[0] != strconv.Itoa(int(c.pid))+":true" {
		t.Fatalf("terminate calls %v", apps.terminates)
	}

	// Launch: the hook starts a child the test owns.
	var launched *child
	e.set.launch = func(b string, activate bool) (int32, error) {
		if activate {
			t.Error("background launch activated the app")
		}
		launched = spawn(t)
		apps.add(b, launched.pid)
		return launched.pid, nil
	}
	lop := e.op("app_launch")
	la := act("app_launch", `{"bundle_id":"com.example.new","background":true}`)
	ld := mustResolve(t, lop, la)
	if a := la; a.Facts.Running || ld.Detail != "not running" {
		t.Fatalf("launch resolve %+v %q", a.Facts, ld.Detail)
	}
	if lop.Probe(ctx, la, nil) != actions.ProbeNotDone {
		t.Fatal("probe before launch")
	}
	out, err = lop.Run(ctx, roundTrip(t, la), e.rc(nil))
	if err != nil || !strings.Contains(string(out.Result), `"already_running":false`) {
		t.Fatalf("launch: %v %s", err, out.Result)
	}
	if out.Undo == nil || out.Undo.Kind != policy.UndoQuit || out.Undo.Inverse.Name != "app_quit" {
		t.Fatalf("launch undo %+v", out.Undo)
	}
	out, err = lop.Run(ctx, roundTrip(t, la), e.rc(nil))
	if err != nil || !strings.Contains(string(out.Result), `"already_running":true`) || out.Undo != nil {
		t.Fatalf("relaunch: %v %s", err, out.Result)
	}
	if r := refusal(t, lop, act("app_launch", `{"bundle_id":"com.example.missing"}`)); r.Code != "not_found" {
		t.Fatalf("missing: %+v", r)
	}
	if r := refusal(t, lop, act("app_launch", `{"bundle_id":"bad id;rm"}`)); r.Code != "invalid_argument" {
		t.Fatalf("bad id: %+v", r)
	}
}

func TestProcessSignal(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := spawn(t)
	start := mustStart(t, c.pid)
	params := func(us int64, sig string) string {
		return `{"pid":` + strconv.Itoa(int(c.pid)) + `,"start_time":"` + isoMS(us) + `","sig":"` + sig + `"}`
	}
	op := e.op("process_signal")
	if r := refusal(t, op, act("process_signal", params(start-5000, "TERM"))); r.Code != "pid_reused" {
		t.Fatalf("wrong start: %+v", r)
	}
	e.set.o.UID = 1
	if r := refusal(t, op, act("process_signal", params(start, "TERM"))); r.Details["reason_code"] != "signal.needs_root" {
		t.Fatalf("other uid: %+v", r)
	}
	e.set.o.UID = mustUID(t, c.pid)

	// A reused pid between proposal and run: Check is stale and Run signals nothing.
	a := act("process_signal", params(start, "TERM"))
	mustResolve(t, op, a)
	a = roundTrip(t, a)
	real := e.set.proc
	e.set.proc = func(p int32) (procIdent, bool) { pi, ok := real(p); pi.StartUS += 7; return pi, ok }
	if code, _ := op.Check(ctx, a); code != "STALE_PROCESS" {
		t.Fatalf("reused: %q", code)
	}
	_, err := op.Run(ctx, a, e.rc(nil))
	e.set.proc = real
	if err == nil || !e.set.alive(c.pid, start) {
		t.Fatalf("signalled a reused pid: %v", err)
	}

	if op.Probe(ctx, a, nil) != actions.ProbeNotDone {
		t.Fatal("probe before")
	}
	out, err := op.Run(ctx, a, e.rc(nil))
	if err != nil || !strings.Contains(string(out.Result), `"exited":true`) || out.Undo != nil {
		t.Fatalf("term: %v %s", err, out.Result)
	}
	if code, _ := op.Check(ctx, a); code != "STALE_PROCESS" {
		t.Fatalf("after exit: %q", code)
	}
	if op.Probe(ctx, a, nil) != actions.ProbeDone {
		t.Fatal("probe after")
	}
}

func mustUID(t *testing.T, pid int32) int {
	pi, ok := sysProc(pid)
	if !ok {
		t.Fatal("gone")
	}
	return pi.UID
}
