package ops

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/policy"
)

// shells and interpreters that must never appear in an argv (PL-31).
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "fish": true, "csh": true, "tcsh": true, "ksh": true,
	"env": true, "osascript": true, "python": true, "python3": true, "perl": true, "ruby": true, "node": true, "sudo": true}

func checkArgv(t *testing.T, e *tenv, steps [][]string) {
	t.Helper()
	if len(steps) == 0 {
		t.Fatal("no argv")
	}
	for _, st := range steps {
		if len(st) == 0 || !filepath.IsAbs(st[0]) || !e.set.allowlisted(st[0]) {
			t.Fatalf("argv[0] not an allowlisted absolute binary: %q", st)
		}
		if shells[filepath.Base(st[0])] {
			t.Fatalf("shell in argv: %q", st)
		}
		for _, a := range st[1:] {
			if a == "-c" || strings.ContainsAny(a, "\x00\n") {
				t.Fatalf("suspicious argument in %q", st)
			}
		}
	}
}

func (e *tenv) sudo() actions.Sudo {
	s, res := e.set.Preflight(context.Background(), e.pw())
	if res != actions.PreflightOK {
		e.t.Fatalf("preflight: %v", res)
	}
	return s
}

func (e *tenv) daemon(label string) (plist, program string) {
	plist = filepath.Join(e.lib, "LaunchDaemons", label+".plist")
	program = filepath.Join(e.lib, "PrivilegedHelperTools", label)
	writeFile(e.t, plist, plistXML(label, program))
	writeFile(e.t, program, "helper binary")
	e.loaded("system/"+label, "\tpath = "+plist+"\n\tstate = running\n\tprogram = "+program+"\n\tpid = 4242\n")
	return
}

func TestDaemonRemoveAndRestore(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.inv.set(installedApp{BundleID: "dev.example.Other", TeamID: "OTHERTEAM"})
	plist, program := e.daemon("com.vendorx.macos.helper")
	plistIno, progIno := ino(t, plist), ino(t, program)

	op := e.op("privileged_run.daemon_remove")
	a := act("privileged_run.daemon_remove", `{"label":"com.vendorx.macos.helper"}`)
	d := mustResolve(t, op, a)
	if !a.Facts.OrphanChecked || !a.Facts.RootOwned || !a.Facts.Running {
		t.Fatalf("facts: %+v", a.Facts)
	}
	if len(d.PrivArgv) != 4 {
		t.Fatalf("argv: %q", d.PrivArgv)
	}
	checkArgv(t, e, d.PrivArgv)
	if d.PrivArgv[0][1] != "bootout" || d.PrivArgv[0][2] != "system/com.vendorx.macos.helper" ||
		d.PrivArgv[2][0] != e.set.o.Mv || d.PrivArgv[2][1] != "-n" || d.PrivArgv[2][2] != plist {
		t.Fatalf("template: %q", d.PrivArgv)
	}
	a = roundTrip(t, a)
	if code, det := op.Check(ctx, a); code != "" {
		t.Fatalf("check: %s %s", code, det)
	}
	if raw, err := op.Plan(ctx, a); err != nil || !strings.Contains(string(raw), "bootout") {
		t.Fatalf("plan: %s %v", raw, err)
	}
	var stepped []int
	rc := e.rc(e.sudo())
	rc.ApprovalID = "apr_TEST"
	rc.Step = func(n int) error { stepped = append(stepped, n); return nil }
	out, err := op.Run(ctx, a, rc)
	if err != nil {
		t.Fatalf("run: %v %s", err, out.Result)
	}
	if jsonStr(stepped) != "[2,3,4,5]" {
		t.Fatalf("steps journaled: %v", stepped)
	}
	var res struct {
		QID        string `json:"quarantine_id"`
		Restorable bool   `json:"restorable"`
		Steps      []struct {
			N        int `json:"n"`
			ExitCode int `json:"exit_code"`
		} `json:"steps"`
	}
	_ = json.Unmarshal(out.Result, &res)
	if !res.Restorable || len(res.Steps) != 5 {
		t.Fatalf("result: %s", out.Result)
	}
	// Post-verify without root: originals gone, inodes kept in the mirrored layout.
	if exists(plist) || exists(program) {
		t.Fatal("originals still present")
	}
	var dir string
	if err := e.db.R.QueryRow(`SELECT dir_name FROM quarantine WHERE id=? AND kind='privileged' AND approval_id='apr_TEST' AND journal_id='act_TEST'`, res.QID).Scan(&dir); err != nil {
		t.Fatalf("quarantine row: %v", err)
	}
	q := filepath.Join(e.qroot, dir)
	qp := filepath.Join(q, "Library", "LaunchDaemons", "com.vendorx.macos.helper.plist")
	qb := filepath.Join(q, "Library", "PrivilegedHelperTools", "com.vendorx.macos.helper")
	if ino(t, qp) != plistIno || ino(t, qb) != progIno {
		t.Fatal("quarantined inodes differ")
	}
	if !strings.HasPrefix(dir, "q_") || len(dir) != len("q_20261221T095012Z_7f2c") {
		t.Fatalf("dir name %q", dir)
	}
	var n int
	_ = e.db.R.QueryRow(`SELECT COUNT(*) FROM quarantine_items WHERE quarantine_id=? AND state='held' AND inode IN (?,?)`, res.QID, int64(plistIno), int64(progIno)).Scan(&n)
	if n != 2 {
		t.Fatalf("items: %d", n)
	}
	var lj string
	_ = e.db.R.QueryRow(`SELECT launchd_json FROM quarantine_items WHERE quarantine_id=? AND original_path=?`, res.QID, plist).Scan(&lj)
	if !strings.Contains(lj, `"was_loaded":true`) || !strings.Contains(lj, `"domain":"system"`) {
		t.Fatalf("launchd_json %s", lj)
	}
	// The manifest mirrors the rows.
	mb, err := os.ReadFile(filepath.Join(e.root, "quarantine", "privileged", res.QID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var man manifest
	if err := json.Unmarshal(mb, &man); err != nil || man.State != "done" || len(man.Items) != 2 || man.Items[0].Inode != plistIno || man.Items[1].Quarantined != qb {
		t.Fatalf("manifest: %s", mb)
	}

	// Undo: quarantine_restore with the password.
	u := out.Undo
	if u == nil || u.Kind != policy.UndoPrivRestore || !u.Password || u.Inverse == nil || u.Inverse.Name != "privileged_run.quarantine_restore" {
		t.Fatalf("undo: %+v", u)
	}
	rop := e.op(u.Inverse.Name)
	ra := act(u.Inverse.Name, string(u.Inverse.Params))
	rd := mustResolve(t, rop, ra)
	if len(rd.PrivArgv) != 3 || rd.PrivArgv[2][1] != "bootstrap" || rd.PrivArgv[2][3] != plist {
		t.Fatalf("restore argv: %q", rd.PrivArgv)
	}
	checkArgv(t, e, rd.PrivArgv)
	ra = roundTrip(t, ra)
	if code, det := rop.Check(ctx, ra); code != "" {
		t.Fatalf("restore check: %s %s", code, det)
	}
	if _, err := rop.Run(ctx, ra, e.rc(e.sudo())); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if ino(t, plist) != plistIno || ino(t, program) != progIno {
		t.Fatal("restored files differ")
	}
	_ = e.db.R.QueryRow(`SELECT COUNT(*) FROM quarantine_items WHERE quarantine_id=? AND state='restored'`, res.QID).Scan(&n)
	if n != 2 {
		t.Fatalf("restored rows: %d", n)
	}
	if !strings.Contains(e.log("launchctl.log"), "bootstrap system "+plist) {
		t.Fatal("no bootstrap")
	}
	// A second restore finds nothing held.
	if r := refusal(t, rop, act(u.Inverse.Name, string(u.Inverse.Params))); r.Code != "not_found" {
		t.Fatalf("second restore: %+v", r)
	}
}

func jsonStr(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestDaemonRemoveRefusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	op := e.op("privileged_run.daemon_remove")
	plist, program := e.daemon("com.vendorx.macos.helper")

	// Orphan check: an installed app with the vendor prefix, or with the helper's team id.
	e.inv.set(installedApp{BundleID: "com.vendorx.macos", TeamID: "AAA"})
	if r := refusal(t, op, act("x", `{"label":"com.vendorx.macos.helper"}`)); r.Details["reason_code"] != "orphan.owner_installed" {
		t.Fatalf("prefix: %+v", r)
	}
	e.inv.set(installedApp{BundleID: "dev.kdrag0n.MacVirt", TeamID: "TEAMX"})
	e.set.codesign = func(string) signInfo { return signInfo{Signed: true, TeamID: "TEAMX"} }
	if r := refusal(t, op, act("x", `{"label":"com.vendorx.macos.helper"}`)); r.Details["reason_code"] != "orphan.owner_installed" {
		t.Fatalf("team: %+v", r)
	}
	e.set.codesign = func(string) signInfo { return signInfo{Signed: true} }
	e.inv.err = os.ErrNotExist
	if r := refusal(t, op, act("x", `{"label":"com.vendorx.macos.helper"}`)); r.Code != "busy" {
		t.Fatalf("inventory down: %+v", r)
	}
	e.inv.err = nil
	e.inv.set(installedApp{BundleID: "dev.example.Other"})

	// Not root-owned.
	e.set.rootUID = 0
	if r := refusal(t, op, act("x", `{"label":"com.vendorx.macos.helper"}`)); r.Code != "not_allowed" {
		t.Fatalf("not root: %+v", r)
	}
	e.set.rootUID = os.Getuid()
	// Apple labels and bad labels.
	for _, l := range []string{"com.apple.foo", "-bad", "a", "x/../y"} {
		if r := refusal(t, op, act("x", `{"label":"`+l+`"}`)); r.Code != "invalid_argument" {
			t.Fatalf("%s: %+v", l, r)
		}
	}
	// A symlinked program is refused.
	real := filepath.Join(e.dir, "elsewhere")
	writeFile(t, real, "x")
	_ = os.Remove(program)
	if err := os.Symlink(real, program); err != nil {
		t.Fatal(err)
	}
	if r := refusal(t, op, act("x", `{"label":"com.vendorx.macos.helper"}`)); r.Code != "not_allowed" {
		t.Fatalf("symlink program: %+v", r)
	}
	_ = os.Remove(program)
	writeFile(t, program, "helper binary")

	// Stale: the program changes between proposal and run.
	a := act("x", `{"label":"com.vendorx.macos.helper"}`)
	mustResolve(t, op, a)
	a = roundTrip(t, a)
	_ = os.Remove(program)
	writeFile(t, program, "a different helper binary")
	if code, _ := op.Check(ctx, a); code != "STALE_LAUNCH" {
		t.Fatalf("stale program: %q", code)
	}
	// A tampered plan never runs: the argv must match the template.
	a = act("x", `{"label":"com.vendorx.macos.helper"}`)
	mustResolve(t, op, a)
	var plan privPlan
	_ = json.Unmarshal(a.Preconds[len(a.Preconds)-1].Data, &plan)
	plan.Steps[2] = []string{e.set.o.Mv, "-n", "/etc/hosts", plan.Q}
	a.Preconds[len(a.Preconds)-1] = precond("plan", "daemon_remove", plan)
	if _, err := op.Run(ctx, a, e.rc(e.sudo())); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("tampered plan ran: %v", err)
	}
	if !exists(plist) {
		t.Fatal("plist moved by a tampered plan")
	}
	// Without a sudo session nothing runs.
	if _, err := op.Run(ctx, a, e.rc(nil)); err == nil {
		t.Fatal("ran without sudo")
	}
	if op.Probe(ctx, a, nil) != actions.ProbeUnknown {
		t.Fatal("privileged probe must be unknown")
	}
}

func (e *tenv) leftover(owner, name string, paths ...string) {
	pj, _ := json.Marshal(paths)
	now := time.Now().UnixMilli()
	if _, err := e.db.W.Exec(`INSERT INTO leftovers(id,kind,owner,owner_name,paths_json,bytes,confidence,score,evidence_json,regenerable,user_data,privileged,state,first_seen_at,last_seen_at)
		VALUES(?,?,?,?,?,0,'HIGH',90,'{}',0,1,1,'active',?,?)`, "lo_"+owner, "support", owner, name, string(pj), now, now); err != nil {
		e.t.Fatal(err)
	}
}

func TestLeftoversQuarantine(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.inv.set(installedApp{BundleID: "dev.example.Other"})
	dir := filepath.Join(e.lib, "Application Support", "Origin")
	writeFile(t, filepath.Join(dir, "data.bin"), strings.Repeat("x", 5000))
	pref := filepath.Join(e.lib, "Preferences", "com.ea.Origin.plist")
	writeFile(t, pref, "pref")
	e.leftover("com.ea.Origin", "Origin", dir, pref)
	dirIno := ino(t, dir)

	op := e.op("privileged_run.leftovers_quarantine")
	a := act("privileged_run.leftovers_quarantine", `{"paths":[`+jsonStr(dir)+`,`+jsonStr(pref)+`]}`)
	d := mustResolve(t, op, a)
	checkArgv(t, e, d.PrivArgv)
	if len(d.PrivArgv) != 4 || d.PrivArgv[1][2] != dir || !a.Facts.OrphanChecked {
		t.Fatalf("argv %q facts %+v", d.PrivArgv, a.Facts)
	}
	a = roundTrip(t, a)
	if code, det := op.Check(ctx, a); code != "" {
		t.Fatalf("check: %s %s", code, det)
	}
	out, err := op.Run(ctx, a, e.rc(e.sudo()))
	if err != nil {
		t.Fatalf("run: %v %s", err, out.Result)
	}
	var res struct {
		QID string `json:"quarantine_id"`
	}
	_ = json.Unmarshal(out.Result, &res)
	var qdir string
	_ = e.db.R.QueryRow(`SELECT dir_name FROM quarantine WHERE id=?`, res.QID).Scan(&qdir)
	moved := filepath.Join(e.qroot, qdir, "Library", "Application Support", "Origin")
	if exists(dir) || ino(t, moved) != dirIno || !exists(filepath.Join(moved, "data.bin")) {
		t.Fatal("folder not moved intact")
	}
	if out.Undo == nil || out.Undo.Inverse == nil || !strings.Contains(string(out.Undo.Inverse.Params), res.QID) {
		t.Fatalf("undo: %+v", out.Undo)
	}

	// Refusals: system folders, outside the roots, unknown leftovers, an installed owner.
	for _, c := range []struct{ path, code string }{
		{filepath.Join(e.lib, "Keychains", "x"), "t3_forbidden"},
		{filepath.Join(e.lib, "Apple", "x"), "t3_forbidden"},
		{filepath.Join(e.lib, "Fonts", "x"), "t3_forbidden"},
		{filepath.Join(e.lib, "Application Support"), "t3_forbidden"},
		{e.lib + "/Caches/../Keychains", "invalid_argument"},
	} {
		if r := refusal(t, op, act("x", `{"paths":[`+jsonStr(c.path)+`]}`)); r.Code != c.code {
			t.Fatalf("%s: %+v", c.path, r)
		}
	}
	other := filepath.Join(e.lib, "Caches", "com.unknown.cache")
	writeFile(t, other, "x")
	if r := refusal(t, op, act("x", `{"paths":[`+jsonStr(other)+`]}`)); r.Details["reason_code"] != "leftovers.unknown" {
		t.Fatalf("unknown leftover: %+v", r)
	}
	logs := filepath.Join(e.lib, "Logs", "Battle.net")
	writeFile(t, filepath.Join(logs, "a.log"), "x")
	e.leftover("net.battle.app", "Battle.net", logs)
	e.inv.set(installedApp{BundleID: "net.battle.app"})
	if r := refusal(t, op, act("x", `{"paths":[`+jsonStr(logs)+`]}`)); r.Details["reason_code"] != "orphan.owner_installed" {
		t.Fatalf("installed owner: %+v", r)
	}
}

func TestSnapshotDnsBtm(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	snap := "com.apple.TimeMachine.2026-12-21-095012.local"
	writeFile(t, filepath.Join(e.bin, "snapshots"), snap+"\n")
	op := e.op("privileged_run.snapshot_delete")
	a := act("x", `{"name":"`+snap+`"}`)
	d := mustResolve(t, op, a)
	checkArgv(t, e, d.PrivArgv)
	if strings.Join(d.PrivArgv[0][1:], " ") != "deletelocalsnapshots 2026-12-21-095012" {
		t.Fatalf("argv %q", d.PrivArgv)
	}
	out, err := op.Run(ctx, roundTrip(t, a), e.rc(e.sudo()))
	if err != nil || !strings.Contains(string(out.Result), `"deleted":true`) {
		t.Fatalf("snapshot: %v %s", err, out.Result)
	}
	if code, _ := op.Check(ctx, a); code != "STALE_SNAPSHOT" {
		t.Fatalf("gone snapshot: %q", code)
	}
	for _, n := range []string{"/", "/Volumes/X", "com.apple.TimeMachine.2026-12-21.local"} {
		if r := refusal(t, op, act("x", `{"name":"`+n+`"}`)); r.Code != "invalid_argument" {
			t.Fatalf("%s: %+v", n, r)
		}
	}

	for _, name := range []string{"dns_flush", "btm_dump"} {
		op := e.op("privileged_run." + name)
		a := act("x", `{}`)
		d := mustResolve(t, op, a)
		checkArgv(t, e, d.PrivArgv)
		out, err := op.Run(ctx, roundTrip(t, a), e.rc(e.sudo()))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "btm_dump" && !strings.Contains(string(out.Result), `"entries":2`) {
			t.Fatalf("btm: %s", out.Result)
		}
	}
	if !strings.Contains(e.log("tool.log"), "killall -HUP mDNSResponder") {
		t.Fatal("dns_flush steps")
	}
}

func TestKillRootProcess(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { _ = cmd.Process.Kill(); <-done }()
	pid := int32(cmd.Process.Pid)
	real, ok := sysProc(pid)
	if !ok {
		t.Fatal("no proc")
	}
	exe := "/opt/vendor/helperd"
	e.set.proc = func(p int32) (procIdent, bool) {
		pi, ok := sysProc(p)
		if p == pid && ok {
			pi.Exe = exe
		}
		return pi, ok
	}
	op := e.op("privileged_run.kill_root_process")
	params := `{"pid":` + strconv.Itoa(int(pid)) + `,"start_us":` + strconv.FormatInt(real.StartUS, 10) + `,"sig":"TERM"}`
	a := act("x", params)
	d := mustResolve(t, op, a)
	checkArgv(t, e, d.PrivArgv)
	if !a.Facts.RootOwned || a.Facts.PlatformBinary {
		t.Fatalf("facts %+v", a.Facts)
	}
	a = roundTrip(t, a)
	out, err := op.Run(ctx, a, e.rc(e.sudo()))
	if err != nil || !strings.Contains(string(out.Result), `"exited":true`) {
		t.Fatalf("kill: %v %s", err, out.Result)
	}
	if code, _ := op.Check(ctx, a); code != "STALE_PROCESS" {
		t.Fatalf("after exit: %q", code)
	}
	// A reused pid, a platform binary.
	if r := refusal(t, op, act("x", `{"pid":`+strconv.Itoa(int(pid))+`,"start_us":12345,"sig":"TERM"}`)); r.Code != "not_found" && r.Code != "pid_reused" {
		t.Fatalf("reused: %+v", r)
	}
	self := int32(os.Getpid())
	me, _ := sysProc(self)
	exe = "/usr/libexec/somed"
	e.set.proc = func(p int32) (procIdent, bool) { pi, ok := sysProc(p); pi.Exe = exe; return pi, ok }
	if r := refusal(t, op, act("x", `{"pid":`+strconv.Itoa(int(self))+`,"start_us":`+strconv.FormatInt(me.StartUS, 10)+`,"sig":"KILL"}`)); r.Reason != "T3_SYSTEM_PATH" {
		t.Fatalf("platform: %+v", r)
	}
	e.set.proc = func(p int32) (procIdent, bool) { pi, ok := sysProc(p); pi.StartUS++; return pi, ok }
	if r := refusal(t, op, act("x", `{"pid":`+strconv.Itoa(int(self))+`,"start_us":`+strconv.FormatInt(me.StartUS, 10)+`,"sig":"KILL"}`)); r.Code != "pid_reused" {
		t.Fatalf("pid reuse: %+v", r)
	}
}
