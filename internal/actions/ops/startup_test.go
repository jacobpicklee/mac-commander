package ops

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"maccommander/internal/actions"
	"maccommander/internal/policy"
)

func TestStartupDisableEnable(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	label := "com.example.webhelper"
	plist := filepath.Join(e.home, "Library", "LaunchAgents", label+".plist")
	writeFile(t, plist, plistXML(label, "/bin/echo"))
	pIno := ino(t, plist)
	gui := "gui/" + strconv.Itoa(os.Getuid())
	e.loaded(gui+"/"+label, "\tstate = running\n\tprogram = /bin/echo\n\tpid = 0\n")

	op := e.op("startup_disable")
	a := act("startup_disable", `{"label":"`+label+`"}`)
	d := mustResolve(t, op, a)
	if a.Facts.CommanderManaged || d.Identity != label || !strings.Contains(d.Detail, "loaded") {
		t.Fatalf("resolve %+v %+v", a.Facts, d)
	}
	a = roundTrip(t, a)
	if code, det := op.Check(ctx, a); code != "" {
		t.Fatalf("check %s %s", code, det)
	}
	if op.Probe(ctx, a, nil) != actions.ProbeNotDone {
		t.Fatal("probe before")
	}
	out, err := op.Run(ctx, a, e.rc(nil))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	var res struct {
		QID       string `json:"quarantine_id"`
		BootedOut bool   `json:"booted_out"`
	}
	_ = json.Unmarshal(out.Result, &res)
	if !res.BootedOut || exists(plist) || !strings.Contains(e.log("launchctl.log"), "bootout "+gui+"/"+label) {
		t.Fatalf("result %s", out.Result)
	}
	var qpath, dir string
	if err := e.db.R.QueryRow(`SELECT qi.quarantined_path, q.dir_name FROM quarantine_items qi JOIN quarantine q ON q.id=qi.quarantine_id
		WHERE q.id=? AND q.kind='user_startup' AND qi.state='held' AND qi.original_path=?`, res.QID, plist).Scan(&qpath, &dir); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if !strings.HasPrefix(qpath, filepath.Join(e.root, "quarantine", "user", dir)+"/") || ino(t, qpath) != pIno {
		t.Fatalf("quarantined at %s", qpath)
	}
	if op.Probe(ctx, a, nil) != actions.ProbeDone {
		t.Fatal("probe after")
	}
	u := out.Undo
	if u == nil || u.Kind != policy.UndoRestorePlist || u.Inverse.Name != "startup_enable" || !strings.Contains(string(u.Inverse.Params), res.QID) {
		t.Fatalf("undo %+v", u)
	}

	// Enable: Commander's quarantine holds it, so it is Commander-managed (T1, U31).
	eop := e.op("startup_enable")
	ea := act("startup_enable", string(u.Inverse.Params))
	mustResolve(t, eop, ea)
	if !ea.Facts.CommanderManaged {
		t.Fatal("enable not commander-managed")
	}
	ea = roundTrip(t, ea)
	if code, det := eop.Check(ctx, ea); code != "" {
		t.Fatalf("enable check %s %s", code, det)
	}
	out, err = eop.Run(ctx, ea, e.rc(nil))
	if err != nil || ino(t, plist) != pIno || !strings.Contains(e.log("launchctl.log"), "bootstrap "+gui+" "+plist) {
		t.Fatalf("enable: %v %s", err, out.Result)
	}
	if out.Undo == nil || out.Undo.Kind != policy.UndoDisable || out.Undo.Inverse.Name != "startup_disable" {
		t.Fatalf("enable undo %+v", out.Undo)
	}
	if eop.Probe(ctx, ea, nil) != actions.ProbeDone {
		t.Fatal("enable probe")
	}
	// Commander restored it, so disabling it again is Commander-managed too.
	a2 := act("startup_disable", `{"label":"`+label+`"}`)
	mustResolve(t, op, a2)
	if !a2.Facts.CommanderManaged {
		t.Fatal("restored item not commander-managed")
	}
	// Nothing held any more.
	if r := refusal(t, eop, act("startup_enable", string(u.Inverse.Params))); r.Code != "not_found" {
		t.Fatalf("second enable: %+v", r)
	}
}

func TestStartupStaleAndRefusals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	op := e.op("startup_disable")
	label := "com.example.agent"
	plist := filepath.Join(e.home, "Library", "LaunchAgents", label+".plist")
	writeFile(t, plist, plistXML(label, "/bin/echo"))
	resolve := func() *policy.Action {
		a := act("startup_disable", `{"label":"`+label+`"}`)
		mustResolve(t, op, a)
		return roundTrip(t, a)
	}
	// Program path changed in the plist.
	a := resolve()
	writeFile(t, plist, plistXML(label, "/bin/cat"))
	if code, _ := op.Check(ctx, a); code != "STALE_LAUNCH" {
		t.Fatalf("program: %q", code)
	}
	// Loaded since proposal.
	a = resolve()
	e.loaded("gui/"+strconv.Itoa(os.Getuid())+"/"+label, "\tstate = running\n\tprogram = /bin/cat\n")
	if code, _ := op.Check(ctx, a); code != "STALE_LAUNCH" {
		t.Fatalf("loaded: %q", code)
	}
	// Replaced plist (new inode).
	a = resolve()
	_ = os.Remove(plist)
	writeFile(t, plist, plistXML(label, "/bin/cat"))
	if code, _ := op.Check(ctx, a); code != "STALE_LAUNCH" {
		t.Fatalf("inode: %q", code)
	}
	// Refusals.
	writeFile(t, filepath.Join(e.lib, "LaunchDaemons", "com.vendor.d.plist"), plistXML("com.vendor.d", "/bin/echo"))
	for _, c := range []struct{ params, code string }{
		{`{"label":"com.vendor.d"}`, "not_allowed"},
		{`{"label":"com.nothing.here"}`, "not_found"},
		{`{"label":"com.apple.Finder"}`, "t3_forbidden"},
		{`{"label":"` + label + `","scope":"login_item"}`, "not_supported"},
		{`{"label":"../x"}`, "invalid_argument"},
	} {
		if r := refusal(t, op, act("startup_disable", c.params)); r.Code != c.code {
			t.Fatalf("%s: %+v", c.params, r)
		}
	}
	// startup_enable of an item Commander never disabled: launchctl enable path, T2.
	eop := e.op("startup_enable")
	ea := act("startup_enable", `{"label":"`+label+`"}`)
	_ = os.Remove(filepath.Join(e.bin, "loaded", "gui_"+strconv.Itoa(os.Getuid())+"_"+label))
	mustResolve(t, eop, ea)
	if ea.Facts.CommanderManaged {
		t.Fatal("foreign item marked commander-managed")
	}
	if _, err := eop.Run(ctx, roundTrip(t, ea), e.rc(nil)); err != nil || !strings.Contains(e.log("launchctl.log"), "enable gui/") {
		t.Fatalf("enable foreign: %v", err)
	}
}
