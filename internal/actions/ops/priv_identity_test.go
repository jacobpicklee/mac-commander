package ops

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// daemon_remove: the plist's own Label must be the label, and a loaded service must have been
// loaded from that plist; otherwise bootout would target another service, or none.
func TestDaemonRemoveIdentity(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.inv.set(installedApp{BundleID: "dev.example.Other"})
	op := e.op("privileged_run.daemon_remove")
	const label = "com.vendorx.macos.helper"
	plist, program := e.daemon(label)

	// The file is named for the label, but its Label is another (loaded, running) service.
	writeFile(t, plist, plistXML("com.vendory.other.helper", program))
	_ = os.Remove(filepath.Join(e.bin, "loaded", "system_"+label)) // not loaded under the file's name
	if r := refusal(t, op, act("x", `{"label":"`+label+`"}`)); r.Code != "not_allowed" || r.Details["reason_code"] != "daemon.label_mismatch" {
		t.Fatalf("label mismatch: %+v", r)
	}

	// The label is loaded, but from a different plist.
	writeFile(t, plist, plistXML(label, program))
	other := filepath.Join(e.lib, "LaunchDaemons", "com.vendorx.other.plist")
	e.loaded("system/"+label, "\tpath = "+other+"\n\tstate = running\n\tprogram = "+program+"\n\tpid = 4242\n")
	if r := refusal(t, op, act("x", `{"label":"`+label+`"}`)); r.Details["reason_code"] != "daemon.path_mismatch" {
		t.Fatalf("path mismatch: %+v", r)
	}
	// Loaded without any path line: can't be tied to the plist either.
	e.loaded("system/"+label, "\tstate = running\n\tprogram = "+program+"\n\tpid = 4242\n")
	if r := refusal(t, op, act("x", `{"label":"`+label+`"}`)); r.Details["reason_code"] != "daemon.path_mismatch" {
		t.Fatalf("no path: %+v", r)
	}

	// An unreadable plist is accepted only when launchd reports it as the loaded path.
	e.loaded("system/"+label, "\tpath = "+plist+"\n\tstate = running\n\tprogram = "+program+"\n\tpid = 4242\n")
	if err := os.Chmod(plist, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(plist, 0o644) })
	if _, err := os.ReadFile(plist); err == nil {
		t.Skip("running as root: can't make the plist unreadable")
	}
	mustResolve(t, op, act("x", `{"label":"`+label+`"}`))
	_ = os.Remove(filepath.Join(e.bin, "loaded", "system_"+label))
	if r := refusal(t, op, act("x", `{"label":"`+label+`"}`)); r.Details["reason_code"] != "daemon.label_unverified" {
		t.Fatalf("unreadable and not loaded: %+v", r)
	}
	if err := os.Chmod(plist, 0o644); err != nil {
		t.Fatal(err)
	}

	// Check re-ties the label: launchd now reports another plist for it.
	e.loaded("system/"+label, "\tpath = "+plist+"\n\tstate = running\n\tprogram = "+program+"\n\tpid = 4242\n")
	a := act("x", `{"label":"`+label+`"}`)
	mustResolve(t, op, a)
	a = roundTrip(t, a)
	if code, det := op.Check(ctx, a); code != "" {
		t.Fatalf("check: %s %s", code, det)
	}
	e.loaded("system/"+label, "\tpath = "+other+"\n\tstate = running\n\tprogram = "+program+"\n\tpid = 4242\n")
	if code, det := op.Check(ctx, a); code != "STALE_LAUNCH" || !strings.Contains(det, "did not load") {
		t.Fatalf("check after the path changed: %q %q", code, det)
	}
}

// quarantine_restore takes its paths from the database: it refuses a quarantined path outside
// the root quarantine, an original outside the folders the privileged ops take from, and a
// quarantined item that is a symlink or (in a launchd folder) not owned by root.
func TestQuarantineRestoreChecks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.inv.set(installedApp{BundleID: "dev.example.Other"})
	const label = "com.vendorx.macos.helper"
	plist, _ := e.daemon(label)
	op := e.op("privileged_run.daemon_remove")
	a := act("privileged_run.daemon_remove", `{"label":"`+label+`"}`)
	mustResolve(t, op, a)
	a = roundTrip(t, a)
	out, err := op.Run(ctx, a, e.rc(e.sudo()))
	if err != nil {
		t.Fatalf("run: %v %s", err, out.Result)
	}
	var res struct {
		QID string `json:"quarantine_id"`
	}
	_ = json.Unmarshal(out.Result, &res)
	rop := e.op("privileged_run.quarantine_restore")
	params := `{"quarantine_id":"` + res.QID + `"}`

	var plistRow int64
	var qPlist string
	if err := e.db.R.QueryRow(`SELECT id, quarantined_path FROM quarantine_items WHERE quarantine_id=? AND original_path=?`, res.QID, plist).Scan(&plistRow, &qPlist); err != nil {
		t.Fatal(err)
	}
	mustResolve(t, rop, act("x", params)) // untouched rows restore fine
	set := func(col string, v any) {
		t.Helper()
		if _, err := e.db.W.Exec(`UPDATE quarantine_items SET `+col+`=? WHERE id=?`, v, plistRow); err != nil {
			t.Fatal(err)
		}
	}
	want := func(name, sub string) {
		t.Helper()
		r := refusal(t, rop, act("x", params))
		if r.Code != "not_allowed" || !strings.Contains(r.Message, sub) {
			t.Fatalf("%s: %+v", name, r)
		}
	}

	// Quarantined outside the root quarantine (a user file with the recorded inode).
	userFile := filepath.Join(e.home, "evil.plist")
	writeFile(t, userFile, "x")
	id, _ := lstatID(userFile)
	set("quarantined_path", userFile)
	set("inode", int64(id.Ino))
	set("dev", int64(id.Dev))
	want("outside quarantine", "outside Commander's root quarantine")
	// Not clean: escapes the root through "..".
	set("quarantined_path", filepath.Join(e.set.o.QuarantineRoot, "..", "..", "home", "evil.plist"))
	want("dot-dot", "outside Commander's root quarantine")
	set("quarantined_path", e.set.o.QuarantineRoot+"/../../home/evil.plist")
	want("dot-dot raw", "outside Commander's root quarantine")

	// Back to the real quarantined file; original outside the allowed folders.
	qid, _ := lstatID(qPlist)
	set("quarantined_path", qPlist)
	set("inode", int64(qid.Ino))
	set("dev", int64(qid.Dev))
	mustResolve(t, rop, act("x", params))
	for _, orig := range []string{
		filepath.Join(e.lib, "Fonts", "x.plist"),
		filepath.Join(e.dir, "etc", "sudoers.d", "x"),
		"relative/x.plist",
		filepath.Join(e.lib, "LaunchDaemons", "..", "Keychains", "x.plist"),
		filepath.Join(e.lib, "Application Support", "MacCommander", "x"),
		filepath.Join(e.lib, "LaunchDaemons"),
	} {
		set("original_path", orig)
		want("original "+orig, "outside the folders")
	}
	set("original_path", plist)

	// The quarantined plist is now a symlink (with its own inode recorded).
	if err := os.Rename(qPlist, qPlist+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(qPlist+".real", qPlist); err != nil {
		t.Fatal(err)
	}
	lid, _ := lstatID(qPlist)
	set("inode", int64(lid.Ino))
	set("dev", int64(lid.Dev))
	want("symlink", "symlink")
	_ = os.Remove(qPlist)
	if err := os.Rename(qPlist+".real", qPlist); err != nil {
		t.Fatal(err)
	}
	set("inode", int64(qid.Ino))
	set("dev", int64(qid.Dev))

	// Not owned by root (the sandbox's root is the test user).
	e.set.rootUID = os.Getuid() + 1
	want("not root", "not owned by root")
	e.set.rootUID = os.Getuid()

	// Check repeats the containment checks between approval and run.
	ra := act("x", params)
	mustResolve(t, rop, ra)
	ra = roundTrip(t, ra)
	if code, det := rop.Check(ctx, ra); code != "" {
		t.Fatalf("check: %s %s", code, det)
	}
	set("original_path", filepath.Join(e.lib, "Fonts", "x.plist"))
	if code, _ := rop.Check(ctx, ra); code != "STALE_FILE" {
		t.Fatalf("check with a moved original: %q", code)
	}
	set("original_path", plist)
	if _, err := rop.Run(ctx, ra, e.rc(e.sudo())); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !exists(plist) {
		t.Fatal("not restored")
	}
	var st string
	_ = e.db.R.QueryRow(`SELECT state FROM quarantine_items WHERE id=?`, plistRow).Scan(&st)
	if st != "restored" {
		t.Fatalf("row state %q", st)
	}
}

// leftovers_quarantine may take items that aren't root-owned. Their undo still works outside
// the launchd folders when the owner is the one recorded at quarantine time; in LaunchAgents,
// LaunchDaemons and PrivilegedHelperTools only root-owned items are restored.
func TestQuarantineRestoreOwner(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.inv.set(installedApp{BundleID: "dev.example.Other"})
	dir := filepath.Join(e.lib, "Application Support", "Origin")
	writeFile(t, filepath.Join(dir, "data.bin"), "x")
	agent := filepath.Join(e.lib, "LaunchAgents", "com.ea.Origin.agent.plist")
	writeFile(t, agent, "agent")
	e.leftover("com.ea.Origin", "Origin", dir, agent)
	op := e.op("privileged_run.leftovers_quarantine")
	a := act("x", `{"paths":[`+jsonStr(dir)+`,`+jsonStr(agent)+`]}`)
	mustResolve(t, op, a)
	out, err := op.Run(ctx, roundTrip(t, a), e.rc(e.sudo()))
	if err != nil {
		t.Fatalf("run: %v %s", err, out.Result)
	}
	var res struct {
		QID string `json:"quarantine_id"`
	}
	_ = json.Unmarshal(out.Result, &res)
	rop := e.op("privileged_run.quarantine_restore")

	// The items belong to the test user, recorded as their owner. Now "root" is someone else.
	e.set.rootUID = os.Getuid() + 1
	if r := refusal(t, rop, act("x", `{"quarantine_id":"`+res.QID+`"}`)); !strings.Contains(r.Message, "not owned by root") {
		t.Fatalf("user-owned LaunchAgents item: %+v", r)
	}
	if _, r := rop.Resolve(ctx, act("x", `{"quarantine_id":"`+res.QID+`","item":0}`)); r != nil {
		t.Fatalf("user-owned Application Support item, owner unchanged: %+v", r)
	}
	if _, err := e.db.W.Exec(`UPDATE quarantine_items SET uid=? WHERE quarantine_id=? AND original_path=?`, os.Getuid()+2, res.QID, dir); err != nil {
		t.Fatal(err)
	}
	if r := refusal(t, rop, act("x", `{"quarantine_id":"`+res.QID+`","item":0}`)); !strings.Contains(r.Message, "not owned by root") {
		t.Fatalf("owner changed since quarantine: %+v", r)
	}
}
