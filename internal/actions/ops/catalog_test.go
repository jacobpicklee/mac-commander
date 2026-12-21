package ops

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"maccommander/internal/policy"
)

// Every catalog action has an Op.
func TestOpForEveryCatalogName(t *testing.T) {
	e := newEnv(t)
	names := policy.Names()
	if len(names) < 15 {
		t.Fatalf("catalog has only %d names", len(names))
	}
	for _, n := range names {
		if _, ok := e.set.Op(n); !ok {
			t.Errorf("no Op for %s", n)
		}
	}
	for _, n := range []string{"app_launch", "app_quit", "app_force_quit", "process_signal", "storage_clean", "files_trash",
		"startup_disable", "startup_enable", "privileged_run.daemon_remove", "privileged_run.leftovers_quarantine",
		"privileged_run.snapshot_delete", "privileged_run.kill_root_process", "privileged_run.btm_dump",
		"privileged_run.dns_flush", "privileged_run.quarantine_restore"} {
		if _, ok := e.set.Op(n); !ok {
			t.Errorf("no Op for %s", n)
		}
	}
}

// PL-31: no source file in this package runs a shell or passes anything through one.
func TestNoShellAnywhere(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	bad := regexp.MustCompile(`"/bin/(ba|z|c|tc|k|da)?sh"|"(ba|z)?sh"|"-c"|"[^"\n]*osascript[^"\n]*"|"/usr/bin/env"|exec\.Command\("sh`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := bad.Find(b); m != nil {
			t.Errorf("%s: %s", f, m)
		}
	}
}

// TestLiveMac exercises the real cgo calls, only on things the test created itself:
// a Calculator instance it launched (skipped if Calculator was already running) and a file
// it trashed and put back. Opt in with MC_LIVE=1.
func TestLiveMac(t *testing.T) {
	if os.Getenv("MC_LIVE") != "1" {
		t.Skip("set MC_LIVE=1 to run the live cgo checks")
	}
	const calc = "com.apple.calculator"
	if len(sysAppPIDs(calc)) > 0 {
		t.Log("Calculator already running: quit check skipped")
	} else {
		if err := exec.Command("/usr/bin/open", "-g", "-j", "-a", "Calculator").Run(); err != nil {
			t.Fatal(err)
		}
		var pids []int32
		for i := 0; i < 50 && len(pids) == 0; i++ {
			time.Sleep(100 * time.Millisecond)
			pids = sysAppPIDs(calc)
		}
		if len(pids) != 1 {
			t.Fatalf("calculator pids %v", pids)
		}
		pi, ok := sysProc(pids[0])
		if !ok || pi.UID != os.Getuid() || !strings.Contains(pi.Exe, "Calculator") {
			t.Fatalf("proc %+v", pi)
		}
		if sysAppPath(calc) == "" || sysAppName(pids[0]) == "" {
			t.Fatal("no app path or name")
		}
		if !sysTerminate(pids[0], false) {
			t.Fatal("terminate refused")
		}
		gone := false
		for i := 0; i < 100 && !gone; i++ {
			time.Sleep(100 * time.Millisecond)
			p, ok := sysProc(pids[0])
			gone = !ok || p.Zombie || p.StartUS != pi.StartUS
		}
		if !gone {
			_ = sysTerminate(pids[0], true)
			t.Fatal("Calculator did not quit on terminate")
		}
		// NSWorkspace launch without a main run loop, then quit that instance too.
		pid, err := sysLaunch(calc, false, 10*time.Second)
		if err != nil || pid <= 0 {
			t.Fatalf("sysLaunch: pid %d err %v", pid, err)
		}
		if !sysTerminate(pid, false) {
			t.Fatal("terminate refused (launched instance)")
		}
		for i := 0; i < 100; i++ {
			if _, ok := sysProc(pid); !ok {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if p, ok := sysProc(pid); ok && !p.Zombie {
			_ = sysTerminate(pid, true)
			t.Fatal("launched Calculator did not quit")
		}
	}
	f := filepath.Join(t.TempDir(), "mc-live-trash-test.txt")
	if err := os.WriteFile(f, []byte("commander live test"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := ino(t, f)
	tp, err := sysTrash(f)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tp)
	if exists(f) || ino(t, tp) != before {
		t.Fatalf("trash moved a different file: %s", tp)
	}
	t.Logf("trashed into %s", filepath.Base(filepath.Dir(tp)))
	if err := os.Rename(tp, f); err != nil {
		t.Fatal(err)
	}
	if si := sysCodesign("/System/Applications/Calculator.app"); !si.Signed || !si.Apple {
		t.Fatalf("codesign %+v", si)
	}
}
