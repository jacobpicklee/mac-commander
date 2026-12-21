package ops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/secret"
)

func (e *tenv) mode(m string) { writeFile(e.t, filepath.Join(e.bin, "mode"), m) }

func TestPreflightClassification(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	s, res := e.set.Preflight(ctx, e.pw())
	if res != actions.PreflightOK || s == nil {
		t.Fatalf("correct password: %v", res)
	}
	wrong := secret.New(1024)
	_, _ = wrong.ReadFrom(strings.NewReader("nope"))
	if _, res := e.set.Preflight(ctx, wrong); res != actions.PreflightBadPassword {
		t.Fatalf("wrong password: %v", res)
	}
	if _, res := e.set.Preflight(ctx, secret.New(16)); res != actions.PreflightBadPassword {
		t.Fatalf("empty password: %v", res)
	}
	e.mode("notadmin")
	if _, res := e.set.Preflight(ctx, e.pw()); res != actions.PreflightNotAdmin {
		t.Fatalf("not admin: %v", res)
	}
	e.mode("hang") // ignores SIGTERM: needs the SIGKILL after the grace period
	t0 := time.Now()
	if _, res := e.set.Preflight(ctx, e.pw()); res != actions.PreflightTimeout {
		t.Fatalf("hang: %v", res)
	}
	if el := time.Since(t0); el > 2*time.Second+e.set.o.KillGrace+2*time.Second {
		t.Fatalf("timeout took %s", el)
	}
	e.mode("garbage-mode-unknown")
	writeFile(t, filepath.Join(e.bin, "password"), "something else")
	if _, res := e.set.Preflight(ctx, e.pw()); res != actions.PreflightBadPassword {
		t.Fatalf("changed password: %v", res)
	}

	// PL-33: the password is never in argv or env.
	logs := e.log("sudo.log") + e.log("env.out")
	if strings.Contains(logs, testPassword) {
		t.Fatal("password reached argv or env")
	}
	envOut := e.log("env.out")
	for _, ln := range strings.Split(strings.TrimSpace(envOut), "\n") {
		k, _, _ := strings.Cut(ln, "=")
		switch k {
		case "PATH", "LC_ALL", "PWD", "SHLVL", "_", "OLDPWD": // the last four are added by /bin/sh itself
		default:
			t.Fatalf("unexpected env var %q reached sudo", k)
		}
	}
	if !strings.Contains(envOut, "PATH=/usr/bin:/bin:/usr/sbin:/sbin\n") || !strings.Contains(envOut, "LC_ALL=C\n") {
		t.Fatalf("env: %q", envOut)
	}
	if !strings.Contains(e.log("sudo.log"), "-k -S -p  -- "+e.set.o.True) {
		t.Fatalf("preflight argv: %q", e.log("sudo.log"))
	}
}

// A NOPASSWD sudo can't confirm the owner: the probe refuses before the password is written
// anywhere, for the right password and a wrong one alike.
func TestPreflightNoPassword(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	// Normal sudo: the probe runs first, with an empty stdin, then the password preflight.
	if _, res := e.set.Preflight(ctx, e.pw()); res != actions.PreflightOK {
		t.Fatalf("normal sudo: %v", res)
	}
	lines := strings.Split(strings.TrimSpace(e.log("sudo.log")), "\n")
	if len(lines) < 2 || lines[0] != "-n -k -- "+e.set.o.True || !strings.HasPrefix(lines[1], "-k -S -p  -- ") {
		t.Fatalf("call order: %q", lines)
	}
	if e.log("stdin.probe") != "" {
		t.Fatalf("the probe got stdin: %q", e.log("stdin.probe"))
	}
	for _, ln := range strings.Split(strings.TrimSpace(e.log("env.probe")), "\n") {
		switch k, _, _ := strings.Cut(ln, "="); k {
		case "PATH", "LC_ALL", "PWD", "SHLVL", "_", "OLDPWD":
		default:
			t.Fatalf("unexpected env var %q reached the probe", k)
		}
	}

	e.mode("nopasswd")
	_ = os.Remove(filepath.Join(e.bin, "sudo.log"))
	wrong := secret.New(1024)
	_, _ = wrong.ReadFrom(strings.NewReader("not the password"))
	for _, pw := range []*secret.Buffer{e.pw(), wrong} {
		s, res := e.set.Preflight(ctx, pw)
		if res != actions.PreflightNoPassword || s != nil {
			t.Fatalf("NOPASSWD: %v %v", res, s)
		}
		if pw.Len() == 0 {
			t.Fatal("Preflight zeroed the caller's buffer")
		}
	}
	if strings.Contains(e.log("sudo.log"), "-S") {
		t.Fatalf("the password preflight ran under NOPASSWD: %q", e.log("sudo.log"))
	}
	if exists(filepath.Join(e.bin, "stdin.out")) || e.log("stdin.probe") != "" {
		t.Fatal("the password was written to sudo")
	}
}

func TestSudoRunSteps(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	pw := e.pw()
	defer pw.Zero()
	s, res := e.set.Preflight(ctx, pw)
	if res != actions.PreflightOK {
		t.Fatal(res)
	}
	target := filepath.Join(e.dir, "made")
	r, err := s.Run(ctx, []string{e.set.o.Mkdir, "-p", target}, 5*time.Second)
	if err != nil || r.ExitCode != 0 || !exists(target) {
		t.Fatalf("mkdir step: %v %+v", err, r)
	}
	// Not on the allowlist: refused before anything runs (PL-30).
	for _, argv := range [][]string{{"/bin/sh", "-c", "true"}, {"/usr/bin/env", "true"}, {"mkdir", "x"}, {}} {
		if _, err := s.Run(ctx, argv, time.Second); !errors.Is(err, ErrNotAllowlisted) {
			t.Fatalf("%v: %v", argv, err)
		}
	}
	// A command's own failure is its exit status, not an auth failure.
	r, err = s.Run(ctx, []string{e.set.o.Mv, "-n", filepath.Join(e.dir, "missing"), filepath.Join(e.dir, "x")}, 5*time.Second)
	if err != nil || r.ExitCode == 0 {
		t.Fatalf("mv of a missing file: %v %+v", err, r)
	}
	// Step timeout: SIGTERM, then SIGKILL after the grace period.
	e.mode("slow")
	t0 := time.Now()
	if _, err := s.Run(ctx, []string{e.set.o.Mkdir, "-p", target}, 300*time.Millisecond); !errors.Is(err, ErrSudoTimeout) {
		t.Fatalf("slow step: %v", err)
	}
	e.mode("hang")
	if _, err := s.Run(ctx, []string{e.set.o.Mkdir, "-p", target}, 300*time.Millisecond); !errors.Is(err, ErrSudoTimeout) {
		t.Fatalf("hung step: %v", err)
	}
	if el := time.Since(t0); el > 5*time.Second {
		t.Fatalf("timeouts took %s", el)
	}
	// Password changed mid-batch: ErrSudoAuth (the executor's sentinel).
	e.mode("ok")
	writeFile(t, filepath.Join(e.bin, "password"), "rotated")
	if _, err := s.Run(ctx, []string{e.set.o.Mkdir, "-p", target}, 5*time.Second); !errors.Is(err, actions.ErrSudoAuth) {
		t.Fatalf("mid-batch auth: %v", err)
	}
	// PL-34: stderr that contains the password is withheld.
	e.mode("echo")
	r, _ = s.Run(ctx, []string{e.set.o.Mkdir, "-p", target}, 5*time.Second)
	if strings.Contains(r.Stderr, testPassword) || r.Stderr != "[stderr withheld]" {
		t.Fatalf("stderr not scrubbed: %q", r.Stderr)
	}
	// Every call is followed by `sudo -k`.
	lines := strings.Split(strings.TrimSpace(e.log("sudo.log")), "\n")
	if lines[len(lines)-1] != "-k" {
		t.Fatalf("last sudo call: %q", lines[len(lines)-1])
	}
	_ = os.Remove(target)
}
