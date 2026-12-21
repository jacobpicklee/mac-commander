package ops

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"regexp"
	"syscall"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/secret"
)

// Sudo (policy.md §5.3–§5.6). Every call is
//
//	sudo -k -S -p '' -- <argv>
//
// with env exactly PATH=/usr/bin:/bin:/usr/sbin:/sbin and LC_ALL=C, and the password written
// to stdin by secret.Buffer.WriteLine, after which stdin is closed. The password never becomes
// a string and never appears in argv, env or an error (PL-33). `sudo -k` runs after every
// call as a second guard; `-k` with a command already neither uses nor updates cached
// credentials. Before the preflight, `sudo -n -k -- /usr/bin/true` (stdin /dev/null) checks
// that sudo needs a password at all (see Preflight).

var (
	// ErrSudoAuth: a step failed sudo's authentication (the password changed mid-batch, §5.5).
	// The executor stops, marks the rest not_run and counts a failure.
	ErrSudoAuth = actions.ErrSudoAuth
	// ErrSudoTimeout: the step did not finish within its timeout (§5.6). The root child may
	// still be running.
	ErrSudoTimeout = actions.ErrSudoTimeout
	// ErrNotAllowlisted: argv[0] is not one of the privileged binaries (PL-30).
	ErrNotAllowlisted = errors.New("sudo: binary is not on the privileged allowlist")
)

var sudoEnv = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}

var (
	reBadPassword = regexp.MustCompile(`(?i)incorrect password attempt|sorry, try again|no password was provided`)
	reNotAdmin    = regexp.MustCompile(`(?i)is not in the sudoers file|not allowed to execute`)
	reSudoAuth    = regexp.MustCompile(`(?im)^sudo: .*(incorrect password attempt|no password was provided|a password is required|authentication)`)
)

// allowlisted reports whether bin may run under sudo: only the binaries of §5.1.
func (s *Set) allowlisted(bin string) bool {
	for _, b := range []string{s.o.True, s.o.Launchctl, s.o.Mkdir, s.o.Mv, s.o.Kill, s.o.Tmutil, s.o.Sfltool, s.o.Dscacheutil, s.o.Killall} {
		if bin == b {
			return true
		}
	}
	return false
}

// sudoExec is one sudo invocation. pw may be nil (for the trailing `sudo -k`).
func (s *Set) sudoExec(ctx context.Context, pw *secret.Buffer, args []string, timeout time.Duration, maxOut int) (actions.SudoResult, error) {
	cmd := exec.Command(s.o.Sudo, args...)
	cmd.Env = sudoEnv
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := &capBuf{max: maxOut}
	errb := &capBuf{max: 4096}
	cmd.Stdout, cmd.Stderr = out, errb
	var stdin interface {
		Write([]byte) (int, error)
		Close() error
	}
	if pw != nil {
		w, err := cmd.StdinPipe()
		if err != nil {
			return actions.SudoResult{ExitCode: -1}, errors.New("sudo: no stdin pipe")
		}
		stdin = w
	}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return actions.SudoResult{ExitCode: -1}, errors.New("sudo: could not start")
	}
	if stdin != nil {
		_ = pw.WriteLine(stdin) // EPIPE if sudo exited early: the exit status says why
		_ = stdin.Close()
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var werr error
	timedOut := false
	select {
	case werr = <-done:
	case <-timer.C:
		timedOut = true
	case <-ctx.Done():
		timedOut = true
	}
	if timedOut {
		// SIGTERM to sudo, which relays it to the command; SIGKILL 3 s later (§5.6).
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case werr = <-done:
		case <-time.After(s.o.KillGrace):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			werr = <-done
		}
		_ = werr
	}
	res := actions.SudoResult{ExitCode: cmd.ProcessState.ExitCode(), Stdout: out.bytes()}
	se := errb.bytes()
	if pw != nil && pw.ContainedIn(se) { // PL-34: sudo doesn't echo, but this costs nothing
		se = []byte("[stderr withheld]")
	}
	if pw != nil && pw.ContainedIn(res.Stdout) {
		res.Stdout = nil
	}
	res.Stderr = string(bytes.ToValidUTF8(se, []byte("?")))
	if timedOut {
		res.ExitCode = -1
		return res, ErrSudoTimeout
	}
	return res, nil
}

// sudoK drops any cached credential (needs no password).
func (s *Set) sudoK() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = s.sudoExec(ctx, nil, []string{"-k"}, 5*time.Second, 1024)
}

func sudoArgs(argv []string) []string {
	return append([]string{"-k", "-S", "-p", "", "--"}, argv...)
}

// Preflight checks the password with `sudo -k -S -p ” -- /usr/bin/true` and classifies the
// result (§5.5). On success the returned Sudo is bound to pw; the caller zeroes pw.
//
// First, before the password is written anywhere, `sudo -n -k -- /usr/bin/true` with stdin
// from /dev/null asks whether sudo needs a password at all. If it exits 0 (a NOPASSWD rule),
// sudo would never read stdin: any typed value would "pass" and the password line would go to
// the root command's stdin instead. Commander can't confirm it is the owner then, so it
// refuses with PreflightNoPassword. Touch ID for sudo (pam_tid in /etc/pam.d/sudo_local) is
// not detected here: there sudo may also skip reading stdin, but the owner has to touch the
// sensor for each call, and none of the allowlisted commands reads stdin.
func (s *Set) Preflight(ctx context.Context, pw *secret.Buffer) (actions.Sudo, actions.PreflightResult) {
	if pw == nil || pw.Len() == 0 {
		return nil, actions.PreflightBadPassword
	}
	if r := s.probeNoPassword(ctx); r != actions.PreflightOK {
		return nil, r
	}
	res, err := s.sudoExec(ctx, pw, sudoArgs([]string{s.o.True}), s.o.PreflightTimeout, 1024)
	defer s.sudoK()
	return s.classify(res, err, pw)
}

// probeNoPassword runs `sudo -n -k -- /usr/bin/true` (no password, stdin /dev/null). It
// returns PreflightOK when sudo does need a password, PreflightNoPassword when it doesn't,
// and PreflightTimeout or PreflightError when the probe itself didn't answer.
func (s *Set) probeNoPassword(ctx context.Context) actions.PreflightResult {
	timeout := min(5*time.Second, s.o.PreflightTimeout)
	res, err := s.sudoExec(ctx, nil, []string{"-n", "-k", "--", s.o.True}, timeout, 1024)
	switch {
	case errors.Is(err, ErrSudoTimeout):
		return actions.PreflightTimeout
	case err != nil:
		return actions.PreflightError
	case res.ExitCode == 0:
		return actions.PreflightNoPassword
	}
	return actions.PreflightOK
}

func (s *Set) classify(res actions.SudoResult, err error, pw *secret.Buffer) (actions.Sudo, actions.PreflightResult) {
	switch {
	case errors.Is(err, ErrSudoTimeout):
		return nil, actions.PreflightTimeout
	case err != nil:
		return nil, actions.PreflightError
	case res.ExitCode == 0:
		return &sudoRunner{s: s, pw: pw}, actions.PreflightOK
	case res.ExitCode == 1 && reBadPassword.MatchString(res.Stderr):
		return nil, actions.PreflightBadPassword
	case res.ExitCode == 1 && reNotAdmin.MatchString(res.Stderr):
		return nil, actions.PreflightNotAdmin
	}
	return nil, actions.PreflightError
}

// PreflightMessage is the sanitized stderr line to show for PreflightError, never the
// password.
func PreflightMessage(stderr string) string { return clip(stderr, 200) }

// sudoRunner implements actions.Sudo for one batch.
type sudoRunner struct {
	s  *Set
	pw *secret.Buffer
}

// Run executes one allowlisted argv as root. A step that exits 1 with a sudo authentication
// message returns ErrSudoAuth; any other exit status is the command's own result.
func (r *sudoRunner) Run(ctx context.Context, argv []string, timeout time.Duration) (actions.SudoResult, error) {
	if len(argv) == 0 || !r.s.allowlisted(argv[0]) {
		return actions.SudoResult{ExitCode: -1}, ErrNotAllowlisted
	}
	for _, a := range argv {
		if bytes.IndexByte([]byte(a), 0) >= 0 {
			return actions.SudoResult{ExitCode: -1}, ErrNotAllowlisted
		}
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	maxOut := 64 << 10
	if argv[0] == r.s.o.Sfltool {
		maxOut = 2 << 20
	}
	res, err := r.s.sudoExec(ctx, r.pw, sudoArgs(argv), timeout, maxOut)
	r.s.sudoK()
	if err != nil {
		return res, err
	}
	if res.ExitCode == 1 && reSudoAuth.MatchString(res.Stderr) {
		return res, ErrSudoAuth
	}
	return res, nil
}

// capBuf keeps at most max bytes and drops the rest.
type capBuf struct {
	b   bytes.Buffer
	max int
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room > 0 {
		if len(p) > room {
			c.b.Write(p[:room])
		} else {
			c.b.Write(p)
		}
	}
	return len(p), nil
}

func (c *capBuf) bytes() []byte { return c.b.Bytes() }
