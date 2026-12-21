package sysutil

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// MaxOut is the stdout cap for every external command (IV-03).
const MaxOut = 4 << 20

// ErrTimeout is returned (wrapped in Result.Err) when the command was killed on its timeout.
var ErrTimeout = errors.New("timed out")

// Cmd describes one external command.
type Cmd struct {
	Name    string
	Args    []string
	Timeout time.Duration // required; default 10 s
	Env     []string      // extra KEY=VALUE entries added to a minimal environment
	// Normal skips the `taskpolicy -b` wrapper (for tiny, fast commands).
	Normal bool
	MaxOut int // stdout cap; default MaxOut
}

// Result is what a command produced. Out and Stderr are capped, never nil on success.
type Result struct {
	Out, Stderr []byte
	ExitCode    int
	Err         error // nil on exit 0; ErrTimeout on timeout; *exec.ExitError otherwise
	TimedOut    bool
}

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

// Run executes c in its own process group under background QoS (taskpolicy -b, falling back
// to the plain command), caps its output and kills the whole group when the timeout expires
// or ctx is cancelled (IV-03).
func Run(ctx context.Context, c Cmd) Result {
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Second
	}
	if c.MaxOut <= 0 {
		c.MaxOut = MaxOut
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	name, args := c.Name, c.Args
	if !c.Normal {
		if _, err := os.Stat("/usr/sbin/taskpolicy"); err == nil {
			args = append([]string{"-b", name}, args...)
			name = "/usr/sbin/taskpolicy"
		}
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append([]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin", "LC_ALL=C", "HOME=" + os.Getenv("HOME")}, c.Env...)
	out, errb := &capBuf{max: c.MaxOut}, &capBuf{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	err := cmd.Run()
	r := Result{Out: out.b.Bytes(), Stderr: errb.b.Bytes()}
	if ctx.Err() == context.DeadlineExceeded {
		r.TimedOut, r.Err = true, ErrTimeout
		r.ExitCode = -1
		return r
	}
	if err != nil {
		r.Err = err
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			r.ExitCode = ee.ExitCode()
		} else {
			r.ExitCode = -1
		}
	}
	return r
}
