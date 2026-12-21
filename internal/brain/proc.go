package brain

import (
	"encoding/json"
	"io"
	"log/slog"
	"os/exec"
	"regexp"
	"sync"
	"syscall"
	"time"

	"maccommander/internal/tools"
)

// Process states (brain.md §3.2).
const (
	stSpawning     = "spawning"
	stInitializing = "initializing"
	stUsage        = "ready" // waiting up to 3 s for get_usage; stored as ready
	stReady        = "ready"
	stRunning      = "running"
	stStopping     = "stopping"
	stDraining     = "draining"
	stExited       = "exited"
	stCrashed      = "crashed"
	stRefused      = "refused"
)

// proc is one claude child. Exactly one goroutine (the manager loop) owns it and its
// state (BR-03); the reader and waiter goroutines only feed channels.
type proc struct {
	runID     string
	sessionID string
	runDir    string
	resume    bool
	trigger   string // brain_runs.trigger: owner_message | approval_result
	started   time.Time
	rs        *tools.RunState
	tokenHash [32]byte

	cmd      *exec.Cmd
	stdin    io.WriteCloser
	events   chan msg      // closed at stdout EOF
	readDone chan struct{} // closed when the reader has finished with stdout
	exited   chan struct{} // closed after Wait
	exitMu   sync.Mutex
	exitPS   *exitInfo

	state      string
	usageWait  bool
	reqSeq     int
	initReq    string
	usageReq   string
	caps       map[string]bool
	stderr     *tail
	rssPeak    uint64
	recycle    string // non-empty: drain at the next ready (end_reason)
	endReason  string
	planFailed bool
	killedByUs bool
	protoErr   bool // stdout broke the protocol (a line over maxLine)

	// Cumulative usage reported by this process (result.modelUsage) and the session's
	// cumulative value at spawn.
	cum     usageTotals
	cumBase usageTotals
	turns   int
	tcalls  int
}

type exitInfo struct {
	code    int
	signal  string
	maxRSSk int64
}

type usageTotals struct {
	In, Out, CacheRead, CacheWrite int64
	CostMicro                      int64
}

func sumModelUsage(m map[string]modelUsage) usageTotals {
	var u usageTotals
	for _, v := range m {
		u.In += v.InputTokens
		u.Out += v.OutputTokens
		u.CacheRead += v.CacheReadInputTokens
		u.CacheWrite += v.CacheCreationInputTokens
		u.CostMicro += int64(v.CostUSD * 1e6)
	}
	return u
}

func (u usageTotals) sub(b usageTotals) usageTotals {
	return usageTotals{u.In - b.In, u.Out - b.Out, u.CacheRead - b.CacheRead, u.CacheWrite - b.CacheWrite, u.CostMicro - b.CostMicro}
}

// evProtocolError is the event the reader sends when stdout breaks the protocol. It is not
// a CLI type: the CLI's types never start with an underscore.
const evProtocolError = "_commander_protocol_error"

// readGrace is how long the waiter gives the reader to reach EOF once the child has exited.
var readGrace = 2 * time.Second

// startReader decodes stdout lines onto p.events. Undecodable lines are logged at debug
// level and skipped (brain.md §2.1). A line over maxLine is a protocol error: the reader
// sends evProtocolError, stops decoding, and only drains stdout to EOF so the child never
// blocks on a full pipe while the manager ends the run.
func (p *proc) startReader(r io.Reader, log *slog.Logger) {
	p.readDone = make(chan struct{})
	go func() {
		defer close(p.readDone)
		defer close(p.events)
		lr := newLineReader(r)
		for {
			line, err := lr.next()
			if err == errLineTooLong {
				log.Warn("brain: stream-json line over the cap; ending the run", "run", p.runID, "cap_mib", maxLine>>20)
				p.events <- msg{Type: evProtocolError}
				_, _ = io.Copy(io.Discard, lr.r)
				return
			}
			if err != nil {
				return
			}
			if len(line) == 0 {
				continue
			}
			var m msg
			if err := json.Unmarshal(line, &m); err != nil {
				log.Debug("brain: undecodable stream-json line", "run", p.runID, "err", err)
				continue
			}
			p.events <- m
		}
	}()
}

// startWaiter reaps the child. cmd.Wait closes stdout as soon as the child has exited, so
// calling it while the reader still has unread lines (say the result the CLI writes just
// before it exits on SIGINT) would lose them. The waiter calls Wait only after the reader
// reached EOF, or, if something that inherited stdout keeps the pipe open after the child
// exited, readGrace after the exit.
func (p *proc) startWaiter() {
	go func() {
		p.awaitReader()
		err := p.cmd.Wait()
		info := &exitInfo{code: -1}
		if ps := p.cmd.ProcessState; ps != nil {
			info.code = ps.ExitCode()
			if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				info.signal = ws.Signal().String()
			}
			if ru, ok := ps.SysUsage().(*syscall.Rusage); ok {
				info.maxRSSk = ru.Maxrss / 1024 // macOS reports bytes
			}
		}
		_ = err
		p.exitMu.Lock()
		p.exitPS = info
		p.exitMu.Unlock()
		close(p.exited)
	}()
}

func (p *proc) awaitReader() {
	if p.readDone == nil {
		return
	}
	select {
	case <-p.readDone:
		return
	case <-exitNotice(p.cmd.Process.Pid):
	}
	select {
	case <-p.readDone:
	case <-time.After(readGrace):
	}
}

func (p *proc) exitInfo() *exitInfo {
	p.exitMu.Lock()
	defer p.exitMu.Unlock()
	return p.exitPS
}

func (p *proc) write(b []byte) error {
	_, err := p.stdin.Write(b)
	return err
}

func (p *proc) nextReq() string {
	p.reqSeq++
	return "c" + itoa(p.reqSeq)
}

func (p *proc) signal(sig syscall.Signal) {
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Signal(sig)
	}
}

func itoa(n int) string {
	b := [20]byte{}
	i := len(b)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// tail keeps the last 4 KB of stderr with token-like strings masked (brain.md §2.1).
type tail struct {
	mu  sync.Mutex
	buf []byte
}

const tailMax = 4 << 10

func (t *tail) Write(b []byte) (int, error) {
	t.mu.Lock()
	t.buf = append(t.buf, b...)
	if len(t.buf) > tailMax {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-tailMax:]...)
	}
	t.mu.Unlock()
	return len(b), nil
}

var tokenish = regexp.MustCompile(`(?i)(sk-ant-[A-Za-z0-9_-]+|bearer\s+\S+|[A-Za-z0-9_-]{32,})`)

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return tokenish.ReplaceAllString(string(t.buf), "[masked]")
}
