// Package brain is the brain manager: it runs the unmodified `claude` CLI as Commander's
// brain over stream-json, behind the in-daemon MCP server (docs/spec/brain.md).
//
// M2 scope: one chat session, P1 owner messages only, the CLI backend.
package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/ids"
	mcpsrv "maccommander/internal/mcp"
	"maccommander/internal/secrets"
	"maccommander/internal/state"
	"maccommander/internal/tools"
)

// Timings (brain.md §3.2, §3.5, §4.2).
var (
	initTimeout   = 20 * time.Second
	usageWait     = 3 * time.Second
	stopInterrupt = 2 * time.Second // interrupt, then SIGINT
	stopSigint    = 3 * time.Second // SIGINT, then SIGKILL
	drainGrace    = 6 * time.Second
	deltaEvery    = 50 * time.Millisecond
	rssEvery      = 5 * time.Second
	authMaxAge    = time.Hour
)

const queueCap = 16

// turnReq is one queued owner message.
//
// One owner message is one turn. Commander writes the next user line only after the
// previous turn's result has arrived (pump starts a turn only when m.turn is nil and the
// process is ready), so the CLI never queues or folds two owner messages into one turn.
// Every reply event therefore belongs to exactly one owner message, and carries its turn id
// ("turn_id") and the owner message's id ("reply_to"): channels route replies by turn,
// never by run, because every turn of one process shares the run id.
type turnReq struct {
	msgID   string // msg_<n>
	turnID  string // app.OwnerMessage.TurnID, or msgID
	channel string // dashboard | discord
	text    string
	at      time.Time
	runID   string // the run id Send returned

	// A turn made of daemon events has no owner message (events.go): isEvent, the
	// <commander_event> elements, their kinds and the channel the owner answered from.
	isEvent bool
	events  []string
	evKinds []string
	via     string
}

// turnFields are the routing fields every event of t's reply carries. A reply to a turn
// made of events has no owner message to answer: reply_to is null and "event" says what
// started it and where the owner answered from.
func (t *turnReq) turnFields(v map[string]any) map[string]any {
	v["turn_id"] = t.turnID
	if t.isEvent {
		v["reply_to"] = nil
		v["event"] = map[string]any{"kinds": t.evKinds, "via": nzs(t.via)}
		return v
	}
	v["reply_to"] = t.msgID
	return v
}

// activeTurn is the turn now running in the process.
type activeTurn struct {
	req      turnReq
	uuid     string
	rowID    int64
	replyID  string
	seq      int
	final    strings.Builder // assistant text blocks, joined
	streamed strings.Builder // what went out as chat.delta
	pending  strings.Builder // not yet flushed
	started  time.Time
	tool     bool
	stopping bool
	stopBy   string
	reason   string // why commanderd stopped it (wall_clock, pause, rss_hard)
	errClass string
}

type degraded struct {
	cause string // rate_limited | auth_failed | account | not_plan | crash_loop | not_found
	text  string
	until time.Time
}

// Manager implements app.Brain.
type Manager struct {
	d   app.Deps
	aw  *audit.Writer
	reg *tools.Registry
	srv *mcpsrv.Server

	brainDir string
	chatCwd  string
	tmpDir   string

	queue  chan turnReq
	stopCh chan string
	newCh  chan chan error

	mu        sync.Mutex
	sessionID string
	curRunID  string
	nextRunID string
	deg       *degraded
	queued    int
	windows   state.Brain
	rssMB     int

	evMu    sync.Mutex    // stored daemon events (events.go)
	chatEvN int           // events stored for the chat session
	evWake  chan struct{} // DeliverEvent: the loop should look at the store

	// Owned by the loop goroutine.
	p          *proc
	pending    []turnReq
	turn       *activeTurn
	crashes    []time.Time
	authAt     time.Time
	promptPath string
	paused     bool
	wroteUser  map[string]bool

	idleT, flushT, escT, deadT, drainT, usageT, degT *time.Timer
	escStep                                          int
}

var _ app.Brain = (*Manager)(nil)

// New builds the manager, the tool registry and the MCP server.
func New(d app.Deps) (*Manager, error) {
	aw := audit.New(d.DB, d.Now, d.Paths.Home)
	reg, err := tools.New(d, aw)
	if err != nil {
		return nil, err
	}
	brainDir := filepath.Dir(d.Paths.BrainRun)
	m := &Manager{
		d: d, aw: aw, reg: reg, srv: mcpsrv.New(reg, d.Log),
		brainDir:  brainDir,
		chatCwd:   filepath.Join(d.Paths.BrainCwd, "chat"),
		tmpDir:    filepath.Join(brainDir, "tmp"),
		queue:     make(chan turnReq, queueCap),
		stopCh:    make(chan string, 4),
		newCh:     make(chan chan error),
		wroteUser: map[string]bool{},
		evWake:    make(chan struct{}, 1),
	}
	m.windows.State = "idle"
	return m, nil
}

// Registry exposes the tool registry (for a future API backend and tests).
func (m *Manager) Registry() *tools.Registry { return m.reg }

// ChatSessionID returns the current chat session UUID ("" before Run loaded it). The
// Discord bot stores its own chat_messages rows under it.
func (m *Manager) ChatSessionID() string { m.mu.Lock(); defer m.mu.Unlock(); return m.sessionID }

// ---- app.Brain ---------------------------------------------------------------------

// Send stores the owner's message, publishes it and queues the turn.
func (m *Manager) Send(ctx context.Context, om app.OwnerMessage) (string, error) {
	if app.Paused(m.d) {
		return "", app.ErrPaused
	}
	text := strings.TrimSpace(om.Text)
	if text == "" {
		return "", errors.New("empty message")
	}
	if len(text) > 32<<10 {
		return "", errors.New("message over 32 KB")
	}
	ch := om.Channel
	if ch != "discord" {
		ch = "dashboard"
	}
	m.mu.Lock()
	if m.deg != nil && m.d.Now().Before(m.deg.until) {
		m.mu.Unlock()
		return "", fmt.Errorf("%w: %s", app.ErrUnavailable, m.deg.text)
	}
	sid := m.sessionID
	if m.queued >= queueCap {
		m.mu.Unlock()
		return "", fmt.Errorf("%w: too many queued messages", app.ErrUnavailable)
	}
	runID := m.curRunID
	if runID == "" {
		if m.nextRunID == "" {
			m.nextRunID = newRunID(m.d.Now())
		}
		runID = m.nextRunID
	}
	m.queued++
	m.mu.Unlock()
	if sid == "" {
		var err error
		if sid, err = m.loadChatSession(ctx); err != nil {
			m.unqueue()
			return "", err
		}
	}

	now := m.d.Now()
	msgID := om.MsgID
	if msgID == "" {
		src := "dashboard"
		if ch == "discord" {
			src = "discord"
		}
		id, err := m.insertChat(ctx, sid, runID, "owner", src, text)
		if err != nil {
			m.unqueue()
			return "", err
		}
		msgID = "msg_" + strconv.FormatInt(id, 10)
	}
	turnID := om.TurnID
	if turnID == "" || len(turnID) > 64 {
		turnID = msgID
	}
	req := turnReq{msgID: msgID, turnID: turnID, channel: ch, text: text, at: now, runID: runID}
	m.d.Bus.Publish("chat.message", map[string]any{"id": msgID, "role": "user", "source": wireSource(ch),
		"text": text, "ts": now.Format(time.RFC3339), "run_id": runID, "turn_id": turnID})
	select {
	case m.queue <- req:
	default:
		m.unqueue()
		return "", fmt.Errorf("%w: too many queued messages", app.ErrUnavailable)
	}
	return runID, nil
}

func (m *Manager) unqueue() { m.mu.Lock(); m.queued--; m.mu.Unlock() }

func wireSource(ch string) string {
	if ch == "discord" {
		return "discord"
	}
	return "web"
}

// Stop stops the running turn (U10). It returns at once; the sequence runs in the loop.
func (m *Manager) Stop(ctx context.Context, by string) error {
	select {
	case m.stopCh <- by:
	default:
	}
	return nil
}

// NewSession ends the chat session; the next message starts a fresh one (/new).
func (m *Manager) NewSession(ctx context.Context) error {
	ack := make(chan error, 1)
	select {
	case m.newCh <- ack:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-ack:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newRunID(t time.Time) string { return ids.NewAt(ids.Run, t) }

// ---- the loop ------------------------------------------------------------------------

// Run owns every process and its state until ctx ends (BR-03).
func (m *Manager) Run(ctx context.Context) error {
	// U35: no process from an earlier daemon can hold a valid token any more.
	m.sweepRunDirs()
	m.recoverStale(ctx)
	for _, dir := range []string{m.chatCwd, m.tmpDir, m.d.Paths.BrainRun} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if real, err := filepath.EvalSymlinks(m.chatCwd); err == nil {
		m.chatCwd = real // the CLI reports its cwd with symlinks resolved
	}
	path, _, err := installPrompt(m.brainDir)
	if err != nil {
		return fmt.Errorf("system prompt: %w", err)
	}
	m.promptPath = path
	if _, err := m.loadChatSession(ctx); err != nil {
		return err
	}
	if _, err := findClaude(m.d.Cfg.Brain.ClaudePath, m.d.Paths.Home); err != nil {
		m.setDegraded("not_found", "Claude Code is not installed or brain.claude_path is wrong", 10*time.Minute)
	}
	m.paused = app.Paused(m.d)
	m.evMu.Lock()
	m.chatEvN = len(m.readEventsLocked(ctx, m.ChatSessionID()))
	m.evMu.Unlock()
	m.pump(ctx) // events stored before a restart
	m.publish()

	modeSub, _, _ := m.d.Bus.Subscribe(8, 0, func(t string) bool { return t == "mode" })
	defer m.d.Bus.Unsubscribe(modeSub)
	rss := time.NewTicker(rssEvery)
	defer rss.Stop()
	defer m.shutdown()

	for {
		var (
			evC   <-chan msg
			exitC <-chan struct{}
		)
		if m.p != nil {
			evC, exitC = m.p.events, m.p.exited
		}
		select {
		case <-ctx.Done():
			return nil
		case t := <-m.queue:
			if m.paused { // sent just before Pause took effect
				m.unqueue()
				m.failTurn(ctx, t, "stopped", pausedNote)
				m.publish()
				continue
			}
			m.pending = append(m.pending, t)
			m.pump(ctx)
		case <-m.evWake:
			m.pump(ctx)
		case by := <-m.stopCh:
			m.stop(ctx, by, "stop")
		case ack := <-m.newCh:
			ack <- m.newSession(ctx)
		case ev, ok := <-evC:
			if !ok {
				m.p.events = nil
				continue
			}
			m.handle(ctx, &ev)
		case <-exitC:
			m.onExit(ctx)
		case ev, ok := <-modeSub.C:
			if !ok {
				modeSub, _, _ = m.d.Bus.Subscribe(8, 0, func(t string) bool { return t == "mode" })
				continue
			}
			m.onMode(ctx, ev.Data)
		case <-tc(m.idleT):
			m.idleT = nil
			if m.p != nil && m.p.state == stReady && m.turn == nil {
				m.drain(ctx, "idle")
			}
		case <-tc(m.flushT):
			m.flushT = nil
			m.flushDelta()
		case <-tc(m.escT):
			m.escT = nil
			m.escalate(ctx)
		case <-tc(m.deadT):
			m.deadT = nil
			m.onDeadline(ctx)
		case <-tc(m.usageT):
			m.usageT = nil
			m.usageDone(ctx)
		case <-tc(m.drainT):
			m.drainT = nil
			if m.p != nil {
				m.p.killedByUs = true
				m.p.signal(syscall.SIGKILL)
			}
		case <-tc(m.degT):
			m.degT = nil
			m.checkDegraded(ctx)
		case <-rss.C:
			m.watchRSS(ctx)
		}
	}
}

func tc(t *time.Timer) <-chan time.Time {
	if t == nil {
		return nil
	}
	return t.C
}

func stopTimer(t **time.Timer) {
	if *t != nil {
		(*t).Stop()
		*t = nil
	}
}

// sweepRunDirs deletes every folder under brain/run (U35).
func (m *Manager) sweepRunDirs() {
	ents, err := os.ReadDir(m.d.Paths.BrainRun)
	if err != nil {
		return
	}
	for _, e := range ents {
		_ = os.RemoveAll(filepath.Join(m.d.Paths.BrainRun, e.Name()))
	}
}

func (m *Manager) shutdown() {
	if m.p == nil {
		return
	}
	p := m.p
	m.srv.Revoke(p.runID) // BR-05
	_ = p.stdin.Close()
	// Keep taking stdout lines: the waiter reaps only after the reader reaches EOF.
	evC := p.events
	waitExit := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		for {
			select {
			case <-p.exited:
				return true
			case _, ok := <-evC:
				if !ok {
					evC = nil
				}
			case <-t.C:
				return false
			}
		}
	}
	if !waitExit(3 * time.Second) {
		p.signal(syscall.SIGKILL)
		waitExit(readGrace + time.Second)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if m.turn != nil {
		m.finishTurn(ctx, "failed", "Commander is shutting down.")
	}
	info := p.exitInfo()
	var mr int64
	if info != nil {
		mr = info.maxRSSk
	}
	m.closeRun(ctx, p, stExited, "exit", "", "", mr)
	m.setSessionState(ctx, p.sessionID, "dormant")
	_ = os.RemoveAll(p.runDir)
	m.p = nil
	m.srv.Close()
}

// pump starts the next queued turn when it can.
func (m *Manager) pump(ctx context.Context) {
	m.flushEvents(ctx)
	if m.paused || len(m.pending) == 0 {
		m.publish()
		return
	}
	if d := m.currentDegraded(); d != nil {
		m.answerQueued(ctx, d)
		return
	}
	if m.p == nil {
		m.spawn(ctx)
		m.publish()
		return
	}
	if m.p.state == stReady && !m.p.usageWait && m.turn == nil {
		if m.p.recycle != "" {
			m.drain(ctx, m.p.recycle)
			return
		}
		next := m.pending[0]
		m.pending = m.pending[1:]
		if !next.isEvent {
			m.unqueue()
		}
		m.startTurn(ctx, next)
	}
	m.publish()
}

// answerQueued tells the owner at once that queued messages cannot run (brain.md §4.3).
func (m *Manager) answerQueued(ctx context.Context, d *degraded) {
	for _, t := range m.pending {
		if t.isEvent { // a fact, not a question: kept for when Claude is back
			m.restoreEventTurn(ctx, t)
			continue
		}
		m.unqueue()
		text := "Claude is unavailable: " + d.text + "."
		if !d.until.IsZero() {
			text = fmt.Sprintf("Claude is unavailable until %s: %s.", d.until.Local().Format("15:04"), d.text)
		}
		m.failTurn(ctx, t, "failed", text)
	}
	m.pending = m.pending[:0]
	m.publish()
}

const (
	stoppedNote = "Stopped before it started."
	pausedNote  = "Commander was paused before this message ran, so it was not sent to Claude. Send it again after Resume."
)

// dropPending ends every queued owner message without running it (Stop, Pause): each
// gets a short system note and a chat.done with status "stopped". Queued events are facts,
// not requests: Stop leaves them queued (keepEvents), Pause stores them for after Resume.
func (m *Manager) dropPending(ctx context.Context, note string, keepEvents bool) {
	keep := m.pending[:0:0]
	for _, t := range m.pending {
		if t.isEvent {
			if keepEvents {
				keep = append(keep, t)
			} else {
				m.restoreEventTurn(ctx, t)
			}
			continue
		}
		m.unqueue()
		m.failTurn(ctx, t, "stopped", note)
	}
	m.pending = keep
}

// failTurn answers a queued owner message that never reached Claude: a system message,
// then chat.done so every channel knows the reply is over. Both carry the turn's id.
func (m *Manager) failTurn(ctx context.Context, t turnReq, status, text string) {
	if id := m.systemMessage(ctx, t.runID, text, &t); id != "" {
		var errV any
		if status == "failed" {
			errV = text
		}
		m.d.Bus.Publish("chat.done", t.turnFields(map[string]any{"id": id, "status": status, "error": errV, "usage": nil}))
	}
}

// systemMessage stores and publishes a daemon note. t is the turn it answers, if any.
func (m *Manager) systemMessage(ctx context.Context, runID, text string, t *turnReq) string {
	m.mu.Lock()
	sid := m.sessionID
	m.mu.Unlock()
	id, err := m.insertChat(ctx, sid, runID, "event", "daemon", text)
	if err != nil {
		m.d.Log.Error("brain: chat insert", "err", err)
		return ""
	}
	mid := "msg_" + strconv.FormatInt(id, 10)
	v := map[string]any{"id": mid, "role": "system",
		"source": "web", "text": text, "ts": m.d.Now().Format(time.RFC3339), "run_id": nzs(runID)}
	if t != nil {
		v = t.turnFields(v)
		v["source"] = wireSource(t.channel)
	}
	m.d.Bus.Publish("chat.message", v)
	return mid
}

// ---- spawning ----------------------------------------------------------------------

func (m *Manager) spawn(ctx context.Context) {
	claude, err := findClaude(m.d.Cfg.Brain.ClaudePath, m.d.Paths.Home)
	if err != nil {
		m.setDegraded("not_found", "Claude Code is not installed or brain.claude_path is wrong", 10*time.Minute)
		m.answerQueued(ctx, m.currentDegraded())
		return
	}
	route := m.d.Cfg.Brain.Routes["chat"]
	if route.Model == "" {
		route.Model = m.d.Cfg.Brain.Model
	}
	configDir, token := "", ""
	if m.d.Cfg.Brain.LoginMode == "setup_token" {
		configDir = filepath.Join(m.d.Paths.Root, "claude")
		_ = os.MkdirAll(configDir, 0o700)
		if b, err := secrets.Get(ctx, secrets.ClaudeOAuthToken); err == nil {
			token = strings.TrimSpace(string(b))
			for i := range b {
				b[i] = 0
			}
		}
	}
	env := childEnv(os.Environ(), m.tmpDir, configDir, token)

	// §2.3 step 1: a recent `claude auth status --json`.
	if m.d.Now().Sub(m.authAt) > authMaxAge {
		if err := m.authCheck(ctx, claude, env); err != nil {
			m.d.Log.Warn("brain: plan check before spawn failed", "err", err)
			m.setDegraded("not_plan", "Claude Code would not use your Max plan ("+err.Error()+")", 10*time.Minute)
			m.answerQueued(ctx, m.currentDegraded())
			return
		}
		m.authAt = m.d.Now()
	}

	m.mu.Lock()
	sid := m.sessionID
	runID := m.nextRunID
	if runID == "" {
		runID = newRunID(m.d.Now())
	}
	m.nextRunID = ""
	m.curRunID = runID
	m.mu.Unlock()

	resume, cumBase, err := m.ensureSession(ctx, sid)
	if err != nil {
		m.spawnFailed(ctx, nil, "could not record the session: "+err.Error())
		return
	}
	// A session that received a user line has a transcript even if no turn finished;
	// --session-id would then be refused, so resume it.
	resume = resume || m.wroteUser[sid] || hasTranscript(configDir, m.d.Paths.Home, sid)
	now := m.d.Now()
	p := &proc{runID: runID, sessionID: sid, resume: resume, started: now, cumBase: cumBase, cum: cumBase,
		events: make(chan msg, 64), exited: make(chan struct{}), stderr: &tail{}, caps: map[string]bool{}}
	p.trigger = "owner_message"
	if len(m.pending) > 0 && m.pending[0].isEvent {
		p.trigger = "approval_result"
	}
	p.rs = tools.NewRunState(runID, sid, "chat", true, m.d.State.Mode().Mode)
	p.runDir = filepath.Join(m.d.Paths.BrainRun, runID)
	if err := os.MkdirAll(p.runDir, 0o700); err != nil {
		m.spawnFailed(ctx, p, err.Error())
		return
	}
	_ = os.Chmod(p.runDir, 0o700)
	emptyDir(m.tmpDir)

	maxAge := m.d.Cfg.Brain.Limits.ProcessMaxAge.Duration
	if maxAge <= 0 {
		maxAge = time.Hour
	}
	tok, url, hash, err := m.srv.Register(p.rs, now.Add(maxAge+15*time.Minute))
	if err != nil {
		m.spawnFailed(ctx, p, err.Error())
		return
	}
	p.tokenHash = hash
	mcpPath := filepath.Join(p.runDir, "mcp.json")
	settingsPath := filepath.Join(p.runDir, "settings.json")
	cfgJSON, _ := mcpsrv.Config(url, tok, runID)
	if err := os.WriteFile(mcpPath, cfgJSON, 0o600); err != nil {
		m.spawnFailed(ctx, p, err.Error())
		return
	}
	if err := os.WriteFile(settingsPath, []byte(`{"autoMemoryEnabled":false,"includeGitInstructions":false,"disableAllHooks":true}`), 0o600); err != nil {
		m.spawnFailed(ctx, p, err.Error())
		return
	}
	if err := m.insertRun(ctx, p, route.Model, route.Effort); err != nil {
		m.spawnFailed(ctx, p, err.Error())
		return
	}

	args := m.argv(route.Model, route.Effort, route.MaxTurns, mcpPath, settingsPath, sid, resume)
	cmd := exec.Command(claude, args...)
	cmd.Dir = m.chatCwd
	cmd.Env = env
	cmd.Stderr = p.stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		m.spawnFailed(ctx, p, err.Error())
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		m.spawnFailed(ctx, p, err.Error())
		return
	}
	if err := cmd.Start(); err != nil {
		m.spawnFailed(ctx, p, "could not start Claude Code: "+err.Error())
		return
	}
	p.cmd, p.stdin = cmd, stdin
	p.startReader(stdout, m.d.Log)
	p.startWaiter()
	m.p = p
	m.d.Log.Info("brain: spawned", "run", runID, "resume", resume, "model", route.Model, "effort", route.Effort)

	// initialize before any prompt (BR-04).
	p.initReq = p.nextReq()
	m.runState(ctx, p, stInitializing)
	if err := p.write(encodeControl(p.initReq, map[string]any{"subtype": "initialize"})); err != nil {
		m.d.Log.Warn("brain: write initialize", "err", err)
	}
	m.deadT = time.NewTimer(initTimeout)
}

// argv is the command line of brain.md §1.1.
func (m *Manager) argv(model, effort string, maxTurns int, mcpPath, settingsPath, sid string, resume bool) []string {
	toolsArg := ""
	allowed := "mcp__commander__*"
	if m.d.Cfg.Brain.WebSearch {
		toolsArg = "WebSearch"
		allowed += " WebSearch"
	}
	a := []string{"-p",
		"--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
		"--include-partial-messages", "--replay-user-messages",
		"--tools", toolsArg, "--restricted", "--setting-sources", "",
		"--strict-mcp-config", "--mcp-config", mcpPath,
		"--settings", settingsPath,
		"--allowedTools", allowed,
		"--permission-mode", "dontAsk", "--permission-prompts", "none",
		"--system-prompt-file", m.promptPath, "--system-prompt-snapshot", "off",
		"--model", model, "--effort", effort, "--max-turns", strconv.Itoa(maxTurns),
	}
	if resume {
		a = append(a, "--resume", sid)
	} else {
		a = append(a, "--session-id", sid)
	}
	return a
}

func (m *Manager) authCheck(ctx context.Context, claude string, env []string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, claude, "auth", "status", "--json")
	cmd.Dir = m.chatCwd
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return fmt.Errorf("claude auth status failed")
	}
	_, err = checkAuthStatus(out, m.d.Cfg.Brain.LoginMode)
	return err
}

// hasTranscript reports whether <config>/projects/*/<sid>.jsonl exists (brain.md §3.8).
func hasTranscript(configDir, home, sid string) bool {
	if configDir == "" {
		configDir = os.Getenv("CLAUDE_CONFIG_DIR")
	}
	if configDir == "" {
		configDir = filepath.Join(home, ".claude")
	}
	matches, _ := filepath.Glob(filepath.Join(configDir, "projects", "*", sid+".jsonl"))
	return len(matches) > 0
}

func emptyDir(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

func (m *Manager) spawnFailed(ctx context.Context, p *proc, why string) {
	m.d.Log.Error("brain: spawn failed", "err", why)
	if p != nil {
		m.srv.Revoke(p.runID)
		if p.runDir != "" {
			_ = os.RemoveAll(p.runDir)
		}
		m.closeRun(ctx, p, stCrashed, "crash", "", "", 0)
	}
	m.mu.Lock()
	m.curRunID = ""
	m.mu.Unlock()
	for _, t := range m.pending {
		if t.isEvent {
			m.restoreEventTurn(ctx, t)
			continue
		}
		m.unqueue()
		m.failTurn(ctx, t, "failed", "Claude could not start: "+why)
	}
	m.pending = m.pending[:0]
	m.noteCrash(ctx)
	m.publish()
}

// ---- turns ---------------------------------------------------------------------------

func (m *Manager) startTurn(ctx context.Context, t turnReq) {
	p := m.p
	at := &activeTurn{req: t, uuid: newUUID(), started: m.d.Now()}
	rowID, err := m.insertChat(ctx, p.sessionID, p.runID, "claude", wireSourceDB(t.channel), "")
	if err != nil {
		m.d.Log.Error("brain: chat insert", "err", err)
	}
	at.rowID = rowID
	at.replyID = "msg_" + strconv.FormatInt(rowID, 10)
	m.turn = at
	stopTimer(&m.idleT)
	p.rs.SetChannel(t.channel)
	var carried []storedEvent
	if !t.isEvent {
		// An owner message starts the turn: it carries what was stored for this session, and
		// only it lifts a Stop (U10).
		p.rs.SetStopped(false)
		carried = m.takeEvents(ctx, p.sessionID)
	}
	m.wroteUser[p.sessionID] = true
	if err := p.write(encodeUser(at.uuid, turnText(t, carried))); err != nil {
		m.d.Log.Warn("brain: write user turn", "err", err)
	}
	m.runState(ctx, p, stRunning)
	if tt := m.d.Cfg.Brain.Limits.TurnTimeout.Duration; tt > 0 {
		stopTimer(&m.deadT)
		m.deadT = time.NewTimer(tt)
	}
}

func wireSourceDB(ch string) string {
	if ch == "discord" {
		return "discord"
	}
	return "dashboard"
}

func (m *Manager) handle(ctx context.Context, ev *msg) {
	p := m.p
	switch ev.Type {
	case "control_response":
		if ev.Response != nil {
			m.onControlResponse(ctx, ev.Response)
		}
	case "control_request":
		// CLI-to-host requests should never arrive with --permission-prompts none (§2.2).
		sub := ""
		if ev.Request != nil {
			sub = ev.Request.Subtype
		}
		m.d.Log.Warn("brain: unexpected control request from the CLI (configuration bug)", "subtype", safeWord(sub))
		_ = p.write(encodeControlError(ev.RequestID, "not supported"))
	case "system":
		m.onSystem(ctx, ev)
	case "stream_event":
		m.onStreamEvent(ev)
	case "assistant":
		m.onAssistant(ev)
	case "user":
		// Replays of Commander's own lines and tool results. Nothing to do in M2.
	case "rate_limit_event":
		if ev.RateLimitInfo != nil {
			m.onRateLimit(ctx, ev.RateLimitInfo)
		}
	case "result":
		m.onResult(ctx, ev)
	case evProtocolError:
		m.onProtocolError(ctx)
	case "auth_status":
		if e := errorText(ev.Error); e != "" {
			m.d.Log.Warn("brain: auth_status error", "run", p.runID)
			if m.turn != nil {
				m.turn.errClass = "auth_failed"
			}
		}
	default:
		m.d.Log.Debug("brain: ignored event", "type", safeWord(ev.Type))
	}
}

// onProtocolError ends a run whose stdout broke the protocol (a line over maxLine). The
// reader has stopped decoding and only drains stdout, so nothing more of this run can be
// trusted: the token goes first, the turn fails, and the process is drained (SIGKILL after
// the grace). The run is recorded as exited, not crashed; it still counts toward the crash
// loop limit, so a line that comes back on every resume cannot respawn forever.
func (m *Manager) onProtocolError(ctx context.Context) {
	p := m.p
	if p.protoErr {
		return
	}
	p.protoErr = true
	m.d.Log.Warn("brain: stream-json line over the cap; ending the run", "run", p.runID, "cap_mib", maxLine>>20)
	m.srv.Revoke(p.runID)
	p.rs.SetStopped(true)
	stopTimer(&m.deadT)
	stopTimer(&m.escT)
	stopTimer(&m.usageT)
	p.usageWait = false
	if m.turn != nil {
		m.finishTurn(ctx, "failed", "Claude Code sent a message too large to read, so this turn was ended.")
	}
	m.drain(ctx, "exit")
}

func (m *Manager) onControlResponse(ctx context.Context, r *controlResponse) {
	p := m.p
	switch r.RequestID {
	case p.initReq:
		stopTimer(&m.deadT)
		if r.Subtype != "success" {
			m.refuse(ctx, "Claude Code did not answer the initialize request")
			return
		}
		var ir initReply
		_ = json.Unmarshal(r.Response, &ir)
		for _, c := range ir.Capabilities {
			p.caps[c] = true
		}
		if err := checkAccount(ir.Account); err != nil {
			m.refuse(ctx, err.Error())
			return
		}
		m.d.Log.Info("brain: plan check passed", "run", p.runID, "apiKeySource", safeWord(ir.Account.APIKeySource),
			"apiProvider", safeWord(ir.Account.APIProvider), "plan", planName(ir.Account.SubscriptionType))
		m.runState(ctx, p, stReady)
		// §4.2: ask for plan utilization; the prompt waits at most 3 s.
		p.usageReq = p.nextReq()
		p.usageWait = true
		_ = p.write(encodeControl(p.usageReq, map[string]any{"subtype": "get_usage", "skip_behaviors": true}))
		m.usageT = time.NewTimer(usageWait)
	case p.usageReq:
		if r.Subtype == "success" {
			m.applyUsage(r.Response)
		} else {
			m.d.Log.Debug("brain: get_usage failed", "err", safeWord(r.Error))
		}
		stopTimer(&m.usageT)
		m.usageDone(ctx)
	default:
		// interrupt receipts and anything else.
	}
}

func (m *Manager) usageDone(ctx context.Context) {
	if m.p == nil || !m.p.usageWait {
		return
	}
	m.p.usageWait = false
	m.pump(ctx)
}

// refuse ends a run whose plan check failed: no prompt is ever written (BR-04).
func (m *Manager) refuse(ctx context.Context, why string) {
	p := m.p
	m.d.Log.Warn("brain: plan check failed", "run", p.runID, "why", why)
	p.planFailed = true
	p.killedByUs = true
	p.endReason = "refused"
	m.srv.Revoke(p.runID)
	m.runState(ctx, p, stRefused)
	if m.turn != nil {
		m.turn.stopping = true
		m.turn.errClass = "not_plan"
		_ = p.write(encodeControl(p.nextReq(), map[string]any{"subtype": "interrupt"}))
	}
	p.signal(syscall.SIGKILL)
	m.setDegraded("not_plan", "Claude Code would not use your Max plan ("+why+")", 10*time.Minute)
	m.answerQueued(ctx, m.currentDegraded())
}

func (m *Manager) onSystem(ctx context.Context, ev *msg) {
	p := m.p
	switch ev.Subtype {
	case "init":
		allowed := map[string]bool{}
		if m.d.Cfg.Brain.WebSearch {
			allowed["WebSearch"] = true
		}
		if err := checkInit(ev, m.chatCwd, allowed); err != nil {
			m.refuse(ctx, err.Error())
			return
		}
		mcpUp := make([]string, 0, len(ev.MCPServers))
		for _, s := range ev.MCPServers {
			mcpUp = append(mcpUp, safeWord(s.Name)+":"+safeWord(s.Status))
		}
		m.d.Log.Info("brain: init", "run", p.runID, "apiKeySource", safeWord(ev.APIKeySource),
			"model", safeWord(ev.Model), "permissionMode", safeWord(ev.PermissionMode),
			"tools", strings.Join(ev.Tools, ","), "mcp", strings.Join(mcpUp, ","), "version", safeWord(ev.ClaudeCodeVersion))
		if p.resume || ev.SessionID == "" || ev.SessionID == p.sessionID {
			return
		}
		m.d.Log.Warn("brain: session id differs from the one asked for", "run", p.runID)
	case "api_retry":
		if strings.Contains(string(ev.Error), "rate_limit") && m.turn != nil {
			m.turn.errClass = "rate_limited"
		}
	case "session_writes_lost":
		m.d.Log.Warn("brain: transcript writes lost (disk full?)", "run", p.runID)
	case "permission_denied":
		m.d.Log.Warn("brain: permission denied inside the CLI (configuration bug)", "run", p.runID)
	default:
		m.d.Log.Debug("brain: system event", "subtype", safeWord(ev.Subtype))
	}
}

func (m *Manager) onStreamEvent(ev *msg) {
	t := m.turn
	if t == nil || ev.Event == nil {
		return
	}
	e := ev.Event
	switch e.Type {
	case "content_block_start":
		if e.ContentBlock == nil {
			return
		}
		switch e.ContentBlock.Type {
		case "tool_use":
			if !t.tool {
				t.tool = true
				m.publish()
			}
		case "text":
			if t.tool {
				t.tool = false
				m.publish()
			}
			if t.streamed.Len() > 0 {
				m.queueDelta("\n\n")
			}
		}
	case "content_block_delta":
		if e.Delta != nil && e.Delta.Type == "text_delta" && e.Delta.Text != "" {
			m.queueDelta(e.Delta.Text)
		}
	}
}

func (m *Manager) queueDelta(s string) {
	t := m.turn
	t.streamed.WriteString(s)
	t.pending.WriteString(s)
	if m.flushT == nil {
		m.flushT = time.NewTimer(deltaEvery)
	}
}

func (m *Manager) flushDelta() {
	t := m.turn
	if t == nil || t.pending.Len() == 0 {
		return
	}
	t.seq++
	m.d.Bus.Publish("chat.delta", t.req.turnFields(map[string]any{"id": t.replyID, "seq": t.seq, "text": t.pending.String()}))
	t.pending.Reset()
}

func (m *Manager) onAssistant(ev *msg) {
	t := m.turn
	if t == nil || ev.Message == nil {
		return
	}
	if e := errorText(ev.Error); e != "" {
		switch {
		case strings.Contains(e, "rate_limit"):
			t.errClass = "rate_limited"
		case strings.Contains(e, "authentication"):
			t.errClass = "auth_failed"
		case strings.Contains(e, "billing"):
			t.errClass = "account"
		}
	}
	for _, b := range ev.Message.Content {
		switch b.Type {
		case "text":
			if b.Text == "" {
				continue
			}
			if t.final.Len() > 0 {
				t.final.WriteString("\n\n")
			}
			t.final.WriteString(b.Text)
			// Without partial messages, stream the block now so the owner sees it.
			if f := t.final.String(); len(f) > t.streamed.Len() && strings.HasPrefix(f, t.streamed.String()) {
				m.queueDelta(f[t.streamed.Len():])
			}
		case "tool_use":
			m.p.tcalls++
		}
	}
}

func (m *Manager) onResult(ctx context.Context, ev *msg) {
	p := m.p
	t := m.turn
	stopTimer(&m.deadT)
	if p.cmd != nil && p.cmd.Process != nil { // short runs end before the first 5 s sample
		if fp := footprint(p.cmd.Process.Pid); fp > p.rssPeak {
			p.rssPeak = fp
		}
	}
	if ev.ModelUsage != nil {
		p.cum = sumModelUsage(ev.ModelUsage)
		if p.cum.In < p.cumBase.In { // the CLI started counting from zero
			p.cum = p.cum.add(p.cumBase)
		}
	}
	p.turns += max(ev.NumTurns, 1)
	m.runUsage(ctx, p)
	m.saveSessionUsage(ctx, p.sessionID, p.cum)
	if ev.TerminalReason != "" || t != nil && t.errClass != "" {
		ec := ""
		if t != nil {
			ec = t.errClass
		}
		m.setRunTerminal(ctx, p, ev.TerminalReason, ec)
	}
	if len(ev.PermissionDenials) > 0 {
		m.d.Log.Warn("brain: permission denials in result (configuration bug)", "run", p.runID, "n", len(ev.PermissionDenials))
	}
	errs := string(ev.Errors)
	if strings.Contains(errs, "resume_target_not_found") || ev.StartupFailure == "resume_target_not_found" {
		m.closeSessionAndNotify(ctx, "resume_target_not_found", "The earlier conversation could not be found, so I started a fresh one.")
	}

	if t != nil {
		if t.final.Len() == 0 && ev.Result != "" && !ev.IsError {
			t.final.WriteString(ev.Result)
			if t.streamed.Len() == 0 {
				m.queueDelta(ev.Result)
			}
		}
		status, why := "done", ""
		switch {
		case t.stopping:
			status = "stopped"
			why = t.reason
		case ev.IsError || ev.Subtype != "success":
			status = "failed"
			why = resultError(ev)
			m.classify(ctx, ev, t)
		}
		if ev.Subtype == "error_max_turns" {
			if t.final.Len() > 0 {
				t.final.WriteString("\n\n")
			}
			t.final.WriteString("I ran out of steps; say \"continue\" to go on.")
			status, why = "done", ""
		}
		var u *usage
		if ev.Usage != nil {
			u = ev.Usage
		}
		m.finishTurnUsage(ctx, status, why, u)
	}
	if ev.StopReason == "refusal" {
		m.closeSessionAndNotify(ctx, "refusal", "Claude declined that request; I started a fresh conversation.")
		m.drain(ctx, "exit")
		return
	}
	if ev.QueuedTurnCount > 0 {
		return // another turn follows without input; stay running
	}
	if p.state == stStopping || p.state == stRunning {
		m.runState(ctx, p, stReady)
	}
	stopTimer(&m.escT)
	if m.paused {
		m.drain(ctx, "pause")
		return
	}
	maxAge := m.d.Cfg.Brain.Limits.ProcessMaxAge.Duration
	if p.recycle == "" && maxAge > 0 && m.d.Now().Sub(p.started) > maxAge {
		p.recycle = "recycle"
	}
	if p.recycle != "" {
		m.drain(ctx, p.recycle)
		return
	}
	if len(m.pending) > 0 {
		m.pump(ctx)
		return
	}
	if it := m.d.Cfg.Brain.IdleTimeout.Duration; it > 0 {
		stopTimer(&m.idleT)
		m.idleT = time.NewTimer(it)
	}
	m.publish()
}

func (u usageTotals) add(b usageTotals) usageTotals {
	return usageTotals{u.In + b.In, u.Out + b.Out, u.CacheRead + b.CacheRead, u.CacheWrite + b.CacheWrite, u.CostMicro + b.CostMicro}
}

func resultError(ev *msg) string {
	if n := apiStatus(ev.APIErrorStatus); n == 429 {
		return "Claude's plan limit was reached."
	} else if n == 401 || n == 403 {
		return "Claude Code's sign-in failed."
	}
	if ev.Subtype == "error_during_execution" {
		return "Claude Code hit an error during this turn."
	}
	if ev.Result != "" && len(ev.Result) < 200 {
		return ev.Result
	}
	return "Claude Code reported an error."
}

// classify turns a failed result into deterministic mode where it applies (§4.3).
func (m *Manager) classify(ctx context.Context, ev *msg, t *activeTurn) {
	n := apiStatus(ev.APIErrorStatus)
	switch {
	case n == 429 || t.errClass == "rate_limited":
		m.setDegraded("rate_limited", "plan limit reached", time.Hour)
	case n == 401 || t.errClass == "auth_failed":
		m.authAt = time.Time{}
		m.setDegraded("auth_failed", "Claude Code's sign-in failed", 10*time.Minute)
	case t.errClass == "account":
		m.setDegraded("account", "there is a problem with the Claude account", 10*time.Minute)
	}
}

// finishTurn closes the running turn: the final chat.message and chat.done.
func (m *Manager) finishTurn(ctx context.Context, status, why string) {
	m.finishTurnUsage(ctx, status, why, nil)
}

func (m *Manager) finishTurnUsage(ctx context.Context, status, why string, u *usage) {
	t := m.turn
	if t == nil {
		return
	}
	stopTimer(&m.flushT)
	m.flushDelta()
	text := t.final.String()
	if text == "" && t.streamed.Len() > 0 {
		text = t.streamed.String()
	}
	if status == "stopped" && text != "" {
		text += "\n\n(stopped)"
	}
	if text == "" {
		switch status {
		case "stopped":
			text = "(stopped)"
		case "failed":
			text = "This turn failed: " + why
		}
	}
	m.updateChat(ctx, t.rowID, text)
	runID := ""
	if m.p != nil {
		runID = m.p.runID
	}
	m.d.Bus.Publish("chat.message", t.req.turnFields(map[string]any{"id": t.replyID, "role": "assistant", "source": wireSource(t.req.channel),
		"text": text, "ts": m.d.Now().Format(time.RFC3339), "run_id": nzs(runID)}))
	var errV any
	if status != "done" && why != "" {
		errV = why
	}
	var usageV any
	if u != nil {
		usageV = map[string]any{"in": u.InputTokens + u.CacheReadInputTkns + u.CacheCreationTokens, "out": u.OutputTokens}
	}
	m.d.Bus.Publish("chat.done", t.req.turnFields(map[string]any{"id": t.replyID, "status": status, "error": errV, "usage": usageV}))
	m.turn = nil
	if m.p != nil {
		m.p.rs.SetChannel("")
	}
	m.publish()
}

func (m *Manager) closeSessionAndNotify(ctx context.Context, reason, notice string) {
	if _, err := m.rotateChatSession(ctx, reason); err != nil {
		m.d.Log.Error("brain: new session", "err", err)
	}
	m.systemMessage(ctx, "", notice, nil)
}

// ---- stop, drain, exit -------------------------------------------------------------

// stop runs the U10 sequence on the running turn: interrupt, then SIGINT after 2 s,
// then SIGKILL 3 s later. reason is stop | pause | wall_clock | rss_hard.
func (m *Manager) stop(ctx context.Context, by, reason string) {
	if reason == "stop" {
		m.dropPending(ctx, stoppedNote, true) // queued messages are dropped too (cancel_queued)
	}
	p, t := m.p, m.turn
	if p == nil || t == nil || t.stopping {
		m.publish()
		return
	}
	m.d.Log.Info("brain: stop", "run", p.runID, "by", by, "reason", reason)
	t.stopping, t.stopBy = true, by
	if reason != "stop" {
		t.reason = reason
	}
	p.rs.SetStopped(true)
	req := map[string]any{"subtype": "interrupt"}
	if p.caps["interrupt_cancel_queued_v1"] {
		req["cancel_queued"] = true
	}
	_ = p.write(encodeControl(p.nextReq(), req))
	m.runState(ctx, p, stStopping)
	m.escStep = 0
	stopTimer(&m.escT)
	m.escT = time.NewTimer(stopInterrupt)
	m.publish()
}

func (m *Manager) escalate(ctx context.Context) {
	p := m.p
	if p == nil {
		return
	}
	switch m.escStep {
	case 0:
		if m.turn == nil && p.state != stStopping {
			return
		}
		m.d.Log.Info("brain: no result after interrupt; SIGINT", "run", p.runID)
		p.killedByUs = true
		p.signal(syscall.SIGINT)
		m.escStep = 1
		m.escT = time.NewTimer(stopSigint)
	case 1:
		m.d.Log.Info("brain: still alive after SIGINT; SIGKILL", "run", p.runID)
		p.killedByUs = true
		p.signal(syscall.SIGKILL)
		m.escStep = 2
	}
}

// drain closes stdin so the CLI exits; SIGKILL after 6 s.
func (m *Manager) drain(ctx context.Context, reason string) {
	p := m.p
	if p == nil || p.state == stDraining {
		return
	}
	stopTimer(&m.idleT)
	if p.endReason == "" {
		p.endReason = reason
	}
	p.killedByUs = true
	_ = p.stdin.Close()
	m.runState(ctx, p, stDraining)
	stopTimer(&m.drainT)
	m.drainT = time.NewTimer(drainGrace)
	m.publish()
}

func (m *Manager) onExit(ctx context.Context) {
	p := m.p
	m.srv.Revoke(p.runID) // BR-05: the token goes first.
	// The reader may still hold buffered lines; take them before cleaning up.
	if p.events != nil {
		for ev := range p.events {
			m.handle(ctx, &ev)
		}
		p.events = nil
	}
	stopTimer(&m.drainT)
	stopTimer(&m.escT)
	stopTimer(&m.deadT)
	stopTimer(&m.usageT)
	stopTimer(&m.idleT)
	info := p.exitInfo()
	var maxRSS int64
	code := -1
	if info != nil {
		maxRSS, code = info.maxRSSk, info.code
	}
	state, end := stExited, p.endReason
	crashed := false
	if p.planFailed {
		state = stRefused
	} else if !p.killedByUs || (m.turn != nil && !m.turn.stopping) {
		state, end, crashed = stCrashed, "crash", true
	}
	if end == "" {
		end = "exit"
	}
	if crashed {
		m.d.Log.Warn("brain: claude exited unexpectedly", "run", p.runID, "code", code, "stderr", p.stderr.String())
	}
	errClass := ""
	if p.protoErr {
		errClass = "protocol"
	}
	m.closeRun(ctx, p, state, end, "", errClass, maxRSS)
	m.setSessionState(ctx, p.sessionID, "dormant")
	if m.turn != nil {
		if m.turn.stopping {
			m.finishTurn(ctx, "stopped", m.turn.reason)
		} else {
			m.finishTurn(ctx, "failed", "Claude stopped unexpectedly.")
		}
	}
	_ = os.RemoveAll(p.runDir)
	m.p = nil
	m.mu.Lock()
	m.curRunID = ""
	m.rssMB = 0
	m.mu.Unlock()
	if crashed || p.protoErr { // a protocol error repeated on every resume must not loop
		m.noteCrash(ctx)
	}
	m.pump(ctx)
}

func (m *Manager) noteCrash(ctx context.Context) {
	now := m.d.Now()
	keep := m.crashes[:0]
	for _, t := range m.crashes {
		if now.Sub(t) < 10*time.Minute {
			keep = append(keep, t)
		}
	}
	m.crashes = append(keep, now)
	if len(m.crashes) >= 3 {
		m.crashes = m.crashes[:0]
		m.setDegraded("crash_loop", "Claude Code keeps crashing", 30*time.Minute)
	}
}

func (m *Manager) onDeadline(ctx context.Context) {
	p := m.p
	if p == nil {
		return
	}
	switch p.state {
	case stInitializing:
		m.refuse(ctx, "Claude Code did not answer within 20 s")
	case stRunning:
		if m.turn != nil {
			m.stop(ctx, "commander", "wall_clock")
		}
	}
}

func (m *Manager) newSession(ctx context.Context) error {
	if m.turn != nil {
		m.stop(ctx, "owner", "stop")
	}
	if m.p != nil {
		m.drain(ctx, "exit")
	}
	_, err := m.rotateChatSession(ctx, "new")
	return err
}

// onMode reacts to Pause and Resume (BRN-03, U11).
func (m *Manager) onMode(ctx context.Context, data json.RawMessage) {
	var md state.Mode
	_ = json.Unmarshal(data, &md)
	paused := md.Mode == "paused"
	if paused == m.paused {
		return
	}
	m.paused = paused
	if paused {
		// Queued messages are dropped as Stop drops them; kept, they would run on Resume,
		// maybe hours later.
		m.dropPending(ctx, pausedNote, false)
		if m.turn != nil {
			m.stop(ctx, "pause", "pause")
		} else if m.p != nil {
			m.drain(ctx, "pause")
		}
	}
	m.pump(ctx)
}

// watchRSS samples the child's footprint every 5 s (brain.md §3.6).
func (m *Manager) watchRSS(ctx context.Context) {
	p := m.p
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	fp := footprint(p.cmd.Process.Pid)
	if fp == 0 {
		return
	}
	if fp > p.rssPeak {
		p.rssPeak = fp
	}
	mb := int(fp >> 20)
	m.mu.Lock()
	changed := m.rssMB/16 != mb/16
	m.rssMB = mb
	m.mu.Unlock()
	lim := m.d.Cfg.Brain.Limits
	switch {
	case lim.RSSHardMB > 0 && mb >= lim.RSSHardMB && m.turn != nil:
		p.recycle = "rss_hard"
		m.stop(ctx, "commander", "rss_hard")
	case lim.RSSSoftMB > 0 && mb >= lim.RSSSoftMB && p.recycle == "":
		p.recycle = "recycle"
		if p.state == stReady && m.turn == nil {
			m.drain(ctx, "recycle")
		}
	}
	if changed {
		m.publish()
	}
}

// ---- usage, degraded, status -------------------------------------------------------

type usageWindow struct {
	Utilization *float64 `json:"utilization"`
	ResetsAt    string   `json:"resets_at"`
}

// applyUsage reads the get_usage reply (verified shape: rate_limits.five_hour /
// seven_day / seven_day_<model>, utilization in percent, resets_at ISO).
func (m *Manager) applyUsage(raw json.RawMessage) {
	// Decode window by window: one odd-shaped entry must not hide the others.
	var top struct {
		RateLimits map[string]json.RawMessage `json:"rate_limits"`
	}
	if err := json.Unmarshal(raw, &top); err != nil || top.RateLimits == nil {
		var keys map[string]json.RawMessage
		_ = json.Unmarshal(raw, &keys)
		names := make([]string, 0, len(keys))
		for k := range keys {
			names = append(names, safeWord(k))
		}
		sort.Strings(names)
		m.d.Log.Debug("brain: get_usage has no rate_limits", "bytes", len(raw), "keys", strings.Join(names, ","))
		return
	}
	var r struct{ RateLimits map[string]*usageWindow }
	r.RateLimits = make(map[string]*usageWindow, len(top.RateLimits))
	for k, v := range top.RateLimits {
		var w usageWindow
		if json.Unmarshal(v, &w) == nil {
			r.RateLimits[k] = &w
		}
	}
	model := strings.ToLower(m.d.Cfg.Brain.Routes["chat"].Model)
	m.mu.Lock()
	defer m.mu.Unlock()
	if w := r.RateLimits["five_hour"]; w != nil && w.Utilization != nil {
		m.windows.Windows.FiveHour = &state.Window{Pct: *w.Utilization, ResetsAt: w.ResetsAt}
	}
	var weekly *state.Window
	for _, k := range []string{"seven_day", "seven_day_" + model} {
		if w := r.RateLimits[k]; w != nil && w.Utilization != nil && (weekly == nil || *w.Utilization > weekly.Pct) {
			weekly = &state.Window{Pct: *w.Utilization, ResetsAt: w.ResetsAt}
		}
	}
	if weekly != nil {
		m.windows.Windows.Weekly = weekly
	}
	m.publishLocked()
}

// onRateLimit applies a rate_limit_event; it wins over an older get_usage value.
func (m *Manager) onRateLimit(ctx context.Context, r *rateLimitInfo) {
	var resets string
	var until time.Time
	if r.ResetsAt != nil {
		until = time.Unix(int64(*r.ResetsAt), 0)
		resets = until.UTC().Format(time.RFC3339)
	}
	if r.Utilization != nil {
		pct := *r.Utilization
		if pct <= 2 { // a fraction; compAIny accepts both scales (V8)
			pct *= 100
		}
		m.d.Log.Debug("brain: rate limit event", "type", r.RateLimitType, "status", r.Status, "raw", *r.Utilization)
		m.mu.Lock()
		w := &state.Window{Pct: pct, ResetsAt: resets}
		switch {
		case r.RateLimitType == "five_hour":
			m.windows.Windows.FiveHour = w
		case strings.HasPrefix(r.RateLimitType, "seven_day"):
			if cur := m.windows.Windows.Weekly; cur == nil || pct >= cur.Pct || cur.ResetsAt != resets {
				m.windows.Windows.Weekly = w
			}
		}
		m.mu.Unlock()
	}
	if r.Status == "rejected" && !r.IsUsingOverage {
		if m.turn != nil {
			m.turn.errClass = "rate_limited"
		}
		if until.IsZero() {
			until = m.d.Now().Add(time.Hour)
		}
		m.setDegradedUntil("rate_limited", "plan limit reached", until.Add(60*time.Second))
	}
	m.publish()
}

func (m *Manager) setDegraded(cause, text string, d time.Duration) {
	m.setDegradedUntil(cause, text, m.d.Now().Add(d))
}

func (m *Manager) setDegradedUntil(cause, text string, until time.Time) {
	m.mu.Lock()
	first := m.deg == nil
	m.deg = &degraded{cause: cause, text: text, until: until}
	m.mu.Unlock()
	if first {
		m.d.Log.Warn("brain: degraded", "cause", cause, "until", until.Format(time.RFC3339))
	}
	stopTimer(&m.degT)
	m.degT = time.NewTimer(time.Until(until) + time.Second)
	m.publish()
}

func (m *Manager) currentDegraded() *degraded {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.deg != nil && !m.d.Now().Before(m.deg.until) {
		m.deg = nil
	}
	return m.deg
}

func (m *Manager) checkDegraded(ctx context.Context) {
	if m.currentDegraded() == nil {
		m.d.Log.Info("brain: available again")
		m.pump(ctx)
	} else {
		m.publish()
	}
}

func (m *Manager) publish() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.publishLocked()
}

// publishLocked sets the `brain` state (dashboard.md §6.2) on every change.
func (m *Manager) publishLocked() {
	b := m.windows
	b.Queue = len(m.pending)
	b.Proc.RSSMB = m.rssMB
	b.Reason, b.RetryAt, b.RunID = nil, nil, nil
	if m.curRunID != "" && m.p != nil {
		id := m.curRunID
		b.RunID = &id
	}
	switch {
	case m.deg != nil && m.d.Now().Before(m.deg.until):
		b.State = "unavailable"
		r := m.deg.text
		at := m.deg.until.Format(time.RFC3339)
		b.Reason, b.RetryAt = &r, &at
	case m.paused:
		b.State = "paused"
	case m.turn != nil && m.turn.tool:
		b.State = "acting"
	case m.turn != nil || (m.p != nil && (m.p.state == stSpawning || m.p.state == stInitializing)) || len(m.pending) > 0:
		b.State = "thinking"
	default:
		b.State = "idle"
	}
	if cur := m.d.State.Brain(); brainEqual(cur, b) {
		return
	}
	m.d.State.SetBrain(b)
}

func brainEqual(a, b state.Brain) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}
