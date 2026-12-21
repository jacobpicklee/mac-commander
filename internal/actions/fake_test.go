package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

// ---------------------------------------------------------------------------- clock

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// ---------------------------------------------------------------------------- fake ops

type fakeOp struct {
	mu        sync.Mutex
	name      string
	checkCode policy.ReasonCode
	runErr    error
	runs      int
	plans     int
	probe     ProbeResult
	bytes     int64
	block     chan struct{} // Run waits for it when set
	started   chan string   // Run sends the journal id when set
	sudoArgv  [][]string
}

func (o *fakeOp) Resolve(ctx context.Context, a *policy.Action) (Display, *app.Refusal) {
	var p map[string]any
	_ = json.Unmarshal(a.Params, &p)
	id, _ := p["bundle_id"].(string)
	if strings.Contains(id, "missing") {
		return Display{}, &app.Refusal{Code: "app_not_running", Message: "That app isn't running."}
	}
	a.Impact.Bytes = o.bytes
	a.Facts.Running = true
	if id != "" {
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetApp, BundleID: id})
	}
	a.Preconds = []policy.Precondition{{Kind: "app", Ref: id, Data: json.RawMessage(`{"pid":612}`)}}
	d := Display{Label: o.label(), Identity: id, Detail: "pid 612", Argv: []string{a.Name, id},
		Impact: "graceful quit", Untrusted: map[string]string{"name": "Spot\u202eify"}}
	if isPrivilegedName(a.Name) {
		d.PrivArgv = [][]string{{"/usr/bin/dscacheutil", "-flushcache"}}
	}
	return d, nil
}

func (o *fakeOp) label() string {
	switch o.name {
	case "app_quit":
		return "Quit app"
	case "app_launch":
		return "Launch app"
	}
	return o.name
}

func (o *fakeOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.checkCode, ""
}

func (o *fakeOp) Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error) {
	o.mu.Lock()
	o.plans++
	o.mu.Unlock()
	return json.RawMessage(`{"argv":["fake"],"est_bytes":0}`), nil
}

func (o *fakeOp) Run(ctx context.Context, a *policy.Action, rc RunContext) (Outcome, error) {
	o.mu.Lock()
	o.runs++
	block, started, err := o.block, o.started, o.runErr
	o.mu.Unlock()
	if started != nil {
		started <- rc.JournalID
	}
	if block != nil {
		<-block
	}
	if err := rc.Step(1); err != nil {
		return Outcome{}, err
	}
	if rc.Sudo != nil {
		argv := []string{"/usr/bin/dscacheutil", "-flushcache"}
		if _, err := rc.Sudo.Run(ctx, argv, 30*time.Second); err != nil {
			return Outcome{}, err
		}
		o.mu.Lock()
		o.sudoArgv = append(o.sudoArgv, argv)
		o.mu.Unlock()
	}
	if err != nil {
		return Outcome{Result: json.RawMessage(`{"step":1}`)}, err
	}
	out := Outcome{Result: json.RawMessage(`{"outcome":"ok"}`)}
	var p map[string]any
	_ = json.Unmarshal(a.Params, &p)
	if a.Name == "app_quit" {
		inv, verr := policy.Prepare("app_launch", json.RawMessage(`{"bundle_id":"`+p["bundle_id"].(string)+`"}`), &policy.Env{})
		if verr == nil {
			out.Undo = &policy.UndoRecipe{Kind: policy.UndoRelaunch, Inverse: &inv, ValidUntil: rc.Now().Add(24 * time.Hour)}
		}
	}
	return out, nil
}

func (o *fakeOp) Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) ProbeResult {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.probe
}

func (o *fakeOp) Runs() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.runs
}

type fakeSudo struct{ f *fakeOps }

func (s fakeSudo) Run(ctx context.Context, argv []string, timeout time.Duration) (SudoResult, error) {
	return SudoResult{ExitCode: 0}, nil
}

type fakeOps struct {
	mu        sync.Mutex
	ops       map[string]*fakeOp
	password  string
	preflight int
	result    PreflightResult // forced result when set (not OK)
	lastPW    *secret.Buffer
	onFacts   func() // called once from the next Facts, then cleared
}

func newFakeOps() *fakeOps {
	f := &fakeOps{ops: map[string]*fakeOp{}, password: "correct horse"}
	for _, n := range policy.Names() {
		f.ops[n] = &fakeOp{name: n}
	}
	return f
}

func (f *fakeOps) Op(name string) (Op, bool) {
	o, ok := f.ops[name]
	return o, ok
}

func (f *fakeOps) op(name string) *fakeOp { return f.ops[name] }

func (f *fakeOps) Preflight(ctx context.Context, pw *secret.Buffer) (Sudo, PreflightResult) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.preflight++
	f.lastPW = pw
	if f.result != PreflightOK {
		return nil, f.result
	}
	var b bytes.Buffer
	if err := pw.WriteLine(&b); err != nil {
		return nil, PreflightBadPassword
	}
	ok := bytes.Equal(bytes.TrimSuffix(b.Bytes(), []byte("\n")), []byte(f.password))
	clear(b.Bytes())
	if !ok {
		return nil, PreflightBadPassword
	}
	return fakeSudo{f}, PreflightOK
}

func (f *fakeOps) Facts(ctx context.Context) policy.Facts {
	f.mu.Lock()
	hook := f.onFacts
	f.onFacts = nil
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return policy.Facts{DiskFreePct: 50, DiskFreeGB: 200, MemoryPressure: "normal"}
}

// ---------------------------------------------------------------------------- fake protected set

type fakeView struct{ ids map[string]bool }

func (v fakeView) Match(ts []policy.Target) []policy.ProtectedHit {
	var out []policy.ProtectedHit
	for _, t := range ts {
		if v.ids[t.BundleID] {
			out = append(out, policy.ProtectedHit{Target: t, Why: "manual", Entry: "test: protected by hand"})
		}
	}
	return out
}

type fakeProtected struct{ v fakeView }

func (p *fakeProtected) View() policy.ProtectedView { return p.v }
func (p *fakeProtected) Ready() bool                { return true }
func (p *fakeProtected) Running() bool              { return false }
func (p *fakeProtected) BuildRunning() bool         { return false }
func (p *fakeProtected) Check(context.Context, []app.ProtectedQuery) (json.RawMessage, error) {
	return nil, nil
}
func (p *fakeProtected) List(context.Context) (json.RawMessage, error) { return nil, nil }
func (p *fakeProtected) SetLinkDecision(context.Context, int64, string) (json.RawMessage, error) {
	return nil, nil
}
func (p *fakeProtected) AddManual(context.Context, string, string) (json.RawMessage, error) {
	return nil, nil
}
func (p *fakeProtected) RemoveManual(context.Context, int64) error { return nil }
func (p *fakeProtected) Refresh(context.Context) error             { return nil }

// ---------------------------------------------------------------------------- fake event sink

type sentEvent struct {
	session, kind string
	body          []byte
}

type fakeSink struct {
	mu  sync.Mutex
	evs []sentEvent
}

func (s *fakeSink) DeliverEvent(ctx context.Context, session, kind string, body any) error {
	b, _ := json.Marshal(body)
	s.mu.Lock()
	s.evs = append(s.evs, sentEvent{session, kind, b})
	s.mu.Unlock()
	return nil
}

func (s *fakeSink) all() []sentEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sentEvent(nil), s.evs...)
}

// ---------------------------------------------------------------------------- harness

type harness struct {
	t      *testing.T
	s      *Service
	d      app.Deps
	ops    *fakeOps
	clk    *clock
	sink   *fakeSink
	prot   *fakeProtected
	logs   *syncBuf
	events *eventLog
	cancel context.CancelFunc
	done   chan struct{}
}

type eventLog struct {
	mu  sync.Mutex
	evs []bus.Event
}

func (l *eventLog) all() []bus.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]bus.Event(nil), l.evs...)
}

func (l *eventLog) count(typ string, contains string) int {
	n := 0
	for _, e := range l.all() {
		if e.Type == typ && strings.Contains(string(e.Data), contains) {
			n++
		}
	}
	return n
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func newHarness(t *testing.T, dbPath string, ops *fakeOps) *harness {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	if dbPath == "" {
		dbPath = filepath.Join(root, "commander.db")
	}
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg := config.Defaults()
	cfg.Dashboard.PublicURL = "https://commander.example"
	b := bus.New("boot")
	st := state.New(b)
	clk := &clock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	logs := &syncBuf{}
	home := filepath.Join(root, "home")
	d := app.Deps{Cfg: cfg, Paths: paths.At(home, filepath.Join(root, "as"), filepath.Join(root, "logs")), DB: db, Bus: b,
		State: st, Log: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), BootID: "boot", Now: clk.Now}
	prot := &fakeProtected{v: fakeView{ids: map[string]bool{"com.example.protected": true}}}
	d.Protected = prot
	sink := &fakeSink{}
	d.Events = sink
	if ops == nil {
		ops = newFakeOps()
	}
	el := &eventLog{}
	sub, _, _ := b.Subscribe(4096, 0, nil)
	go func() {
		for ev := range sub.C {
			el.mu.Lock()
			el.evs = append(el.evs, ev)
			el.mu.Unlock()
		}
	}()
	t.Cleanup(func() { b.Unsubscribe(sub) })
	aw := audit.New(db, clk.Now, home)
	s, err := New(d, ops, aw)
	if err != nil {
		t.Fatal(err)
	}
	s.runWait = 3 * time.Second
	s.coalesce = 20 * time.Millisecond
	h := &harness{t: t, s: s, d: d, ops: ops, clk: clk, sink: sink, prot: prot, events: el}
	h.logs = logs
	return h
}

// start runs the service until the test ends.
func (h *harness) start() {
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan struct{})
	go func() {
		defer close(h.done)
		_ = h.s.Run(ctx)
	}()
	h.t.Cleanup(h.stop)
	// wait until Run stored its context
	for i := 0; i < 200 && h.s.runCtx.Load() == nil; i++ {
		time.Sleep(time.Millisecond)
	}
}

func (h *harness) stop() {
	if h.cancel != nil {
		h.cancel()
		<-h.done
		h.cancel = nil
	}
}

func (h *harness) setMode(m string) {
	h.t.Helper()
	if err := app.SetMode(context.Background(), h.d, m, "dashboard"); err != nil {
		h.t.Fatal(err)
	}
}

func claude(session string) policy.Proposer {
	return policy.Proposer{Kind: policy.ByClaude, SessionID: session, RunID: "run_" + session}
}

func item(name, params string) app.ProposedItem {
	return app.ProposedItem{Name: name, Params: json.RawMessage(params)}
}

func quit(id string) app.ProposedItem { return item("app_quit", `{"bundle_id":"`+id+`"}`) }

var dash = app.Actor{Channel: policy.Dashboard, ID: "sess_dash", Loopback: true}
var disc = app.Actor{Channel: policy.Discord, ID: "100000000000000001"}

func (h *harness) propose(req app.ProposeRequest) app.ProposeResult {
	h.t.Helper()
	res, err := h.s.Propose(context.Background(), req)
	if err != nil {
		h.t.Fatal(err)
	}
	return res
}

func (h *harness) journal(id string) *journalRow {
	h.t.Helper()
	j, err := loadJournal(context.Background(), h.d.DB.R, id)
	if err != nil {
		h.t.Fatalf("journal %s: %v", id, err)
	}
	return j
}

// waitFor polls cond for up to 5 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (h *harness) approvalStatus(id string) string {
	v, err := h.s.Approval(context.Background(), id)
	if err != nil {
		h.t.Fatal(err)
	}
	return v.Status
}

func (h *harness) auditRows(where string, args ...any) []map[string]any {
	h.t.Helper()
	rows, err := h.d.DB.R.Query(`SELECT kind, COALESCE(outcome,''), COALESCE(reason,''), COALESCE(params,''), COALESCE(decision,''),
		COALESCE(answer,''), COALESCE(result,''), COALESCE(undo,''), COALESCE(journal_id,'') FROM audit `+where+` ORDER BY seq`, args...)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var k, o, r, p, d, a, res, u, j string
		if err := rows.Scan(&k, &o, &r, &p, &d, &a, &res, &u, &j); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, map[string]any{"kind": k, "outcome": o, "reason": r, "params": p, "decision": d, "answer": a,
			"result": res, "undo": u, "journal_id": j})
	}
	return out
}
