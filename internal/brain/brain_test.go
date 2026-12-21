package brain

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

var fakeBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fakeclaude-bin")
	if err != nil {
		panic(err)
	}
	fakeBin = filepath.Join(dir, "fakeclaude")
	cmd := exec.Command("go", "build", "-o", fakeBin, "maccommander/cmd/dev/fakeclaude")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		panic("building fakeclaude: " + err.Error())
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type harness struct {
	t     *testing.T
	m     *Manager
	d     app.Deps
	dir   string // folder of the fake binary, scenario and record
	sub   *bus.Sub
	mu    sync.Mutex
	evs   []bus.Event
	stop  context.CancelFunc
	done  chan error
	evSig chan struct{}
}

func newHarness(t *testing.T, scenario map[string]any, tweak func(*config.Config)) *harness {
	t.Helper()
	root := t.TempDir()
	fdir := filepath.Join(root, "fake")
	os.MkdirAll(fdir, 0o700)
	link := filepath.Join(fdir, "claude")
	if err := os.Symlink(fakeBin, link); err != nil {
		t.Fatal(err)
	}
	if scenario != nil {
		b, _ := json.Marshal(scenario)
		os.WriteFile(filepath.Join(fdir, "fakeclaude.json"), b, 0o600)
	}
	home, _ := os.UserHomeDir()
	p := paths.At(home, filepath.Join(root, "mc"), filepath.Join(root, "mc", "logs"))
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Brain.ClaudePath = link
	cfg.Brain.Routes["chat"] = config.Route{Model: "sonnet", Effort: "low", MaxTurns: 5}
	if tweak != nil {
		tweak(cfg)
	}
	ctx := context.Background()
	db, err := store.Open(ctx, p.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := bus.New("test")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if os.Getenv("BRAIN_TEST_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	d := app.Deps{Cfg: cfg, Paths: p, DB: db, Bus: b, State: state.New(b), Log: log, BootID: "test", Now: time.Now}
	var met state.Metrics
	met.Disk.Free, met.Disk.Total = 100e9, 500e9
	met.Mem.Pressure, met.Thermal = "normal", "nominal"
	d.State.SetMetrics(met)
	m, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, m: m, d: d, dir: fdir, done: make(chan error, 1), evSig: make(chan struct{}, 1)}
	h.sub, _, _ = b.Subscribe(4096, 0, nil)
	go func() {
		for ev := range h.sub.C {
			h.mu.Lock()
			h.evs = append(h.evs, ev)
			h.mu.Unlock()
			select {
			case h.evSig <- struct{}{}:
			default:
			}
		}
	}()
	rctx, cancel := context.WithCancel(ctx)
	h.stop = cancel
	go func() { h.done <- m.Run(rctx) }()
	t.Cleanup(h.close)
	// Wait for Run to have loaded the session.
	deadline := time.Now().Add(5 * time.Second)
	for m.ChatSessionID() == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return h
}

func (h *harness) close() {
	if h.stop == nil {
		return
	}
	h.stop()
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		h.t.Error("Run did not return")
	}
	h.stop = nil
	h.d.Bus.Unsubscribe(h.sub)
}

// waitEvent waits for an event of type typ matching pred.
func (h *harness) waitEvent(typ string, pred func(map[string]any) bool, timeout time.Duration) map[string]any {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	seen := 0
	for {
		h.mu.Lock()
		evs := h.evs[seen:]
		seen = len(h.evs)
		h.mu.Unlock()
		for _, ev := range evs {
			if ev.Type != typ {
				continue
			}
			var m map[string]any
			_ = json.Unmarshal(ev.Data, &m)
			if pred == nil || pred(m) {
				return m
			}
		}
		left := time.Until(deadline)
		if left <= 0 {
			h.t.Fatalf("timed out waiting for %s", typ)
		}
		select {
		case <-h.evSig:
		case <-time.After(min(left, 50*time.Millisecond)):
		}
	}
}

func (h *harness) events(typ string) []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []map[string]any
	for _, ev := range h.evs {
		if ev.Type == typ {
			var m map[string]any
			_ = json.Unmarshal(ev.Data, &m)
			out = append(out, m)
		}
	}
	return out
}

type recLine struct {
	Kind string          `json:"kind"`
	V    json.RawMessage `json:"v"`
	PID  int             `json:"pid"`
}

func (h *harness) record() []recLine {
	f, err := os.Open(filepath.Join(h.dir, "fakeclaude.record.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []recLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var r recLine
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

func (h *harness) recordKinds(kind string) []recLine {
	var out []recLine
	for _, r := range h.record() {
		if r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

func (h *harness) send(text string) string {
	h.t.Helper()
	id, err := h.m.Send(context.Background(), app.OwnerMessage{Channel: "dashboard", Text: text})
	if err != nil {
		h.t.Fatalf("Send: %v", err)
	}
	return id
}

func doneWith(status string) func(map[string]any) bool {
	return func(m map[string]any) bool { return m["status"] == status }
}

func anyDone(m map[string]any) bool { return true }

func procAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return exec.Command("/bin/kill", "-0", itoa(pid)).Run() == nil
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
