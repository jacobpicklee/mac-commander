package discord

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type gwRec struct {
	mu     sync.Mutex
	ready  []bool
	events []string
	states []string
}

func (r *gwRec) onReady(resumed bool, _ readyInfo) {
	r.mu.Lock()
	r.ready = append(r.ready, resumed)
	r.mu.Unlock()
}
func (r *gwRec) onDispatch(t string, _ json.RawMessage) {
	r.mu.Lock()
	r.events = append(r.events, t)
	r.mu.Unlock()
}
func (r *gwRec) onState(s, _ string) {
	r.mu.Lock()
	r.states = append(r.states, s)
	r.mu.Unlock()
}
func (r *gwRec) readies() []bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]bool(nil), r.ready...)
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testGateway(w *world, rec *gwRec) *gateway {
	g := newGateway(w.gwURL(), []byte("tok-xyz"), rec, &memIdentifyLog{}, quietLog())
	g.backoffBase, g.backoffMax = 10*time.Millisecond, 80*time.Millisecond
	g.invalidMin, g.invalidMax = 5*time.Millisecond, 15*time.Millisecond
	g.helloWait = 2 * time.Second
	g.steady = time.Hour
	return g
}

type gwFrame struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d"`
}

func sendFrame(t *testing.T, c *websocket.Conn, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := c.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Logf("server write: %v", err)
	}
}

func hello(t *testing.T, c *websocket.Conn, ms int) {
	sendFrame(t, c, map[string]any{"op": 10, "d": map[string]any{"heartbeat_interval": ms}})
}

func readFrame(c *websocket.Conn) (gwFrame, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, b, err := c.Read(ctx)
	var f gwFrame
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	return f, err
}

func ready(t *testing.T, c *websocket.Conn, w *world, seq int) {
	sendFrame(t, c, map[string]any{"op": 0, "t": "READY", "s": seq, "d": map[string]any{
		"session_id": "sess-1", "resume_gateway_url": w.gwURL(), "user": map[string]any{"id": tBot}, "application": map[string]any{"id": tBot}}})
}

func runGW(t *testing.T, g *gateway) (cancel func(), done chan error) {
	ctx, cancelFn := context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- g.Run(ctx) }()
	t.Cleanup(func() { cancelFn(); <-done })
	return cancelFn, done
}

func TestGatewayIdentifyAndHeartbeat(t *testing.T) {
	w := newWorld(t)
	var mu sync.Mutex
	var identify map[string]any
	var beats []json.RawMessage
	w.gw = func(n int, c *websocket.Conn) {
		hello(t, c, 30)
		f, err := readFrame(c)
		if err != nil || f.Op != opIdentify {
			t.Errorf("first frame op=%d err=%v", f.Op, err)
			return
		}
		mu.Lock()
		_ = json.Unmarshal(f.D, &identify)
		mu.Unlock()
		ready(t, c, w, 1)
		sendFrame(t, c, map[string]any{"op": 0, "t": "MESSAGE_CREATE", "s": 2, "d": map[string]any{"id": "1"}})
		for {
			f, err := readFrame(c)
			if err != nil {
				return
			}
			if f.Op == opHeartbeat {
				mu.Lock()
				beats = append(beats, f.D)
				mu.Unlock()
				sendFrame(t, c, map[string]any{"op": 11})
			}
		}
	}
	rec := &gwRec{}
	g := testGateway(w, rec)
	runGW(t, g)
	waitFor(t, "3 heartbeats", func() bool { mu.Lock(); defer mu.Unlock(); return len(beats) >= 3 })
	mu.Lock()
	defer mu.Unlock()
	if identify["token"] != "tok-xyz" || int(identify["intents"].(float64)) != 33281 {
		t.Errorf("identify = %v", identify)
	}
	props := identify["properties"].(map[string]any)
	if props["os"] != "darwin" || props["browser"] != "mac-commander" {
		t.Errorf("properties = %v", props)
	}
	if _, ok := identify["compress"]; ok {
		t.Error("identify must not ask for compression")
	}
	// After seq 2 the heartbeat carries it.
	if last := string(beats[len(beats)-1]); last != "2" {
		t.Errorf("heartbeat d = %s, want 2", last)
	}
	if g.latency.Load() < 0 {
		t.Error("latency")
	}
	if r := rec.readies(); len(r) != 1 || r[0] {
		t.Errorf("ready callbacks = %v", r)
	}
}

func TestGatewayResumeAfterDrop(t *testing.T) {
	w := newWorld(t)
	resumed := make(chan map[string]any, 1)
	w.gw = func(n int, c *websocket.Conn) {
		hello(t, c, 1000)
		f, err := readFrame(c)
		if err != nil {
			return
		}
		if n == 1 {
			if f.Op != opIdentify {
				t.Errorf("conn 1 op = %d", f.Op)
			}
			ready(t, c, w, 1)
			sendFrame(t, c, map[string]any{"op": 0, "t": "MESSAGE_CREATE", "s": 7, "d": map[string]any{}})
			time.Sleep(50 * time.Millisecond)
			c.CloseNow() // transport drop
			return
		}
		if f.Op != opResume {
			t.Errorf("conn %d: op = %d, want resume", n, f.Op)
			return
		}
		var d map[string]any
		_ = json.Unmarshal(f.D, &d)
		resumed <- d
		sendFrame(t, c, map[string]any{"op": 0, "t": "RESUMED", "s": 8, "d": map[string]any{}})
		time.Sleep(200 * time.Millisecond)
	}
	rec := &gwRec{}
	g := testGateway(w, rec)
	runGW(t, g)
	select {
	case d := <-resumed:
		if d["session_id"] != "sess-1" || int(d["seq"].(float64)) != 7 || d["token"] != "tok-xyz" {
			t.Errorf("resume payload = %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no resume")
	}
	waitFor(t, "RESUMED callback", func() bool { r := rec.readies(); return len(r) == 2 && r[1] })
}

func TestGatewayReconnectOp7ResumesAtOnce(t *testing.T) {
	w := newWorld(t)
	var ops []int
	var mu sync.Mutex
	w.gw = func(n int, c *websocket.Conn) {
		hello(t, c, 1000)
		f, err := readFrame(c)
		if err != nil {
			return
		}
		mu.Lock()
		ops = append(ops, f.Op)
		mu.Unlock()
		if n == 1 {
			ready(t, c, w, 1)
			sendFrame(t, c, map[string]any{"op": 7})
			time.Sleep(100 * time.Millisecond)
			return
		}
		sendFrame(t, c, map[string]any{"op": 0, "t": "RESUMED", "s": 2, "d": map[string]any{}})
		time.Sleep(100 * time.Millisecond)
	}
	g := testGateway(w, &gwRec{})
	g.backoffBase = time.Hour // Op 7 must skip the delay
	runGW(t, g)
	waitFor(t, "resume", func() bool { mu.Lock(); defer mu.Unlock(); return len(ops) >= 2 })
	if ops[0] != opIdentify || ops[1] != opResume {
		t.Errorf("ops = %v", ops)
	}
}

func TestGatewayInvalidSessionFalseReidentifies(t *testing.T) {
	w := newWorld(t)
	var ops []int
	var mu sync.Mutex
	w.gw = func(n int, c *websocket.Conn) {
		hello(t, c, 1000)
		f, err := readFrame(c)
		if err != nil {
			return
		}
		mu.Lock()
		ops = append(ops, f.Op)
		mu.Unlock()
		if n == 1 {
			ready(t, c, w, 1)
			sendFrame(t, c, map[string]any{"op": 9, "d": false})
		}
		time.Sleep(100 * time.Millisecond)
	}
	g := testGateway(w, &gwRec{})
	runGW(t, g)
	waitFor(t, "second identify", func() bool { mu.Lock(); defer mu.Unlock(); return len(ops) >= 2 })
	if ops[1] != opIdentify {
		t.Errorf("after op 9 false the client sent op %d, want identify", ops[1])
	}
}

func TestGatewayFatalCloseCodes(t *testing.T) {
	for _, code := range []int{4004, 4010, 4011, 4012, 4013, 4014} {
		w := newWorld(t)
		w.gw = func(n int, c *websocket.Conn) {
			hello(t, c, 1000)
			_, _ = readFrame(c)
			_ = c.Close(websocket.StatusCode(code), "x")
		}
		g := testGateway(w, &gwRec{})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := g.Run(ctx)
		cancel()
		fe, ok := err.(*FatalError)
		if !ok || fe.Code != code || fe.Text == "" {
			t.Errorf("code %d: err = %v", code, err)
		}
		if code == 4014 && !strings.Contains(fe.Text, "Message Content Intent") {
			t.Errorf("4014 text = %q", fe.Text)
		}
		if n := int(w.nc.Load()); n != 1 {
			t.Errorf("code %d: %d connections, want 1 (no retry)", code, n)
		}
	}
}

func TestGatewayZombieClosesWith4000AndResumes(t *testing.T) {
	w := newWorld(t)
	closeCode := make(chan websocket.StatusCode, 1)
	var ops []int
	var mu sync.Mutex
	w.gw = func(n int, c *websocket.Conn) {
		hello(t, c, 40)
		f, err := readFrame(c)
		if err != nil {
			return
		}
		mu.Lock()
		ops = append(ops, f.Op)
		mu.Unlock()
		if n == 1 {
			ready(t, c, w, 1)
			for { // never ACK
				if _, err := readFrame(c); err != nil {
					closeCode <- websocket.CloseStatus(err)
					return
				}
			}
		}
		sendFrame(t, c, map[string]any{"op": 0, "t": "RESUMED", "s": 2, "d": map[string]any{}})
		time.Sleep(100 * time.Millisecond)
	}
	g := testGateway(w, &gwRec{})
	runGW(t, g)
	select {
	case c := <-closeCode:
		if c != 4000 {
			t.Errorf("close code = %d, want 4000", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("zombie never closed")
	}
	waitFor(t, "resume", func() bool { mu.Lock(); defer mu.Unlock(); return len(ops) >= 2 })
	if ops[1] != opResume {
		t.Errorf("ops = %v, want a resume after the zombie", ops)
	}
}

func TestGatewayBackoffDelays(t *testing.T) {
	g := newGateway("", nil, &gwRec{}, nil, quietLog())
	for i, base := range []float64{2, 4, 8, 16, 32, 64, 128, 256, 300, 300} {
		lo, hi := time.Duration(base*0.8*float64(time.Second)), time.Duration(base*1.2*float64(time.Second))
		for _, r := range []float64{0, 0.5, 0.999} {
			g.rnd = func() float64 { return r }
			if d := g.delay(i + 1); d < lo-time.Millisecond || d > hi+time.Millisecond {
				t.Errorf("delay(%d) with rnd %.1f = %v, want within [%v, %v]", i+1, r, d, lo, hi)
			}
		}
	}
}

func TestGatewayIdentifyBudgetHold(t *testing.T) {
	w := newWorld(t)
	w.gw = func(n int, c *websocket.Conn) {
		hello(t, c, 1000)
		_, _ = readFrame(c)
	}
	ids := &memIdentifyLog{}
	for i := 0; i < 20; i++ {
		ids.Add(time.Now().Add(-time.Duration(i) * time.Minute))
	}
	rec := &gwRec{}
	g := testGateway(w, rec)
	g.ids = ids
	g.backoffMax = 400 * time.Millisecond
	runGW(t, g)
	time.Sleep(150 * time.Millisecond)
	if n := w.nc.Load(); n != 0 {
		t.Errorf("connected %d times while the identify budget was exhausted", n)
	}
	waitFor(t, "connection after the hold", func() bool { return w.nc.Load() >= 1 })
}

func TestGatewayMalformedFrameSkipped(t *testing.T) {
	w := newWorld(t)
	w.gw = func(n int, c *websocket.Conn) {
		hello(t, c, 1000)
		_, _ = readFrame(c)
		_ = c.Write(context.Background(), websocket.MessageText, []byte("{not json"))
		ready(t, c, w, 1)
		time.Sleep(200 * time.Millisecond)
	}
	rec := &gwRec{}
	runGW(t, testGateway(w, rec))
	waitFor(t, "ready after garbage", func() bool { return len(rec.readies()) == 1 })
}
