package brain

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/config"
)

func TestHappyChatTurn(t *testing.T) {
	h := newHarness(t, map[string]any{"reply": "Your Data volume has 100 GB free.", "chunks": 4, "delta_ms": 20}, nil)
	runID := h.send("why is my disk so full?")
	if !strings.HasPrefix(runID, "run_") {
		t.Fatalf("run id %q", runID)
	}
	user := h.waitEvent("chat.message", func(m map[string]any) bool { return m["role"] == "user" }, 2*time.Second)
	if user["source"] != "web" || user["run_id"] != runID {
		t.Fatalf("user message %v", user)
	}
	done := h.waitEvent("chat.done", anyDone, 15*time.Second)
	if done["status"] != "done" {
		t.Fatalf("chat.done %v", done)
	}
	final := h.waitEvent("chat.message", func(m map[string]any) bool { return m["role"] == "assistant" }, time.Second)
	if final["text"] != "Your Data volume has 100 GB free." || final["id"] != done["id"] {
		t.Fatalf("final %v done %v", final, done)
	}
	var streamed strings.Builder
	for _, d := range h.events("chat.delta") {
		if d["id"] != done["id"] {
			t.Fatalf("delta id %v", d)
		}
		streamed.WriteString(d["text"].(string))
	}
	if streamed.String() != "Your Data volume has 100 GB free." {
		t.Fatalf("streamed %q", streamed.String())
	}
	if u, _ := done["usage"].(map[string]any); u == nil || u["out"] != float64(20) {
		t.Fatalf("usage %v", done["usage"])
	}

	// The plan check ran before the prompt: initialize precedes the user line (BR-04).
	var order []string
	for _, r := range h.record() {
		if r.Kind == "control_request" || r.Kind == "user" {
			var s string
			json.Unmarshal(r.V, &s)
			if r.Kind == "user" {
				s = "user"
			}
			order = append(order, s)
		}
	}
	if len(order) < 2 || order[0] != "initialize" || order[len(order)-1] != "user" {
		t.Fatalf("order %v", order)
	}
	// The owner text arrived wrapped (U2).
	u := h.recordKinds("user")
	var text string
	json.Unmarshal(u[0].V, &text)
	if !strings.HasPrefix(text, `<owner_message channel="dashboard" at="`) || !strings.Contains(text, "why is my disk so full?") {
		t.Fatalf("envelope %q", text)
	}
	// The MCP round trip produced an envelope with an audit id.
	res := h.recordKinds("mcp_result")
	if len(res) != 1 {
		t.Fatalf("mcp results %d", len(res))
	}
	var mr struct {
		IsError bool   `json:"is_error"`
		Text    string `json:"text"`
	}
	json.Unmarshal(res[0].V, &mr)
	var env struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
		Meta struct {
			AuditID string `json:"audit_id"`
		} `json:"meta"`
	}
	if err := json.Unmarshal([]byte(mr.Text), &env); err != nil || !env.OK || mr.IsError {
		t.Fatalf("envelope %s", mr.Text)
	}
	if !strings.HasPrefix(env.Meta.AuditID, "aud_") {
		t.Fatalf("audit id %q", env.Meta.AuditID)
	}
	if env.Data["disk"] == nil {
		t.Fatalf("snapshot data %v", env.Data)
	}
	// An activity event for the call.
	act := h.waitEvent("activity", nil, time.Second)
	item := act["item"].(map[string]any)
	if item["title"] != "system_snapshot" || item["audit_id"] != env.Meta.AuditID || item["run_id"] != runID {
		t.Fatalf("activity %v", item)
	}
	// Rows.
	ctx := context.Background()
	var state, trig string
	var turns int
	if err := h.d.DB.R.QueryRowContext(ctx, `SELECT state, trigger, turns FROM brain_runs WHERE id = ?`, runID).Scan(&state, &trig, &turns); err != nil {
		t.Fatal(err)
	}
	if state != "ready" || trig != "owner_message" || turns != 1 {
		t.Fatalf("run row %s %s %d", state, trig, turns)
	}
	var n int
	h.d.DB.R.QueryRowContext(ctx, `SELECT count(*) FROM chat_messages WHERE session_id = ?`, h.m.ChatSessionID()).Scan(&n)
	if n != 2 {
		t.Fatalf("chat rows %d", n)
	}
	if v, err := audit.Verify(ctx, h.d.DB.R); err != nil || !v.OK || v.Rows < 1 {
		t.Fatalf("audit verify %+v %v", v, err)
	}
	// Windows from get_usage.
	if b := h.d.State.Brain(); b.Windows.FiveHour == nil || b.Windows.FiveHour.Pct != 31 {
		t.Fatalf("windows %+v", b.Windows)
	}
}

func TestEnvAllowlistReachesChild(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-should-never-pass")
	t.Setenv("ANTHROPIC_BASE_URL", "http://example.invalid")
	t.Setenv("CLAUDE_CODE_USE_BEDROCK", "1")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
	h := newHarness(t, nil, nil)
	h.send("hello")
	done := h.waitEvent("chat.done", anyDone, 15*time.Second)
	if done["status"] != "done" {
		t.Fatalf("done %v (the fake exits 3 when a variable leaks)", done)
	}
	if len(h.recordKinds("check_failed")) != 0 {
		t.Fatal("fake reported a failed check")
	}
}

func TestPlanCheckRefuses(t *testing.T) {
	cases := map[string]map[string]any{
		"api key":  {"account": map[string]any{"apiKeySource": "ANTHROPIC_API_KEY", "apiProvider": "firstParty", "subscriptionType": "max"}},
		"bedrock":  {"account": map[string]any{"apiProvider": "bedrock", "subscriptionType": "max"}},
		"no plan":  {"account": map[string]any{"apiProvider": "firstParty"}},
		"init key": {"init_api_key_source": "ANTHROPIC_API_KEY"},
		"bash":     {"extra_tools": []string{"Bash"}},
	}
	for name, sc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, sc, nil)
			h.send("clean my disk")
			h.waitEvent("brain", func(m map[string]any) bool { return m["state"] == "unavailable" }, 10*time.Second)
			deadline := time.Now().Add(5 * time.Second)
			for {
				var st string
				h.d.DB.R.QueryRow(`SELECT state FROM brain_runs ORDER BY started_at DESC LIMIT 1`).Scan(&st)
				if st == "refused" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("run state %q", st)
				}
				time.Sleep(20 * time.Millisecond)
			}
			// Account failures stop before any user line is written (BR-04).
			if _, ok := sc["account"]; ok && len(h.recordKinds("user")) != 0 {
				t.Fatal("a user line was written before the plan check passed")
			}
			if _, err := h.m.Send(context.Background(), app.OwnerMessage{Channel: "dashboard", Text: "again"}); err == nil {
				t.Fatal("Send should fail while not_plan")
			}
		})
	}
}

func TestStopInterruptEndsTurn(t *testing.T) {
	h := newHarness(t, map[string]any{"hang": true}, nil)
	h.send("do something long")
	h.waitEvent("activity", nil, 10*time.Second) // the tool call happened; now it hangs
	time.Sleep(100 * time.Millisecond)
	t0 := time.Now()
	h.m.Stop(context.Background(), "dashboard")
	done := h.waitEvent("chat.done", anyDone, 10*time.Second)
	if done["status"] != "stopped" {
		t.Fatalf("done %v", done)
	}
	if el := time.Since(t0); el > 2*time.Second {
		t.Fatalf("stop took %s (NFR-09 < 2 s)", el)
	}
	if len(h.recordKinds("signal")) != 0 {
		t.Fatal("SIGINT sent although the interrupt worked")
	}
	// The process stays for the next turn.
	if h.m.ChatSessionID() == "" {
		t.Fatal("session lost")
	}
}

func TestStopEscalatesToSigint(t *testing.T) {
	h := newHarness(t, map[string]any{"hang": true, "ignore_interrupt": true}, nil)
	h.send("do something long")
	h.waitEvent("activity", nil, 10*time.Second)
	t0 := time.Now()
	h.m.Stop(context.Background(), "dashboard")
	done := h.waitEvent("chat.done", anyDone, 10*time.Second)
	el := time.Since(t0)
	if done["status"] != "stopped" || el < 1900*time.Millisecond || el > 4*time.Second {
		t.Fatalf("done %v after %s", done, el)
	}
	if len(h.recordKinds("signal")) != 1 {
		t.Fatal("expected one SIGINT")
	}
	// The result the CLI wrote just before exiting on SIGINT was read, not lost to Wait.
	if done["usage"] == nil {
		t.Fatalf("the result after SIGINT was lost: %v", done)
	}
}

func TestStopEscalatesToSigkill(t *testing.T) {
	h := newHarness(t, map[string]any{"hang": true, "ignore_interrupt": true, "ignore_sigint": true}, nil)
	h.send("do something long")
	h.waitEvent("activity", nil, 10*time.Second)
	pid := h.recordKinds("argv")[0].PID
	t0 := time.Now()
	h.m.Stop(context.Background(), "dashboard")
	done := h.waitEvent("chat.done", anyDone, 12*time.Second)
	el := time.Since(t0)
	if done["status"] != "stopped" || el < 4900*time.Millisecond || el > 7*time.Second {
		t.Fatalf("done %v after %s", done, el)
	}
	time.Sleep(100 * time.Millisecond)
	if procAlive(pid) {
		t.Fatal("fake still alive after SIGKILL")
	}
	var st, end string
	h.d.DB.R.QueryRow(`SELECT state, end_reason FROM brain_runs ORDER BY started_at DESC LIMIT 1`).Scan(&st, &end)
	if st != "exited" {
		t.Fatalf("run state %s %s", st, end)
	}
	// The session stays resumable: the next message spawns with --resume.
	h.send("again")
	deadline := time.Now().Add(10 * time.Second)
	for len(h.recordKinds("argv")) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("no second spawn")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var a []string
	json.Unmarshal(h.recordKinds("argv")[1].V, &a)
	if !strings.Contains(strings.Join(a, " "), "--resume "+h.m.ChatSessionID()) {
		t.Fatalf("not resumed: %v", a)
	}
}

func TestIdleTimeoutAndResume(t *testing.T) {
	h := newHarness(t, nil, func(c *config.Config) { c.Brain.IdleTimeout = config.Duration{Duration: 400 * time.Millisecond} })
	first := h.send("first")
	firstDone := h.waitEvent("chat.done", anyDone, 10*time.Second)
	pid := h.recordKinds("argv")[0].PID
	// Drained after the idle timeout: stdin closed, process gone, run exited/idle.
	deadline := time.Now().Add(5 * time.Second)
	for procAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatal("process not drained after idle timeout")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(h.recordKinds("stdin_eof")) != 1 {
		t.Fatal("expected a stdin close (drain), not a kill")
	}
	var st, end string
	for time.Now().Before(deadline) {
		h.d.DB.R.QueryRow(`SELECT state, coalesce(end_reason,'') FROM brain_runs WHERE id = ?`, first).Scan(&st, &end)
		if st == "exited" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st != "exited" || end != "idle" {
		t.Fatalf("run %s %s", st, end)
	}
	second := h.send("second")
	if second == first {
		t.Fatal("expected a new run")
	}
	h.waitEvent("chat.done", func(m map[string]any) bool { return m["id"] != firstDone["id"] }, 10*time.Second)
	argvs := h.recordKinds("argv")
	if len(argvs) != 2 {
		t.Fatalf("spawns %d", len(argvs))
	}
	var a []string
	json.Unmarshal(argvs[1].V, &a)
	resumed := false
	for i, x := range a {
		if x == "--resume" && i+1 < len(a) && a[i+1] == h.m.ChatSessionID() {
			resumed = true
		}
	}
	if !resumed {
		t.Fatalf("second spawn did not resume: %v", a)
	}
}

func TestPausedSendAndPauseDuringTurn(t *testing.T) {
	h := newHarness(t, map[string]any{"hang": true}, nil)
	h.send("long job")
	h.waitEvent("activity", nil, 10*time.Second)
	if err := app.Pause(context.Background(), h.d, "dashboard"); err != nil {
		t.Fatal(err)
	}
	done := h.waitEvent("chat.done", anyDone, 10*time.Second)
	if done["status"] != "stopped" {
		t.Fatalf("done %v", done)
	}
	h.waitEvent("brain", func(m map[string]any) bool { return m["state"] == "paused" }, 5*time.Second)
	if _, err := h.m.Send(context.Background(), app.OwnerMessage{Channel: "discord", Text: "hi"}); err != app.ErrPaused {
		t.Fatalf("Send while paused: %v", err)
	}
}

func TestCrashMidTurn(t *testing.T) {
	h := newHarness(t, map[string]any{"crash": true}, nil)
	h.send("hello")
	done := h.waitEvent("chat.done", anyDone, 10*time.Second)
	if done["status"] != "failed" {
		t.Fatalf("done %v", done)
	}
	var st string
	h.d.DB.R.QueryRow(`SELECT state FROM brain_runs ORDER BY started_at DESC LIMIT 1`).Scan(&st)
	if st != "crashed" {
		t.Fatalf("state %s", st)
	}
	var ss string
	h.d.DB.R.QueryRow(`SELECT state FROM brain_sessions WHERE id = ?`, h.m.ChatSessionID()).Scan(&ss)
	if ss != "dormant" {
		t.Fatalf("session %s", ss)
	}
}

func TestNewSessionRotates(t *testing.T) {
	h := newHarness(t, nil, nil)
	old := h.m.ChatSessionID()
	h.send("hi")
	h.waitEvent("chat.done", anyDone, 10*time.Second)
	if err := h.m.NewSession(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h.m.ChatSessionID() == old {
		t.Fatal("session not rotated")
	}
	var st, why string
	h.d.DB.R.QueryRow(`SELECT state, close_reason FROM brain_sessions WHERE id = ?`, old).Scan(&st, &why)
	if st != "closed" || why != "new" {
		t.Fatalf("old session %s %s", st, why)
	}
	v, _, _ := h.d.DB.Setting(context.Background(), settingChatSession)
	if !strings.Contains(v, h.m.ChatSessionID()) {
		t.Fatalf("setting %s", v)
	}
}

func TestRateLimitRejectedDegrades(t *testing.T) {
	reset := float64(time.Now().Add(time.Hour).Unix())
	h := newHarness(t, map[string]any{"rate_limit": map[string]any{"status": "rejected", "rateLimitType": "five_hour", "utilization": 1.0, "resetsAt": reset}}, nil)
	h.send("hi")
	h.waitEvent("chat.done", anyDone, 10*time.Second)
	b := h.waitEvent("brain", func(m map[string]any) bool { return m["state"] == "unavailable" }, 5*time.Second)
	if b["retry_at"] == nil {
		t.Fatalf("brain %v", b)
	}
	if fh := h.d.State.Brain().Windows.FiveHour; fh == nil || fh.Pct != 100 {
		t.Fatalf("five hour %+v", fh)
	}
	if _, err := h.m.Send(context.Background(), app.OwnerMessage{Text: "again"}); err == nil {
		t.Fatal("Send should fail while rate limited")
	}
}

func TestRunDirSweptAndRemoved(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.send("hi")
	h.waitEvent("chat.done", anyDone, 10*time.Second)
	h.close()
	// After shutdown nothing is left under brain/run.
	ents, _ := readDir(h.d.Paths.BrainRun)
	if len(ents) != 0 {
		t.Fatalf("leftover run folders %v", ents)
	}
}

// A daemon restart keeps the chat session (settings) and resumes it on the next spawn.
func TestRestartResumesStoredSession(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.send("first")
	firstDone := h.waitEvent("chat.done", anyDone, 10*time.Second)
	sid := h.m.ChatSessionID()
	h.stop()
	<-h.done

	m2, err := New(h.d)
	if err != nil {
		t.Fatal(err)
	}
	h.m = m2
	ctx, cancel := context.WithCancel(context.Background())
	h.stop = cancel
	go func() { h.done <- m2.Run(ctx) }()
	h.send("second")
	done := h.waitEvent("chat.done", func(m map[string]any) bool { return m["id"] != firstDone["id"] }, 10*time.Second)
	if done["status"] != "done" || m2.ChatSessionID() != sid {
		t.Fatalf("after restart: %v session %s want %s", done, m2.ChatSessionID(), sid)
	}
	argvs := h.recordKinds("argv")
	var a []string
	json.Unmarshal(argvs[len(argvs)-1].V, &a)
	if !strings.Contains(strings.Join(a, " "), "--resume "+sid) {
		t.Fatalf("not resumed: %v", a)
	}
}

// A spawn that fails before Claude starts still ends the reply with chat.done.
func TestSpawnFailureEndsReply(t *testing.T) {
	h := newHarness(t, nil, nil)
	// Break the session table so ensureSession fails before any process starts.
	h.d.DB.W.Exec(`DROP TABLE brain_sessions`)
	h.send("hello")
	done := h.waitEvent("chat.done", anyDone, 10*time.Second)
	if done["status"] != "failed" || done["error"] == nil {
		t.Fatalf("%v", done)
	}
}

// Two owner messages in one process share the run id; each reply carries its own turn id
// (brain.md §3.9): A from the dashboard, then B from Discord while A is still answered.
func TestRepliesCarryTheirTurn(t *testing.T) {
	h := newHarness(t, map[string]any{"chunks": 4, "delta_ms": 40}, nil)
	runA := h.send("A")
	runB, err := h.m.Send(context.Background(), app.OwnerMessage{Channel: "discord", Text: "B", TurnID: "discord_123"})
	if err != nil {
		t.Fatal(err)
	}
	if runA != runB {
		t.Fatalf("both turns should share the run: %s %s", runA, runB)
	}
	userA := h.waitEvent("chat.message", func(m map[string]any) bool { return m["role"] == "user" && m["text"] == "A" }, 2*time.Second)
	userB := h.waitEvent("chat.message", func(m map[string]any) bool { return m["role"] == "user" && m["text"] == "B" }, 2*time.Second)
	turnA := userA["id"].(string)
	if userA["turn_id"] != turnA || userB["turn_id"] != "discord_123" {
		t.Fatalf("user turn ids %v %v", userA["turn_id"], userB["turn_id"])
	}
	doneB := h.waitEvent("chat.done", func(m map[string]any) bool { return m["turn_id"] == "discord_123" }, 20*time.Second)
	doneA := h.waitEvent("chat.done", func(m map[string]any) bool { return m["turn_id"] == turnA }, time.Second)
	if doneA["status"] != "done" || doneB["status"] != "done" || doneA["id"] == doneB["id"] {
		t.Fatalf("done A %v B %v", doneA, doneB)
	}
	if doneA["reply_to"] != turnA || doneB["reply_to"] != userB["id"] {
		t.Fatalf("reply_to A %v B %v", doneA["reply_to"], doneB["reply_to"])
	}
	if len(h.events("chat.done")) != 2 {
		t.Fatalf("chat.done events %v", h.events("chat.done"))
	}
	turnOf := map[any]any{doneA["id"]: turnA, doneB["id"]: "discord_123"}
	for _, typ := range []string{"chat.message", "chat.delta"} {
		for _, e := range h.events(typ) {
			if e["role"] == "user" {
				continue
			}
			if want, ok := turnOf[e["id"]]; !ok || e["turn_id"] != want {
				t.Fatalf("%s %v: want turn %v", typ, e, want)
			}
		}
	}
	// A finished before B started: B's reply message was written after A's result.
	if us := h.recordKinds("user"); len(us) != 2 {
		t.Fatalf("user lines %d", len(us))
	}
}

// Pause drops queued messages, as Stop does, so they do not run on Resume (brain.md §3.3).
func TestPauseDropsQueuedMessages(t *testing.T) {
	h := newHarness(t, map[string]any{"hang": true}, nil)
	h.send("long job")
	h.waitEvent("activity", nil, 10*time.Second)
	if _, err := h.m.Send(context.Background(), app.OwnerMessage{Channel: "discord", Text: "queued", TurnID: "discord_9"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := app.Pause(context.Background(), h.d, "dashboard"); err != nil {
		t.Fatal(err)
	}
	dropped := h.waitEvent("chat.done", func(m map[string]any) bool { return m["turn_id"] == "discord_9" }, 5*time.Second)
	if dropped["status"] != "stopped" {
		t.Fatalf("dropped %v", dropped)
	}
	note := h.waitEvent("chat.message", func(m map[string]any) bool { return m["id"] == dropped["id"] }, time.Second)
	if note["role"] != "system" || note["turn_id"] != "discord_9" || note["source"] != "discord" {
		t.Fatalf("note %v", note)
	}
	h.waitEvent("chat.done", func(m map[string]any) bool { return m["turn_id"] != "discord_9" && m["status"] == "stopped" }, 10*time.Second)
	h.waitEvent("brain", func(m map[string]any) bool { return m["state"] == "paused" }, 5*time.Second)
	if b := h.d.State.Brain(); b.Queue != 0 {
		t.Fatalf("queue %d after pause", b.Queue)
	}
	if err := app.Resume(context.Background(), h.d, "dashboard"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if n := len(h.recordKinds("user")); n != 1 {
		t.Fatalf("%d user lines: the queued message ran after Resume", n)
	}
}

// A stream-json line over the cap ends the run cleanly: the turn fails, the process is
// drained, and the next message starts a new process (brain.md §2.1).
func TestOversizedLineEndsRun(t *testing.T) {
	h := newHarness(t, map[string]any{"delta_ms": 20}, nil)
	// Wrap the fake: after the replay of the user line, print one line over the cap.
	real := filepath.Join(h.dir, "real-claude")
	if err := os.Rename(filepath.Join(h.dir, "claude"), real); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"d=$(dirname \"$0\")\n" +
		"\"$d/real-claude\" \"$@\" | /usr/bin/awk -v n=" + itoa(maxLine+16) + " '{print; fflush()} /\"isReplay\":true/ && !x {x=1; s=\"x\"; while (length(s) < n) s = s s; print \"{\\\"type\\\":\\\"user\\\",\\\"pad\\\":\\\"\" s \"\\\"}\"; fflush()}'\n"
	if err := os.WriteFile(filepath.Join(h.dir, "claude"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	h.send("hello")
	done := h.waitEvent("chat.done", anyDone, 15*time.Second)
	if done["status"] != "failed" || !contains(fmt.Sprint(done["error"]), "too large") {
		t.Fatalf("done %v", done)
	}
	var st, end, ec string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		h.d.DB.R.QueryRow(`SELECT state, coalesce(end_reason,''), coalesce(error_class,'') FROM brain_runs ORDER BY started_at DESC LIMIT 1`).Scan(&st, &end, &ec)
		if st == "exited" || st == "crashed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st != "exited" || end != "exit" || ec != "protocol" {
		t.Fatalf("run %s %s %s", st, end, ec)
	}
	if len(h.recordKinds("stdin_eof")) != 1 {
		t.Fatal("expected a drain (stdin closed)")
	}
}
