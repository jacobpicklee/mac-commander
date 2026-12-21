// fakeclaude stands in for the `claude` CLI in tests (docs/spec/brain.md §8.1). It speaks
// stream-json on stdin/stdout, answers the initialize, get_usage and interrupt control
// requests, emits system/init, calls one tool on the real MCP server named in
// --mcp-config, and streams a reply.
//
// Its scenario is fakeclaude.json next to argv[0] (the environment is allowlisted by the
// brain, so it cannot carry a path). It appends what it saw to fakeclaude.record.jsonl in
// the same folder: flags, the names (never values) of its environment variables, and the
// tool result text.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type scenario struct {
	Account          map[string]any `json:"account"`
	InitAPIKeySource *string        `json:"init_api_key_source"`
	ExtraTools       []string       `json:"extra_tools"`
	MCPCall          string         `json:"mcp_call"` // default system_snapshot; "none" for no call
	MCPArgs          map[string]any `json:"mcp_args"`
	Reply            string         `json:"reply"`
	Chunks           int            `json:"chunks"`
	DeltaMS          int            `json:"delta_ms"`
	Hang             bool           `json:"hang"`
	IgnoreInterrupt  bool           `json:"ignore_interrupt"`
	IgnoreSigint     bool           `json:"ignore_sigint"`
	Crash            bool           `json:"crash"`
	NoPartials       bool           `json:"no_partials"`
	RateLimit        map[string]any `json:"rate_limit"`
	AuthLoggedOut    bool           `json:"auth_logged_out"`
	Capabilities     []string       `json:"capabilities"`
}

var (
	dir     string
	sc      scenario
	outMu   sync.Mutex
	out     = bufio.NewWriter(os.Stdout)
	recMu   sync.Mutex
	session string
	turns   int
)

func emit(v any) {
	b, _ := json.Marshal(v)
	outMu.Lock()
	out.Write(b)
	out.WriteByte('\n')
	out.Flush()
	outMu.Unlock()
}

func record(kind string, v any) {
	recMu.Lock()
	defer recMu.Unlock()
	f, err := os.OpenFile(filepath.Join(dir, "fakeclaude.record.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(map[string]any{"kind": kind, "v": v, "pid": os.Getpid()})
	f.Write(append(b, '\n'))
}

func flag(args []string, name string) (string, bool) {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

func main() {
	self := os.Args[0]
	dir = filepath.Dir(self)
	if b, err := os.ReadFile(filepath.Join(dir, "fakeclaude.json")); err == nil {
		_ = json.Unmarshal(b, &sc)
	}
	args := os.Args[1:]
	if len(args) >= 2 && args[0] == "auth" && args[1] == "status" {
		record("auth_status", args)
		fmt.Println(`{"loggedIn":` + fmt.Sprint(!sc.AuthLoggedOut) + `,"authMethod":"claude.ai","apiProvider":"firstParty","subscriptionType":"max"}`)
		return
	}
	var names []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		names = append(names, k)
	}
	record("argv", args)
	record("env", names)

	// Checks (BR-01 and the flag set of §1.1).
	var bad []string
	for _, f := range []string{"-p", "--restricted", "--strict-mcp-config", "--verbose", "--include-partial-messages", "--replay-user-messages"} {
		if !slices.Contains(args, f) {
			bad = append(bad, "missing "+f)
		}
	}
	want := map[string]string{"--tools": "", "--permission-mode": "dontAsk", "--permission-prompts": "none",
		"--input-format": "stream-json", "--output-format": "stream-json", "--setting-sources": "", "--allowedTools": "mcp__commander__*"}
	for k, v := range want {
		if got, ok := flag(args, k); !ok || got != v {
			bad = append(bad, fmt.Sprintf("%s should be %q", k, v))
		}
	}
	if slices.Contains(args, "--bare") {
		bad = append(bad, "--bare must not be used")
	}
	for _, n := range names {
		for _, p := range []string{"ANTHROPIC_", "CLAUDE_CODE_USE_", "AWS_"} {
			if strings.HasPrefix(n, p) {
				bad = append(bad, "env leaked "+n)
			}
		}
	}
	if !slices.Contains(names, "CLAUDE_CODE_DISABLE_AUTO_MEMORY") {
		bad = append(bad, "CLAUDE_CODE_DISABLE_AUTO_MEMORY not set")
	}
	if len(bad) > 0 {
		record("check_failed", bad)
		fmt.Fprintln(os.Stderr, "fakeclaude: "+strings.Join(bad, "; "))
		os.Exit(3)
	}
	session, _ = flag(args, "--session-id")
	if s, ok := flag(args, "--resume"); ok {
		session = s
	}
	mcpPath, _ := flag(args, "--mcp-config")
	model, _ := flag(args, "--model")

	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGINT)

	var (
		turnMu     sync.Mutex
		cancelTurn context.CancelFunc
		turnDone   = make(chan struct{}, 1)
		running    bool
		wg         sync.WaitGroup
	)
	go func() {
		for range sigs {
			record("signal", "SIGINT")
			if sc.IgnoreSigint {
				continue
			}
			turnMu.Lock()
			if running {
				emit(resultMsg("error_during_execution", "", "aborted_streaming"))
			}
			turnMu.Unlock()
			os.Exit(130)
		}
	}()

	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	for {
		line, err := in.ReadBytes('\n')
		if len(line) > 0 {
			var m struct {
				Type      string `json:"type"`
				RequestID string `json:"request_id"`
				UUID      string `json:"uuid"`
				Request   struct {
					Subtype      string `json:"subtype"`
					CancelQueued bool   `json:"cancel_queued"`
				} `json:"request"`
				Message struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"message"`
			}
			if json.Unmarshal(line, &m) == nil {
				switch m.Type {
				case "control_request":
					record("control_request", m.Request.Subtype)
					switch m.Request.Subtype {
					case "initialize":
						acct := sc.Account
						if acct == nil {
							acct = map[string]any{"apiProvider": "firstParty", "subscriptionType": "Claude Max",
								"email": "owner@example.invalid", "organization": "Example Org"}
						}
						caps := sc.Capabilities
						if caps == nil {
							caps = []string{"interrupt_receipt_v1", "interrupt_cancel_queued_v1"}
						}
						reply(m.RequestID, map[string]any{"account": acct, "capabilities": caps, "claude_code_version": "0.0.0-fake",
							"current_permission_mode": "dontAsk", "pid": os.Getpid()})
					case "get_usage":
						reply(m.RequestID, map[string]any{"subscription_type": "max", "rate_limits": map[string]any{
							"five_hour": map[string]any{"utilization": 31, "resets_at": "2026-12-21T18:10:00+00:00"},
							"seven_day": map[string]any{"utilization": 67, "resets_at": "2026-12-24T15:00:00+00:00"},
						}})
					case "interrupt":
						if sc.IgnoreInterrupt {
							continue
						}
						turnMu.Lock()
						if cancelTurn != nil {
							cancelTurn()
						}
						turnMu.Unlock()
						reply(m.RequestID, map[string]any{"still_queued": []any{}})
					default:
						emit(map[string]any{"type": "control_response", "response": map[string]any{"subtype": "error", "request_id": m.RequestID, "error": "unsupported"}})
					}
				case "user":
					text := ""
					if len(m.Message.Content) > 0 {
						text = m.Message.Content[0].Text
					}
					record("user", text)
					emit(map[string]any{"type": "user", "isReplay": true, "uuid": m.UUID, "session_id": session,
						"message": map[string]any{"role": "user", "content": text}})
					turnMu.Lock()
					ctx, cancel := context.WithCancel(context.Background())
					cancelTurn = cancel
					running = true
					turnMu.Unlock()
					wg.Add(1)
					go func() {
						defer wg.Done()
						runTurn(ctx, mcpPath, model)
						turnMu.Lock()
						running = false
						cancelTurn = nil
						turnMu.Unlock()
						select {
						case turnDone <- struct{}{}:
						default:
						}
					}()
				}
			}
		}
		if err != nil {
			break
		}
	}
	record("stdin_eof", nil)
	wg.Wait()
}

func reply(id string, resp any) {
	emit(map[string]any{"type": "control_response", "response": map[string]any{"subtype": "success", "request_id": id, "response": resp}})
}

func resultMsg(subtype, text, terminal string) map[string]any {
	turns++
	return map[string]any{"type": "result", "subtype": subtype, "is_error": false, "session_id": session,
		"num_turns": 1, "duration_ms": 10, "result": text, "stop_reason": "end_turn", "total_cost_usd": 0.01 * float64(turns),
		"usage": map[string]any{"input_tokens": 10, "output_tokens": 20, "cache_read_input_tokens": 100, "cache_creation_input_tokens": 5},
		"modelUsage": map[string]any{"claude-fake": map[string]any{"inputTokens": 10 * turns, "outputTokens": 20 * turns,
			"cacheReadInputTokens": 100 * turns, "cacheCreationInputTokens": 5 * turns, "costUSD": 0.01 * float64(turns)}},
		"permission_denials": []any{}, "terminal_reason": terminal}
}

type headerRT struct{ h map[string]string }

func (t headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range t.h {
		r.Header.Set(k, v)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func runTurn(ctx context.Context, mcpPath, model string) {
	var cfg struct {
		MCPServers map[string]struct {
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
		} `json:"mcpServers"`
	}
	b, _ := os.ReadFile(mcpPath)
	_ = json.Unmarshal(b, &cfg)
	srv := cfg.MCPServers["commander"]

	var cs *mcp.ClientSession
	toolNames := []string{}
	status := "failed"
	if srv.URL != "" {
		cl := mcp.NewClient(&mcp.Implementation{Name: "fakeclaude", Version: "0"}, nil)
		tr := &mcp.StreamableClientTransport{Endpoint: srv.URL, HTTPClient: &http.Client{Transport: headerRT{srv.Headers}}, DisableStandaloneSSE: true, MaxRetries: -1}
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c, err := cl.Connect(cctx, tr, nil)
		cancel()
		if err != nil {
			record("mcp_error", err.Error())
		} else {
			cs = c
			defer cs.Close()
			status = "connected"
			if lt, err := cs.ListTools(context.Background(), nil); err == nil {
				for _, t := range lt.Tools {
					toolNames = append(toolNames, "mcp__commander__"+t.Name)
				}
			}
		}
	}
	keySrc := "none"
	if sc.InitAPIKeySource != nil {
		keySrc = *sc.InitAPIKeySource
	}
	cwd, _ := os.Getwd()
	emit(map[string]any{"type": "system", "subtype": "init", "session_id": session, "uuid": "u-init",
		"claude_code_version": "0.0.0-fake", "cwd": cwd, "model": model, "permissionMode": "dontAsk", "apiKeySource": keySrc,
		"tools": append(toolNames, sc.ExtraTools...), "mcp_servers": []any{map[string]any{"name": "commander", "status": status}},
		"slash_commands": []any{}, "skills": []any{}, "plugins": []any{}, "capabilities": []any{"interrupt_receipt_v1"}})

	if sc.Crash {
		fmt.Fprintln(os.Stderr, "fakeclaude: crashing as asked")
		os.Exit(1)
	}
	call := sc.MCPCall
	if call == "" {
		call = "system_snapshot"
	}
	if call != "none" && cs != nil {
		emit(map[string]any{"type": "stream_event", "session_id": session, "event": map[string]any{"type": "content_block_start", "index": 0,
			"content_block": map[string]any{"type": "tool_use", "name": "mcp__commander__" + call}}})
		emit(map[string]any{"type": "assistant", "session_id": session, "message": map[string]any{"id": "msg_fake1", "role": "assistant",
			"content": []any{map[string]any{"type": "tool_use", "id": "toolu_1", "name": "mcp__commander__" + call, "input": sc.MCPArgs}}}})
		args := sc.MCPArgs
		if args == nil {
			args = map[string]any{}
		}
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: call, Arguments: args})
		text := ""
		if err != nil {
			record("mcp_error", err.Error())
		} else {
			for _, c := range res.Content {
				if tc, ok := c.(*mcp.TextContent); ok {
					text += tc.Text
				}
			}
			record("mcp_result", map[string]any{"tool": call, "is_error": res.IsError, "text": text})
		}
		emit(map[string]any{"type": "user", "session_id": session, "message": map[string]any{"role": "user",
			"content": []any{map[string]any{"type": "tool_result", "tool_use_id": "toolu_1", "content": []any{map[string]any{"type": "text", "text": text}}}}}})
	}
	if sc.RateLimit != nil {
		emit(map[string]any{"type": "rate_limit_event", "session_id": session, "rate_limit_info": sc.RateLimit})
	}
	if sc.Hang {
		<-ctx.Done()
		emit(resultMsg("error_during_execution", "", "aborted_streaming"))
		return
	}
	reply := sc.Reply
	if reply == "" {
		reply = "Your Data volume has plenty of free space."
	}
	chunks := sc.Chunks
	if chunks <= 0 {
		chunks = 5
	}
	if !sc.NoPartials {
		emit(map[string]any{"type": "stream_event", "session_id": session, "event": map[string]any{"type": "content_block_start", "index": 1,
			"content_block": map[string]any{"type": "text"}}})
		step := (len(reply) + chunks - 1) / chunks
		for i := 0; i < len(reply); i += step {
			select {
			case <-ctx.Done():
				emit(resultMsg("error_during_execution", "", "aborted_streaming"))
				return
			case <-time.After(time.Duration(sc.DeltaMS) * time.Millisecond):
			}
			end := min(i+step, len(reply))
			emit(map[string]any{"type": "stream_event", "session_id": session, "event": map[string]any{"type": "content_block_delta", "index": 1,
				"delta": map[string]any{"type": "text_delta", "text": reply[i:end]}}})
		}
	}
	emit(map[string]any{"type": "assistant", "session_id": session, "message": map[string]any{"id": "msg_fake2", "role": "assistant",
		"content": []any{map[string]any{"type": "text", "text": reply}}}})
	emit(resultMsg("success", reply, "completed"))
}
