package mcp

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
	"maccommander/internal/tools"
)

type hdr struct {
	h    http.Header
	next http.RoundTripper
}

func (t hdr) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range t.h {
		r.Header[k] = v
	}
	return t.next.RoundTrip(r)
}

func TestServerTokenLifecycle(t *testing.T) {
	root := t.TempDir()
	p := paths.At("/Users/owner", root, filepath.Join(root, "logs"))
	db, err := store.Open(context.Background(), p.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b := bus.New("t")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := app.Deps{Cfg: config.Defaults(), Paths: p, DB: db, Bus: b, State: state.New(b), Log: log, Now: time.Now}
	reg, err := tools.New(d, audit.New(db, time.Now, "/Users/owner"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(reg, log)
	defer s.Close()
	rs := tools.NewRunState("run_01KD4M2C7R5WDPG12QJYSAE9AY", "sid", "chat", true, "assist")
	token, url, _, err := s.Register(rs, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:") || !strings.HasSuffix(url, "/mcp") {
		t.Fatal(url)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hc := &http.Client{Transport: hdr{http.Header{"Authorization": {"Bearer " + token}}, http.DefaultTransport}}
	cl := sdk.NewClient(&sdk.Implementation{Name: "t", Version: "1"}, nil)
	cs, err := cl.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: url, HTTPClient: hc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	lt, err := cs.ListTools(ctx, nil)
	if err != nil || len(lt.Tools) != len(reg.Tools()) {
		t.Fatalf("list %v %v", err, lt)
	}
	// The act tools are published, never readOnly, and destructive exactly for T2 (tools.md §1.1).
	byName := map[string]*sdk.Tool{}
	for _, tl := range lt.Tools {
		byName[tl.Name] = tl
	}
	for _, name := range []string{"app_launch", "app_quit", "app_force_quit", "process_signal", "storage_clean", "files_trash",
		"startup_disable", "startup_enable", "privileged_run", "propose_batch", "approval_status", "approval_cancel", "rule_propose", "protected_check"} {
		tl := byName[name]
		if tl == nil {
			t.Fatalf("tool %s is not published", name)
		}
		rt, _ := reg.Lookup(name)
		a := tl.Annotations
		if a == nil {
			t.Fatalf("%s: no annotations", name)
		}
		wantRO := name == "approval_status" || name == "protected_check"
		if a.ReadOnlyHint != wantRO {
			t.Errorf("%s: readOnlyHint %v", name, a.ReadOnlyHint)
		}
		if rt.Act {
			wantDestructive := rt.Tier == "T2"
			if a.DestructiveHint == nil || *a.DestructiveHint != wantDestructive {
				t.Errorf("%s: destructiveHint %v, tier %s", name, a.DestructiveHint, rt.Tier)
			}
		}
	}
	for _, name := range []string{"app_force_quit", "process_signal", "files_trash", "privileged_run", "propose_batch"} {
		if h := byName[name].Annotations.DestructiveHint; h == nil || !*h {
			t.Errorf("%s: must be destructive", name)
		}
	}
	res, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "system_snapshot", Arguments: map[string]any{"sections": []string{"mode"}}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*sdk.TextContent).Text, `"audit_id":"aud_`) {
		t.Fatalf("call %v %+v", err, res)
	}
	cs.Close()
	if rs.Calls() != 1 {
		t.Fatalf("calls %d", rs.Calls())
	}

	post := func(h http.Header) int {
		req, _ := http.NewRequest("POST", url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header = h
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return -1
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post(http.Header{"Authorization": {"Bearer wrong"}}); c != 401 {
		t.Fatalf("wrong token %d", c)
	}
	if c := post(http.Header{"Authorization": {"Bearer " + token}, "Origin": {"http://evil.example"}}); c != 403 {
		t.Fatalf("origin %d", c)
	}
	// A second run keeps the listener alive; the first run's token stops working at once.
	rs2 := tools.NewRunState("run_01KD4M2C7R5WDPG12QJYSAE9AZ", "sid2", "chat", true, "assist")
	_, url2, _, _ := s.Register(rs2, time.Now().Add(time.Hour))
	if url2 != url {
		t.Fatal("listener restarted")
	}
	s.Revoke(rs.RunID)
	if c := post(http.Header{"Authorization": {"Bearer " + token}}); c != 401 {
		t.Fatalf("revoked token %d", c)
	}
	s.Revoke(rs2.RunID)
	if s.URL() != "" {
		t.Fatal("listener should close with no runs")
	}
	if c := post(http.Header{"Authorization": {"Bearer " + token}}); c != -1 {
		t.Fatalf("closed listener answered %d", c)
	}
}
