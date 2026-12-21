// Package mcp is the `commander` MCP server inside commanderd (docs/spec/brain.md §5).
//
// Streamable HTTP on 127.0.0.1 with a kernel-chosen port, path /mcp. The listener exists
// only while at least one Claude run is registered, so at idle there is nothing to reach.
// Each run gets its own bearer token; the server keeps only its SHA-256 and binds every
// call to the run through it (§5.3, §5.4). Revoke drops the token before anything else is
// cleaned up (BR-05).
package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"maccommander/internal/app"
	"maccommander/internal/tools"
)

// ServerName is the key in mcp.json; the CLI names tools mcp__commander__<tool>.
const ServerName = "commander"

type binding struct {
	runID    string
	hash     [32]byte
	state    *tools.RunState
	deadline time.Time
}

// Server owns the listener, the token table and the MCP tool adapter.
type Server struct {
	log *slog.Logger
	reg *tools.Registry
	sdk *sdk.Server
	h   http.Handler

	mu   sync.Mutex
	runs map[string]*binding // by run id
	ln   net.Listener
	srv  *http.Server
	url  string
}

// New registers every tool of reg with an MCP server. The listener starts on the first
// Register.
func New(reg *tools.Registry, log *slog.Logger) *Server {
	s := &Server{log: log, reg: reg, runs: map[string]*binding{}}
	s.sdk = sdk.NewServer(&sdk.Implementation{Name: "commander", Title: "Mac Commander", Version: app.Version}, nil)
	for _, t := range reg.Tools() { // sorted by name, fixed for the life of the process
		t := t
		ann := &sdk.ToolAnnotations{ReadOnlyHint: t.ReadOnly(), Title: t.Title}
		if t.Tier == "T2" {
			yes := true
			ann.DestructiveHint = &yes
		} else if !t.ReadOnly() {
			no := false
			ann.DestructiveHint = &no
		}
		open := t.Egress
		ann.OpenWorldHint = &open
		s.sdk.AddTool(&sdk.Tool{Name: t.Name, Title: t.Title, Description: t.Description,
			InputSchema: json.RawMessage(t.Schema), Annotations: ann},
			func(ctx context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
				return s.call(ctx, t.Name, req)
			})
	}
	stream := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return s.sdk }, &sdk.StreamableHTTPOptions{
		SessionTimeout:      15 * time.Minute,
		MaxRequestBodyBytes: 1 << 20,
	})
	bearer := auth.RequireBearerToken(s.verify, nil)(stream)
	mux := http.NewServeMux()
	mux.Handle("/mcp", originGuard(bearer))
	s.h = mux
	return s
}

// originGuard refuses any request with an Origin header: the CLI sends none and a
// browser always does (brain.md §5.2).
func originGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Handler exposes the HTTP handler (tests).
func (s *Server) Handler() http.Handler { return s.h }

func (s *Server) verify(ctx context.Context, token string, r *http.Request) (*auth.TokenInfo, error) {
	h := sha256.Sum256([]byte(token))
	s.mu.Lock()
	var hit *binding
	for _, b := range s.runs {
		if subtle.ConstantTimeCompare(h[:], b.hash[:]) == 1 {
			hit = b
		}
	}
	s.mu.Unlock()
	if hit == nil {
		s.log.Warn("mcp: unknown or revoked token", "peer", r.RemoteAddr)
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{UserID: hit.runID, Expiration: hit.deadline}, nil
}

func (s *Server) call(ctx context.Context, name string, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
	var runID string
	if req.Extra != nil && req.Extra.TokenInfo != nil {
		runID = req.Extra.TokenInfo.UserID
	}
	s.mu.Lock()
	b := s.runs[runID]
	s.mu.Unlock()
	if b == nil {
		return &sdk.CallToolResult{IsError: true, Content: []sdk.Content{&sdk.TextContent{
			Text: `{"ok":false,"error":{"kind":"refused","code":"stopped","message":"This run has ended.","retryable":false}}`}}}, nil
	}
	var args json.RawMessage
	if req.Params != nil {
		args = req.Params.Arguments
	}
	out := s.reg.Call(ctx, b.state, name, args)
	return &sdk.CallToolResult{IsError: out.IsError, Content: []sdk.Content{&sdk.TextContent{Text: out.Text}}}, nil
}

// Register adds a run and returns its bearer token and the server URL. deadline bounds
// the token (the process's maximum age).
func (s *Server) Register(st *tools.RunState, deadline time.Time) (token, url string, hash [32]byte, err error) {
	var raw [32]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", "", hash, err
	}
	token = base64.RawURLEncoding.EncodeToString(raw[:])
	hash = sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		if err = s.startLocked(); err != nil {
			return "", "", hash, err
		}
	}
	s.runs[st.RunID] = &binding{runID: st.RunID, hash: hash, state: st, deadline: deadline}
	return token, s.url, hash, nil
}

// Revoke forgets the run's token at once. When no run is left, the listener closes.
func (s *Server) Revoke(runID string) {
	s.mu.Lock()
	delete(s.runs, runID)
	var srv *http.Server
	if len(s.runs) == 0 && s.srv != nil {
		srv, s.srv, s.ln, s.url = s.srv, nil, nil, ""
	}
	s.mu.Unlock()
	if srv != nil {
		_ = srv.Close() // the token is already gone; open streams end now
	}
}

// URL is the current endpoint, or "" when no listener is open.
func (s *Server) URL() string { s.mu.Lock(); defer s.mu.Unlock(); return s.url }

// Close stops everything.
func (s *Server) Close() {
	s.mu.Lock()
	ids := make([]string, 0, len(s.runs))
	for id := range s.runs {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.Revoke(id)
	}
}

func (s *Server) startLocked() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("mcp listen: %w", err)
	}
	srv := &http.Server{
		Handler:           s.h,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	s.ln, s.srv = ln, srv
	s.url = "http://" + ln.Addr().String() + "/mcp"
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("mcp serve", "err", err)
		}
	}()
	return nil
}

// Config is the per-run mcp.json document (brain.md §5.3).
func Config(url, token, runID string) ([]byte, error) {
	return json.MarshalIndent(map[string]any{"mcpServers": map[string]any{
		ServerName: map[string]any{
			"type":       "http",
			"url":        url,
			"headers":    map[string]string{"Authorization": "Bearer " + token, "X-Commander-Run": runID},
			"alwaysLoad": true,
			"timeout":    120000,
		},
	}}, "", "  ")
}
