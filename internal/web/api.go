package web

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"maccommander/internal/app"
	"maccommander/internal/state"
)

func (s *Server) routes() {
	m := s.mux
	// static
	m.HandleFunc("GET /{$}", s.handleShell)
	m.HandleFunc("GET /a/{hash}/{path...}", s.handleAsset)
	m.HandleFunc("/", s.handleRoot)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if s.channelOf(r) != chLoopback {
			writeErr(w, 403, "forbidden_host", "Loopback only.")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok"))
	})

	// session and auth
	s.route("GET /api/session", lvlPublic, s.handleSession)
	s.route("POST /api/login", lvlPublic, s.handleLogin)
	s.route("POST /api/logout", lvlSession, s.handleLogout)
	s.route("POST /api/logout-all", lvlStepup, s.handleLogoutAll)
	s.route("POST /api/stepup", lvlSession, s.handleStepup)
	s.route("PUT /api/passphrase", lvlStepup, s.handlePassphrase)
	s.route("GET /api/security", lvlSession, s.handleSecurity)
	s.route("GET /api/setup/status", lvlPublic, s.handleSetupStatus)
	s.route("POST /api/setup", lvlPublic, s.handleSetup)

	// state and metrics
	s.route("GET /api/snapshot", lvlSession, s.handleSnapshot)
	s.route("GET /api/metrics", lvlSession, s.handleMetrics)
	s.route("GET /api/processes", lvlSession, s.handleProcesses)
	s.route("GET /api/inventory/changes", lvlSession, s.handleInventoryChanges)
	s.route("GET /api/inventory/{section}", lvlSession, s.handleInventory)
	s.route("POST /api/inventory/{section}/refresh", lvlSession, s.handleInventoryRefresh)
	s.route("GET /api/storage", lvlSession, s.handleStorage)
	s.route("GET /api/storage/reclaimable/{id}", lvlSession, s.handleReclaimable)
	s.route("GET /api/brain", lvlSession, s.handleBrain)
	s.route("GET /api/discord", lvlSession, s.handleDiscord)
	s.route("GET /api/activity", lvlSession, s.handleActivity)
	s.route("GET /api/incidents", lvlSession, s.handleEmptyList)

	// chat, brain, mode
	s.route("GET /api/chat", lvlSession, s.handleChatList)
	s.route("POST /api/chat", lvlSession, s.handleChatSend)
	s.route("POST /api/chat/new", lvlSession, s.handleChatNew)
	s.route("POST /api/brain/stop", lvlSession, s.handleBrainStop)
	s.route("POST /api/brain/new", lvlSession, s.handleChatNew)
	s.route("GET /api/mode", lvlSession, s.handleModeGet)
	s.route("POST /api/mode", lvlSession, s.handleModeSet)
	s.route("POST /api/pause", lvlSession, s.handlePause)
	s.route("POST /api/resume", lvlSession, s.handleResume)

	// stream
	s.route("GET /api/stream", lvlSession, s.handleStream)
	s.route("POST /api/stream/hint", lvlSession, s.handleHint)
	s.route("POST /api/stream/visibility", lvlSession, s.handleHint) // alias of /hint

	// M4: approvals, actions, undo, rules, protected (actions.go, sudo.go)
	s.actionRoutes()
}

// ---- snapshot ----

type topProc struct {
	PID       int     `json:"pid"`
	Name      string  `json:"name"`
	Mem       uint64  `json:"mem"`
	CPU       float64 `json:"cpu"`
	Protected *string `json:"protected"`
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request, _ *session) {
	st := s.d.State
	var head state.Headline
	m := st.Metrics()
	if m != nil {
		head = m.Headline
	}
	if head.Status == "" {
		head.Status = "ok"
	}
	rows, _ := st.Procs()
	top := make([]topProc, 0, 5)
	for i := 0; i < len(rows) && i < 5; i++ {
		p := rows[i]
		top = append(top, topProc{p.PID, p.Name, p.Mem, p.CPU, p.Protected})
	}
	act, _, err := s.queryActivity(r.Context(), 0, 5, "", "", "")
	if err != nil {
		s.log.Warn("web: snapshot activity", "err", err)
		act = []activityItem{}
	}
	mode := st.Mode()
	var approvals any = []any{}
	nApr := 0
	if s.d.Actions != nil {
		if l, _, err := s.d.Actions.Approvals(r.Context(), app.ApprovalFilter{Status: "pending", Limit: 50}); err != nil {
			s.log.Warn("web: snapshot approvals", "err", err)
		} else if l != nil {
			approvals, nApr = l, len(l)
		}
	}
	protReady := s.d.Protected != nil && s.d.Protected.Ready()
	var sudo *app.SudoStatus
	if s.d.Actions != nil {
		v := s.d.Actions.SudoStatus()
		sudo = &v
	}
	out := struct {
		ServerTime     string          `json:"server_time"`
		LastEventID    uint64          `json:"last_event_id"`
		Mode           string          `json:"mode"`
		ModeInfo       state.Mode      `json:"mode_info"`
		Brain          state.Brain     `json:"brain"`
		Headline       state.Headline  `json:"headline"`
		Metrics        *state.Metrics  `json:"metrics"`
		Approvals      any             `json:"approvals"`
		Incidents      []any           `json:"incidents"`
		Activity       []activityItem  `json:"activity"`
		Top            []topProc       `json:"top"`
		Counts         map[string]int  `json:"counts"`
		ProtectedReady bool            `json:"protected_ready"`
		Banner         *string         `json:"banner"`
		Sudo           *app.SudoStatus `json:"sudo"`
		Policy         map[string]any  `json:"policy"`
	}{s.d.Now().Format(time.RFC3339), s.d.Bus.LastID(), mode.Mode, mode, st.Brain(), head, m,
		approvals, []any{}, act, top, map[string]int{"approvals": nApr, "incidents": 0}, protReady, nil,
		sudo, map[string]any{"local_only_loopback": s.d.Cfg.Policy.LocalOnlyLoopback}}
	writeJSON(w, 200, out)
}

// ---- metrics ----

var metricRanges = map[string]struct{ rng, step time.Duration }{
	"5m":  {5 * time.Minute, 2 * time.Second},
	"1h":  {time.Hour, 15 * time.Second},
	"24h": {24 * time.Hour, time.Minute},
	"7d":  {7 * 24 * time.Hour, 5 * time.Minute},
	"30d": {30 * 24 * time.Hour, 30 * time.Minute},
	"90d": {90 * 24 * time.Hour, 3 * time.Hour},
}

var gzPool = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request, _ *session) {
	if s.d.Metrics == nil {
		writeErr(w, 503, "unavailable", "Metrics are not running.")
		return
	}
	q := r.URL.Query()
	rangeName := q.Get("range")
	if rangeName == "" {
		rangeName = "1h"
	}
	rg, ok := metricRanges[rangeName]
	if !ok {
		writeErrField(w, 422, "validation", "range must be one of 5m 1h 24h 7d 30d 90d.", "range")
		return
	}
	step := rg.step
	if v := q.Get("step"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 86400 {
			writeErrField(w, 422, "validation", "step is whole seconds.", "step")
			return
		}
		step = time.Duration(n) * time.Second
	}
	if minStep := (rg.rng/2000 + time.Second - 1).Truncate(time.Second); step < minStep { // at most 2,000 points
		step = minStep
	}
	known := s.d.Metrics.SeriesIDs()
	var want []string
	if v := q.Get("series"); v != "" {
		for _, id := range strings.Split(v, ",") {
			if !slices.Contains(known, id) {
				writeErrField(w, 422, "validation", "Unknown series.", "series")
				return
			}
			if !slices.Contains(want, id) {
				want = append(want, id)
			}
		}
	} else {
		want = known
	}
	if len(want) > 32 {
		writeErrField(w, 422, "validation", "Too many series.", "series")
		return
	}
	type ser struct {
		T0   float64    `json:"t0"`
		Step float64    `json:"step"`
		V    []*float64 `json:"v"`
	}
	out := struct {
		Range      string         `json:"range"`
		Step       float64        `json:"step"`
		Series     map[string]ser `json:"series"`
		Thresholds map[string]any `json:"thresholds"`
		Source     string         `json:"source"`
	}{rangeName, step.Seconds(), make(map[string]ser, len(want)), map[string]any{}, "ring"}
	switch {
	case rg.rng > 7*24*time.Hour:
		out.Source = "15m"
	case rg.rng > time.Hour:
		out.Source = "1m"
	}
	for _, id := range want {
		sr, err := s.d.Metrics.Series(r.Context(), id, rg.rng, step)
		if err != nil {
			s.sourceErr(w, "metrics", err)
			return
		}
		if sr.V == nil {
			sr.V = []*float64{}
		}
		out.Series[id] = ser{sr.T0, sr.Step, sr.V}
		out.Step = max(out.Step, sr.Step) // the source picks the real resolution
	}
	if acceptsGzip(r) {
		h := w.Header()
		h.Set("Content-Type", "application/json; charset=utf-8")
		h.Set("Content-Encoding", "gzip")
		h.Set("Vary", "Accept-Encoding")
		w.WriteHeader(200)
		zw := gzPool.Get().(*gzip.Writer)
		zw.Reset(w)
		_ = json.NewEncoder(zw).Encode(out)
		_ = zw.Close()
		gzPool.Put(zw)
		return
	}
	writeJSON(w, 200, out)
}

// ---- processes ----

func (s *Server) handleProcesses(w http.ResponseWriter, r *http.Request, _ *session) {
	q := r.URL.Query()
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeErrField(w, 422, "validation", "limit must be a positive number.", "limit")
			return
		}
		limit = min(n, 500)
	}
	var less func(a, b *state.Proc) bool
	switch q.Get("sort") {
	case "", "cpu":
		less = func(a, b *state.Proc) bool { return a.CPU > b.CPU }
	case "mem":
		less = func(a, b *state.Proc) bool { return a.Mem > b.Mem }
	case "disk":
		less = func(a, b *state.Proc) bool { return a.DiskR+a.DiskW > b.DiskR+b.DiskW }
	case "energy":
		less = func(a, b *state.Proc) bool { return a.EnergyMW > b.EnergyMW }
	default:
		writeErrField(w, 422, "validation", "sort must be cpu, mem, disk or energy.", "sort")
		return
	}
	all, at := s.d.State.Procs()
	rows := make([]state.Proc, len(all)) // the state's slice is shared: sort a copy
	copy(rows, all)
	sort.SliceStable(rows, func(i, j int) bool { return less(&rows[i], &rows[j]) })
	if len(rows) > limit {
		rows = rows[:limit]
	}
	t := 0.0
	if !at.IsZero() {
		t = float64(at.UnixMilli()) / 1000
	}
	writeJSON(w, 200, map[string]any{"t": t, "total": len(all), "rows": rows})
}

// ---- inventory and storage (pass-through) ----

func (s *Server) sourceErr(w http.ResponseWriter, what string, err error) {
	switch {
	case errors.Is(err, app.ErrUnavailable):
		writeErr(w, 503, "helper_unavailable", "Not available right now.")
	case errors.Is(err, os.ErrNotExist), errors.Is(err, sql.ErrNoRows):
		writeErr(w, 404, "not_found", "Not found.")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 503, "unavailable", "Timed out.")
	default:
		internalErr(w, s.log, what, err)
	}
}

func (s *Server) writeRaw(w http.ResponseWriter, raw json.RawMessage) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write(raw)
	_, _ = w.Write([]byte("\n"))
}

func (s *Server) inventorySection(w http.ResponseWriter, r *http.Request) (string, bool) {
	if s.d.Inventory == nil {
		writeErr(w, 503, "unavailable", "Inventory is not running.")
		return "", false
	}
	name := r.PathValue("section")
	if !slices.Contains(s.d.Inventory.Sections(), name) {
		writeErr(w, 404, "not_found", "Unknown inventory section.")
		return "", false
	}
	return name, true
}

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request, _ *session) {
	name, ok := s.inventorySection(w, r)
	if !ok {
		return
	}
	raw, err := s.d.Inventory.Section(r.Context(), name)
	if err != nil {
		s.sourceErr(w, "inventory", err)
		return
	}
	s.writeRaw(w, raw)
}

func (s *Server) handleInventoryRefresh(w http.ResponseWriter, r *http.Request, _ *session) {
	name, ok := s.inventorySection(w, r)
	if !ok {
		return
	}
	now := s.d.Now()
	s.refreshMu.Lock()
	last := s.refreshed[name]
	if wait := time.Minute - now.Sub(last); wait > 0 {
		s.refreshMu.Unlock()
		writeRateLimited(w, wait)
		return
	}
	s.refreshed[name] = now
	s.refreshMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.d.Inventory.Refresh(ctx, name); err != nil {
		s.refreshMu.Lock()
		delete(s.refreshed, name)
		s.refreshMu.Unlock()
		s.sourceErr(w, "inventory refresh", err)
		return
	}
	writeJSON(w, 202, map[string]any{"section": name, "status": "refreshed"})
}

func (s *Server) handleInventoryChanges(w http.ResponseWriter, r *http.Request, _ *session) {
	if s.d.Inventory == nil {
		writeErr(w, 503, "unavailable", "Inventory is not running.")
		return
	}
	q := r.URL.Query()
	var since int64
	if v := q.Get("since"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			since = n
		} else if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = t.UnixMilli()
		} else {
			writeErrField(w, 422, "validation", "since is epoch milliseconds or an RFC 3339 time.", "since")
			return
		}
	}
	limit := pageLimit(q.Get("limit"))
	raw, err := s.d.Inventory.Changes(r.Context(), since, limit)
	if err != nil {
		s.sourceErr(w, "inventory changes", err)
		return
	}
	s.writeRaw(w, raw)
}

func (s *Server) handleStorage(w http.ResponseWriter, r *http.Request, _ *session) {
	if s.d.Storage == nil {
		writeErr(w, 503, "unavailable", "Storage is not running.")
		return
	}
	raw, err := s.d.Storage.Overview(r.Context())
	if err != nil {
		s.sourceErr(w, "storage", err)
		return
	}
	s.writeRaw(w, raw)
}

func (s *Server) handleReclaimable(w http.ResponseWriter, r *http.Request, _ *session) {
	if s.d.Storage == nil {
		writeErr(w, 503, "unavailable", "Storage is not running.")
		return
	}
	raw, err := s.d.Storage.Reclaimable(r.Context(), r.PathValue("id"))
	if err != nil {
		s.sourceErr(w, "storage reclaimable", err)
		return
	}
	s.writeRaw(w, raw)
}

func pageLimit(v string) int {
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 50
	}
	return min(n, 200)
}

// ---- brain, discord, empty lists ----

func (s *Server) handleBrain(w http.ResponseWriter, r *http.Request, _ *session) {
	b := s.d.State.Brain()
	cfg := &s.d.Cfg.Brain
	now := s.d.Now()
	count := func(since time.Duration) int {
		var n int
		_ = s.d.DB.R.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM brain_runs WHERE unattended = 1 AND trigger <> 'probe' AND started_at >= ?`,
			now.Add(-since).UnixMilli()).Scan(&n)
		return n
	}
	kind := "oauth"
	if cfg.LoginMode == "setup_token" {
		kind = "setup_token"
	}
	type used struct {
		Used int `json:"used"`
		Cap  int `json:"cap"`
	}
	out := map[string]any{
		"state":      b.State,
		"run_id":     b.RunID,
		"queue":      b.Queue,
		"reason":     b.Reason,
		"retry_at":   b.RetryAt,
		"backend":    map[string]string{"interactive": cfg.InteractiveBackend, "autonomous": cfg.AutonomousBackend},
		"login":      map[string]any{"valid": nil, "expires": nil, "days_left": nil, "kind": kind},
		"windows":    map[string]any{"five_hour": b.Windows.FiveHour, "weekly": b.Windows.Weekly, "fable_weekly": nil},
		"thresholds": map[string]int{"five_hour": cfg.Gate.FiveHourPct, "weekly": cfg.Gate.WeeklyPct},
		"unattended": map[string]used{
			"per_hour": {count(time.Hour), cfg.CLIAutonomousCaps.PerHour},
			"per_day":  {count(24 * time.Hour), cfg.CLIAutonomousCaps.PerDay},
		},
		"last_rate_limit": nil,
		"proc":            map[string]any{"running": b.RunID != nil, "rss_mb": b.Proc.RSSMB},
		"idle_timeout":    cfg.IdleTimeout.Duration.String(),
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleDiscord(w http.ResponseWriter, r *http.Request, _ *session) {
	ds := s.d.State.Discord()
	if ds.Channel == "" {
		ds.Channel = s.d.Cfg.Discord.Channel
	}
	if ds.MaxPerHour == 0 {
		ds.MaxPerHour = s.d.Cfg.Discord.MaxPerHour
	}
	writeJSON(w, 200, ds)
}

func (s *Server) handleEmptyList(w http.ResponseWriter, r *http.Request, _ *session) {
	writeJSON(w, 200, map[string]any{"items": []any{}, "next": nil})
}

// ---- activity (from the audit log) ----

type activityItem struct {
	ID         string  `json:"id"`
	TS         string  `json:"ts"`
	Kind       string  `json:"kind"`
	Actor      string  `json:"actor"`
	Title      string  `json:"title"`
	Summary    string  `json:"summary"`
	Status     string  `json:"status"`
	Tier       *string `json:"tier"`
	DurationMS *int    `json:"duration_ms"`
	RunID      *string `json:"run_id"`
	IncidentID *string `json:"incident_id"`
	ApprovalID *string `json:"approval_id"`
	AuditID    string  `json:"audit_id"`
	Untrusted  bool    `json:"untrusted"`
	HasDetail  bool    `json:"has_detail"`
}

// audID synthesizes the public audit id: a ULID whose time is `at` and whose random part is seq (data.md §1.1).
func audID(at, seq int64) string {
	var u ulid.ULID
	_ = u.SetTime(uint64(at))
	binary.BigEndian.PutUint64(u[8:], uint64(seq))
	return "aud_" + u.String()
}

func activityKind(k string) string {
	switch k {
	case "tool_call":
		return "tool_call"
	case "decision", "approval_answer":
		return "approval"
	case "exec_start", "exec_result", "undo":
		return "action"
	}
	return "system"
}

func activityStatus(outcome string) string {
	switch outcome {
	case "pending", "running":
		return "running"
	case "refused", "denied":
		return "denied"
	case "failed", "stale", "error":
		return "error"
	case "stopped":
		return "stopped"
	}
	return "ok"
}

// queryActivity reads newest-first audit rows before seq `before` (0 = from the top).
// kind and actor filter after mapping. It returns the next cursor ("" when exhausted).
func (s *Server) queryActivity(ctx context.Context, before int64, limit int, kind, actor, runID string) ([]activityItem, string, error) {
	q := `SELECT seq, at, kind, tier, proposer, channel, action, outcome, reason, run_id, approval_id FROM audit WHERE (? = 0 OR seq < ?)`
	args := []any{before, before}
	if runID != "" {
		q += ` AND run_id = ?`
		args = append(args, runID)
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit*3+1)
	rows, err := s.d.DB.R.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	items := make([]activityItem, 0, limit)
	var lastSeq int64
	more := false
	for rows.Next() {
		var seq, at int64
		var k string
		var tier, proposer, channel, action, outcome, reason, run, appr sql.NullString
		if err := rows.Scan(&seq, &at, &k, &tier, &proposer, &channel, &action, &outcome, &reason, &run, &appr); err != nil {
			return nil, "", err
		}
		if len(items) >= limit {
			more = true
			break
		}
		lastSeq = seq
		it := activityItem{ID: audID(at, seq), AuditID: audID(at, seq), TS: isoMs(at), Kind: activityKind(k),
			Title: k, Status: activityStatus(outcome.String), Summary: reason.String}
		if action.Valid && action.String != "" {
			it.Title = action.String
		}
		switch {
		case proposer.String == "claude":
			it.Actor = "claude"
		case proposer.String == "owner" && channel.String == "discord":
			it.Actor = "discord"
		case proposer.String == "owner":
			it.Actor = "you"
		default:
			it.Actor = "commander"
		}
		if tier.Valid {
			it.Tier = &tier.String
		}
		if run.Valid {
			it.RunID = &run.String
		}
		if appr.Valid {
			it.ApprovalID = &appr.String
		}
		if (kind != "" && it.Kind != kind) || (actor != "" && it.Actor != actor) {
			continue
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if more {
		next = strconv.FormatInt(lastSeq, 10)
	}
	return items, next, nil
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request, _ *session) {
	q := r.URL.Query()
	var before int64
	for _, v := range []string{q.Get("before"), q.Get("cursor")} {
		if v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				writeErrField(w, 422, "validation", "Bad cursor.", "before")
				return
			}
			before = n
			break
		}
	}
	items, next, err := s.queryActivity(r.Context(), before, pageLimit(q.Get("limit")), q.Get("kind"), q.Get("actor"), q.Get("run_id"))
	if err != nil {
		internalErr(w, s.log, "activity", err)
		return
	}
	var nx any
	if next != "" {
		nx = next
	}
	writeJSON(w, 200, map[string]any{"items": items, "next": nx})
}
