// Command mockdash serves web/ from disk and fakes the dashboard API and SSE with plausible data
// in the shapes of docs/spec/dashboard.md, so the UI can be exercised without the real backend.
//
//	go run ./cmd/dev/mockdash -addr 127.0.0.1:7783 -web web [-setup] [-hb 15s]
//
// Login passphrase: "correct horse battery" (-pass). Setup code: "devcode". Extra dev routes:
// POST /dev/approval?privileged=1 adds a card (admin password "pw"), POST /dev/toast sends a toast.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type M = map[string]any

type sess struct{ csrf string }

type client struct {
	sid     string
	ch      chan []byte
	visible bool
	page    string
	limit   int
	lastTx  time.Time
}

type event struct {
	id   int
	data []byte
}

type server struct {
	webDir     string
	hb         time.Duration
	pass       string
	mu         sync.Mutex
	configured bool
	sessions   map[string]*sess
	boot       string
	mode       string
	prevMode   string
	brain      string
	runID      string
	cancel     context.CancelFunc
	nextID     int
	ring       []event
	clients    map[*client]struct{}
	byHint     map[string]*client
	procs      []*proc
	activity   []M
	chat       []M
	approvals  map[string]M
	apOrder    []string
	audit      []M
	notes      []M
	scans      map[string]int
	seq        int
	pwFails    int
	settingsV  int
	theme      string
	nextMsg    int
	lockUntil  time.Time
	stepUntil  time.Time
}

type proc struct {
	pid      int
	name     string
	mem, cpu float64
	prot     string
	start    string
	thr      int
	rd, wr   float64
}

func rid(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:7783", "listen address")
	web := flag.String("web", "web", "directory with index.html, app.css, app.js")
	setup := flag.Bool("setup", false, "start unconfigured (first-run setup)")
	hb := flag.Duration("hb", 15*time.Second, "heartbeat interval")
	pass := flag.String("pass", "correct horse battery", "login passphrase")
	flag.Parse()
	s := &server{webDir: *web, hb: *hb, pass: *pass, configured: !*setup, sessions: map[string]*sess{}, boot: rid(6), mode: "assist", prevMode: "assist",
		brain: "idle", clients: map[*client]struct{}{}, byHint: map[string]*client{}, approvals: M2{}, scans: map[string]int{}, theme: "dark"}
	s.seed()
	go s.tick()
	mux := http.NewServeMux()
	s.routes(mux)
	log.Printf("mockdash on http://%s (web=%s setup=%v)", *addr, *web, *setup)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

type M2 = map[string]M

func now() time.Time         { return time.Now() }
func iso(t time.Time) string { return t.Format(time.RFC3339) }

// ---------------------------------------------------------------- data
func val(id string, t float64) any {
	w := func(p, a float64) float64 { return a * math.Sin(t/p) }
	switch id {
	case "cpu":
		v := 14 + w(47, 8) + w(11, 5)
		if int(t/300)%5 == 3 {
			v += 35 * math.Abs(math.Sin(t/9))
		}
		return clamp(v, 1, 97)
	case "cpu_user":
		return clamp(9+w(47, 6), 0, 90)
	case "cpu_sys":
		return clamp(4+w(31, 2), 0, 50)
	case "load1":
		return clamp(1.9+w(60, 1), 0.1, 9)
	case "mem_used":
		return 9.8e9 + w(300, 0.8e9) + w(13, 0.1e9)
	case "mem_wired":
		return 2.1e9 + w(500, 0.1e9)
	case "mem_compressed":
		return 0.9e9 + w(250, 0.2e9)
	case "mem_pressure":
		return 0.0
	case "swap_used":
		return math.Max(0, w(900, 3e8))
	case "swap_in", "swap_out":
		return 0.0
	case "disk_free":
		return 100e9 + w(7200, 2e9)
	case "disk_read":
		return math.Abs(w(19, 2e5)) + 5e4
	case "disk_write":
		return math.Abs(w(23, 6e4)) + 2e4
	case "net_down":
		return 1.2e6*(1+math.Sin(t/20)) + math.Abs(w(5, 2e5))
	case "net_up":
		return 1e5 * (1 + math.Sin(t/33))
	case "gpu":
		return clamp(4+w(17, 3), 0, 100)
	case "thermal":
		if int(t/900)%11 == 5 {
			return 1.0
		}
		return 0.0
	case "self_rss":
		return 21e6 + w(90, 0.5e6)
	case "self_cpu":
		return clamp(0.2+w(40, 0.1), 0, 5)
	}
	return nil
}

func clamp(v, lo, hi float64) float64 { return math.Max(lo, math.Min(hi, v)) }

var seriesIDs = []string{"cpu", "cpu_user", "cpu_sys", "load1", "mem_used", "mem_wired", "mem_compressed", "mem_pressure", "swap_used", "swap_in", "swap_out", "disk_free", "disk_read", "disk_write", "net_down", "net_up", "gpu", "thermal", "self_rss", "self_cpu"}

func (s *server) metrics() M {
	t := float64(time.Now().UnixMilli()) / 1000
	f := func(id string) float64 { return val(id, t).(float64) }
	free := f("disk_free")
	th := []string{"nominal", "fair"}[int(f("thermal"))]
	cores := []float64{}
	for i := 0; i < 10; i++ {
		cores = append(cores, clamp(f("cpu")*(1.6-0.15*float64(i))+math.Sin(t/3+float64(i))*3, 0, 100))
	}
	return M{"t": t,
		"headline": M{"status": "ok", "text": fmt.Sprintf("All normal · %.0f GB free · pressure normal", free/1e9)},
		"cpu":      M{"total": f("cpu"), "user": f("cpu_user"), "sys": f("cpu_sys"), "load1": f("load1"), "cores": cores},
		"mem":      M{"used": f("mem_used"), "total": 17179869184, "wired": f("mem_wired"), "compressed": f("mem_compressed"), "pressure": "normal"},
		"swap":     M{"used": f("swap_used"), "total": 2e9, "in_ps": 0, "out_ps": 0},
		"disk":     M{"free": free, "total": 460e9, "read_bps": f("disk_read"), "write_bps": f("disk_write")},
		"net":      M{"down_bps": f("net_down"), "up_bps": f("net_up")},
		"gpu":      f("gpu"), "thermal": th, "uptime_s": 86400*3 + t - float64(startT),
		"self": M{"commanderd_rss": f("self_rss"), "cpu": f("self_cpu"), "helper_rss": 15e6}}
}

var startT = time.Now().Unix()

func (s *server) brainObj() M {
	var rid any
	if s.runID != "" {
		rid = s.runID
	}
	return M{"state": s.brain, "run_id": rid, "queue": 0, "reason": nil, "retry_at": nil,
		"windows": M{"five_hour": M{"pct": 34, "resets_at": iso(now().Add(2 * time.Hour))}, "weekly": M{"pct": 18, "resets_at": iso(now().Add(60 * time.Hour))}}, "proc": M{"rss_mb": 0}}
}

func (s *server) seed() {
	names := []struct {
		n string
		m float64
		p string
	}{{"bun", 2.1e9, "compAIny server"}, {"Claude", 1.4e9, ""}, {"Google Chrome", 1.3e9, ""}, {"Chrome Helper", 1.1e9, ""}, {"Xcode", 0.9e9, ""}, {"Slack", 0.8e9, ""}, {"Spotify", 1.1e9, ""}, {"Figma", 0.5e9, ""},
		{"WindowServer", 0.45e9, "macOS essential"}, {"Finder", 0.2e9, "macOS essential"}, {"commanderd", 21e6, "Commander"}, {"node", 0.38e9, ""}, {"Safari", 0.6e9, ""}, {"kernel_task", 0.3e9, "macOS essential"}, {"tailscaled", 0.09e9, "runtime dependency"},
		{"Terminal", 0.12e9, ""}, {"Docker Desktop", 0.7e9, ""}, {"mds_stores", 0.2e9, ""}, {"photolibraryd", 0.15e9, ""}, {"Notes", 0.1e9, ""}}
	for i, x := range names {
		s.procs = append(s.procs, &proc{pid: 400 + i*131, name: x.n, mem: x.m, cpu: float64((i*7)%13) + 0.5, prot: x.p, start: iso(now().Add(-time.Duration(i+1) * 37 * time.Minute)), thr: 3 + i, rd: 0, wr: 0})
	}
	s.procs[3].cpu = 61
	for i := 0; i < 14; i++ {
		s.addActivity(M{"kind": []string{"tool_call", "action", "detector", "approval", "message", "system"}[i%6], "actor": []string{"claude", "commander", "you", "commander"}[i%4], "title": []string{"storage_reclaimable", "clean DerivedData", "memory detector", "approval apr_88 approved"}[i%4],
			"summary": "23.4 GB across 7 categories", "status": []string{"ok", "ok", "ok", "error", "denied"}[i%5], "tier": []string{"T0", "T1", "T1-read", "T2"}[i%4], "duration_ms": 800 + i*120, "has_detail": true}, now().Add(-time.Duration(i+1)*4*time.Minute))
	}
	s.chat = []M{{"id": "msg_1", "role": "user", "source": "web", "text": "why is my disk full?", "ts": iso(now().Add(-time.Hour)), "status": "done", "run_id": nil},
		{"id": "msg_2", "role": "assistant", "source": "web", "text": "Your Data volume is **78%** full. The biggest reclaimable items:\n\n- DerivedData: 11.2 GB\n- Homebrew cache: 4.1 GB\n\nSee [the docs](https://example.com/docs) or run `brew cleanup`.", "ts": iso(now().Add(-59 * time.Minute)), "status": "done", "run_id": "run_old"}}
	s.nextMsg = 3
	s.approvals["apr_88"] = s.sampleApproval("apr_88")
	s.apOrder = []string{"apr_88"}
	for i := 0; i < 9; i++ {
		s.audit = append(s.audit, M{"id": fmt.Sprintf("aud_%d", 3300-i), "ts": iso(now().Add(-time.Duration(i) * 47 * time.Minute)), "session": "run_9f2", "tool": []string{"storage_clean", "app_quit", "app_force_quit"}[i%3], "target": []string{"DerivedData", "Spotify (pid 612)", "bun (pid 4121)"}[i%3],
			"params": M{"category_ids": []string{"dev.xcode.derived"}}, "decision": []string{"approved", "approved", "refused"}[i%3], "approved_by": "you", "channel": "web", "result": M{"ok": i%3 != 2, "freed_bytes": 11200000000}, "undo": M{"available": i%3 == 1, "recipe": "Relaunch Spotify", "undone_at": nil}, "privileged": false, "override": false})
	}
	s.notes = []M{{"id": "mem_1", "text": "Docker is needed on weekdays", "author": "you", "updated": iso(now().Add(-48 * time.Hour)), "reviewed": true}, {"id": "mem_2", "text": "Never quit Logic Pro", "author": "claude", "updated": iso(now().Add(-120 * time.Hour)), "reviewed": false}}
}

func (s *server) sampleApproval(id string) M {
	return M{"approval_id": id, "kind": "action_batch", "status": "pending", "title": "Quit 3 idle apps · frees ≈ 2.4 GB", "source": "claude", "reason": "These apps have had no window in front for over 4 h and no audio.",
		"tier": "T2", "privileged": false, "local_only": false, "created": iso(now()), "expires": iso(now().Add(27 * time.Minute)), "incident_id": nil, "session": "run_9f2", "impact": "graceful quit, unsaved work is never discarded",
		"undo": M{"available": true, "recipe": "Relaunch (apps reopen, window state is not restored)"}, "channels": M{"discord": "sent", "answered_via": nil, "answered_by": nil, "answered_at": nil},
		"items": []M{
			{"id": "it_1", "label": "Spotify", "identity": "com.spotify.client", "detail": "pid 612 · started 02:10", "est_bytes": 1100000000, "argv": []string{"app_quit", "com.spotify.client"}, "status": "pending", "result": nil, "error": nil},
			{"id": "it_2", "label": "Slack", "identity": "com.tinyspeck.slackmacgap", "detail": "pid 744 · started 02:12", "est_bytes": 800000000, "argv": []string{"app_quit", "com.tinyspeck.slackmacgap"}, "status": "pending", "result": nil, "error": nil},
			{"id": "it_3", "label": "Figma", "identity": "com.figma.Desktop", "detail": "pid 801 · started 02:15", "est_bytes": 500000000, "argv": []string{"app_quit", "com.figma.Desktop"}, "status": "pending", "result": nil, "error": nil}},
		"refusal": nil, "always_allow": M{"offered": true, "draft": M{"tool": "app_quit", "match": M{"bundle_id": "com.spotify.client"}, "expires": nil}}}
}

func (s *server) addActivity(it M, ts time.Time) M {
	s.seq++
	it["id"] = fmt.Sprintf("act_%d", 2200+s.seq)
	it["ts"] = iso(ts)
	for _, k := range []string{"run_id", "incident_id", "approval_id", "audit_id"} {
		if _, ok := it[k]; !ok {
			it[k] = nil
		}
	}
	it["untrusted"] = false
	s.activity = append([]M{it}, s.activity...)
	return it
}

// ---------------------------------------------------------------- sse hub
func (s *server) publish(typ string, replay bool, v any) {
	b, _ := json.Marshal(v)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publishLocked(typ, replay, b)
}

func (s *server) publishLocked(typ string, replay bool, data []byte) {
	var msg []byte
	if replay {
		s.nextID++
		msg = []byte(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", s.nextID, typ, data))
		s.ring = append(s.ring, event{s.nextID, msg})
		if len(s.ring) > 1000 {
			s.ring = s.ring[len(s.ring)-1000:]
		}
	} else {
		msg = []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", typ, data))
	}
	for c := range s.clients {
		if !c.visible && !replay && time.Since(c.lastTx) < 15*time.Second {
			continue
		}
		select {
		case c.ch <- msg:
			c.lastTx = time.Now()
		default:
		}
	}
}

func (s *server) tick() {
	t2 := time.NewTicker(2 * time.Second)
	n := 0
	for range t2.C {
		n++
		s.mu.Lock()
		b, _ := json.Marshal(s.metrics())
		s.publishLocked("metrics", false, b)
		if n%1 == 0 {
			for _, p := range s.procs {
				p.cpu = clamp(p.cpu+float64((int(time.Now().UnixNano())%7)-3)*0.6, 0.1, 95)
				p.mem *= 1 + float64((int(time.Now().UnixNano()/7)%5)-2)*0.002
				p.rd, p.wr = p.cpu*1000, p.cpu*400
			}
		}
		if n%5 == 2 { // every ~10 s is fine for the mock; processes page also polls
		}
		rows := s.procRows("cpu", 100)
		pb, _ := json.Marshal(M{"t": float64(time.Now().UnixMilli()) / 1000, "rows": rows})
		for c := range s.clients {
			if c.page == "processes" && c.visible && n%3 == 0 {
				lim := c.limit
				if lim <= 0 || lim > len(rows) {
					lim = len(rows)
				}
				r2, _ := json.Marshal(M{"t": float64(time.Now().UnixMilli()) / 1000, "rows": rows[:lim]})
				select {
				case c.ch <- []byte(fmt.Sprintf("event: procs\ndata: %s\n\n", r2)):
				default:
				}
			}
		}
		_ = pb
		s.mu.Unlock()
	}
}

func (s *server) procRows(sortKey string, limit int) []M {
	ps := append([]*proc{}, s.procs...)
	sort.Slice(ps, func(i, j int) bool {
		switch sortKey {
		case "mem":
			return ps[i].mem > ps[j].mem
		case "disk":
			return ps[i].rd+ps[i].wr > ps[j].rd+ps[j].wr
		case "energy":
			return ps[i].cpu > ps[j].cpu
		}
		return ps[i].cpu > ps[j].cpu
	})
	if limit > len(ps) || limit <= 0 {
		limit = len(ps)
	}
	out := []M{}
	for _, p := range ps[:limit] {
		en := "low"
		if p.cpu > 40 {
			en = "high"
		} else if p.cpu > 10 {
			en = "medium"
		}
		var pr any
		if p.prot != "" {
			pr = p.prot
		}
		out = append(out, M{"pid": p.pid, "start": p.start, "name": p.name, "cpu": math.Round(p.cpu*10) / 10, "mem": int64(p.mem), "disk_r": p.rd, "disk_w": p.wr, "energy": en, "threads": p.thr, "protected": pr})
	}
	return out
}

func (s *server) stream(w http.ResponseWriter, r *http.Request) {
	if !s.auth(w, r) {
		return
	}
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	c := &client{sid: "s_" + rid(6), ch: make(chan []byte, 64), visible: true, page: "overview", lastTx: time.Now()}
	last := 0
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		last, _ = strconv.Atoi(v)
	} else if v := r.URL.Query().Get("last"); v != "" {
		last, _ = strconv.Atoi(v)
	}
	s.mu.Lock()
	s.clients[c] = struct{}{}
	s.byHint[c.sid] = c
	hello, _ := json.Marshal(M{"sid": c.sid, "boot_id": s.boot, "server_time": iso(now()), "version": "0.1.0", "last_id": s.nextID})
	var replay [][]byte
	resync := last > 0 && len(s.ring) > 0 && last < s.ring[0].id-1
	for _, e := range s.ring {
		if e.id > last && last > 0 {
			replay = append(replay, e.data)
		}
	}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.clients, c); delete(s.byHint, c.sid); s.mu.Unlock() }()
	fmt.Fprintf(w, "retry: 3000\n\nevent: hello\ndata: %s\n\n", hello)
	if resync {
		fmt.Fprint(w, "event: resync\ndata: {\"reason\":\"too_old\"}\n\n")
	}
	for _, m := range replay {
		w.Write(m)
	}
	rc.Flush()
	hb := time.NewTicker(s.hb)
	defer hb.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case m := <-c.ch:
			rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := w.Write(m); err != nil {
				return
			}
			rc.Flush()
		case <-hb.C:
			fmt.Fprintf(w, "event: hb\ndata: {\"t\":%d}\n\n", time.Now().UnixMilli())
			rc.Flush()
		}
	}
}

// ---------------------------------------------------------------- http helpers
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

func apiErr(w http.ResponseWriter, code int, ec, msg string, detail M) {
	if detail == nil {
		detail = M{}
	}
	writeJSON(w, code, M{"error": M{"code": ec, "message": msg, "field": nil, "retry_after": nil, "detail": detail}})
}

func (s *server) sessionOf(r *http.Request) *sess {
	c, err := r.Cookie("cmdr_sid")
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[c.Value]
}

// auth enforces session + CSRF + JSON content type (AUTH-02, abridged).
func (s *server) auth(w http.ResponseWriter, r *http.Request) bool {
	se := s.sessionOf(r)
	if se == nil {
		apiErr(w, 401, "unauthenticated", "Sign in first.", nil)
		return false
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			apiErr(w, 415, "unsupported_media_type", "JSON only.", nil)
			return false
		}
		if r.Header.Get("X-CSRF-Token") != se.csrf {
			apiErr(w, 403, "csrf", "Missing or wrong CSRF token.", nil)
			return false
		}
	}
	return true
}

func body(r *http.Request) M {
	var m M
	json.NewDecoder(r.Body).Decode(&m)
	if m == nil {
		m = M{}
	}
	return m
}

func (s *server) sessionJSON(se *sess) M {
	return M{"authenticated": true, "setup_required": false, "csrf": se.csrf, "account": "jacob", "channel": "loopback", "expires_at": iso(now().Add(14 * 24 * time.Hour)), "idle_expires_at": iso(now().Add(24 * time.Hour)),
		"stepup_until": nil, "server_time": iso(now()), "version": "0.1.0", "boot_id": s.boot}
}

func (s *server) newSession(w http.ResponseWriter) *sess {
	id := rid(24)
	se := &sess{csrf: rid(24)}
	s.mu.Lock()
	s.sessions[id] = se
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "cmdr_sid", Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return se
}

// ---------------------------------------------------------------- routes
func (s *server) routes(mux *http.ServeMux) {
	idx := func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(filepath.Join(s.webDir, "index.html"))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; font-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		w.Write([]byte(strings.ReplaceAll(string(b), "{{v}}", "dev")))
	}
	mux.HandleFunc("GET /{$}", idx)
	asset := func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("f")
		switch name {
		case "app.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		case "app.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		http.ServeFile(w, r, filepath.Join(s.webDir, name))
	}
	mux.HandleFunc("GET /a/{v}/{f}", asset)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	// session & auth
	mux.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		if se := s.sessionOf(r); se != nil {
			writeJSON(w, 200, s.sessionJSON(se))
			return
		}
		writeJSON(w, 200, M{"authenticated": false, "setup_required": !s.configured})
	})
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if !s.configured || b["passphrase"] != s.pass {
			apiErr(w, 401, "invalid_credentials", "Wrong passphrase.", nil)
			return
		}
		writeJSON(w, 200, s.sessionJSON(s.newSession(w)))
	})
	mux.HandleFunc("POST /api/setup", func(w http.ResponseWriter, r *http.Request) {
		if s.configured {
			apiErr(w, 404, "not_found", "Not found.", nil)
			return
		}
		b := body(r)
		if b["code"] != "devcode" {
			apiErr(w, 403, "invalid_setup_code", "Invalid setup code.", nil)
			return
		}
		if p, _ := b["passphrase"].(string); len(p) < 12 {
			apiErr(w, 422, "validation", "Use at least 12 characters.", nil)
			return
		} else {
			s.pass = p
		}
		s.configured = true
		writeJSON(w, 200, s.sessionJSON(s.newSession(w)))
	})
	mux.HandleFunc("GET /api/setup/status", func(w http.ResponseWriter, r *http.Request) {
		if s.configured {
			apiErr(w, 404, "not_found", "Not found.", nil)
			return
		}
		writeJSON(w, 200, M{"setup_required": true, "code_valid_until": iso(now().Add(15 * time.Minute))})
	})
	s.api(mux, "POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("cmdr_sid"); err == nil {
			s.mu.Lock()
			delete(s.sessions, c.Value)
			s.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: "cmdr_sid", Value: "", Path: "/", MaxAge: -1})
		w.WriteHeader(204)
	})
	s.api(mux, "POST /api/logout-all", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.sessions = map[string]*sess{}
		s.mu.Unlock()
		w.WriteHeader(204)
	})
	s.api(mux, "POST /api/stepup", func(w http.ResponseWriter, r *http.Request) {
		if body(r)["passphrase"] != s.pass {
			apiErr(w, 401, "invalid_credentials", "Wrong passphrase.", nil)
			return
		}
		s.stepUntil = now().Add(5 * time.Minute)
		writeJSON(w, 200, M{"stepup_until": iso(s.stepUntil)})
	})
	s.api(mux, "PUT /api/passphrase", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if b["current"] != s.pass {
			apiErr(w, 401, "invalid_credentials", "Wrong passphrase.", nil)
			return
		}
		s.pass, _ = b["new"].(string)
		w.WriteHeader(204)
	})
	s.api(mux, "GET /api/security", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, M{"sessions": []M{{"id": "x", "channel": "loopback", "created": iso(now()), "last_seen": iso(now()), "current": true, "ua": "Safari on Mac"}},
			"events":    []M{{"ts": iso(now().Add(-time.Hour)), "type": "login_ok", "channel": "loopback", "identity": nil}, {"ts": iso(now().Add(-2 * time.Hour)), "type": "login_fail", "channel": "loopback", "identity": nil}},
			"tailscale": M{"serve": true, "url": "https://mini.tail1234.ts.net", "funnel": false, "identity_required": true}, "listen": "127.0.0.1:7783"})
	})
	mux.HandleFunc("GET /api/stream", s.stream)
	s.api(mux, "POST /api/stream/hint", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		s.mu.Lock()
		c := s.byHint[fmt.Sprint(b["sid"])]
		if c != nil {
			c.visible, _ = b["visible"].(bool)
			c.page, _ = b["page"].(string)
			if l, ok := b["procs_limit"].(float64); ok {
				c.limit = int(l)
			}
		}
		s.mu.Unlock()
		if c == nil {
			apiErr(w, 404, "not_found", "Unknown stream.", nil)
			return
		}
		w.WriteHeader(204)
	})

	// state
	s.api(mux, "GET /api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		m := s.metrics()
		var pend []M
		for _, id := range s.apOrder {
			if s.approvals[id]["status"] == "pending" {
				pend = append(pend, s.approvals[id])
			}
		}
		act := s.activity
		if len(act) > 5 {
			act = act[:5]
		}
		top := s.procRows("mem", 5)
		for _, t := range top {
			delete(t, "start")
		}
		writeJSON(w, 200, M{"server_time": iso(now()), "last_event_id": s.nextID, "mode": s.mode, "brain": s.brainObj(), "headline": m["headline"], "metrics": m, "approvals": pend,
			"incidents": s.incidents(), "activity": act, "top": top, "counts": M{"approvals": len(pend), "incidents": 2}, "protected_ready": true, "banner": nil})
	})
	s.api(mux, "GET /api/metrics", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		rng := map[string][2]float64{"5m": {300, 2}, "1h": {3600, 15}, "24h": {86400, 60}, "7d": {604800, 360}, "30d": {2592000, 1800}, "90d": {7776000, 5400}}[q.Get("range")]
		if rng[0] == 0 {
			rng = [2]float64{300, 2}
		}
		out := M{}
		end := float64(time.Now().Unix())
		t0 := end - rng[0]
		for _, id := range strings.Split(q.Get("series"), ",") {
			if val(id, 0) == nil {
				apiErr(w, 422, "validation", "unknown series "+id, nil)
				return
			}
			n := int(rng[0] / rng[1])
			v := make([]any, n)
			for i := range v {
				tt := t0 + float64(i)*rng[1]
				if rng[1] >= 60 && int(tt/3600)%29 == 7 { // a gap now and then
					v[i] = nil
					continue
				}
				v[i] = val(id, tt)
			}
			out[id] = M{"t0": t0, "step": rng[1], "v": v}
		}
		writeJSON(w, 200, M{"range": q.Get("range"), "step": rng[1], "series": out, "thresholds": M{"disk_free": M{"warn_gb": 25}}, "source": "ring"})
	})
	s.api(mux, "GET /api/processes", func(w http.ResponseWriter, r *http.Request) {
		lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		s.mu.Lock()
		rows := s.procRows(r.URL.Query().Get("sort"), lim)
		s.mu.Unlock()
		writeJSON(w, 200, M{"t": float64(time.Now().UnixMilli()) / 1000, "rows": rows})
	})
	s.api(mux, "GET /api/processes/{pid}", func(w http.ResponseWriter, r *http.Request) {
		pid, _ := strconv.Atoi(r.PathValue("pid"))
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, p := range s.procs {
			if p.pid == pid {
				cpu, mem := []float64{}, []float64{}
				for i := 0; i < 30; i++ {
					cpu = append(cpu, clamp(p.cpu+math.Sin(float64(i))*4, 0, 100))
					mem = append(mem, p.mem*(1+0.01*math.Sin(float64(i))))
				}
				acts := M{"quit": "allowed", "force_quit": "needs_approval"}
				var pr any
				if p.prot != "" {
					pr = p.prot
					acts = M{"quit": "refused", "force_quit": "refused"}
				}
				writeJSON(w, 200, M{"pid": pid, "path": "/Applications/" + p.name + ".app/Contents/MacOS/" + p.name, "signature": M{"team": "EQHXZ8M8AV", "valid": true}, "parent_chain": []M{{"name": "launchd", "pid": 1}}, "started": p.start, "threads": p.thr, "ports": []int{}, "cpu_5m": cpu, "mem_5m": mem, "protected": pr, "actions": acts})
				return
			}
		}
		apiErr(w, 404, "not_found", "That process has already exited.", nil)
	})
	s.registerMore(mux)
}

// api registers a route behind auth.
func (s *server) api(mux *http.ServeMux, pat string, f http.HandlerFunc) {
	mux.HandleFunc(pat, func(w http.ResponseWriter, r *http.Request) {
		if !s.auth(w, r) {
			return
		}
		f(w, r)
	})
}

func (s *server) incidents() []M {
	return []M{{"id": "inc_41", "display_id": "INC-0041", "state": "awaiting_approval", "severity": "warn", "title": "Memory pressure", "opened": iso(now().Add(-50 * time.Minute)), "updated": iso(now().Add(-10 * time.Minute))},
		{"id": "inc_40", "display_id": "INC-0040", "state": "acting", "severity": "crit", "title": "Low disk", "opened": iso(now().Add(-3 * time.Hour)), "updated": iso(now().Add(-30 * time.Minute))}}
}

var _ = context.Background
