package discord

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

const (
	tGuild = "1442980070229676104"
	tOwner = "1284318034147803150"
	tBot   = "1584532628701450432"
)

// snow makes a snowflake for a time and a sequence number.
func snow(t time.Time, seq int) string {
	return strconv.FormatUint(uint64(t.UnixMilli()-snowflakeEpochMs)<<22|uint64(seq), 10)
}

type recCall struct {
	Method, Path, Query string
	Body                []byte
}

// world is a fake Discord: REST and a gateway on one httptest server.
type world struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	calls    []recCall
	channels []Channel
	msgs     map[string][]Message // channel id -> messages (ascending)
	nextID   uint64
	threads  map[string]Channel // GET /channels/{id} for threads
	cmdPuts  int
	createOK bool // false: POST /channels answers 403 50013
	noDelete bool
	routes   map[string]func(w http.ResponseWriter, r *http.Request) bool // overrides, checked first

	gw func(conn int, c *websocket.Conn) // gateway script; conn counts connections from 1
	nc atomic.Int32
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, msgs: map[string][]Message{}, threads: map[string]Channel{}, createOK: true,
		nextID: uint64(time.Now().UnixMilli()-snowflakeEpochMs) << 22, routes: map[string]func(http.ResponseWriter, *http.Request) bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/gw", func(rw http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(rw, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		n := int(w.nc.Add(1))
		if w.gw != nil {
			w.gw(n, c)
		}
	})
	mux.HandleFunc("/", w.rest)
	w.srv = httptest.NewServer(mux)
	t.Cleanup(w.srv.Close)
	return w
}

func (w *world) base() string  { return w.srv.URL + "/api/v10" }
func (w *world) gwURL() string { return "ws" + strings.TrimPrefix(w.srv.URL, "http") + "/gw" }

func (w *world) newID() string {
	w.nextID++
	return strconv.FormatUint(w.nextID, 10)
}

func jsonOut(rw http.ResponseWriter, status int, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(v)
}

func (w *world) rest(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p := strings.TrimPrefix(r.URL.Path, "/api/v10")
	w.mu.Lock()
	w.calls = append(w.calls, recCall{r.Method, p, r.URL.RawQuery, body})
	override := w.routes[r.Method+" "+p]
	w.mu.Unlock()
	if override != nil && override(rw, r) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	parts := strings.Split(strings.Trim(p, "/"), "/")
	key := r.Method + " "
	switch {
	case p == "/users/@me":
		jsonOut(rw, 200, User{ID: tBot, Username: "bot", Bot: true})
	case p == "/oauth2/applications/@me":
		jsonOut(rw, 200, map[string]any{"id": tBot, "owner": map[string]any{"id": tOwner, "username": "jacobpickle"}, "team": nil})
	case len(parts) == 2 && parts[0] == "guilds" && r.Method == "GET":
		jsonOut(rw, 200, map[string]any{"id": parts[1], "name": "test"})
	case len(parts) == 4 && parts[0] == "guilds" && parts[2] == "members":
		jsonOut(rw, 200, map[string]any{"user": map[string]any{"id": parts[3]}})
	case len(parts) == 3 && parts[0] == "guilds" && parts[2] == "channels" && r.Method == "GET":
		jsonOut(rw, 200, w.channels)
	case len(parts) == 3 && parts[0] == "guilds" && parts[2] == "channels" && r.Method == "POST":
		if !w.createOK {
			jsonOut(rw, 403, map[string]any{"code": 50013, "message": "Missing Permissions"})
			return
		}
		var nc NewChannel
		_ = json.Unmarshal(body, &nc)
		ch := Channel{ID: w.newID(), Type: 0, GuildID: parts[1], Name: nc.Name, Topic: nc.Topic, Overwrites: nc.Overwrites}
		w.channels = append(w.channels, ch)
		jsonOut(rw, 200, ch)
	case len(parts) == 4 && parts[0] == "guilds" && parts[2] == "threads":
		var ts []Channel
		for _, t := range w.threads {
			ts = append(ts, t)
		}
		jsonOut(rw, 200, map[string]any{"threads": ts})
	case len(parts) == 2 && parts[0] == "channels" && r.Method == "GET":
		for _, c := range w.channels {
			if c.ID == parts[1] {
				jsonOut(rw, 200, c)
				return
			}
		}
		if c, ok := w.threads[parts[1]]; ok {
			jsonOut(rw, 200, c)
			return
		}
		jsonOut(rw, 404, map[string]any{"code": 10003, "message": "Unknown Channel"})
	case len(parts) == 2 && parts[0] == "channels" && r.Method == "PATCH":
		rw.WriteHeader(204)
	case len(parts) == 3 && parts[0] == "channels" && parts[2] == "messages" && r.Method == "POST":
		var m struct {
			Content string `json:"content"`
		}
		_ = json.Unmarshal(body, &m)
		msg := Message{ID: w.newID(), ChannelID: parts[1], Content: m.Content, Author: User{ID: tBot, Bot: true}}
		jsonOut(rw, 200, msg)
	case len(parts) == 3 && parts[0] == "channels" && parts[2] == "messages" && r.Method == "GET":
		after := r.URL.Query().Get("after")
		var page []Message
		for _, m := range w.msgs[parts[1]] {
			if idLess(after, m.ID) && len(page) < 100 {
				page = append(page, m)
			}
		}
		for i, j := 0, len(page)-1; i < j; i, j = i+1, j-1 { // Discord answers newest first here
			page[i], page[j] = page[j], page[i]
		}
		jsonOut(rw, 200, page)
	case len(parts) == 4 && parts[0] == "channels" && parts[2] == "messages" && r.Method == "DELETE":
		jsonOut(rw, 403, map[string]any{"code": 50013, "message": "Missing Permissions"})
	case len(parts) == 4 && parts[0] == "channels" && parts[2] == "messages" && r.Method == "PATCH":
		rw.WriteHeader(200)
		_, _ = rw.Write([]byte("{}"))
	case len(parts) == 5 && parts[0] == "channels" && parts[4] == "threads":
		id := parts[3]
		w.threads[id] = Channel{ID: id, ParentID: parts[1], Name: "t"}
		jsonOut(rw, 200, Channel{ID: id, ParentID: parts[1]})
	case len(parts) == 4 && parts[0] == "channels" && parts[2] == "thread-members":
		rw.WriteHeader(204)
	case len(parts) == 3 && parts[0] == "channels" && parts[2] == "typing":
		rw.WriteHeader(204)
	case r.Method == "PUT" && len(parts) == 5 && parts[0] == "applications" && parts[4] == "commands":
		w.cmdPuts++
		jsonOut(rw, 200, []any{})
	case r.Method == "POST" && len(parts) == 4 && parts[0] == "interactions":
		rw.WriteHeader(204)
	case parts[0] == "webhooks":
		jsonOut(rw, 200, map[string]any{})
	default:
		w.t.Logf("fake: unhandled %s", key+p)
		jsonOut(rw, 404, map[string]any{"code": 0, "message": "unhandled"})
	}
}

func (w *world) callsOf(method, prefix string) []recCall {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []recCall
	for _, c := range w.calls {
		if c.Method == method && strings.HasPrefix(c.Path, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// posted returns the contents of messages posted to a channel, in order.
func (w *world) posted(ch string) []string {
	var out []string
	for _, c := range w.callsOf("POST", "/channels/"+ch+"/messages") {
		if strings.Count(c.Path, "/") != 3 {
			continue
		}
		var m struct {
			Content string `json:"content"`
		}
		_ = json.Unmarshal(c.Body, &m)
		out = append(out, m.Content)
	}
	return out
}

// ---- brain -------------------------------------------------------------------------------

type fakeBrain struct {
	mu    sync.Mutex
	got   []app.OwnerMessage
	err   error
	run   string
	stops int
	news  int
}

func (b *fakeBrain) Send(_ context.Context, m app.OwnerMessage) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return "", b.err
	}
	b.got = append(b.got, m)
	return b.run, nil
}
func (b *fakeBrain) Stop(context.Context, string) error {
	b.mu.Lock()
	b.stops++
	b.mu.Unlock()
	return b.err
}
func (b *fakeBrain) NewSession(context.Context) error {
	b.mu.Lock()
	b.news++
	b.mu.Unlock()
	return b.err
}

// lastTurn is the TurnID of the last message sent.
func (b *fakeBrain) lastTurn() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.got) == 0 {
		return ""
	}
	return b.got[len(b.got)-1].TurnID
}

func (b *fakeBrain) texts() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, m := range b.got {
		out = append(out, m.Text)
	}
	return out
}

// ---- deps --------------------------------------------------------------------------------

func newDeps(t *testing.T) app.Deps {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "commander.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := bus.New("test")
	cfg := config.Defaults()
	cfg.Discord.GuildID = tGuild
	cfg.General.QuietHours = "off"
	p := paths.At(dir, dir, filepath.Join(dir, "logs"))
	d := app.Deps{Cfg: cfg, Paths: p, DB: db, Bus: b, State: state.New(b),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), BootID: "t", Now: time.Now}
	d.State.SetMode(state.Mode{Mode: app.ModeAssist})
	return d
}

// newTestBot makes a bot talking to w. It has not started yet.
func newTestBot(t *testing.T, w *world, d app.Deps, br app.Brain) *Bot {
	t.Helper()
	b, err := New(d, br)
	if err != nil {
		t.Fatal(err)
	}
	b.restBase, b.gatewayURL, b.forceEnabled = w.base(), w.gwURL(), true
	b.token = []byte("test-token-not-a-secret-xxxxxxxxxxxxxxxxxxxxxxxxxxxx")
	return b
}

// readyBot returns a bot with the REST client set and bootstrap state filled in, for tests of
// routing and commands that do not need the gateway.
func readyBot(t *testing.T, w *world, d app.Deps, br app.Brain, channel string) *Bot {
	t.Helper()
	b := newTestBot(t, w, d, br)
	b.rest = newREST(w.base(), b.token, nil)
	b.rest.lim.now = time.Now
	b.ownerID, b.ownerName, b.guildID, b.botID, b.appID = tOwner, "jacobpickle", tGuild, tBot, tBot
	b.channelID, b.channelName, b.ready = channel, "mac-commander", true
	b.gwState = "ready"
	return b
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

type (
	httpRW  = http.ResponseWriter
	httpReq = http.Request
)

func modePaused() state.Mode {
	by := "dashboard"
	return state.Mode{Mode: app.ModePaused, Previous: app.ModeAssist, PausedBy: &by}
}
