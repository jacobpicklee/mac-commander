package discord

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/state"
)

const cmdChan = "700000000000000001"

func ixCmd(user, ch, name string, opts map[string]any) *Interaction {
	ix := &Interaction{ID: "9001", Token: "tok", Type: 2, GuildID: tGuild, ChannelID: ch}
	ix.Member = &struct {
		User User `json:"user"`
	}{User{ID: user}}
	ix.Data.Name = name
	for k, v := range opts {
		raw, _ := json.Marshal(v)
		ix.Data.Options = append(ix.Data.Options, struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		}{k, raw})
	}
	return ix
}

type cbBody struct {
	Type int `json:"type"`
	Data struct {
		Content    string `json:"content"`
		Flags      int    `json:"flags"`
		Embeds     []Embed
		Components []struct {
			Components []struct {
				CustomID string `json:"custom_id"`
				Label    string `json:"label"`
			} `json:"components"`
		} `json:"components"`
	} `json:"data"`
}

func callbacks(w *world) []cbBody {
	var out []cbBody
	for _, c := range w.callsOf("POST", "/interactions/") {
		var b cbBody
		_ = json.Unmarshal(c.Body, &b)
		out = append(out, b)
	}
	return out
}

func newCmdBot(t *testing.T) (*Bot, *world, *fakeBrain) {
	w := newWorld(t)
	d := newDeps(t)
	br := &fakeBrain{}
	return readyBot(t, w, d, br, cmdChan), w, br
}

func TestSlashStatusAndTop(t *testing.T) {
	b, w, _ := newCmdBot(t)
	ctx := context.Background()
	var m state.Metrics
	m.Headline = state.Headline{Status: "ok", Text: "All normal"}
	m.CPU.Total = 12
	m.Mem.Used, m.Mem.Total, m.Mem.Pressure = 8<<30, 16<<30, "normal"
	m.Disk.Free = 100 << 30
	b.d.State.SetMetrics(m)
	prot := "compAIny server"
	b.d.State.SetProcs([]state.Proc{
		{PID: 1, Name: "idle`proc", CPU: 1, Mem: 10 << 20},
		{PID: 2, Name: "bun", CPU: 50, Mem: 100 << 20, Protected: &prot},
		{PID: 3, Name: "big", CPU: 5, Mem: 3 << 30},
	}, time.Now())

	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "status", nil))
	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "top", map[string]any{"sort": "memory", "limit": 2}))
	cbs := callbacks(w)
	if len(cbs) != 2 {
		t.Fatalf("callbacks = %d", len(cbs))
	}
	st := cbs[0]
	if st.Type != 4 || st.Data.Flags != 64 || len(st.Data.Embeds) != 1 || st.Data.Embeds[0].Description != "All normal" {
		t.Errorf("status = %+v", st)
	}
	fields := map[string]string{}
	for _, f := range st.Data.Embeds[0].Fields {
		fields[f.Name] = f.Value
	}
	if fields["Mode"] != "Assist" || fields["CPU"] != "12%" || !strings.Contains(fields["Memory"], "pressure normal") {
		t.Errorf("fields = %v", fields)
	}
	top := cbs[1].Data.Content
	if !strings.Contains(top, "big") || !strings.Contains(top, "bun*") || strings.Contains(top, "idle") || !strings.Contains(top, "* protected") {
		t.Errorf("top = %q", top)
	}
	if strings.Index(top, "big") > strings.Index(top, "bun") {
		t.Error("memory sort puts the biggest first")
	}
}

func TestSlashOwnerAndChannelGate(t *testing.T) {
	b, w, _ := newCmdBot(t)
	ctx := context.Background()
	b.handleInteraction(ctx, ixCmd("4242", cmdChan, "status", nil)) // not the owner
	if len(w.calls) != 0 {
		t.Errorf("a non-owner command made %d REST calls", len(w.calls))
	}
	other := ixCmd(tOwner, "700000000000000555", "status", nil)
	b.handleInteraction(ctx, other)
	cbs := callbacks(w)
	if len(cbs) != 1 || !strings.Contains(cbs[0].Data.Content, "Use this in #mac-commander") || cbs[0].Data.Flags != 64 {
		t.Errorf("other channel = %+v", cbs)
	}
	wrongGuild := ixCmd(tOwner, cmdChan, "status", nil)
	wrongGuild.GuildID = "1"
	n := len(w.calls)
	b.handleInteraction(ctx, wrongGuild)
	if len(w.calls) != n {
		t.Error("another guild got an answer")
	}
	// A command in a thread of our channel works.
	th := ixCmd(tOwner, "800000000000000001", "status", nil)
	th.Channel.ParentID = cmdChan
	b.handleInteraction(ctx, th)
	if cbs := callbacks(w); len(cbs) != 2 || cbs[1].Type != 4 {
		t.Errorf("thread command = %+v", cbs)
	}
}

func TestSlashModeRejectsAutopilot(t *testing.T) {
	b, w, _ := newCmdBot(t)
	ctx := context.Background()
	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "mode", map[string]any{"level": "autopilot"}))
	if m := b.d.State.Mode().Mode; m != app.ModeAssist {
		t.Errorf("mode = %s after a forged autopilot", m)
	}
	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "mode", map[string]any{"level": "observe"}))
	if m := b.d.State.Mode(); m.Mode != app.ModeObserve || m.By != "discord" {
		t.Errorf("mode = %+v", m)
	}
	cbs := callbacks(w)
	if !strings.Contains(cbs[0].Data.Content, "dashboard-only") || cbs[1].Data.Content != "Mode is now Observe." {
		t.Errorf("replies = %q / %q", cbs[0].Data.Content, cbs[1].Data.Content)
	}
}

func TestSlashPauseResumeNeedsConfirm(t *testing.T) {
	b, w, _ := newCmdBot(t)
	ctx := context.Background()
	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "pause", nil))
	if !app.Paused(b.d) {
		t.Fatal("not paused")
	}
	if cbs := callbacks(w); cbs[0].Data.Flags != 0 || !strings.HasPrefix(cbs[0].Data.Content, "Paused.") {
		t.Errorf("pause reply = %+v", cbs[0])
	}
	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "resume", nil))
	if !app.Paused(b.d) {
		t.Fatal("/resume alone resumed; it needs the confirm tap")
	}
	cbs := callbacks(w)
	row := cbs[1].Data.Components[0].Components
	if len(row) != 2 || row[0].Label != "Resume" {
		t.Fatalf("components = %+v", cbs[1].Data.Components)
	}
	cid, err := ParseCustomID(row[0].CustomID)
	if err != nil || cid.Kind != KindConfirm || cid.Action != "resume" {
		t.Fatalf("custom_id = %q %v", row[0].CustomID, err)
	}
	press := ixCmd(tOwner, cmdChan, "", nil)
	press.Type, press.Data.CustomID = 3, row[0].CustomID
	b.handleInteraction(ctx, press)
	if app.Paused(b.d) {
		t.Error("still paused after the confirm")
	}
	// Garbage and old-scheme ids get a one-line answer and change nothing.
	for _, id := range []string{"junk", "mc2:apr:apr_x:1:ok", "mc1:apr:apr_01JH6W8Q3K2M9T4V7XN5B0CDEF:3:ok"} {
		p := ixCmd(tOwner, cmdChan, "", nil)
		p.Type, p.Data.CustomID = 3, id
		b.handleInteraction(ctx, p)
	}
	all := callbacks(w)
	if !strings.Contains(all[len(all)-2].Data.Content, "older version") || !strings.Contains(all[len(all)-1].Data.Content, "isn't available yet") {
		t.Errorf("tail = %q / %q", all[len(all)-2].Data.Content, all[len(all)-1].Data.Content)
	}
}

func TestSlashStopNewAndNotYet(t *testing.T) {
	b, w, br := newCmdBot(t)
	ctx := context.Background()
	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "stop", nil))
	if br.stops != 1 {
		t.Errorf("stops = %d", br.stops)
	}
	cbs := callbacks(w)
	if cbs[0].Type != 5 || cbs[0].Data.Flags != 64 {
		t.Errorf("stop must defer, ephemeral: %+v", cbs[0])
	}
	if n := len(w.callsOf("PATCH", "/webhooks/")); n != 1 {
		t.Errorf("edit original calls = %d", n)
	}
	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "new", nil))
	if br.news != 1 {
		t.Errorf("new sessions = %d", br.news)
	}
	th := ixCmd(tOwner, "800000000000000001", "new", nil)
	th.Channel.ParentID = cmdChan
	b.handleInteraction(ctx, th)
	if br.news != 1 {
		t.Error("/new in a thread must not reset the channel chat")
	}
	for _, name := range []string{"storage", "incidents", "diagnose", "clean"} {
		b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, name, nil))
	}
	cbs = callbacks(w)
	for _, c := range cbs[len(cbs)-4:] {
		if !strings.Contains(c.Data.Content, "isn't available yet") {
			t.Errorf("reply = %q", c.Data.Content)
		}
	}
	b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "screenshot", nil))
	if c := callbacks(w); !strings.Contains(c[len(c)-1].Data.Content, "dashboard-only") {
		t.Errorf("screenshot = %q", c[len(c)-1].Data.Content)
	}
}

func TestSlashSecretOptionRefused(t *testing.T) {
	b, w, br := newCmdBot(t)
	b.handleInteraction(context.Background(), ixCmd(tOwner, cmdChan, "diagnose", map[string]any{"question": "password is hunter2hunter"}))
	if c := callbacks(w); len(c) != 1 || !strings.Contains(c[0].Data.Content, "looked like a secret") {
		t.Errorf("reply = %+v", c)
	}
	_ = br
}

func TestAutocompleteAnswersEmpty(t *testing.T) {
	b, w, _ := newCmdBot(t)
	ix := ixCmd(tOwner, cmdChan, "diagnose", nil)
	ix.Type = 4
	b.handleInteraction(context.Background(), ix)
	if c := callbacks(w); len(c) != 1 || c[0].Type != 8 {
		t.Errorf("autocomplete = %+v", c)
	}
}

func TestCommandDefinitions(t *testing.T) {
	defs := commandDefs()
	if len(defs) != 12 {
		t.Errorf("commands = %d, want 12", len(defs))
	}
	for _, d := range defs {
		if d["default_member_permissions"] != "0" || d["type"] != 1 {
			t.Errorf("%v: guild-only, hidden by default", d["name"])
		}
	}
	raw, _ := json.Marshal(defs)
	if !strings.Contains(string(raw), `"contexts":[0]`) || !strings.Contains(string(raw), `"integration_types":[0]`) {
		t.Error("contexts / integration_types missing")
	}
	if strings.Contains(string(raw), "autopilot") {
		t.Error("/mode must not offer autopilot")
	}
}
