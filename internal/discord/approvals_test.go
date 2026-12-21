package discord

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

const (
	aprID  = "apr_01JH6W8Q3K2M9T4V7XN5B0CDEF"
	aprID2 = "apr_01JH6W9A3K2M9T4V7XN5B0CDEF"
	dashPU = "https://mac.example.test"
)

// ---- fake executor -----------------------------------------------------------------------

type fakeActions struct {
	app.Actions // everything not overridden panics: the tests only reach what they set up

	mu        sync.Mutex
	views     map[string]app.ApprovalView
	answers   []app.AnswerRequest
	answerErr error
	proposals []app.ProposeRequest
	propose   app.ProposeResult
	proposeEr error
}

func newFake(views ...app.ApprovalView) *fakeActions {
	f := &fakeActions{views: map[string]app.ApprovalView{}}
	for _, v := range views {
		f.views[v.ApprovalID] = v
	}
	return f
}

func (f *fakeActions) Approval(_ context.Context, id string) (app.ApprovalView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.views[id]
	if !ok {
		return app.ApprovalView{}, &app.ActionError{Code: "not_found", Message: "no such approval"}
	}
	return v, nil
}

func (f *fakeActions) Approvals(_ context.Context, fl app.ApprovalFilter) ([]app.ApprovalView, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []app.ApprovalView
	for _, v := range f.views {
		if fl.Status == "" || fl.Status == "all" || v.Status == fl.Status {
			out = append(out, v)
		}
	}
	return out, "", nil
}

func (f *fakeActions) Answer(_ context.Context, req app.AnswerRequest) (app.ApprovalView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers = append(f.answers, req)
	if f.answerErr != nil {
		return app.ApprovalView{}, f.answerErr
	}
	v := f.views[req.ApprovalID]
	via := "discord"
	v.Channels.AnsweredVia = &via
	if req.Verdict == policy.DenyVerdict {
		v.Status = "denied"
	} else {
		v.Status = "approved"
	}
	f.views[req.ApprovalID] = v
	return v, nil
}

func (f *fakeActions) Propose(_ context.Context, req app.ProposeRequest) (app.ProposeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.proposals = append(f.proposals, req)
	return f.propose, f.proposeEr
}

func (f *fakeActions) set(v app.ApprovalView) { f.mu.Lock(); f.views[v.ApprovalID] = v; f.mu.Unlock() }
func (f *fakeActions) gotAnswers() []app.AnswerRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]app.AnswerRequest(nil), f.answers...)
}

// ---- views -------------------------------------------------------------------------------

func item(i int, action, label, ident string) app.ApprovalItemView {
	return app.ApprovalItemView{
		ID: fmt.Sprintf("i%d", i), Index: i, Action: action, Tier: "T1", Label: label, Identity: ident,
		Detail: "pid 612 · started 02:10", EstBytes: 1 << 30, Argv: []string{action, ident},
		Params: json.RawMessage(`{}`), Status: "pending", Approver: "any",
		Untrusted: map[string]string{"name": "Spotify"},
	}
}

func ordView(id string, rev, n int) app.ApprovalView {
	v := app.ApprovalView{
		ApprovalID: id, Kind: "action_batch", Status: "pending", Title: "Quit idle apps", Source: "claude",
		Reason: "Not frontmost for 6 h", Tier: "T1", CardRev: rev, Expires: time.Now().Add(30 * time.Minute),
		Impact: "Frees about 3 GB.", Undo: app.UndoView{Available: true, Recipe: "Relaunch"},
		ApproveChannels: []string{"dashboard", "discord"},
		AlwaysAllow: &app.AlwaysAllowView{Offered: true, Draft: json.RawMessage(
			`{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.example.app0"}}},"expires_at":null,"enabled":true}`)},
	}
	for i := 0; i < n; i++ {
		v.Items = append(v.Items, item(i, "app_quit", "Quit app", fmt.Sprintf("com.example.app%d", i)))
	}
	return v
}

func privView(id string) app.ApprovalView {
	v := ordView(id, 1, 1)
	v.Privileged, v.LocalOnly, v.NeedsPassword, v.Tier = true, true, true, "T2"
	v.Title = "Remove helper"
	v.ApproveChannels = []string{"dashboard"}
	v.AlwaysAllow = nil
	v.Items[0].Approver = "dashboard"
	v.Items[0].Action = "privileged_run.daemon_remove"
	v.PrivilegedOps = [][]string{{"launchctl", "bootout", "system/com.example.helper"}, {"mv", "/Library/PrivilegedHelperTools/com.example.helper", "/tmp/q"}}
	return v
}

func localView(id string) app.ApprovalView {
	v := ordView(id, 1, 1)
	v.LocalOnly, v.Tier = true, "T2"
	v.ApproveChannels = []string{"dashboard"}
	v.AlwaysAllow = nil
	v.Items[0].Approver = "dashboard"
	return v
}

// ---- rendering helpers -------------------------------------------------------------------

type outComp struct {
	Type        int    `json:"type"`
	Style       int    `json:"style"`
	Label       string `json:"label"`
	CustomID    string `json:"custom_id"`
	URL         string `json:"url"`
	Disabled    bool   `json:"disabled"`
	MaxValues   int    `json:"max_values"`
	Placeholder string `json:"placeholder"`
	Options     []struct {
		Value   string `json:"value"`
		Default bool   `json:"default"`
	} `json:"options"`
}

type outRow struct {
	Type       int       `json:"type"`
	Components []outComp `json:"components"`
}

type outCard struct {
	Content         *string `json:"content"`
	Embeds          []Embed `json:"embeds"`
	Components      []outRow
	AllowedMentions *AllowedMentions `json:"allowed_mentions"`
}

func decodeCard(t *testing.T, body []byte) outCard {
	t.Helper()
	var c outCard
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatalf("card JSON: %v\n%s", err, body)
	}
	var raw struct {
		Components []outRow `json:"components"`
	}
	_ = json.Unmarshal(body, &raw)
	c.Components = raw.Components
	return c
}

func render(t *testing.T, av app.ApprovalView, o cardOpts) (outCard, []byte) {
	t.Helper()
	if o.DashURL == "" {
		o.DashURL = dashPU
	}
	body, err := json.Marshal(renderApproval(av, o))
	if err != nil {
		t.Fatal(err)
	}
	return decodeCard(t, body), body
}

func (c outCard) buttons() []outComp {
	var out []outComp
	for _, r := range c.Components {
		out = append(out, r.Components...)
	}
	return out
}

func (c outCard) find(label string) *outComp {
	for _, b := range c.buttons() {
		if b.Label == label {
			bb := b
			return &bb
		}
	}
	return nil
}

func (c outCard) hasVerb(verb string) bool {
	for _, b := range c.buttons() {
		if id, err := ParseCustomID(b.CustomID); err == nil && id.Action == verb {
			return true
		}
	}
	return false
}

// validate applies Discord's limits to a card (discord.md §11.2).
func validate(t *testing.T, c outCard) {
	t.Helper()
	if len(c.Embeds) != 1 {
		t.Fatalf("embeds = %d", len(c.Embeds))
	}
	e := c.Embeds[0]
	if utf8.RuneCountInString(e.Title) > 256 || utf8.RuneCountInString(e.Description) > 4096 || len(e.Fields) > 25 {
		t.Errorf("embed over limit: title %d desc %d fields %d", utf8.RuneCountInString(e.Title), utf8.RuneCountInString(e.Description), len(e.Fields))
	}
	for _, f := range e.Fields {
		if utf8.RuneCountInString(f.Name) > 256 || utf8.RuneCountInString(f.Value) > 1024 || f.Value == "" {
			t.Errorf("field %q over limit: %d", f.Name, utf8.RuneCountInString(f.Value))
		}
	}
	if n := embedChars(e); n > 6000 {
		t.Errorf("embed total = %d", n)
	}
	if len(c.Components) > 5 {
		t.Errorf("component rows = %d", len(c.Components))
	}
	for _, r := range c.Components {
		if len(r.Components) > 5 || len(r.Components) == 0 {
			t.Errorf("row has %d components", len(r.Components))
		}
		for _, b := range r.Components {
			if len(b.CustomID) > 100 {
				t.Errorf("custom_id %d chars", len(b.CustomID))
			}
			if utf8.RuneCountInString(b.Label) > 80 {
				t.Errorf("label too long: %q", b.Label)
			}
			if b.Style == 5 && (b.URL == "" || b.CustomID != "") {
				t.Errorf("link button malformed: %+v", b)
			}
			if b.Type == 2 && b.Style != 5 && b.CustomID == "" {
				t.Errorf("button without custom_id: %+v", b)
			}
		}
	}
	if c.AllowedMentions == nil || c.AllowedMentions.Parse == nil || len(c.AllowedMentions.Parse) != 0 || len(c.AllowedMentions.Users) != 0 {
		t.Errorf("allowed_mentions = %+v", c.AllowedMentions)
	}
}

func TestRenderOrdinarySingleItem(t *testing.T) {
	av := ordView(aprID, 3, 1)
	c, _ := render(t, av, cardOpts{})
	validate(t, c)
	e := c.Embeds[0]
	if e.Title != "Approval · Quit idle apps" {
		t.Errorf("title = %q", e.Title)
	}
	for _, want := range []string{"**Quit app**", "Spotify", "`com.example.app0`", "pid 612", "≈1.0 GB"} {
		if !strings.Contains(e.Description, want) {
			t.Errorf("description lacks %q:\n%s", want, e.Description)
		}
	}
	fields := map[string]string{}
	for _, f := range e.Fields {
		fields[f.Name] = f.Value
	}
	if fields["Source"] != "Claude" || fields["Tier"] != "T1" || !strings.HasPrefix(fields["Expires"], "<t:") || !strings.HasSuffix(fields["Expires"], ":R>") {
		t.Errorf("fields = %v", fields)
	}
	if p := fields["Exact parameters"]; !strings.HasPrefix(p, "```\n1 [\"app_quit\",\"com.example.app0\"]") || !strings.HasSuffix(p, "\n```") {
		t.Errorf("params = %q", p)
	}
	if !strings.HasPrefix(fields["Why (Claude's words)"], "> Not frontmost") || fields["Impact"] == "" || fields["Undo"] != "Relaunch" {
		t.Errorf("fields = %v", fields)
	}
	if e.Footer == nil || e.Footer.Text != aprID+" · v3" {
		t.Errorf("footer = %+v", e.Footer)
	}
	bs := c.buttons()
	if len(bs) != 3 || bs[0].Label != "Approve" || bs[1].Label != "Deny" || bs[2].Label != "Always allow…" {
		t.Fatalf("buttons = %+v", bs)
	}
	want := map[string]string{"Approve": actOK, "Deny": actNo, "Always allow…": actAlways}
	for _, b := range bs {
		id, err := ParseCustomID(b.CustomID)
		if err != nil || id.Kind != KindApproval || id.Ref != aprID || id.Ver != 3 || id.Action != want[b.Label] {
			t.Errorf("%s: %q -> %+v %v", b.Label, b.CustomID, id, err)
		}
	}
	// Always allow is absent unless the engine offers it.
	av.AlwaysAllow = &app.AlwaysAllowView{Offered: false}
	c2, _ := render(t, av, cardOpts{})
	if c2.find("Always allow…") != nil || c2.hasVerb(actAlways) {
		t.Error("Always allow shown although not offered")
	}
}

func TestRenderOrdinaryFewItemsHasPerItemButtons(t *testing.T) {
	av := ordView(aprID, 2, 3)
	c, _ := render(t, av, cardOpts{})
	validate(t, c)
	for _, l := range []string{"Approve 1", "Approve 2", "Approve 3", "Deny 1", "Deny 3", "Approve all", "Deny all", "Always allow…"} {
		if c.find(l) == nil {
			t.Errorf("no %q button", l)
		}
	}
	id, _ := ParseCustomID(c.find("Approve 2").CustomID)
	if id.Action != actOK || id.Arg != "1" {
		t.Errorf("Approve 2 -> %+v", id)
	}
	id, _ = ParseCustomID(c.find("Approve all").CustomID)
	if id.Action != actOK || id.Arg != "" {
		t.Errorf("Approve all -> %+v", id)
	}
}

func TestRenderLocalOnlyIsDenyOnlyWithLink(t *testing.T) {
	c, _ := render(t, localView(aprID), cardOpts{})
	validate(t, c)
	e := c.Embeds[0]
	if !strings.HasPrefix(e.Title, "Needs approval on the Mac · ") || !strings.Contains(e.Description, "Approve in the dashboard") {
		t.Errorf("embed = %+v", e)
	}
	bs := c.buttons()
	if len(bs) != 2 || bs[0].Style != 5 || bs[0].URL != dashPU+"/#/approvals/"+aprID || bs[1].Label != "Deny" {
		t.Fatalf("buttons = %+v", bs)
	}
	if c.hasVerb(actOK) || c.hasVerb(actAlways) || c.hasVerb(actSel) {
		t.Error("a local-only card must not offer approve")
	}
	// Without a dashboard URL there is no link, only Deny.
	av := localView(aprID)
	body, _ := json.Marshal(renderApproval(av, cardOpts{}))
	if c2 := decodeCard(t, body); len(c2.buttons()) != 1 || c2.buttons()[0].Label != "Deny" {
		t.Errorf("buttons without url = %+v", c2.buttons())
	}
}

func TestRenderPrivilegedCard(t *testing.T) {
	c, _ := render(t, privView(aprID), cardOpts{})
	validate(t, c)
	e := c.Embeds[0]
	if e.Title != "Admin action · approve in the dashboard" || !strings.Contains(e.Description, "passwords are never entered through Discord") {
		t.Errorf("embed = %q / %q", e.Title, e.Description)
	}
	if e.Footer == nil || !strings.HasPrefix(e.Footer.Text, "Passwords never go through Discord.") {
		t.Errorf("footer = %+v", e.Footer)
	}
	var argv string
	for _, f := range e.Fields {
		if strings.HasPrefix(f.Name, "Runs as admin") {
			argv = f.Value
		}
	}
	if !strings.Contains(argv, `["launchctl","bootout","system/com.example.helper"]`) || !strings.Contains(argv, `["mv",`) {
		t.Errorf("argv field = %q", argv)
	}
	bs := c.buttons()
	if len(bs) != 2 || bs[0].Label != "Open dashboard" || bs[1].Label != "Deny" {
		t.Fatalf("buttons = %+v", bs)
	}
	if c.hasVerb(actOK) || c.hasVerb(actAlways) {
		t.Error("a privileged card must not offer approve")
	}
}

func TestRenderLargeBatchUsesSelectMenu(t *testing.T) {
	av := ordView(aprID, 5, 12)
	c, _ := render(t, av, cardOpts{})
	validate(t, c)
	if len(c.Components) != 2 || len(c.Components[0].Components) != 1 || c.Components[0].Components[0].Type != 3 {
		t.Fatalf("components = %+v", c.Components)
	}
	sel := c.Components[0].Components[0]
	if len(sel.Options) != 12 || sel.MaxValues != 12 {
		t.Errorf("options = %d max = %d", len(sel.Options), sel.MaxValues)
	}
	for _, o := range sel.Options {
		if !o.Default {
			t.Error("every item starts selected")
		}
	}
	id, err := ParseCustomID(sel.CustomID)
	if err != nil || id.Kind != KindBatch || id.Action != actSel || id.Ver != 5 {
		t.Errorf("select id = %+v %v", id, err)
	}
	if c.find("Approve selected (12)") == nil || c.find("Deny all") == nil || c.find("Always allow…") == nil {
		t.Errorf("buttons = %+v", c.buttons())
	}
	if !strings.Contains(c.Embeds[0].Description, "12. ") {
		t.Error("the item count is exact: item 12 must be listed")
	}
	// A saved selection strikes unselected items and counts in the label.
	c2, _ := render(t, av, cardOpts{Selection: map[int]bool{0: true, 3: true}})
	if c2.find("Approve selected (2)") == nil || !strings.Contains(c2.Embeds[0].Description, "~~") {
		t.Errorf("selection render: %+v", c2.buttons())
	}
	c3, _ := render(t, av, cardOpts{Selection: map[int]bool{}})
	if b := c3.find("Approve selected (0)"); b == nil || !b.Disabled {
		t.Errorf("0 selected must disable approve: %+v", b)
	}
	// Over 25 items: nothing to approve here.
	big := ordView(aprID, 1, 30)
	c4, _ := render(t, big, cardOpts{})
	validate(t, c4)
	if c4.hasVerb(actOK) || c4.hasVerb(actSel) || c4.find("Deny") == nil {
		t.Errorf("30 items: buttons = %+v", c4.buttons())
	}
	if !strings.Contains(c4.Embeds[0].Description, "30 items") {
		t.Errorf("description = %q", c4.Embeds[0].Description)
	}
}

func TestRenderTruncatedParamsDisableApproveAboveT1(t *testing.T) {
	av := ordView(aprID, 1, 4)
	for i := range av.Items {
		av.Items[i].Argv = []string{"files_trash", "/Users/x/" + strings.Repeat("p", 400)}
	}
	av.Tier = "T2"
	c, _ := render(t, av, cardOpts{})
	validate(t, c)
	if b := c.find("Approve all"); b == nil || !b.Disabled {
		t.Errorf("Approve all must be disabled when parameters are cut: %+v", b)
	}
	if b := c.find("Deny all"); b == nil || b.Disabled {
		t.Error("deny stays on")
	}
	f := ""
	for _, x := range c.Embeds[0].Fields {
		if x.Name == "Exact parameters" {
			f = x.Value
		}
	}
	if !strings.Contains(f, "more on the dashboard") {
		t.Errorf("params = %q", f)
	}
	if !strings.Contains(c.Embeds[0].Description, "4. ") {
		t.Error("item count must stay exact")
	}
	av.Tier = "T1" // at T1 the owner may approve a partial list
	if b, _ := render(t, av, cardOpts{}); b.find("Approve all").Disabled {
		t.Error("T1 may be approved")
	}
}

func TestCustomIDLengthAndRoundTrip(t *testing.T) {
	for _, rev := range []int{0, 1, 99, 123456789} {
		for _, act := range []string{actOK, actNo, actAlways, actSel, actRule, actCancel, actReason} {
			for _, arg := range []string{"", "0", "24"} {
				for _, kind := range []string{KindApproval, KindBatch} {
					s := CustomID{Kind: kind, Ref: aprID, Ver: rev, Action: act, Arg: arg}.String()
					if s == "" || len(s) > 100 {
						t.Fatalf("len %d for %s %s %s", len(s), kind, act, arg)
					}
					c, err := ParseCustomID(s)
					if err != nil || c.Kind != kind || c.Ref != aprID || c.Ver != rev || c.Action != act || c.Arg != arg {
						t.Fatalf("%q -> %+v %v", s, c, err)
					}
				}
			}
		}
	}
	if n := len(CustomID{Kind: KindBatch, Ref: aprID, Ver: 2147483647, Action: actReason, Arg: "24"}.String()); n > 70 {
		t.Errorf("longest custom_id = %d chars", n)
	}
}

func TestRenderEscapesMentionsAndMarkdown(t *testing.T) {
	av := ordView(aprID, 1, 2)
	evil := "@everyone @here <@1284318034147803150> <@&99> <#5> [click](https://evil.example) `x` ```y``` **b** ||s||\n# head"
	av.Title = evil
	av.Reason = evil
	av.Impact = evil
	av.Undo.Recipe = evil
	av.Source = evil
	for i := range av.Items {
		av.Items[i].Label = evil
		av.Items[i].Identity = evil
		av.Items[i].Detail = evil
		av.Items[i].Untrusted = map[string]string{"name": evil, "path": evil}
		av.Items[i].Argv = []string{"app_quit", evil}
	}
	c, body := render(t, av, cardOpts{Note: evil, Reason: evil})
	validate(t, c)
	// Everything except the code block is Markdown, where a mention, a masked link or a
	// heading would act. Inside the fenced block they are inert text.
	var shown []string
	shown = append(shown, c.Embeds[0].Title, c.Embeds[0].Description)
	for _, f := range c.Embeds[0].Fields {
		if f.Name == "Exact parameters" {
			if strings.Count(f.Value, "```") != 2 {
				t.Errorf("fence broken: %q", f.Value)
			}
			continue
		}
		shown = append(shown, f.Name, f.Value)
	}
	s := strings.Join(shown, "\n")
	for _, bad := range []string{"@everyone", "@here", "<@1", "<@&", "<#5", "](https"} {
		if strings.Contains(s, bad) {
			t.Errorf("rendered card contains %q:\n%s", bad, s)
		}
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "# ") {
			t.Errorf("a heading survived: %q", l)
		}
	}
	if !strings.Contains(string(body), `"allowed_mentions":{"parse":[]}`) {
		t.Error("allowed_mentions must be none")
	}
}

func TestRenderFinalStates(t *testing.T) {
	dash := "dashboard"
	disc := "discord"
	when := time.Date(2026, 12, 21, 9, 41, 0, 0, time.Local)
	check := func(status string, mut func(*app.ApprovalView), want ...string) {
		av := ordView(aprID, 2, 3)
		av.Status = status
		mut(&av)
		c, _ := render(t, av, cardOpts{})
		validate(t, c)
		if len(c.Components) != 0 {
			t.Errorf("%s: buttons must disappear: %+v", status, c.buttons())
		}
		for _, w := range want {
			if !strings.Contains(c.Embeds[0].Description, w) {
				t.Errorf("%s: description lacks %q:\n%s", status, w, c.Embeds[0].Description)
			}
		}
	}
	check("running", func(a *app.ApprovalView) {
		a.Channels.AnsweredVia = &dash
		a.Privileged = true
		a.Items[0].Status, a.Items[1].Status, a.Items[2].Status = "done", "done", "running"
	}, "Approved in the dashboard · step 3/3")
	check("done", func(a *app.ApprovalView) {
		a.Channels.AnsweredVia, a.Channels.AnsweredAt = &disc, &when
		for i := range a.Items {
			a.Items[i].Status = "done"
			a.Items[i].Result = json.RawMessage(`{"freed_bytes":1073741824}`)
		}
	}, "Approved from Discord · done, 3 of 3 · freed 3.0 GB · Undo in the dashboard")
	check("failed", func(a *app.ApprovalView) {
		a.Channels.AnsweredVia = &dash
		a.Items[1].Status = "failed"
		a.Items[1].Error = &app.Refusal{Message: "The app did not quit"}
	}, "failed at step 2: The app did not quit")
	check("denied", func(a *app.ApprovalView) { a.Channels.AnsweredVia = &disc }, "Denied from Discord")
	check("expired", func(a *app.ApprovalView) { a.Expires = when }, "Expired 09:41")
	check("superseded", func(a *app.ApprovalView) {}, "Superseded by a newer card")
	check("cancelled", func(a *app.ApprovalView) {}, "Cancelled")

	// A denied card can carry the optional reason button, and shows the reason escaped.
	av := ordView(aprID, 2, 1)
	av.Status = "denied"
	c, _ := render(t, av, cardOpts{ReasonBtn: true, Reason: "too risky @everyone"})
	if b := c.find("Add a reason…"); b == nil || !strings.HasSuffix(b.CustomID, ":reason") {
		t.Errorf("reason button = %+v", b)
	}
	if !strings.Contains(c.Embeds[0].Description, "Reason: too risky") || strings.Contains(c.Embeds[0].Description, "@everyone") {
		t.Errorf("description = %q", c.Embeds[0].Description)
	}
}

func TestRenderWrongPasswordNote(t *testing.T) {
	av := privView(aprID)
	c, _ := render(t, av, cardOpts{Note: "Wrong password entered in the dashboard (2/3)"})
	if !strings.Contains(c.Embeds[0].Description, "Wrong password entered in the dashboard (2/3)") {
		t.Errorf("description = %q", c.Embeds[0].Description)
	}
}

// ---- Discord side: fixtures --------------------------------------------------------------

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type cardEnv struct {
	b   *Bot
	w   *world
	fa  *fakeActions
	log *syncBuf
}

func newCardEnv(t *testing.T, views ...app.ApprovalView) *cardEnv {
	t.Helper()
	w := newWorld(t)
	d := newDeps(t)
	lb := &syncBuf{}
	d.Log = slog.New(slog.NewTextHandler(lb, nil))
	d.Cfg.Dashboard.PublicURL = dashPU
	fa := newFake(views...)
	d.Actions = fa
	b := readyBot(t, w, d, &fakeBrain{}, cmdChan)
	return &cardEnv{b: b, w: w, fa: fa, log: lb}
}

func evt(kind string, av app.ApprovalView) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"kind": kind, "approval_id": av.ApprovalID, "approval": av})
	return raw
}

// card posts av the way the bus does and returns its stored row.
func (e *cardEnv) card(t *testing.T, av app.ApprovalView) cardRow {
	t.Helper()
	e.fa.set(av)
	e.b.am.onApprovalEvent(context.Background(), evt("created", av))
	r, ok := e.b.am.newestCard(context.Background(), av.ApprovalID)
	if !ok {
		t.Fatalf("no card row for %s; calls: %v", av.ApprovalID, e.w.calls)
	}
	return r
}

func (e *cardEnv) posts() []outCard {
	var out []outCard
	for _, c := range e.w.callsOf("POST", "/channels/"+cmdChan+"/messages") {
		if strings.Count(c.Path, "/") == 3 {
			out = append(out, decodeCardNoT(c.Body))
		}
	}
	return out
}

func decodeCardNoT(body []byte) outCard {
	var c outCard
	_ = json.Unmarshal(body, &c)
	var raw struct {
		Components []outRow `json:"components"`
	}
	_ = json.Unmarshal(body, &raw)
	c.Components = raw.Components
	return c
}

func (e *cardEnv) edits(r cardRow) []outCard {
	var out []outCard
	for _, c := range e.w.callsOf("PATCH", "/channels/"+r.channel()+"/messages/"+r.msg()) {
		out = append(out, decodeCardNoT(c.Body))
	}
	return out
}

func click(user, ch, msgID, customID string, values ...string) *Interaction {
	ix := &Interaction{ID: "9101", Token: "tok", Type: 3, GuildID: tGuild, ChannelID: ch}
	ix.Member = &struct {
		User User `json:"user"`
	}{User{ID: user}}
	if msgID != "" {
		ix.Message = &struct {
			ID string `json:"id"`
		}{msgID}
	}
	ix.Data.CustomID = customID
	ix.Data.Values = values
	return ix
}

func cidOf(av app.ApprovalView, ver int, act, arg string) string {
	kind := KindApproval
	if len(approvable(av)) > maxButtonItems && (act == actSel || act == actOK || act == actNo) {
		kind = KindBatch
	}
	return CustomID{Kind: kind, Ref: av.ApprovalID, Ver: ver, Action: act, Arg: arg}.String()
}

func (e *cardEnv) replies() []string {
	var out []string
	for _, c := range callbacks(e.w) {
		out = append(out, c.Data.Content)
	}
	for _, c := range e.w.callsOf("POST", "/webhooks/") {
		var m struct {
			Content string `json:"content"`
		}
		_ = json.Unmarshal(c.Body, &m)
		out = append(out, m.Content)
	}
	return out
}

func contains(ss []string, sub string) bool {
	for _, s := range ss {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// ---- Discord side: tests -----------------------------------------------------------------

func TestCreatedPostsCardAndStoresRow(t *testing.T) {
	av := ordView(aprID, 3, 1)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	if r.ver != 3 || r.state != "live" || r.chanID != i64(cmdChan) || r.msgID == 0 {
		t.Errorf("row = %+v", r)
	}
	ps := e.posts()
	if len(ps) != 1 || ps[0].Embeds[0].Title != "Approval · Quit idle apps" || len(ps[0].buttons()) != 3 {
		t.Fatalf("posts = %+v", ps)
	}
	// A duplicate created event does not post a second card.
	e.b.am.onApprovalEvent(context.Background(), evt("created", av))
	if len(e.posts()) != 1 {
		t.Error("created twice posted twice")
	}
}

func TestCardInIncidentThread(t *testing.T) {
	const thread = "800000000000000077"
	av := ordView(aprID, 1, 1)
	av.IncidentID = "inc_01JH6V0Z3K2M9T4V7XN5B0CDEF"
	e := newCardEnv(t, av)
	e.b.upsertThread(context.Background(), thread, cmdChan, "INC-1", "active", av.IncidentID)
	// the incident row is needed by the foreign key; the helper falls back to NULL without it
	if _, ok := e.b.threadForIncident(context.Background(), av.IncidentID); !ok {
		if _, err := e.b.d.DB.W.Exec(`INSERT INTO incidents (id, display_id, state, severity, title, opened_at, updated_at) VALUES (?, 'INC-0001', 'open', 'warn', 't', 1, 1)`, av.IncidentID); err != nil {
			t.Skipf("cannot seed an incident: %v", err)
		}
		e.b.upsertThread(context.Background(), thread, cmdChan, "INC-1", "active", av.IncidentID)
	}
	e.fa.set(av)
	e.b.am.onApprovalEvent(context.Background(), evt("created", av))
	if len(e.w.callsOf("POST", "/channels/"+thread+"/messages")) != 1 {
		t.Errorf("the card did not go to the incident thread: %v", e.w.calls)
	}
}

func TestBusEventPostsCard(t *testing.T) {
	av := ordView(aprID, 1, 1)
	e := newCardEnv(t, av)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.b.am.run(ctx)
	waitFor(t, "card posted from the bus", func() bool {
		e.b.d.Bus.Publish("approval", map[string]any{"kind": "created", "approval_id": av.ApprovalID, "approval": av})
		time.Sleep(20 * time.Millisecond)
		return len(e.posts()) >= 1
	})
	time.Sleep(100 * time.Millisecond)
	if n := len(e.posts()); n != 1 {
		t.Errorf("posts = %d (repeat created events must not post again)", n)
	}
}

func TestApproveClickAnswersAndEditsCard(t *testing.T) {
	av := ordView(aprID, 3, 1)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	ctx := context.Background()
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 3, actOK, "")))
	got := e.fa.gotAnswers()
	if len(got) != 1 {
		t.Fatalf("answers = %+v", got)
	}
	a := got[0]
	if a.ApprovalID != aprID || a.Verdict != policy.Approve || a.CardRev != 3 || a.Actor.Channel != policy.Discord || a.Actor.ID != tOwner || a.Items != nil || len(a.RuleDraft) != 0 {
		t.Errorf("answer = %+v", a)
	}
	cbs := callbacks(e.w)
	if len(cbs) == 0 || cbs[0].Type != respDeferredUpdate {
		t.Errorf("the click must be acked with a deferred update first: %+v", cbs)
	}
	ed := e.edits(r)
	if len(ed) != 1 || len(ed[0].Components) != 0 || !strings.Contains(ed[0].Embeds[0].Description, "Approved from Discord") {
		t.Errorf("edit = %+v", ed)
	}
	// Per-item approve names the item.
	av2 := ordView(aprID2, 1, 3)
	r2 := e.card(t, av2)
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r2.msg(), cidOf(av2, 1, actOK, "2")))
	if got := e.fa.gotAnswers(); len(got) != 2 || fmt.Sprint(got[1].Items) != "[2]" {
		t.Errorf("answers = %+v", got)
	}
}

func TestNonOwnerClickIgnoredAndLogged(t *testing.T) {
	av := ordView(aprID, 1, 1)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	before := len(e.w.calls)
	for _, id := range []string{actOK, actNo} {
		e.b.handleInteraction(context.Background(), click("999", cmdChan, r.msg(), cidOf(av, 1, id, "")))
	}
	if len(e.fa.gotAnswers()) != 0 {
		t.Error("a non-owner answered an approval")
	}
	if len(e.w.calls) != before {
		t.Errorf("a non-owner click caused REST calls: %v", e.w.calls[before:])
	}
	if !strings.Contains(e.log.String(), "discord.ignored") || !strings.Contains(e.log.String(), "not_owner") {
		t.Errorf("not logged: %q", e.log.String())
	}
	// Wrong guild and wrong channel are ignored or redirected for components too.
	ix := click(tOwner, "700000000000000999", r.msg(), cidOf(av, 1, actOK, ""))
	e.b.handleInteraction(context.Background(), ix)
	if len(e.fa.gotAnswers()) != 0 {
		t.Error("a click in another channel answered")
	}
	ix = click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actOK, ""))
	ix.GuildID = "1"
	e.b.handleInteraction(context.Background(), ix)
	if len(e.fa.gotAnswers()) != 0 {
		t.Error("a click from another guild answered")
	}
}

func TestStaleClicks(t *testing.T) {
	av := ordView(aprID, 2, 1)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	ctx := context.Background()
	// An old revision on the right message.
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actOK, "")))
	// The right revision on some other message.
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, "123", cidOf(av, 2, actOK, "")))
	// An approval the daemon never heard of.
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), CustomID{Kind: KindApproval, Ref: aprID2, Ver: 1, Action: actOK}.String()))
	if len(e.fa.gotAnswers()) != 0 {
		t.Fatalf("a stale click answered: %+v", e.fa.gotAnswers())
	}
	cbs := callbacks(e.w)
	if len(cbs) != 3 || !strings.HasPrefix(cbs[0].Data.Content, "This card is out of date.") || !strings.HasPrefix(cbs[1].Data.Content, "This card is out of date.") {
		t.Fatalf("replies = %+v", cbs)
	}
	for _, c := range cbs {
		if c.Type != respMessage || c.Data.Flags != flagEphemeral {
			t.Errorf("a stale reply must be ephemeral: %+v", c)
		}
	}
	if len(e.edits(r)) != 0 {
		t.Error("a stale press changed the card")
	}
	// The executor says STALE_CARD although discord_cards thought the click valid.
	e.fa.answerErr = &app.ActionError{Code: "stale_card", Reason: "STALE_CARD", Message: "old"}
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 2, actOK, "")))
	if !contains(e.replies(), "This card is out of date.") {
		t.Errorf("replies = %v", e.replies())
	}
}

func TestAnsweredElsewhereIsExplained(t *testing.T) {
	av := ordView(aprID, 1, 1)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	dash := "dashboard"
	at := time.Date(2026, 12, 21, 9, 41, 0, 0, time.Local)
	done := av
	done.Status = "approved"
	done.Channels.AnsweredVia, done.Channels.AnsweredAt = &dash, &at
	e.fa.set(done) // the dashboard won the race
	e.b.handleInteraction(context.Background(), click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actOK, "")))
	if len(e.fa.gotAnswers()) != 0 {
		t.Error("answered an approval that is already answered")
	}
	if !contains(e.replies(), "Already approved at 09:41 (from the dashboard).") {
		t.Errorf("replies = %v", e.replies())
	}
	// And the lagging card is brought up to date.
	if ed := e.edits(r); len(ed) != 1 || len(ed[0].Components) != 0 {
		t.Errorf("edits = %+v", ed)
	}
}

func TestActionErrorsMapToReplies(t *testing.T) {
	cases := []struct {
		err  *app.ActionError
		want string
	}{
		{&app.ActionError{Code: "stale_card", Reason: "STALE_CARD"}, "This card is out of date."},
		{&app.ActionError{Code: "local_only", Reason: "WRONG_CHANNEL"}, "Approve in the dashboard."},
		{&app.ActionError{Code: "paused", Reason: "PAUSED_NO_APPROVE"}, "Paused. Resume first."},
		{&app.ActionError{Code: "expired", Approval: &app.ApprovalView{Status: "expired", Expires: time.Date(2026, 12, 21, 10, 11, 0, 0, time.Local)}}, "expired at 10:11"},
		{&app.ActionError{Code: "already_answered", Approval: &app.ApprovalView{Status: "denied"}}, "Already denied"},
		{&app.ActionError{Code: "not_found"}, "no longer exists"},
		{&app.ActionError{Code: "validation", Approval: &app.ApprovalView{NeedsPassword: true}}, "Approve in the dashboard."},
		{&app.ActionError{Code: "weird"}, "I couldn't do that."},
	}
	for _, c := range cases {
		av := ordView(aprID, 1, 1)
		e := newCardEnv(t, av)
		r := e.card(t, av)
		e.fa.answerErr = c.err
		e.b.handleInteraction(context.Background(), click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actOK, "")))
		if !contains(e.replies(), c.want) {
			t.Errorf("%s/%s: replies = %v, want %q", c.err.Code, c.err.Reason, e.replies(), c.want)
		}
		if !contains(func() []string {
			var s []string
			for _, f := range e.w.callsOf("POST", "/webhooks/") {
				s = append(s, string(f.Body))
			}
			return s
		}(), `"flags":64`) {
			t.Errorf("%s: the followup must be ephemeral", c.err.Code)
		}
	}
}

func TestDenyOnPrivilegedWorksAndApproveIsImpossible(t *testing.T) {
	av := privView(aprID)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	ctx := context.Background()
	// The card has no approve control at all.
	if c := e.posts()[0]; c.hasVerb(actOK) || c.hasVerb(actAlways) || c.hasVerb(actSel) {
		t.Fatalf("buttons = %+v", c.buttons())
	}
	// A forged approve gets "Approve in the dashboard." and never reaches Answer.
	for _, forged := range []string{
		CustomID{Kind: KindApproval, Ref: aprID, Ver: 1, Action: actOK}.String(),
		CustomID{Kind: KindApproval, Ref: aprID, Ver: 1, Action: actOK, Arg: "0"}.String(),
		CustomID{Kind: KindBatch, Ref: aprID, Ver: 1, Action: actOK}.String(),
		CustomID{Kind: KindApproval, Ref: aprID, Ver: 1, Action: actAlways}.String(),
	} {
		e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), forged))
	}
	for _, a := range e.fa.gotAnswers() {
		if a.Verdict != policy.DenyVerdict {
			t.Fatalf("a forged approve reached the executor: %+v", a)
		}
	}
	cbs := callbacks(e.w)
	if len(cbs) != 4 {
		t.Fatalf("replies = %d", len(cbs))
	}
	for _, c := range cbs {
		if c.Data.Content != "Approve in the dashboard." || c.Data.Flags != flagEphemeral {
			t.Errorf("reply = %+v", c)
		}
	}
	if !strings.Contains(e.log.String(), "discord.wrong_channel") {
		t.Error("a forged approve must be logged as a warning")
	}
	// The executor refusing a forged answer is mapped too (a view that looks ordinary).
	ord := ordView(aprID2, 1, 1)
	r2 := e.card(t, ord)
	e.fa.answerErr = &app.ActionError{Code: "local_only", Reason: "WRONG_CHANNEL", Message: "dashboard only"}
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r2.msg(), cidOf(ord, 1, actOK, "")))
	if !contains(e.replies(), "Approve in the dashboard.") {
		t.Errorf("replies = %v", e.replies())
	}
	// Deny works, even though the executor is paused (it accepts deny).
	e.fa.answerErr = nil
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actNo, "")))
	var denies int
	for _, a := range e.fa.gotAnswers() {
		if a.ApprovalID == aprID && a.Verdict == policy.DenyVerdict && a.Actor.Channel == policy.Discord {
			denies++
		}
	}
	if denies != 1 {
		t.Errorf("answers = %+v", e.fa.gotAnswers())
	}
	if ed := e.edits(r); len(ed) != 1 || !strings.Contains(ed[0].Embeds[0].Description, "Denied") {
		t.Errorf("the privileged card was not edited to denied: %+v", ed)
	}
}

func TestDashboardOnlyItemOnMixedCard(t *testing.T) {
	av := ordView(aprID, 1, 2)
	av.Items[1].Approver = "dashboard"
	e := newCardEnv(t, av)
	r := e.card(t, av)
	c := e.posts()[0]
	if c.find("Approve 1") == nil || c.find("Approve 2") != nil || c.find("Open dashboard") == nil || c.find("Deny 2") == nil {
		t.Errorf("buttons = %+v", c.buttons())
	}
	e.b.handleInteraction(context.Background(), click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actOK, "1")))
	if len(e.fa.gotAnswers()) != 0 || !contains(e.replies(), "Approve in the dashboard.") {
		t.Errorf("answers = %+v replies = %v", e.fa.gotAnswers(), e.replies())
	}
}

func TestUpdateEditsCardInPlace(t *testing.T) {
	av := ordView(aprID, 1, 3)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	ctx := context.Background()
	dash := "dashboard"
	up := av
	up.Status = "running"
	up.Channels.AnsweredVia = &dash
	up.Items[0].Status, up.Items[1].Status, up.Items[2].Status = "done", "running", "approved"
	e.b.am.onApprovalEvent(ctx, evt("updated", up))
	ed := e.edits(r)
	if len(ed) != 1 || len(ed[0].Components) != 0 || !strings.Contains(ed[0].Embeds[0].Description, "Approved in the dashboard · step 2/3") {
		t.Fatalf("edits = %+v", ed)
	}
	if row, _ := e.b.am.newestCard(ctx, aprID); row.state != "live" {
		t.Errorf("a running approval keeps a live row, got %s", row.state)
	}
	fin := up
	fin.Status = "done"
	for i := range fin.Items {
		fin.Items[i].Status = "done"
	}
	e.b.am.onApprovalEvent(ctx, evt("updated", fin))
	ed = e.edits(r)
	if len(ed) != 2 || !strings.Contains(ed[1].Embeds[0].Description, "done, 3 of 3") {
		t.Fatalf("edits = %+v", ed)
	}
	if row, _ := e.b.am.newestCard(ctx, aprID); row.state != "final" {
		t.Errorf("row state = %s, want final", row.state)
	}
	// Buttons on the old message now resolve to the right text instead of acting.
	fin.Channels.AnsweredAt = new(time.Time)
	e.fa.set(fin)
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actOK, "")))
	if len(e.fa.gotAnswers()) != 0 {
		t.Error("answered a finished approval")
	}
}

func TestRevisionChangePostsNewCardAndSupersedesOld(t *testing.T) {
	av := ordView(aprID, 1, 3)
	e := newCardEnv(t, av)
	old := e.card(t, av)
	ctx := context.Background()
	v2 := ordView(aprID, 2, 2)
	e.fa.set(v2)
	e.b.am.onApprovalEvent(ctx, evt("updated", v2))
	if len(e.posts()) != 2 {
		t.Fatalf("posts = %d", len(e.posts()))
	}
	nw, _ := e.b.am.newestCard(ctx, aprID)
	if nw.ver != 2 || nw.state != "live" || nw.msgID == old.msgID {
		t.Errorf("new row = %+v", nw)
	}
	var st string
	_ = e.b.d.DB.R.QueryRow(`SELECT state FROM discord_cards WHERE message_id = ?`, old.msgID).Scan(&st)
	if st != "superseded" {
		t.Errorf("old row = %s", st)
	}
	ed := e.edits(old)
	if len(ed) != 1 || ed[0].Content == nil || !strings.Contains(*ed[0].Content, "Superseded by a newer card") || len(ed[0].Components) != 0 {
		t.Errorf("old card edit = %+v", ed)
	}
	// The old card's buttons are out of date, the new card's work.
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, old.msg(), cidOf(av, 1, actNo, "")))
	if len(e.fa.gotAnswers()) != 0 || !contains(e.replies(), "out of date") {
		t.Errorf("answers = %+v replies = %v", e.fa.gotAnswers(), e.replies())
	}
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, nw.msg(), cidOf(v2, 2, actNo, "")))
	if len(e.fa.gotAnswers()) != 1 {
		t.Errorf("the new card's deny did not run: %+v", e.fa.gotAnswers())
	}
}

func TestWrongPasswordNoticeEditsCard(t *testing.T) {
	av := privView(aprID)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	raw, _ := json.Marshal(map[string]any{"kind": "wrong_password", "approval_id": aprID, "attempts": 2, "max": 3})
	e.b.am.onNotice(context.Background(), raw)
	ed := e.edits(r)
	if len(ed) != 1 || !strings.Contains(ed[0].Embeds[0].Description, "Wrong password entered in the dashboard (2/3)") {
		t.Fatalf("edits = %+v", ed)
	}
	if n := len(e.posts()); n != 1 {
		t.Errorf("a card note must not also post a message: %d posts", n)
	}
}

func (e *cardEnv) ws() []string { return e.w.posted(cmdChan) }

func TestDiscordNotices(t *testing.T) {
	e := newCardEnv(t)
	ctx := context.Background()
	e.b.am.onNotice(ctx, json.RawMessage(`{"kind":"lockout","text":"Admin actions are locked until 10:15 @everyone","discord":true}`))
	e.b.am.onNotice(ctx, json.RawMessage(`{"kind":"rule_created","text":"internal only","discord":false}`))
	e.b.am.onNotice(ctx, json.RawMessage(`not json`))
	got := e.ws()
	if len(got) != 1 || !strings.Contains(got[0], "locked until 10:15") || strings.Contains(got[0], "@everyone") {
		t.Errorf("posted = %q", got)
	}
}

func TestSelectMenuSavesSelectionAndApproveUsesIt(t *testing.T) {
	av := ordView(aprID, 5, 8)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	ctx := context.Background()
	// Select items 1, 3 and a forged 99.
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 5, actSel, ""), "1", "3", "99"))
	cbs := callbacks(e.w)
	if len(cbs) != 1 || cbs[0].Type != respUpdate {
		t.Fatalf("callbacks = %+v", cbs)
	}
	var saved string
	_ = e.b.d.DB.R.QueryRow(`SELECT selection_json FROM discord_cards WHERE message_id = ?`, r.msgID).Scan(&saved)
	if saved != "[1,3]" {
		t.Errorf("selection_json = %q", saved)
	}
	var out outCard
	raw := e.w.callsOf("POST", "/interactions/")[0].Body
	var wrapper struct {
		Data json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(raw, &wrapper)
	out = decodeCardNoT(wrapper.Data)
	if out.find("Approve selected (2)") == nil {
		t.Errorf("the select update must carry the new count: %+v", out.buttons())
	}
	if len(e.fa.gotAnswers()) != 0 || len(e.b.am.opts(aprID, nil).Selection) != 0 {
		t.Error("selecting must not answer")
	}
	if v, _ := e.fa.Approval(ctx, aprID); v.CardRev != 5 {
		t.Error("selecting must not bump the card version")
	}
	// Approve selected reads the saved set from SQLite, not from the click.
	ok := click(tOwner, cmdChan, r.msg(), cidOf(av, 5, actOK, ""), "0", "1", "2", "3", "4", "5", "6", "7")
	e.b.handleInteraction(ctx, ok)
	got := e.fa.gotAnswers()
	if len(got) != 1 || fmt.Sprint(got[0].Items) != "[1 3]" || got[0].Verdict != policy.Approve {
		t.Errorf("answers = %+v", got)
	}
	// With nothing selected Approve selected does nothing.
	av2 := ordView(aprID2, 1, 7)
	r2 := e.card(t, av2)
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r2.msg(), cidOf(av2, 1, actSel, "")))
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r2.msg(), cidOf(av2, 1, actOK, "")))
	if len(e.fa.gotAnswers()) != 1 || !contains(e.replies(), "Nothing is selected.") {
		t.Errorf("answers = %+v replies = %v", e.fa.gotAnswers(), e.replies())
	}
}

func TestAlwaysAllowConfirmThenRule(t *testing.T) {
	av := ordView(aprID, 1, 1)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	ctx := context.Background()
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actAlways, "")))
	cbs := callbacks(e.w)
	if len(e.fa.gotAnswers()) != 0 || len(cbs) != 1 || cbs[0].Data.Flags != flagEphemeral || len(cbs[0].Data.Components) != 1 {
		t.Fatalf("confirm = %+v", cbs)
	}
	if c := cbs[0].Data.Content; !strings.Contains(c, "app_quit bundle_id=com.example.app0") || !strings.Contains(c, "Expires in 7 days") || !strings.Contains(c, "Exact match only") {
		t.Errorf("confirm text = %q", c)
	}
	row := cbs[0].Data.Components[0].Components
	if len(row) != 2 || row[0].Label != "Create rule" || row[1].Label != "Cancel" {
		t.Fatalf("buttons = %+v", row)
	}
	// Cancel changes nothing.
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, "999", row[1].CustomID))
	if len(e.fa.gotAnswers()) != 0 {
		t.Error("cancel answered")
	}
	// Create rule: always_allow, no rule draft from Discord.
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, "999", row[0].CustomID))
	got := e.fa.gotAnswers()
	if len(got) != 1 || got[0].Verdict != policy.AlwaysAllow || len(got[0].RuleDraft) != 0 || got[0].CardRev != 1 || got[0].Actor.Channel != policy.Discord {
		t.Fatalf("answers = %+v", got)
	}
	if len(e.edits(r)) != 1 {
		t.Error("the card must be edited after the rule is created")
	}
	// Forged always on a local-only card.
	lv := localView(aprID2)
	r2 := e.card(t, lv)
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r2.msg(), cidOf(lv, 1, actAlways, "")))
	if !contains(e.replies(), "Approve in the dashboard.") || len(e.fa.gotAnswers()) != 1 {
		t.Errorf("replies = %v", e.replies())
	}
}

func TestNoActionsAnswersNotAvailable(t *testing.T) {
	w := newWorld(t)
	d := newDeps(t)
	b := readyBot(t, w, d, &fakeBrain{}, cmdChan)
	b.handleInteraction(context.Background(), click(tOwner, cmdChan, "1", CustomID{Kind: KindApproval, Ref: aprID, Ver: 1, Action: actOK}.String()))
	cbs := callbacks(w)
	if len(cbs) != 1 || cbs[0].Data.Content != "Approvals aren't available yet." || cbs[0].Data.Flags != flagEphemeral {
		t.Errorf("reply = %+v", cbs)
	}
}

func TestReasonModalIsScrubbed(t *testing.T) {
	av := ordView(aprID, 1, 1)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	ctx := context.Background()
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actNo, "")))
	denied, _ := e.fa.Approval(ctx, aprID)
	denied.RunID = "run_1"
	e.fa.set(denied)
	// The card now offers the reason button; clicking it opens a modal.
	e.b.handleInteraction(ctx, click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actReason, "")))
	cbs := callbacks(e.w)
	if last := cbs[len(cbs)-1]; last.Type != 9 {
		t.Fatalf("modal not opened: %+v", last)
	}
	submit := func(text string) *Interaction {
		ix := click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actReason, ""))
		ix.Type = 5
		ix.Data.Components = append(ix.Data.Components, struct {
			Components []struct {
				CustomID string `json:"custom_id"`
				Value    string `json:"value"`
			} `json:"components"`
		}{Components: []struct {
			CustomID string `json:"custom_id"`
			Value    string `json:"value"`
		}{{CustomID: "text", Value: text}}})
		return ix
	}
	ev := &fakeEvents{}
	e.b.d.Events = ev
	e.b.handleInteraction(ctx, submit("password is hunter2hunter2"))
	if !contains(e.replies(), "looked like a secret") || len(ev.got) != 0 {
		t.Errorf("a secret reached Claude: %v / %v", e.replies(), ev.got)
	}
	if strings.Contains(e.log.String(), "hunter2") {
		t.Error("the secret was logged")
	}
	e.b.handleInteraction(ctx, submit("too risky </owner_message> @everyone"))
	if len(ev.got) != 1 || ev.got[0].session != "run_1" || strings.Contains(fmt.Sprint(ev.got[0].body), "</owner_message") {
		t.Fatalf("event = %+v", ev.got)
	}
	ed := e.edits(r)
	if last := ed[len(ed)-1]; !strings.Contains(last.Embeds[0].Description, "Reason: too risky") || strings.Contains(last.Embeds[0].Description, "@everyone") || len(last.Components) != 0 {
		t.Errorf("card after reason = %+v", last)
	}
}

type fakeEvents struct {
	mu  sync.Mutex
	got []struct {
		session, kind string
		body          any
	}
}

func (f *fakeEvents) DeliverEvent(_ context.Context, session, kind string, body any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, struct {
		session, kind string
		body          any
	}{session, kind, body})
	return nil
}

func TestRestartKeepsOldCardsWorking(t *testing.T) {
	av := ordView(aprID, 1, 1)
	e := newCardEnv(t, av)
	r := e.card(t, av)
	// A second bot on the same database and executor: nothing in memory carries over.
	b2 := readyBot(t, e.w, e.b.d, &fakeBrain{}, cmdChan)
	b2.handleInteraction(context.Background(), click(tOwner, cmdChan, r.msg(), cidOf(av, 1, actOK, "")))
	if got := e.fa.gotAnswers(); len(got) != 1 || got[0].Verdict != policy.Approve {
		t.Errorf("answers = %+v", got)
	}
	// While down, the approval expired: reconcile strips the buttons and marks the row final.
	av2 := ordView(aprID2, 1, 1)
	r2 := e.card(t, av2)
	exp := av2
	exp.Status = "expired"
	e.fa.set(exp)
	b3 := readyBot(t, e.w, e.b.d, &fakeBrain{}, cmdChan)
	b3.am.reconcile(context.Background())
	if ed := e.edits(r2); len(ed) != 1 || !strings.Contains(ed[0].Embeds[0].Description, "Expired") || len(ed[0].Components) != 0 {
		t.Errorf("edits = %+v", ed)
	}
	if row, _ := b3.am.newestCard(context.Background(), aprID2); row.state != "final" {
		t.Errorf("row = %+v", row)
	}
	// A recent pending approval with no card gets one; an old one does not (DC-75).
	fresh := ordView("apr_01JH6WZZ3K2M9T4V7XN5B0CDEF", 1, 1)
	fresh.Created = time.Now().Add(-time.Minute)
	old := ordView("apr_01JH6WYY3K2M9T4V7XN5B0CDEF", 1, 1)
	old.Created = time.Now().Add(-time.Hour)
	e.fa.set(fresh)
	e.fa.set(old)
	before := len(e.posts())
	b3.am.reconcile(context.Background())
	if len(e.posts()) != before+1 {
		t.Errorf("posts went from %d to %d", before, len(e.posts()))
	}
	if _, ok := b3.am.newestCard(context.Background(), old.ApprovalID); ok {
		t.Error("an approval older than five minutes was re-sent")
	}
}

func TestCardsAreHeldWhileOffline(t *testing.T) {
	av := ordView(aprID, 1, 1)
	e := newCardEnv(t, av)
	e.b.mu.Lock()
	e.b.ready = false
	e.b.mu.Unlock()
	e.b.am.onApprovalEvent(context.Background(), evt("created", av))
	if len(e.posts()) != 0 {
		t.Fatal("posted while not connected")
	}
	e.b.mu.Lock()
	e.b.ready = true
	e.b.mu.Unlock()
	e.b.am.onTick(context.Background())
	if len(e.posts()) != 1 {
		t.Errorf("held card was not posted after reconnecting: %d", len(e.posts()))
	}
}

func TestSlashCleanProposesAsOwnerUnconfirmed(t *testing.T) {
	e := newCardEnv(t)
	e.fa.propose = app.ProposeResult{Status: app.StatusPendingApproval, ApprovalID: aprID}
	ctx := context.Background()
	e.b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "clean", map[string]any{"category": "pkg_brew"}))
	if len(e.fa.proposals) != 1 {
		t.Fatalf("proposals = %+v", e.fa.proposals)
	}
	p := e.fa.proposals[0]
	if p.Proposer.Kind != policy.ByOwner || p.Proposer.Channel != policy.Discord || p.Proposer.Confirmed || p.Actor.Channel != policy.Discord || p.Actor.ID != tOwner || p.DryRun {
		t.Errorf("proposer = %+v actor = %+v", p.Proposer, p.Actor)
	}
	if len(p.Items) != 1 || p.Items[0].Name != "storage_clean" || !strings.Contains(string(p.Items[0].Params), `"category_ids":["pkg_brew"]`) {
		t.Errorf("items = %+v", p.Items)
	}
	cbs := callbacks(e.w)
	if len(cbs) != 1 || cbs[0].Type != respDeferred || cbs[0].Data.Flags != flagEphemeral {
		t.Errorf("ack = %+v", cbs)
	}
	var edit struct {
		Content string `json:"content"`
	}
	eds := e.w.callsOf("PATCH", "/webhooks/")
	if len(eds) != 1 {
		t.Fatalf("edit original calls = %d", len(eds))
	}
	_ = json.Unmarshal(eds[0].Body, &edit)
	if edit.Content != "Proposal posted." {
		t.Errorf("reply = %q", edit.Content)
	}
	// A forged category and one that needs items never reach the executor.
	for _, bad := range []string{"../etc", "app_leftovers", "A B"} {
		e.b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "clean", map[string]any{"category": bad}))
	}
	if len(e.fa.proposals) != 1 {
		t.Errorf("proposals = %d", len(e.fa.proposals))
	}
	// A refusal is shown, escaped.
	e.fa.propose = app.ProposeResult{Status: app.StatusRefused, Refusal: &app.Refusal{Message: "Protected @everyone"}}
	e.b.handleInteraction(ctx, ixCmd(tOwner, cmdChan, "clean", map[string]any{"category": "pkg_brew"}))
	eds = e.w.callsOf("PATCH", "/webhooks/")
	last := string(eds[len(eds)-1].Body)
	if !strings.Contains(last, "Refused: Protected") || strings.Contains(last, "@everyone") {
		t.Errorf("refusal reply = %s", last)
	}
}

type fakeStorage struct{ raw string }

func (f fakeStorage) Overview(context.Context) (json.RawMessage, error) {
	return json.RawMessage(f.raw), nil
}
func (f fakeStorage) Reclaimable(context.Context, string) (json.RawMessage, error) { return nil, nil }

func TestSlashCleanDefaultsToSafeCategories(t *testing.T) {
	e := newCardEnv(t)
	e.b.d.Storage = fakeStorage{`{"reclaimable":[
	 {"id":"pkg_brew","name":"Homebrew cache","bytes":5000,"tier":"T1","blocked":null},
	 {"id":"user_caches","name":"Caches","bytes":9000,"tier":"T1","blocked":null},
	 {"id":"pkg_cargo","name":"Cargo","bytes":7000,"tier":"T2","blocked":null},
	 {"id":"trash","name":"Trash","bytes":100,"tier":null,"blocked":null},
	 {"id":"app_leftovers","name":"Leftovers","bytes":8000,"tier":"T1","blocked":null},
	 {"id":"pkg_go_build","name":"Go","bytes":1,"tier":"T1","blocked":"PROTECTED_BUILD"}]}`}
	e.fa.propose = app.ProposeResult{Status: app.StatusPendingApproval, ApprovalID: aprID}
	e.b.handleInteraction(context.Background(), ixCmd(tOwner, cmdChan, "clean", nil))
	if len(e.fa.proposals) != 1 || !strings.Contains(string(e.fa.proposals[0].Items[0].Params), `"category_ids":["pkg_brew","user_caches"]`) {
		t.Errorf("proposals = %+v", e.fa.proposals)
	}
	// Autocomplete lists categories with sizes.
	ix := ixCmd(tOwner, cmdChan, "clean", map[string]any{"category": "br"})
	ix.Type = 4
	e.b.handleInteraction(context.Background(), ix)
	cbs := e.w.callsOf("POST", "/interactions/")
	last := string(cbs[len(cbs)-1].Body)
	if !strings.Contains(last, `"type":8`) || !strings.Contains(last, `"value":"pkg_brew"`) || strings.Contains(last, "user_caches") || strings.Contains(last, "app_leftovers") {
		t.Errorf("autocomplete = %s", last)
	}
}

func TestStatusShowsPendingApprovals(t *testing.T) {
	av := ordView(aprID, 1, 1)
	e := newCardEnv(t, av)
	e.card(t, av)
	done := ordView(aprID2, 1, 1)
	done.Status = "done"
	e.fa.set(done)
	e.b.handleInteraction(context.Background(), ixCmd(tOwner, cmdChan, "status", nil))
	cbs := callbacks(e.w)
	if len(cbs) != 1 {
		t.Fatalf("callbacks = %+v", cbs)
	}
	var v string
	for _, f := range cbs[0].Data.Embeds[0].Fields {
		if f.Name == "Pending approvals" {
			v = f.Value
		}
	}
	if !strings.HasPrefix(v, "1\n") || !strings.Contains(v, "https://discord.com/channels/"+tGuild+"/"+cmdChan+"/") || !strings.Contains(v, "Quit idle apps") {
		t.Errorf("pending field = %q", v)
	}
}

// The Always allow confirmation says when the rule pins named storage items.
func TestRuleScopeTextNamesPinnedItems(t *testing.T) {
	view := func(draft string) app.ApprovalView {
		return app.ApprovalView{AlwaysAllow: &app.AlwaysAllowView{Offered: true, Draft: json.RawMessage(draft)}}
	}
	for draft, want := range map[string]string{
		`{"match":{"action":"storage_clean","params":{"category_ids":{"eq":["large_old_files"]},"item_ids":{"eq":["it_00000001"]}}}}`:               "this one item, not the rest of the category",
		`{"match":{"action":"storage_clean","params":{"category_ids":{"eq":["large_old_files"]},"item_ids":{"eq":["it_00000001","it_00000002"]}}}}`: "these 2 items",
		`{"match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.spotify.client"}}}}`:                                                        "Exact match only.",
	} {
		if got := ruleScopeText(view(draft)); !strings.Contains(got, want) {
			t.Errorf("%s: %q", draft, got)
		}
	}
}
