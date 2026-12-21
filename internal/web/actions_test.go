package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
	"maccommander/internal/state"
)

// ---- fakes ----

const aprID = "apr_01JHX3K7Q2M9V5T8B4N6C1D0EA"

type fakeActions struct {
	mu sync.Mutex
	e  *env

	approvals  []app.ApprovalView
	answers    []app.AnswerRequest
	answerErr  error
	sudoReqs   []app.AnswerRequest
	sudoLens   []int
	sudoCanary bool
	sudoErr    error
	status     app.SudoStatus
	canary     []byte
	sudoHold   time.Duration // AnswerSudo blocks this long, like a privileged batch
	sudoCtxErr error

	proposals  []app.ProposeRequest
	proposeRes app.ProposeResult
	proposeErr error
	previews   []app.ProposeRequest
	previewRes []app.ItemResult
	undos      []string
	undoRes    app.ProposeResult
	undoErr    error

	rules     []app.RuleView
	saved     []json.RawMessage
	accepted  []string
	edits     []json.RawMessage
	rejected  []string
	enabled   map[string]bool
	ruleErr   error
	lastActor app.Actor
}

func (f *fakeActions) view(status string) app.ApprovalView {
	return app.ApprovalView{ApprovalID: aprID, Kind: "action_batch", Status: status, Title: "Quit 1 app", CardRev: 4,
		Items: []app.ApprovalItemView{{ID: "i0", Index: 0, Action: "app_quit", Status: "pending"}}, ApproveChannels: []string{"dashboard"}}
}

func (f *fakeActions) Propose(_ context.Context, req app.ProposeRequest) (app.ProposeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.proposals = append(f.proposals, req)
	f.lastActor = req.Actor
	return f.proposeRes, f.proposeErr
}
func (f *fakeActions) Preview(_ context.Context, req app.ProposeRequest) ([]app.ItemResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.previews = append(f.previews, req)
	return f.previewRes, nil
}
func (f *fakeActions) Answer(_ context.Context, req app.AnswerRequest) (app.ApprovalView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers = append(f.answers, req)
	if f.answerErr != nil {
		return app.ApprovalView{}, f.answerErr
	}
	return f.view("running"), nil
}

// AnswerSudo behaves like the real one where the password could leak: it publishes the
// approval on the bus and writes an approval_answer audit row (without the password).
func (f *fakeActions) AnswerSudo(ctx context.Context, req app.AnswerRequest, pw *secret.Buffer) (app.ApprovalView, error) {
	defer pw.Zero()
	f.mu.Lock()
	f.sudoReqs = append(f.sudoReqs, req)
	f.sudoLens = append(f.sudoLens, pw.Len())
	if len(f.canary) > 0 && pw.ContainedIn(f.canary) {
		f.sudoCanary = true
	}
	err := f.sudoErr
	hold := f.sudoHold
	f.mu.Unlock()
	if hold > 0 {
		select {
		case <-time.After(hold):
		case <-ctx.Done():
		}
		f.mu.Lock()
		f.sudoCtxErr = ctx.Err()
		f.mu.Unlock()
	}
	ans, _ := json.Marshal(map[string]any{"verdict": "approve", "channel": "dashboard", "actor": req.Actor.ID, "card_rev": req.CardRev})
	if f.e != nil {
		aw := audit.New(f.e.d.DB, f.e.d.Now, "")
		outcome := "approved"
		if err != nil {
			outcome = "refused"
		}
		if _, aerr := aw.Append(ctx, audit.Record{Kind: "approval_answer", Channel: "dashboard", Proposer: "owner", ApprovalID: req.ApprovalID,
			Action: "privileged_run.dns_flush", Outcome: outcome, Answer: ans}); aerr != nil {
			return app.ApprovalView{}, aerr
		}
		v := f.view("running")
		f.e.d.Bus.Publish("approval", map[string]any{"kind": "updated", "approval_id": v.ApprovalID, "approval": v})
	}
	if err != nil {
		return app.ApprovalView{}, err
	}
	return f.view("running"), nil
}
func (f *fakeActions) Cancel(context.Context, string, app.Actor, *policy.Proposer) (app.ApprovalView, error) {
	return f.view("cancelled"), nil
}
func (f *fakeActions) Approval(_ context.Context, id string) (app.ApprovalView, error) {
	if id != aprID {
		return app.ApprovalView{}, &app.ActionError{Code: "not_found", Message: "No such approval."}
	}
	return f.view("pending"), nil
}
func (f *fakeActions) Approvals(_ context.Context, flt app.ApprovalFilter) ([]app.ApprovalView, string, error) {
	if flt.Status == "all" {
		return append(append([]app.ApprovalView{}, f.approvals...), f.view("done")), "", nil
	}
	return f.approvals, "", nil
}
func (f *fakeActions) Undo(_ context.Context, jid string, by app.Actor) (app.ProposeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.undos = append(f.undos, jid)
	f.lastActor = by
	return f.undoRes, f.undoErr
}
func (f *fakeActions) SudoStatus() app.SudoStatus { f.mu.Lock(); defer f.mu.Unlock(); return f.status }
func (f *fakeActions) ProposeRule(context.Context, json.RawMessage, policy.Proposer) (app.RuleView, error) {
	return app.RuleView{}, nil
}
func (f *fakeActions) Rules(context.Context) ([]app.RuleView, error) { return f.rules, nil }
func (f *fakeActions) SaveRule(_ context.Context, body json.RawMessage, by app.Actor) (app.RuleView, error) {
	f.saved = append(f.saved, body)
	if f.ruleErr != nil {
		return app.RuleView{}, f.ruleErr
	}
	return app.RuleView{Rule: policy.Rule{ID: "rule_01JHX3K7Q2M9V5T8B4N6C1D0EAX"}, Status: "active"}, nil
}
func (f *fakeActions) AcceptRule(_ context.Context, id string, edits json.RawMessage, _ app.Actor) (app.RuleView, error) {
	f.accepted = append(f.accepted, id)
	f.edits = append(f.edits, edits)
	if f.ruleErr != nil {
		return app.RuleView{}, f.ruleErr
	}
	return app.RuleView{Rule: policy.Rule{ID: id}, Status: "active"}, nil
}
func (f *fakeActions) RejectRule(_ context.Context, id string, _ app.Actor) error {
	f.rejected = append(f.rejected, id)
	return nil
}
func (f *fakeActions) SetRuleEnabled(_ context.Context, id string, on bool, _ app.Actor) (app.RuleView, error) {
	if f.enabled == nil {
		f.enabled = map[string]bool{}
	}
	f.enabled[id] = on
	return app.RuleView{Rule: policy.Rule{ID: id, Enabled: on}, Status: "active"}, nil
}

type fakeProt struct {
	ready   bool
	links   map[int64]string
	added   [][2]string
	removed []int64
	err     error
}

func (p *fakeProt) View() policy.ProtectedView { return nil }
func (p *fakeProt) Ready() bool                { return p.ready }
func (p *fakeProt) Running() bool              { return false }
func (p *fakeProt) BuildRunning() bool         { return false }
func (p *fakeProt) Check(context.Context, []app.ProtectedQuery) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}
func (p *fakeProt) List(context.Context) (json.RawMessage, error) {
	return json.RawMessage(`{"rev":1,"count":2,"entries":[{"id":"pe_1","source":"always","name":"Finder"}],"suggestions":[{"id":"ps_3","name":"wow","reason":"r"}],"refusals":[]}`), nil
}
func (p *fakeProt) SetLinkDecision(_ context.Context, id int64, d string) (json.RawMessage, error) {
	if p.links == nil {
		p.links = map[int64]string{}
	}
	p.links[id] = d
	return json.RawMessage(`{"id":"ps_3","decision":"` + d + `"}`), nil
}
func (p *fakeProt) AddManual(_ context.Context, kind, value string) (json.RawMessage, error) {
	p.added = append(p.added, [2]string{kind, value})
	return json.RawMessage(`{"id":"pe_9","source":"manual"}`), nil
}
func (p *fakeProt) RemoveManual(_ context.Context, id int64) error {
	p.removed = append(p.removed, id)
	return p.err
}
func (p *fakeProt) Refresh(context.Context) error { return nil }

// actEnv is an env whose server has the fakes.
func actEnv(t *testing.T) (*env, *fakeActions, *fakeProt) {
	t.Helper()
	e := newEnv(t)
	fa := &fakeActions{e: e}
	fp := &fakeProt{ready: true}
	e.d.Actions, e.d.Protected = fa, fp
	s, err := New(e.d, e.brain)
	if err != nil {
		t.Fatal(err)
	}
	s.kc = e.kc
	e.s = s
	return e, fa, fp
}

func octet(rev string, items string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Content-Type", "application/octet-stream")
		if rev != "" {
			r.Header.Set("X-Card-Rev", rev)
		}
		if items != "" {
			r.Header.Set("X-Items", items)
		}
	}
}

// raw sends body bytes as is.
func (c *client) raw(method, path string, body []byte, mut ...func(*http.Request)) *httptest.ResponseRecorder {
	return c.req(method, path, nil, append([]func(*http.Request){func(r *http.Request) {
		r.Body = ioNopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}}, mut...)...)
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error              { return nil }
func ioNopCloser(r *bytes.Reader) nopCloser { return nopCloser{r} }

func detailOf(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	return decode[struct {
		Error struct {
			Detail map[string]any `json:"detail"`
		} `json:"error"`
	}](t, w).Error.Detail
}

// tailnetClient signs in on the tailnet channel of a tailnetEnv.
type tclient struct {
	e    *env
	ck   *http.Cookie
	csrf string
}

func (e *env) tailnetSession() *tclient {
	e.t.Helper()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "https://mac.example.ts.net/api/login", nil)
	se, err := e.s.createSession(context.Background(), rec, r, chTailnet)
	if err != nil {
		e.t.Fatal(err)
	}
	var ck *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-cmdr_sid" {
			ck = c
		}
	}
	return &tclient{e: e, ck: ck, csrf: se.csrf}
}

func (c *tclient) req(method, path string, body []byte, ct string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://mac.example.ts.net"+path, bytes.NewReader(body))
	r.Host = "mac.example.ts.net"
	r.AddCookie(c.ck)
	r.Header.Set("X-CSRF-Token", c.csrf)
	r.Header.Set("Tailscale-User-Login", "me@example.com")
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	c.e.s.ServeHTTP(w, r.WithContext(withChannel(r.Context(), chTailnet)))
	return w
}

// ---- approvals ----

func TestApprovalsReadAndAnswer(t *testing.T) {
	e, fa, _ := actEnv(t)
	fa.approvals = []app.ApprovalView{fa.view("pending")}
	c := e.signedIn()

	l := decode[struct {
		Items []app.ApprovalView
		Next  *string
	}](t, c.req("GET", "/api/approvals?status=pending", nil))
	if len(l.Items) != 1 || l.Items[0].ApprovalID != aprID || l.Next != nil {
		t.Fatalf("list: %+v", l)
	}
	if l := decode[struct{ Items []app.ApprovalView }](t, c.req("GET", "/api/approvals?status=all", nil)); len(l.Items) != 2 {
		t.Fatalf("all: %+v", l)
	}
	if w := c.req("GET", "/api/approvals?status=bogus", nil); w.Code != 422 {
		t.Fatalf("bad status: %d", w.Code)
	}
	if w := c.req("GET", "/api/approvals/"+aprID, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"approve_channels":["dashboard"]`) {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	for _, id := range []string{"apr_01JHX3K7Q2M9V5T8B4N6C1D0EB", "nope", "apr_..%2f"} {
		if w := c.req("GET", "/api/approvals/"+id, nil); w.Code != 404 {
			t.Fatalf("get %s: %d", id, w.Code)
		}
	}
	// the snapshot carries the pending list and the count
	snap := c.req("GET", "/api/snapshot", nil).Body.String()
	if !strings.Contains(snap, `"approvals":[{"approval_id":"`+aprID) || !strings.Contains(snap, `"counts":{"approvals":1`) ||
		!strings.Contains(snap, `"protected_ready":true`) || !strings.Contains(snap, `"sudo":{"failures":0`) {
		t.Fatalf("snapshot: %s", snap)
	}

	// approve two items of the card the owner saw
	w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "approve", "items": []string{"i0", "i2"}, "card_rev": 3})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"running"`) {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	a := fa.answers[len(fa.answers)-1]
	if a.ApprovalID != aprID || a.Verdict != policy.Approve || len(a.Items) != 2 || a.Items[1] != 2 || a.CardRev != 3 ||
		a.Actor.Channel != policy.Dashboard || !a.Actor.Loopback || len(a.Actor.ID) != 16 || a.Override {
		t.Fatalf("answer request: %+v", a)
	}
	if strings.Contains(c.cookie.Value, a.Actor.ID) {
		t.Fatal("the actor id must not be the cookie")
	}
	// deny, all items
	if w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "deny"}); w.Code != 200 {
		t.Fatalf("deny: %d", w.Code)
	}
	if a := fa.answers[len(fa.answers)-1]; a.Verdict != policy.DenyVerdict || a.Items != nil {
		t.Fatalf("deny request: %+v", a)
	}
	// always allow carries the edited draft
	if w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "approve", "always": map[string]any{"draft": map[string]any{"name": "x"}}}); w.Code != 200 {
		t.Fatalf("always: %d %s", w.Code, w.Body)
	}
	if a := fa.answers[len(fa.answers)-1]; a.Verdict != policy.AlwaysAllow || string(a.RuleDraft) != `{"name":"x"}` {
		t.Fatalf("always request: %+v", a)
	}

	// request validation
	n := len(fa.answers)
	for _, b := range []map[string]any{
		{"decision": "maybe"},
		{"decision": "approve", "items": []string{"x1"}},
		{"decision": "approve", "items": []string{"i1", "i1"}},
		{"decision": "approve", "items": []string{"i-1"}},
		{"decision": "deny", "always": map[string]any{}},
		{"decision": "approve", "passphrase": "x"},
		{"decision": "approve", "card_rev": -1},
	} {
		if w := c.req("POST", "/api/approvals/"+aprID, b); w.Code != 422 {
			t.Fatalf("%v: %d %s", b, w.Code, w.Body)
		}
	}
	// PL-06: no password field on this endpoint
	if w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "approve", "password": "hunter2"}); w.Code != 400 || strings.Contains(w.Body.String(), "hunter2") {
		t.Fatalf("password field: %d %s", w.Code, w.Body)
	}
	if len(fa.answers) != n {
		t.Fatal("invalid requests reached Actions")
	}
	// CSRF, cross-origin, cross-site
	if w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "approve"}, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); w.Code != 403 || errCode(t, w) != "csrf" {
		t.Fatalf("csrf: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "approve"}, func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }); w.Code != 403 || errCode(t, w) != "forbidden_origin" {
		t.Fatalf("origin: %d", w.Code)
	}
	if w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "approve"}, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }); w.Code != 403 {
		t.Fatalf("cross-site: %d", w.Code)
	}
	if len(fa.answers) != n {
		t.Fatal("refused requests reached Actions")
	}

	// ActionError codes map to dashboard.md §11.4 statuses
	cur := fa.view("done")
	for _, tc := range []struct {
		code   string
		status int
		wire   string
	}{
		{"already_answered", 409, "already_answered"}, {"stale_card", 409, "stale_card"}, {"expired", 409, "expired"},
		{"paused", 409, "paused"}, {"local_only", 403, "local_only"}, {"validation", 422, "validation"},
		{"not_found", 404, "not_found"}, {"invalid_state", 409, "wrong_state"}, {"busy", 409, "busy"},
		{"privileged_locked", 423, "privileged_locked"}, {"wrong_password", 401, "wrong_password"}, {"something_new", 409, "something_new"},
	} {
		fa.answerErr = &app.ActionError{Code: tc.code, Message: "m", Approval: &cur, Details: map[string]any{"k": 1}}
		w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "approve"})
		if w.Code != tc.status || errCode(t, w) != tc.wire {
			t.Fatalf("%s: %d %s", tc.code, w.Code, w.Body)
		}
		got := decode[struct {
			Approval *app.ApprovalView `json:"approval"`
		}](t, w)
		if got.Approval == nil || got.Approval.Status != "done" || detailOf(t, w)["k"] != 1.0 {
			t.Fatalf("%s: the body must carry the approval and details: %s", tc.code, w.Body)
		}
	}
	fa.answerErr = errors.New("boom")
	if w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "approve"}); w.Code != 500 {
		t.Fatalf("internal: %d", w.Code)
	}
}

func TestOverrideNeedsStepup(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	ov := func(pass string) *httptest.ResponseRecorder {
		b := map[string]any{"decision": "approve", "override": true}
		if pass != "" {
			b["passphrase"] = pass
		}
		return c.req("POST", "/api/approvals/"+aprID, b)
	}
	// signing in is not a step-up
	if w := ov(""); w.Code != 403 || errCode(t, w) != "stepup_required" {
		t.Fatalf("no stepup: %d %s", w.Code, w.Body)
	}
	if w := ov("wrong passphrase!!"); w.Code != 401 || errCode(t, w) != "invalid_credentials" {
		t.Fatalf("wrong passphrase: %d %s", w.Code, w.Body)
	}
	if len(fa.answers) != 0 {
		t.Fatal("override reached Actions without a step-up")
	}
	if w := ov(testPass); w.Code != 200 {
		t.Fatalf("override: %d %s", w.Code, w.Body)
	}
	if a := fa.answers[0]; !a.Override || a.Verdict != policy.Approve {
		t.Fatalf("override request: %+v", a)
	}
	// the step-up window now covers a second override without the passphrase
	if w := ov(""); w.Code != 200 {
		t.Fatalf("within stepup: %d", w.Code)
	}
	e.clk.add(6 * time.Minute)
	if w := ov(""); w.Code != 403 {
		t.Fatalf("stepup expired: %d", w.Code)
	}
	if w := c.req("POST", "/api/approvals/"+aprID, map[string]any{"decision": "deny", "override": true}); w.Code != 422 {
		t.Fatalf("override deny: %d", w.Code)
	}
}

func TestLocalOnlyLoopback(t *testing.T) {
	e := tailnetEnv(t)
	fa := &fakeActions{e: e}
	e.d.Actions = fa
	e.d.Cfg.Policy.LocalOnlyLoopback = true
	s, err := New(e.d, e.brain)
	if err != nil {
		t.Fatal(err)
	}
	s.kc = e.kc
	e.s = s
	e.signedIn()
	tc := e.tailnetSession()

	w := tc.req("POST", "/api/approvals/"+aprID+"/sudo", []byte("pw"), "application/octet-stream", map[string]string{"X-Card-Rev": "1"})
	if w.Code != 403 || errCode(t, w) != "local_only" {
		t.Fatalf("sudo over tailnet: %d %s", w.Code, w.Body)
	}
	body, _ := json.Marshal(map[string]any{"decision": "approve", "override": true, "passphrase": testPass})
	if w := tc.req("POST", "/api/approvals/"+aprID, body, "application/json", nil); w.Code != 403 || errCode(t, w) != "local_only" {
		t.Fatalf("override over tailnet: %d %s", w.Code, w.Body)
	}
	if len(fa.sudoReqs)+len(fa.answers) != 0 {
		t.Fatal("refused requests reached Actions")
	}
	// a plain approve over the tailnet goes through, marked not loopback
	body, _ = json.Marshal(map[string]any{"decision": "approve"})
	if w := tc.req("POST", "/api/approvals/"+aprID, body, "application/json", nil); w.Code != 200 {
		t.Fatalf("tailnet approve: %d %s", w.Code, w.Body)
	}
	if a := fa.answers[0]; a.Actor.Loopback {
		t.Fatal("a tailnet request must not be loopback")
	}
	// without the setting the sudo endpoint works on the tailnet too
	e.d.Cfg.Policy.LocalOnlyLoopback = false
	if w := tc.req("POST", "/api/approvals/"+aprID+"/sudo", []byte("pw"), "application/octet-stream", map[string]string{"X-Card-Rev": "1"}); w.Code != 202 {
		t.Fatalf("sudo over tailnet allowed: %d %s", w.Code, w.Body)
	}
	if fa.sudoReqs[0].Actor.Loopback {
		t.Fatal("tailnet sudo marked loopback")
	}
	// An owner click from the tailnet reaches the policy as not loopback (a local-only item
	// then becomes a card for the dashboard on this Mac).
	e.d.Cfg.Policy.LocalOnlyLoopback = true
	body, _ = json.Marshal(map[string]any{"tool": "startup_disable", "params": map[string]any{"label": "com.example.agent"}, "confirmed": true})
	if w := tc.req("POST", "/api/actions", body, "application/json", nil); w.Code >= 300 {
		t.Fatalf("tailnet click: %d %s", w.Code, w.Body)
	}
	if len(fa.proposals) != 1 || fa.proposals[0].Proposer.Loopback || fa.proposals[0].Actor.Loopback || !fa.proposals[0].Proposer.Confirmed {
		t.Fatalf("tailnet click proposal: %+v", fa.proposals)
	}
}

// ---- the password endpoint ----

func TestSudoEndpoint(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	u := "/api/approvals/" + aprID + "/sudo"

	w := c.raw("POST", u, []byte("correct-pw"), octet("4", "0,2"))
	if w.Code != 202 || !strings.Contains(w.Body.String(), `"approval_id":"`+aprID) {
		t.Fatalf("sudo: %d %s", w.Code, w.Body)
	}
	r := fa.sudoReqs[0]
	if r.Verdict != policy.Approve || r.CardRev != 4 || len(r.Items) != 2 || r.Items[1] != 2 || fa.sudoLens[0] != len("correct-pw") ||
		r.Actor.Channel != policy.Dashboard || !r.Actor.Loopback || r.Actor.ID == "" {
		t.Fatalf("sudo request: %+v len %v", r, fa.sudoLens)
	}
	// X-Items optional, "i" ids accepted
	if w := c.raw("POST", u, []byte("pw"), octet("0", "")); w.Code != 202 || fa.sudoReqs[1].Items != nil {
		t.Fatalf("no items: %d %+v", w.Code, fa.sudoReqs[1])
	}
	if w := c.raw("POST", u, []byte("pw"), octet("1", "i1, 3")); w.Code != 202 || fa.sudoReqs[2].Items[0] != 1 || fa.sudoReqs[2].Items[1] != 3 {
		t.Fatalf("i items: %d", w.Code)
	}
	// exactly 1 KiB is fine, one byte more is not, with or without a Content-Length
	if w := c.raw("POST", u, bytes.Repeat([]byte("a"), 1024), octet("1", "")); w.Code != 202 || fa.sudoLens[3] != 1024 {
		t.Fatalf("1 KiB: %d", w.Code)
	}
	n := len(fa.sudoReqs)
	big := bytes.Repeat([]byte("a"), 1025)
	if w := c.raw("POST", u, big, octet("1", "")); w.Code != 413 {
		t.Fatalf("1025 B: %d", w.Code)
	}
	if w := c.raw("POST", u, big, octet("1", ""), func(r *http.Request) { r.ContentLength = -1 }); w.Code != 413 {
		t.Fatalf("1025 B chunked: %d", w.Code)
	}
	if w := c.raw("POST", u, bytes.Repeat([]byte("a"), 1<<20), octet("1", ""), func(r *http.Request) { r.ContentLength = -1 }); w.Code != 413 {
		t.Fatalf("1 MiB chunked: %d", w.Code)
	}
	// bad bytes and bad headers
	for name, tc := range map[string]struct {
		body []byte
		mut  func(*http.Request)
		code int
	}{
		"empty":        {nil, octet("1", ""), 400},
		"newline":      {[]byte("ab\ncd"), octet("1", ""), 400},
		"cr":           {[]byte("ab\r"), octet("1", ""), 400},
		"nul":          {[]byte("a\x00b"), octet("1", ""), 400},
		"no card rev":  {[]byte("pw"), octet("", ""), 400},
		"bad card rev": {[]byte("pw"), octet("x", ""), 400},
		"neg card rev": {[]byte("pw"), octet("-1", ""), 400},
		"bad items":    {[]byte("pw"), octet("1", "0,x"), 400},
		"dup items":    {[]byte("pw"), octet("1", "1,1"), 400},
		"empty item":   {[]byte("pw"), octet("1", "1,"), 400},
		"json type": {[]byte(`{"password":"pw"}`), func(r *http.Request) {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Card-Rev", "1")
		}, 415},
		"text type":       {[]byte("pw"), func(r *http.Request) { r.Header.Set("Content-Type", "text/plain"); r.Header.Set("X-Card-Rev", "1") }, 415},
		"no csrf":         {[]byte("pw"), func(r *http.Request) { octet("1", "")(r); r.Header.Del("X-CSRF-Token") }, 403},
		"cross origin":    {[]byte("pw"), func(r *http.Request) { octet("1", "")(r); r.Header.Set("Origin", "http://127.0.0.1:9999") }, 403},
		"cross site":      {[]byte("pw"), func(r *http.Request) { octet("1", "")(r); r.Header.Set("Sec-Fetch-Site", "same-site") }, 403},
		"wrong host":      {[]byte("pw"), func(r *http.Request) { octet("1", "")(r); r.Host = "evil.example:7782" }, 403},
		"no session":      {[]byte("pw"), func(r *http.Request) { octet("1", "")(r); r.Header.Del("Cookie") }, 401},
		"bad approval id": {[]byte("pw"), func(r *http.Request) { octet("1", "")(r); r.URL.Path = "/api/approvals/x/sudo" }, 404},
	} {
		if w := c.raw("POST", u, tc.body, tc.mut); w.Code != tc.code {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// octet-stream is accepted only on the sudo route
	if w := c.raw("POST", "/api/approvals/"+aprID, []byte("pw"), octet("1", "")); w.Code != 415 {
		t.Fatalf("octet elsewhere: %d", w.Code)
	}
	if len(fa.sudoReqs) != n {
		t.Fatal("refused requests reached Actions")
	}

	// wrong password, lockout, not admin
	fa.sudoErr = &app.ActionError{Code: "wrong_password", Message: "Wrong password.", Details: map[string]any{"attempts_left": 2}}
	w = c.raw("POST", u, []byte("nope"), octet("1", ""))
	if w.Code != 401 || errCode(t, w) != "wrong_password" || detailOf(t, w)["attempts_left"] != 2.0 {
		t.Fatalf("wrong password: %d %s", w.Code, w.Body)
	}
	fa.sudoErr = &app.ActionError{Code: "sudo_timeout", Message: "sudo did not answer."}
	if w := c.raw("POST", u, []byte("pw"), octet("1", "")); w.Code != 504 {
		t.Fatalf("timeout: %d", w.Code)
	}
	fa.sudoErr = nil
	until := e.clk.now().Add(15 * time.Minute)
	fa.status = app.SudoStatus{Failures: 3, LockedUntil: until}
	n = len(fa.sudoReqs)
	w = c.raw("POST", u, []byte("pw"), octet("1", ""))
	if w.Code != 423 || errCode(t, w) != "privileged_locked" || detailOf(t, w)["until"] != until.Format(time.RFC3339Nano) {
		t.Fatalf("locked: %d %s", w.Code, w.Body)
	}
	fa.status = app.SudoStatus{NotAdmin: true}
	if w := c.raw("POST", u, []byte("pw"), octet("1", "")); w.Code != 403 || errCode(t, w) != "not_admin" {
		t.Fatalf("not admin: %d", w.Code)
	}
	if len(fa.sudoReqs) != n {
		t.Fatal("a locked endpoint read the password")
	}
	fa.status = app.SudoStatus{}
	// without Actions
	e.s.d.Actions = nil
	if w := c.raw("POST", u, []byte("pw"), octet("1", "")); w.Code != 503 {
		t.Fatalf("no actions: %d", w.Code)
	}
}

// The password must not appear in any log line, response, SSE event or audit row.
func TestSudoPasswordCanary(t *testing.T) {
	e, fa, _ := actEnv(t)
	var logs bytes.Buffer
	var lmu sync.Mutex
	e.s.log = slog.New(slog.NewTextHandler(lockedWriter{&lmu, &logs}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := e.signedIn()
	ts := e.server()
	sc := e.openStream(c, ts, "?visible=1", nil)
	sc.expect("hello")
	sub, _, _ := e.d.Bus.Subscribe(256, 0, nil)
	defer e.d.Bus.Unsubscribe(sub)

	canary := []byte("Canary-7f3e9d1c-hunter2")
	fa.canary = canary
	u := "/api/approvals/" + aprID + "/sudo"
	var bodies [][]byte
	fa.sudoErr = &app.ActionError{Code: "wrong_password", Message: "Wrong password.", Details: map[string]any{"attempts_left": 2}}
	w := c.raw("POST", u, canary, octet("4", "0"))
	bodies = append(bodies, w.Body.Bytes())
	fa.sudoErr = nil
	w = c.raw("POST", u, canary, octet("4", "0"))
	bodies = append(bodies, w.Body.Bytes())
	if w.Code != 202 || !fa.sudoCanary {
		t.Fatalf("the password must reach Actions intact: %d %v", w.Code, fa.sudoCanary)
	}
	// also through the real listener (net/http's own reader and error paths)
	req, _ := http.NewRequest("POST", ts.URL+u, bytes.NewReader(canary))
	req.Host = testHost
	req.AddCookie(c.cookie)
	req.Header.Set("X-CSRF-Token", c.csrf)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Card-Rev", "4")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var rb bytes.Buffer
	_, _ = rb.ReadFrom(resp.Body)
	resp.Body.Close()
	bodies = append(bodies, rb.Bytes())
	for k, v := range resp.Header {
		bodies = append(bodies, []byte(k+strings.Join(v, ",")))
	}

	for i, b := range bodies {
		if bytes.Contains(b, canary) {
			t.Fatalf("response %d contains the password", i)
		}
	}
	// SSE: what the bus delivered and what the stream sent
	for {
		select {
		case ev := <-sub.C:
			if bytes.Contains(ev.Data, canary) {
				t.Fatalf("bus event %s contains the password", ev.Type)
			}
			continue
		default:
		}
		break
	}
	got := 0
	for {
		ev, ok := sc.next(300 * time.Millisecond)
		if !ok {
			break
		}
		got++
		if strings.Contains(ev.Data, string(canary)) {
			t.Fatalf("SSE event %s contains the password", ev.Type)
		}
	}
	if got == 0 {
		t.Fatal("expected approval events on the stream")
	}
	// audit rows, every column
	rows, err := e.d.DB.R.Query(`SELECT seq, kind, COALESCE(action,''), COALESCE(params,''), COALESCE(decision,''), COALESCE(answer,''), COALESCE(result,''), COALESCE(undo,''), COALESCE(reason,'') FROM audit`)
	if err != nil {
		t.Fatal(err)
	}
	nrows := 0
	for rows.Next() {
		var seq int64
		var cols [8]string
		if err := rows.Scan(&seq, &cols[0], &cols[1], &cols[2], &cols[3], &cols[4], &cols[5], &cols[6], &cols[7]); err != nil {
			t.Fatal(err)
		}
		nrows++
		if strings.Contains(strings.Join(cols[:], "|"), string(canary)) {
			t.Fatalf("audit row %d contains the password", seq)
		}
	}
	rows.Close()
	if nrows < 3 {
		t.Fatalf("expected the fake's audit rows, got %d", nrows)
	}
	lmu.Lock()
	defer lmu.Unlock()
	if bytes.Contains(logs.Bytes(), canary) {
		t.Fatal("a log line contains the password")
	}
	// the in-process store has no copy either
	var n int
	_ = e.d.DB.R.QueryRow(`SELECT COUNT(*) FROM settings WHERE instr(value, ?) > 0`, string(canary)).Scan(&n)
	if n != 0 {
		t.Fatal("settings contain the password")
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// PL-33: the handler's code path never turns the password into a string. sudo.go must not
// convert anything to string, must not use io.ReadAll or fmt/log, and may use the buffer only
// to create it, fill it, zero it and hand it to AnswerSudo.
func TestSudoHandlerNeverStringifies(t *testing.T) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "sudo.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, im := range f.Imports {
		switch strings.Trim(im.Path.Value, `"`) {
		case "fmt", "log", "log/slog", "bytes", "bufio", "io/ioutil", "encoding/base64", "encoding/hex":
			t.Errorf("sudo.go imports %s", im.Path.Value)
		}
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "handleSudo" {
			fn = fd
		}
	}
	if fn == nil {
		t.Fatal("handleSudo not found")
	}
	parents := map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if len(stack) > 0 {
			parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		switch x := n.(type) {
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "string" {
				t.Errorf("%s: string conversion", fs.Position(x.Pos()))
			}
			if at, ok := x.Fun.(*ast.ArrayType); ok {
				if id, ok := at.Elt.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "rune") {
					t.Errorf("%s: []%s conversion", fs.Position(x.Pos()), id.Name)
				}
			}
			if se, ok := x.Fun.(*ast.SelectorExpr); ok {
				if p, ok := se.X.(*ast.Ident); ok && (p.Name == "io" && se.Sel.Name == "ReadAll" || p.Name == "fmt" || p.Name == "strconv" && se.Sel.Name == "Quote") {
					t.Errorf("%s: %s.%s", fs.Position(x.Pos()), p.Name, se.Sel.Name)
				}
				if se.Sel.Name == "Body" {
					t.Errorf("%s: method call on the body", fs.Position(x.Pos()))
				}
			}
		case *ast.SelectorExpr:
			// r.Body may appear only as io.LimitReader's argument
			if x.Sel.Name == "Body" {
				ok := false
				if call, isCall := parents[x].(*ast.CallExpr); isCall {
					if se, isSel := call.Fun.(*ast.SelectorExpr); isSel && se.Sel.Name == "LimitReader" {
						ok = true
					}
				}
				if !ok && x.Pos() >= fn.Pos() && x.End() <= fn.End() {
					t.Errorf("%s: r.Body used outside io.LimitReader", fs.Position(x.Pos()))
				}
			}
		}
		return true
	})
	// every use of pw
	uses := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok || id.Name != "pw" {
			return true
		}
		uses++
		switch p := parents[id].(type) {
		case *ast.AssignStmt: // pw := secret.New(sudoMax)
			if len(p.Rhs) == 1 {
				if c, ok := p.Rhs[0].(*ast.CallExpr); ok {
					if se, ok := c.Fun.(*ast.SelectorExpr); ok && se.Sel.Name == "New" {
						return true
					}
				}
			}
		case *ast.SelectorExpr: // pw.Zero, pw.ReadFrom
			if p.Sel.Name == "Zero" || p.Sel.Name == "ReadFrom" {
				return true
			}
		case *ast.CallExpr: // AnswerSudo(ctx, req, pw)
			if se, ok := p.Fun.(*ast.SelectorExpr); ok && se.Sel.Name == "AnswerSudo" {
				return true
			}
		}
		t.Errorf("%s: pw used as %T", fs.Position(id.Pos()), parents[id])
		return true
	})
	if uses != 4 {
		t.Errorf("pw is used %d times; want 4 (New, Zero, ReadFrom, AnswerSudo)", uses)
	}
}

// ---- owner actions, storage, process detail ----

func TestOwnerActions(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	fa.proposeRes = app.ProposeResult{Status: app.StatusDone, ActionID: "act_01JHX3K7Q2M9V5T8B4N6C1D0EA", Items: []app.ItemResult{{Index: 0, Action: "app_quit", State: policy.ItemDone}}}
	w := c.req("POST", "/api/actions", map[string]any{"tool": "app_quit", "params": map[string]any{"bundle_id": "com.example.app", "reason": "r"}, "reason": "from Processes", "confirmed": true})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"done"`) {
		t.Fatalf("actions: %d %s", w.Code, w.Body)
	}
	p := fa.proposals[0]
	if len(p.Items) != 1 || p.Items[0].Name != "app_quit" || !strings.Contains(string(p.Items[0].Params), "com.example.app") ||
		p.Proposer.Kind != policy.ByOwner || p.Proposer.Channel != policy.Dashboard || !p.Proposer.Confirmed || p.Rationale != "from Processes" ||
		p.Actor.Channel != policy.Dashboard || !p.Actor.Loopback || !p.Proposer.Loopback || p.DryRun {
		t.Fatalf("proposal: %+v", p)
	}
	// a click is not a confirmation unless the UI says so
	c.req("POST", "/api/actions", map[string]any{"name": "app_force_quit", "params": map[string]any{"bundle_id": "x"}})
	if fa.proposals[1].Proposer.Confirmed || fa.proposals[1].Items[0].Name != "app_force_quit" {
		t.Fatalf("unconfirmed: %+v", fa.proposals[1])
	}
	// pending approval, running
	v := fa.view("pending")
	fa.proposeRes = app.ProposeResult{Status: app.StatusPendingApproval, ApprovalID: aprID, Approval: &v}
	if w := c.req("POST", "/api/actions", map[string]any{"tool": "app_force_quit", "params": map[string]any{}}); w.Code != 200 || !strings.Contains(w.Body.String(), `"approval":{"approval_id"`) {
		t.Fatalf("pending: %d %s", w.Code, w.Body)
	}
	fa.proposeRes = app.ProposeResult{Status: app.StatusRunning}
	if w := c.req("POST", "/api/actions", map[string]any{"tool": "app_quit", "params": map[string]any{}}); w.Code != 202 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("running: %d %s", w.Code, w.Body)
	}
	// refusals
	for _, tc := range []struct {
		code   string
		status int
		wire   string
	}{{"protected", 403, "protected"}, {"t3_forbidden", 409, "refused_policy"}, {"invalid_argument", 422, "validation"}, {"paused", 409, "paused"}, {"rate_limited", 429, "rate_limited"}} {
		fa.proposeRes = app.ProposeResult{Status: app.StatusRefused, Refusal: &app.Refusal{Code: tc.code, Reason: "PROTECTED", Message: "Protected: x", Overridable: tc.code == "protected"}}
		w := c.req("POST", "/api/actions", map[string]any{"tool": "app_quit", "params": map[string]any{}})
		if w.Code != tc.status || errCode(t, w) != tc.wire || !strings.Contains(w.Body.String(), `"result":{"status":"refused"`) {
			t.Fatalf("%s: %d %s", tc.code, w.Code, w.Body)
		}
	}
	// per-item refusal with no top-level one
	fa.proposeRes = app.ProposeResult{Status: app.StatusRefused, Items: []app.ItemResult{{Refusal: &app.Refusal{Code: "protected", Message: "m"}}}}
	if w := c.req("POST", "/api/actions", map[string]any{"tool": "app_quit", "params": map[string]any{}}); w.Code != 403 {
		t.Fatalf("item refusal: %d", w.Code)
	}
	// an override refusal that names its approval by id only: the card comes back with it
	fa.proposeRes = app.ProposeResult{Status: app.StatusRefused, ApprovalID: aprID, Refusal: &app.Refusal{Code: "protected", Message: "m", Overridable: true}}
	if w := c.req("POST", "/api/actions", map[string]any{"tool": "app_quit", "params": map[string]any{}}); w.Code != 403 ||
		!strings.Contains(w.Body.String(), `"approval":{"approval_id":"`+aprID) {
		t.Fatalf("override refusal: %d %s", w.Code, w.Body)
	}
	fa.proposeErr = &app.ActionError{Code: "paused", Message: "Paused."}
	if w := c.req("POST", "/api/actions", map[string]any{"tool": "app_quit", "params": map[string]any{}}); w.Code != 409 || errCode(t, w) != "paused" {
		t.Fatalf("propose error: %d", w.Code)
	}
	fa.proposeErr = nil
	n := len(fa.proposals)
	for _, b := range []map[string]any{
		{"tool": "App Quit", "params": map[string]any{}},
		{"tool": "", "params": map[string]any{}},
		{"tool": "app_quit", "params": []int{1}},
		{"tool": "app_quit", "items": []map[string]any{{"name": "app_quit", "params": map[string]any{}}}},
	} {
		if w := c.req("POST", "/api/actions", b); w.Code != 422 {
			t.Fatalf("%v: %d", b, w.Code)
		}
	}
	if w := c.req("POST", "/api/actions", map[string]any{"tool": "app_quit", "password": "x"}); w.Code != 400 {
		t.Fatalf("password field: %d", w.Code)
	}
	if len(fa.proposals) != n {
		t.Fatal("invalid requests reached Actions")
	}
	// a batch
	fa.proposeRes = app.ProposeResult{Status: app.StatusDone}
	if w := c.req("POST", "/api/actions", map[string]any{"items": []map[string]any{{"name": "app_quit", "params": map[string]any{"bundle_id": "a"}}, {"name": "files_trash", "params": map[string]any{}}}}); w.Code != 200 || len(fa.proposals[n].Items) != 2 {
		t.Fatalf("batch: %d", w.Code)
	}
}

func TestStorageClean(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	fa.proposeRes = app.ProposeResult{Status: app.StatusDryRun, Items: []app.ItemResult{{Action: "storage_clean", State: "pending",
		Plan: json.RawMessage(`{"status":"plan","tier":"T1","bytes":700,"items":[{"item_id":"it_1","category_id":"user_caches","bytes":500,"clean_tier":"T1","path":"~/Library/Caches/x"},{"item_id":"it_2","bytes":200,"clean_tier":"T2"}],"excluded":[{"item_id":"it_3","reason_code":"PROTECTED_BUILD"}]}`)}}}
	w := c.req("POST", "/api/storage/clean", map[string]any{"category_ids": []string{"user_caches"}, "dry_run": true})
	if w.Code != 200 {
		t.Fatalf("dry run: %d %s", w.Code, w.Body)
	}
	got := decode[struct {
		Status  string
		Preview struct {
			Groups []previewGroup `json:"groups"`
			Total  int64          `json:"total_bytes"`
			Refuse []any          `json:"refused"`
		}
	}](t, w)
	if got.Status != "dry_run" || len(got.Preview.Groups) != 2 || got.Preview.Total != 700 || got.Preview.Groups[0].ID != "user_caches" ||
		got.Preview.Groups[0].Paths[0] != "~/Library/Caches/x" || len(got.Preview.Refuse) != 1 {
		t.Fatalf("preview: %+v", got)
	}
	p := fa.proposals[0]
	if !p.DryRun || p.Items[0].Name != "storage_clean" || !strings.Contains(string(p.Items[0].Params), `"category_ids":["user_caches"]`) ||
		!strings.Contains(string(p.Items[0].Params), `"reason":`) || p.Proposer.Kind != policy.ByOwner {
		t.Fatalf("clean proposal: %+v %s", p, p.Items[0].Params)
	}
	fa.proposeRes = app.ProposeResult{Status: app.StatusRunning}
	if w := c.req("POST", "/api/storage/clean", map[string]any{"category_ids": []string{"user_caches"}, "confirmed": true}); w.Code != 202 || fa.proposals[1].DryRun || !fa.proposals[1].Proposer.Confirmed {
		t.Fatalf("clean: %d", w.Code)
	}
	if w := c.req("POST", "/api/storage/clean", map[string]any{"category_ids": []string{}}); w.Code != 422 {
		t.Fatalf("no categories: %d", w.Code)
	}
}

func TestProcessDetail(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	dir := t.TempDir()
	appDir := filepath.Join(dir, "Example.app", "Contents")
	if err := os.MkdirAll(filepath.Join(appDir, "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.app</string></dict></plist>`
	if err := os.WriteFile(filepath.Join(appDir, "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
	e.d.State.SetProcs([]state.Proc{
		{PID: 50, PPID: 1, Name: "launchd-child", Start: "2026-12-21T08:00:00Z"},
		{PID: 612, PPID: 50, Name: "Example", Start: "2026-12-21T09:00:00Z", Path: filepath.Join(appDir, "MacOS", "Example")},
		{PID: 700, PPID: 612, Name: "worker", Start: "2026-12-21T09:01:00Z", Path: "/usr/local/bin/worker"},
	}, time.Now())
	fa.previewRes = []app.ItemResult{{State: policy.ItemPending}, {Refusal: &app.Refusal{Code: "protected"}}}
	type detail struct {
		BundleID    *string             `json:"bundle_id"`
		ParentChain []struct{ PID int } `json:"parent_chain"`
		Actions     map[string]string
		Proposals   map[string]app.ProposedItem
	}
	d := decode[detail](t, c.req("GET", "/api/processes/612?start=2026-12-21T09:00:00Z", nil))
	if d.BundleID == nil || *d.BundleID != "com.example.app" || d.Actions["quit"] != "needs_approval" || d.Actions["force_quit"] != "refused" ||
		d.Proposals["quit"].Name != "app_quit" || d.Proposals["force_quit"].Name != "app_force_quit" || len(d.ParentChain) != 1 {
		t.Fatalf("app detail: %+v", d)
	}
	if pr := fa.previews[0]; len(pr.Items) != 2 || pr.Proposer.Kind != policy.ByOwner {
		t.Fatalf("one batched preview: %+v", pr)
	}
	fa.previewRes = []app.ItemResult{{State: policy.ItemDone}, {State: policy.ItemPending}}
	d = decode[detail](t, c.req("GET", "/api/processes/700", nil))
	if d.BundleID != nil || d.Proposals["quit"].Name != "process_signal" || !strings.Contains(string(d.Proposals["force_quit"].Params), `"sig":"KILL"`) ||
		!strings.Contains(string(d.Proposals["quit"].Params), `"start_time":"2026-12-21T09:01:00Z"`) || d.Actions["quit"] != "allowed" || len(d.ParentChain) != 2 {
		t.Fatalf("process detail: %+v", d)
	}
	if w := c.req("GET", "/api/processes/612?start=2026-12-21T10:00:00Z", nil); w.Code != 404 {
		t.Fatalf("pid reused: %d", w.Code)
	}
	if w := c.req("GET", "/api/processes/abc", nil); w.Code != 404 {
		t.Fatalf("bad pid: %d", w.Code)
	}
}

// ---- undo and audit ----

func TestUndoIDMapping(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	const jid = "act_01JHX3K7Q2M9V5T8B4N6C1D0EA"
	at := e.clk.now().UnixMilli()
	if _, err := e.d.DB.W.Exec(`INSERT INTO journal(id, action, action_hash, state, approver, created_at, finished_at, undo_json, undo_state, undo_valid_until)
		VALUES(?, 'app_quit', zeroblob(32), 'done', 'dashboard', ?, ?, '{"kind":"relaunch"}', 'available', ?)`, jid, at, at, at+3600_000); err != nil {
		t.Fatal(err)
	}
	ins := func(seq int64, kind string, journal any) string {
		if _, err := e.d.DB.W.Exec(`INSERT INTO audit(seq, at, kind, tier, proposer, channel, action, journal_id, outcome, params, slots, digests, prev_hash, hash)
			VALUES(?, ?, ?, 'T1', 'owner', 'dashboard', 'app_quit', ?, 'done', '{"bundle_id":"com.example.app"}', 0, x'', zeroblob(32), zeroblob(32))`, seq, at+seq, kind, journal); err != nil {
			t.Fatal(err)
		}
		return audit.ID(at+seq, seq)
	}
	withJ := ins(1, "exec_result", jid)
	noJ := ins(2, "decision", nil)

	fa.undoRes = app.ProposeResult{Status: app.StatusDone, ActionID: "act_01JHX3K7Q2M9V5T8B4N6C1D0EB"}
	w := c.req("POST", "/api/audit/"+withJ+"/undo", map[string]any{})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"undo_of":"`+withJ+`"`) || fa.undos[0] != jid {
		t.Fatalf("undo: %d %s %v", w.Code, w.Body, fa.undos)
	}
	if fa.lastActor.Channel != policy.Dashboard || !fa.lastActor.Loopback {
		t.Fatalf("undo actor: %+v", fa.lastActor)
	}
	// an act_ id directly (the card's per-item Undo), and an empty body
	if w := c.req("POST", "/api/audit/"+jid+"/undo", nil); w.Code != 200 || fa.undos[1] != jid {
		t.Fatalf("undo by act id: %d %s", w.Code, w.Body)
	}
	// a privileged undo comes back pending_approval with the card
	v := fa.view("pending")
	v.Privileged, v.NeedsPassword = true, true
	fa.undoRes = app.ProposeResult{Status: app.StatusPendingApproval, ApprovalID: aprID, Approval: &v}
	if w := c.req("POST", "/api/audit/"+withJ+"/undo", map[string]any{}); w.Code != 200 || !strings.Contains(w.Body.String(), `"needs_password":true`) {
		t.Fatalf("privileged undo: %d %s", w.Code, w.Body)
	}
	n := len(fa.undos)
	if w := c.req("POST", "/api/audit/"+noJ+"/undo", map[string]any{}); w.Code != 409 || errCode(t, w) != "undo_unavailable" {
		t.Fatalf("no journal: %d %s", w.Code, w.Body)
	}
	wrongTime := audit.ID(at+99, 1)
	for _, id := range []string{wrongTime, audit.ID(at, 77), "aud_nope", "act_short", "xyz"} {
		if w := c.req("POST", "/api/audit/"+id+"/undo", map[string]any{}); w.Code != 404 {
			t.Fatalf("undo %s: %d", id, w.Code)
		}
	}
	if w := c.req("POST", "/api/audit/"+withJ+"/undo", map[string]any{"password": "x"}); w.Code != 400 {
		t.Fatalf("password on undo: %d", w.Code)
	}
	if len(fa.undos) != n {
		t.Fatal("refused undos reached Actions")
	}
	for _, tc := range []struct {
		code   string
		status int
	}{{"undo_unavailable", 409}, {"already_undone", 409}} {
		fa.undoErr = &app.ActionError{Code: tc.code, Message: "m"}
		if w := c.req("POST", "/api/audit/"+withJ+"/undo", map[string]any{}); w.Code != tc.status || errCode(t, w) != tc.code {
			t.Fatalf("%s: %d", tc.code, w.Code)
		}
	}

	// the audit list shows the undo state; reads are hidden by default
	type rows struct {
		Items []auditRow
		Next  *string
	}
	l := decode[rows](t, c.req("GET", "/api/audit", nil))
	if len(l.Items) != 2 || l.Items[1].ID != withJ || !l.Items[1].Undo.Available || l.Items[1].Undo.Recipe == "" || l.Items[1].Target != "com.example.app" ||
		l.Items[0].Undo.Available || l.Items[1].ApprovedBy != "you" {
		t.Fatalf("audit list: %+v", l)
	}
	if l := decode[rows](t, c.req("GET", "/api/audit?limit=1", nil)); len(l.Items) != 1 || l.Next == nil {
		t.Fatalf("audit page: %+v", l)
	}
	if l := decode[rows](t, c.req("GET", "/api/audit?q=example", nil)); len(l.Items) != 2 {
		t.Fatalf("audit q: %+v", l)
	}
	if l := decode[rows](t, c.req("GET", "/api/audit?q=zzz", nil)); len(l.Items) != 0 {
		t.Fatalf("audit q miss: %+v", l)
	}
	if w := c.req("GET", "/api/audit/"+withJ, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"journal_id":"`+jid) {
		t.Fatalf("audit row: %d %s", w.Code, w.Body)
	}
	if w := c.req("GET", "/api/audit/"+wrongTime, nil); w.Code != 404 {
		t.Fatalf("audit row wrong time: %d", w.Code)
	}
	e.clk.add(2 * time.Hour)
	if l := decode[rows](t, c.req("GET", "/api/audit", nil)); l.Items[1].Undo.Available || l.Items[1].Undo.State != "expired" {
		t.Fatalf("expired undo: %+v", l.Items[1].Undo)
	}
}

// ---- rules ----

func TestRulesEndpoints(t *testing.T) {
	e, fa, _ := actEnv(t)
	const rid = "rule_01JHX3K7Q2M9V5T8B4N6C1D0EA"
	fa.rules = []app.RuleView{
		{Rule: policy.Rule{ID: rid, Name: "a", Effect: "auto", Match: policy.RuleMatch{Action: "app_quit"}, Enabled: true}, Status: "active"},
		{Rule: policy.Rule{ID: "rule_01JHX3K7Q2M9V5T8B4N6C1D0EB", Name: "b", Effect: "ask", Match: policy.RuleMatch{Action: "app_quit"}}, Status: "proposed"},
		{Rule: policy.Rule{ID: "rule_01JHX3K7Q2M9V5T8B4N6C1D0EC", Name: "c", Effect: "ask", Match: policy.RuleMatch{Action: "dialog_respond"}}, Status: "active"},
	}
	c := e.signedIn()
	w := c.req("GET", "/api/rules", nil)
	doc := decode[struct {
		Rules, DialogRules, Proposals []app.RuleView
	}](t, w)
	_ = json.Unmarshal(w.Body.Bytes(), &struct {
		D *[]app.RuleView `json:"dialog_rules"`
	}{&doc.DialogRules})
	etag := w.Header().Get("ETag")
	if len(doc.Rules) != 1 || len(doc.Proposals) != 1 || len(doc.DialogRules) != 1 || etag == "" {
		t.Fatalf("rules: %s etag %q", w.Body, etag)
	}
	if w := c.req("POST", "/api/rules/"+rid+"/accept", map[string]any{"edits": map[string]any{"expires_at": nil}}); w.Code != 200 || fa.accepted[0] != rid || !strings.Contains(string(fa.edits[0]), "expires_at") {
		t.Fatalf("accept: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/rules/"+rid+"/accept", nil); w.Code != 200 || len(fa.edits[1]) != 0 {
		t.Fatalf("accept no edits: %d", w.Code)
	}
	if w := c.req("POST", "/api/rules/"+rid+"/reject", map[string]any{}); w.Code != 204 || fa.rejected[0] != rid {
		t.Fatalf("reject: %d", w.Code)
	}
	if w := c.req("POST", "/api/rules/"+rid+"/enabled", map[string]any{"enabled": false}); w.Code != 200 || fa.enabled[rid] {
		t.Fatalf("disable: %d", w.Code)
	}
	if w := c.req("POST", "/api/rules/"+rid+"/enabled", map[string]any{}); w.Code != 422 {
		t.Fatalf("enabled missing: %d", w.Code)
	}
	if w := c.req("POST", "/api/rules/nope/reject", map[string]any{}); w.Code != 404 {
		t.Fatalf("bad id: %d", w.Code)
	}
	// edits: If-Match, the id comes from the path, server-set fields are not trusted
	body := map[string]any{"id": "rule_other", "name": "a2", "effect": "auto", "match": map[string]any{"action": "app_quit"}}
	if w := c.req("PUT", "/api/rules/"+rid, body, func(r *http.Request) { r.Header.Set("If-Match", `"stale"`) }); w.Code != 412 {
		t.Fatalf("stale etag: %d", w.Code)
	}
	if w := c.req("PUT", "/api/rules/"+rid, body, func(r *http.Request) { r.Header.Set("If-Match", etag) }); w.Code != 200 || !strings.Contains(string(fa.saved[0]), `"id":"`+rid+`"`) {
		t.Fatalf("save: %d %s %s", w.Code, w.Body, fa.saved)
	}
	if w := c.req("POST", "/api/rules", body); w.Code != 201 || strings.Contains(string(fa.saved[1]), `"id"`) {
		t.Fatalf("create: %d %s", w.Code, fa.saved[1])
	}
	fa.ruleErr = &app.ActionError{Code: "rule_not_allowed", Message: "Local-only actions can't be automatic."}
	if w := c.req("PUT", "/api/rules/"+rid, body); w.Code != 422 || errCode(t, w) != "rule_not_allowed" {
		t.Fatalf("not allowed: %d %s", w.Code, w.Body)
	}
	fa.ruleErr = nil
	// a session whose passphrase entry is older than 5 minutes needs a step-up to edit
	e.clk.add(6 * time.Minute)
	if w := c.req("PUT", "/api/rules/"+rid, body); w.Code != 403 || errCode(t, w) != "stepup_required" {
		t.Fatalf("stale session: %d", w.Code)
	}
	if w := c.req("POST", "/api/stepup", map[string]string{"passphrase": testPass}); w.Code != 200 {
		t.Fatalf("stepup: %d", w.Code)
	}
	if w := c.req("PUT", "/api/rules/"+rid, body); w.Code != 200 {
		t.Fatalf("after stepup: %d %s", w.Code, w.Body)
	}
	if w := c.req("PUT", "/api/rules/"+rid, "not an object"); w.Code != 400 {
		t.Fatalf("bad body: %d", w.Code)
	}
}

// ---- protected ----

func TestProtectedEndpoints(t *testing.T) {
	e, _, fp := actEnv(t)
	c := e.signedIn()
	fp.ready = false
	if w := c.req("GET", "/api/protected", nil); w.Code != 503 || errCode(t, w) != "computing" {
		t.Fatalf("computing: %d", w.Code)
	}
	fp.ready = true
	if w := c.req("GET", "/api/protected", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"suggestions":[{"id":"ps_3"`) {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	if w := c.req("POST", "/api/protected/links/ps_3", map[string]string{"decision": "confirm"}); w.Code != 200 || fp.links[3] != "confirm" {
		t.Fatalf("confirm: %d", w.Code)
	}
	if w := c.req("POST", "/api/protected/links/3", map[string]string{"decision": "ignore"}); w.Code != 200 || fp.links[3] != "ignore" {
		t.Fatalf("ignore: %d", w.Code)
	}
	if w := c.req("POST", "/api/protected/links/3", map[string]string{"decision": "delete"}); w.Code != 422 {
		t.Fatalf("bad decision: %d", w.Code)
	}
	if w := c.req("POST", "/api/protected/manual", map[string]string{"kind": "bundle", "value": " com.example.app "}); w.Code != 201 || fp.added[0] != [2]string{"bundle", "com.example.app"} {
		t.Fatalf("add: %d %v", w.Code, fp.added)
	}
	for _, b := range []map[string]string{{"kind": "process", "value": "x"}, {"kind": "path", "value": ""}, {"kind": "path", "value": "a\nb"}} {
		if w := c.req("POST", "/api/protected/manual", b); w.Code != 422 {
			t.Fatalf("%v: %d", b, w.Code)
		}
	}
	if w := c.req("DELETE", "/api/protected/manual/pe_9", nil); w.Code != 204 || fp.removed[0] != 9 {
		t.Fatalf("remove: %d", w.Code)
	}
	fp.err = os.ErrPermission
	if w := c.req("DELETE", "/api/protected/manual/pe_1", nil); w.Code != 403 || errCode(t, w) != "protected" {
		t.Fatalf("remove computed: %d", w.Code)
	}
	if w := c.req("DELETE", "/api/protected/manual/pe_1", nil, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); w.Code != 403 || errCode(t, w) != "csrf" {
		t.Fatalf("csrf: %d", w.Code)
	}
}

// ---- SSE: approval, notice and protected events reach the page ----

func TestSSEM4Events(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	ts := e.server()
	sc := e.openStream(c, ts, "?visible=1", nil)
	sc.expect("hello")
	v := fa.view("pending")
	e.d.Bus.Publish("toast", map[string]any{"id": "t_1", "level": "info", "text": "x"})
	sc.expect("toast")
	e.d.Bus.Publish("approval", map[string]any{"kind": "created", "approval_id": aprID, "approval": v})
	e.d.Bus.Publish("notice", map[string]any{"kind": "approved_discord", "text": "Approved in Discord", "approval_id": aprID, "action_id": "act_01JHX3K7Q2M9V5T8B4N6C1D0EA"})
	e.d.Bus.Publish("protected", map[string]any{"rev": 2, "count": 3})
	ap := sc.expect("approval")
	if ap.ID == "" || !strings.Contains(ap.Data, `"needs_password":false`) {
		t.Fatalf("approval event: %+v", ap)
	}
	if ev := sc.expect("notice"); !strings.Contains(ev.Data, "Approved in Discord") {
		t.Fatalf("notice: %+v", ev)
	}
	if ev := sc.expect("protected"); ev.ID == "" {
		t.Fatalf("protected is replayable: %+v", ev)
	}
	// approval events replay after a reconnect (Last-Event-ID just before the approval)
	id, _ := strconv.ParseUint(ap.ID, 10, 64)
	sc2 := e.openStream(c, ts, "?visible=1", map[string]string{"Last-Event-ID": strconv.FormatUint(id-1, 10)})
	sc2.expect("hello")
	if ev := sc2.expect("approval"); ev.ID != ap.ID {
		t.Fatalf("replayed approval: %+v", ev)
	}
	if ev := sc2.expect("protected"); ev.Type != "protected" {
		t.Fatalf("replayed protected: %+v", ev)
	}
}

// AnswerSudo blocks until the privileged batch ends. The server's read timeout must neither
// cancel the call (net/http cancels the request context when its background read hits the
// deadline) nor cut the reply. A real server with a short ReadTimeout stands in for 15 s.
func TestSudoOutlivesReadTimeout(t *testing.T) {
	e, fa, _ := actEnv(t)
	c := e.signedIn()
	fa.sudoHold = 900 * time.Millisecond
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.s.ServeHTTP(w, r.WithContext(withChannel(r.Context(), chLoopback)))
	}))
	ts.Config.ReadTimeout = 200 * time.Millisecond
	ts.Config.WriteTimeout = 200 * time.Millisecond
	ts.Start()
	defer ts.Close()
	r, _ := http.NewRequest("POST", ts.URL+"/api/approvals/"+aprID+"/sudo", bytes.NewReader([]byte("correct-pw")))
	r.Host = testHost
	r.AddCookie(c.cookie)
	r.Header.Set("X-CSRF-Token", c.csrf)
	octet("4", "")(r)
	start := time.Now()
	res, err := ts.Client().Do(r)
	if err != nil {
		t.Fatalf("sudo over a real server: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 202 || !strings.Contains(string(body), aprID) {
		t.Fatalf("sudo: %d %s", res.StatusCode, body)
	}
	if time.Since(start) < fa.sudoHold {
		t.Fatalf("the call returned before the batch ended")
	}
	if fa.sudoCtxErr != nil {
		t.Fatalf("AnswerSudo's context was cancelled: %v", fa.sudoCtxErr)
	}
}
