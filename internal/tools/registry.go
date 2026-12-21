// Package tools is the single registry of Commander's MCP tools (docs/spec/tools.md,
// brain.md §5.5). Each tool is defined once: name, description, input schema, tier and
// handler. The MCP server (internal/mcp) and, later, the API backend publish it.
//
// Every call goes through Registry.Call, which validates the input, enforces per-run
// limits, runs the handler, builds the result envelope (tools.md §1.2), keeps it within
// its size budget (§1.7), escapes the reserved tags (U2), writes the audit row (POL-04)
// and publishes an `activity` event.
package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/audit"
	"maccommander/internal/config"
)

// M is shorthand for a JSON object.
type M = map[string]any

// Size budgets (tools.md §1.7; BR-09 caps everything at 40,000 characters).
const (
	DefaultCap = 8 << 10
	LargeCap   = 16 << 10
	HardCap    = 32 << 10
)

// Tool is one registry entry.
type Tool struct {
	Name        string // exposed as mcp__commander__<Name>
	Title       string
	Description string          // exact text from tools.md
	Schema      json.RawMessage // published input schema, $refs inlined
	Tier        string          // T0 | T1-read | T1 | T2
	Sensitive   bool            // tools.md §0 flag: redactor on, audit keeps 2 KB
	Act         bool            // proposes actions: goes through policy; its description must mention approval (TL-09)
	Writes      bool            // changes Commander's own state (notebook, rules, approvals): never readOnly
	Egress      bool
	Cap         int // default result cap in bytes; 0 means DefaultCap
	Enabled     func(*config.Config) bool
	Run         func(ctx context.Context, cc *RunState, args M) (*Result, error)

	schema *schema
}

// ReadOnly reports whether the tool only observes (MCP readOnlyHint).
func (t *Tool) ReadOnly() bool {
	return !t.Act && !t.Writes && (t.Tier == "T0" || t.Tier == "T1-read")
}

// Result is a handler's successful answer.
type Result struct {
	Data      M   // daemon-produced values only
	Untrusted any // envelope-level untrusted strings (sanitized by the registry)
	AsOf      string
	Summary   string // one line for the Activity feed, composed by the daemon
	// ListPath names the list inside Data the registry may cut at whole elements to fit
	// the budget (for example ["processes"]). The rest is kept for the cursor.
	ListPath []string
	// Truncated is set by a handler that already cut its own output to fit (for example
	// metrics_history downsampling); Omitted counts what it left out.
	Truncated bool
	Omitted   int
}

// Error is a tool error envelope (tools.md §1.4).
type Error struct {
	Kind      string // invalid | refused | unavailable | failed
	Code      string
	Message   string
	Retryable bool
	Hint      string
	Details   M
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Errorf builds an Error.
func Errorf(kind, code string, retryable bool, hint string, details M, format string, a ...any) *Error {
	return &Error{Kind: kind, Code: code, Message: fmt.Sprintf(format, a...), Retryable: retryable, Hint: hint, Details: details}
}

// NotYet is the answer of a tool whose backing component is not built yet.
func NotYet(what string) *Error {
	return Errorf("unavailable", "not_supported", false, "Tell the owner this check is not available yet.", nil,
		"%s is not available yet in this version of Commander.", what)
}

// RunState is everything the registry knows about the calling run. The token binds a
// call to its run; nothing in the tool input says who is calling (brain.md §5.4).
type RunState struct {
	RunID        string
	SessionID    string
	SessionKind  string // chat | incident | digest
	OwnerStarted bool
	IncidentID   string
	ModeAtSpawn  string

	mu        sync.Mutex
	channel   string
	stopped   bool
	calls     int
	memWrites int
	notifies  int
	tainted   bool
	// Act-tool bookkeeping (tools.md §1.9, TL-03, TL-07).
	proposals  int             // act-tool proposals this run (a batch counts once)
	open       map[string]bool // approval ids this run proposed that may still be pending
	statusSeen map[string]bool // approvals approval_status already answered as pending
	refused    map[string]int  // near-identical refused calls, by fingerprint
	cursors    map[string]*cursorEntry
	curBytes   int
	onCall     func(name string) // brain hook: counts tool calls for brain_runs
}

// NewRunState makes the state for one run.
func NewRunState(runID, sessionID, kind string, ownerStarted bool, mode string) *RunState {
	return &RunState{RunID: runID, SessionID: sessionID, SessionKind: kind, OwnerStarted: ownerStarted, ModeAtSpawn: mode}
}

// SetChannel records the channel of the turn now running (dashboard | discord).
func (r *RunState) SetChannel(c string) { r.mu.Lock(); r.channel = c; r.mu.Unlock() }

// Channel returns the current turn's channel.
func (r *RunState) Channel() string { r.mu.Lock(); defer r.mu.Unlock(); return r.channel }

// SetStopped marks the run stopped: later calls are refused until the next turn (§3.5).
func (r *RunState) SetStopped(v bool) { r.mu.Lock(); r.stopped = v; r.mu.Unlock() }

// Stopped reports the flag.
func (r *RunState) Stopped() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.stopped }

// Tainted reports whether the run has read untrusted content (policy.md §10.1).
func (r *RunState) Tainted() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.tainted }

// OnCall sets a hook called once per accepted tool call.
func (r *RunState) OnCall(f func(name string)) { r.mu.Lock(); r.onCall = f; r.mu.Unlock() }

// Calls returns the number of tool calls made so far.
func (r *RunState) Calls() int { r.mu.Lock(); defer r.mu.Unlock(); return r.calls }

// Registry holds the tools, sorted by name and fixed for the life of the process.
type Registry struct {
	d     app.Deps
	audit *audit.Writer
	tools []*Tool
	byNm  map[string]*Tool
	home  string
}

// New builds the registry with the T0 tools of milestone M2.
func New(d app.Deps, aw *audit.Writer) (*Registry, error) {
	r := &Registry{d: d, audit: aw, byNm: map[string]*Tool{}, home: d.Paths.Home}
	for _, t := range builtins(r) {
		if err := r.add(t); err != nil {
			return nil, err
		}
	}
	sort.Slice(r.tools, func(i, j int) bool { return r.tools[i].Name < r.tools[j].Name })
	return r, nil
}

func (r *Registry) add(t *Tool) error {
	s, err := parseSchema(t.Schema)
	if err != nil {
		return fmt.Errorf("tool %s: schema: %w", t.Name, err)
	}
	if len(t.Description) > 300 {
		return fmt.Errorf("tool %s: description over 300 characters", t.Name)
	}
	t.schema = s
	if t.Cap == 0 {
		t.Cap = DefaultCap
	}
	r.tools = append(r.tools, t)
	r.byNm[t.Name] = t
	return nil
}

// Tools returns the tools sorted by name.
func (r *Registry) Tools() []*Tool { return r.tools }

// Lookup returns one tool.
func (r *Registry) Lookup(name string) (*Tool, bool) { t, ok := r.byNm[name]; return t, ok }

// Outcome is what Call returns to a transport.
type Outcome struct {
	Text    string // the serialized envelope, reserved tags escaped
	IsError bool   // ok == false
	AuditID string
}

// Call runs one tool call end to end. It never returns a Go error for a tool problem:
// those are error envelopes. args is the raw JSON object from the client.
func (r *Registry) Call(ctx context.Context, cc *RunState, name string, args json.RawMessage) Outcome {
	start := r.d.Now()
	t, ok := r.byNm[name]
	var (
		res    *Result
		terr   *Error
		parsed M
	)
	if !ok {
		terr = Errorf("invalid", "not_found", false, "Use one of the listed commander tools.", M{"what": "tool"}, "There is no tool named %q.", trimForMessage(name))
	} else {
		parsed, terr = r.parseArgs(t, args)
	}
	if terr == nil {
		terr = r.admit(t, cc)
	}
	var cursorPage *Result
	if terr == nil {
		if c, _ := parsed["cursor"].(string); c != "" {
			cursorPage, terr = r.cursorPage(cc, t, parsed, c)
		}
	}
	if terr == nil {
		if cursorPage != nil {
			res = cursorPage
		} else {
			var err error
			res, err = r.runHandler(ctx, t, cc, parsed)
			if err != nil {
				if !errors.As(err, &terr) {
					r.d.Log.Error("tool handler", "tool", name, "err", err)
					terr = Errorf("failed", "internal", false, "Report to the owner.", nil, "Commander hit an internal error running %s.", name)
				}
			}
		}
	}
	elapsed := r.d.Now().Sub(start)

	var (
		body      M
		truncated bool
		cursor    any
		omitted   int
		untrusted bool
	)
	tier := "T0"
	if t != nil {
		tier = t.Tier
	}
	if terr == nil {
		body, truncated, cursor, omitted = r.shape(t, cc, parsed, res)
		untrusted = hasUntrusted(body)
		if untrusted {
			cc.mu.Lock()
			cc.tainted = true
			cc.mu.Unlock()
		}
	} else {
		body = M{"ok": false, "error": errorBody(terr)}
	}

	// Audit first, so the envelope can carry its id (tools.md §1.2, TL-17).
	pre, _ := marshal(body)
	auditID := r.writeAudit(ctx, t, name, cc, parsed, terr, res, pre, elapsed)

	meta := M{"audit_id": auditID, "elapsed_ms": elapsed.Milliseconds()}
	if terr == nil {
		if res.AsOf != "" {
			meta["as_of"] = res.AsOf
		}
		if omitted > 0 {
			meta["omitted"] = omitted
		}
		body["truncated"] = truncated
		body["cursor"] = cursor
	}
	body["meta"] = meta
	out, err := marshal(body)
	if err != nil {
		out = []byte(`{"ok":false,"error":{"kind":"failed","code":"internal","message":"Result could not be encoded.","retryable":false,"hint":"Report to the owner."}}`)
	}
	out = EscapeReserved(out)

	r.publishActivity(cc, name, tier, terr, res, auditID, elapsed, untrusted)
	return Outcome{Text: string(out), IsError: terr != nil, AuditID: auditID}
}

func (r *Registry) parseArgs(t *Tool, raw json.RawMessage) (M, *Error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, Errorf("invalid", "invalid_argument", true, "Send a JSON object.", M{"pointer": "/", "expected": "object"}, "Arguments are not valid JSON.")
	}
	if verr := t.schema.validate(v, ""); verr != nil {
		return nil, Errorf("invalid", "invalid_argument", true, "Fix the argument and retry once.",
			M{"pointer": verr.Pointer, "expected": verr.Expected}, "%s", verr.Msg)
	}
	m, _ := v.(M)
	return m, nil
}

// admit enforces the run-level checks that come before the handler.
func (r *Registry) admit(t *Tool, cc *RunState) *Error {
	if t.Enabled != nil && !t.Enabled(r.d.Cfg) {
		return Errorf("refused", "not_allowed", false, "Tell the owner the tool is turned off.", M{"reason_code": "tool_disabled"}, "%s is turned off in Commander's settings.", t.Name)
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.stopped {
		return Errorf("refused", "stopped", false, "Stop here. The owner stopped this turn.", M{"reason_code": "stopped"}, "The owner stopped this turn; no more tool calls run until they send a new message.")
	}
	if lim := r.d.Cfg.Brain.Limits.ToolCallsPerRun; lim > 0 && cc.calls >= lim {
		return Errorf("refused", "rate_limited", false, "Tell the owner the step limit for this run was reached.", M{"scope": "run", "limit": lim, "reason_code": "run_calls"}, "This run has used its %d tool calls.", lim)
	}
	cc.calls++
	if cc.onCall != nil {
		cc.onCall(t.Name)
	}
	return nil
}

func (r *Registry) runHandler(ctx context.Context, t *Tool, cc *RunState, args M) (res *Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	res, err = t.Run(ctx, cc, args)
	if err == nil && res == nil {
		err = errors.New("handler returned no result")
	}
	return res, err
}

func errorBody(e *Error) M {
	b := M{"kind": e.Kind, "code": e.Code, "message": e.Message, "retryable": e.Retryable}
	if e.Hint != "" {
		b["hint"] = e.Hint
	}
	if len(e.Details) > 0 {
		b["details"] = e.Details
	}
	return b
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// capFor returns the size budget for one call: the tool's default, or max_bytes when
// the tool accepts it, never above HardCap.
func capFor(t *Tool, args M) int {
	c := t.Cap
	if n, ok := argInt(args, "max_bytes"); ok && n > 0 {
		c = n
	}
	if c > HardCap {
		c = HardCap
	}
	return c
}

// metaReserve leaves room for meta, truncated and cursor added after shaping.
const metaReserve = 220

// shape builds the success envelope and cuts the list to fit the budget.
func (r *Registry) shape(t *Tool, cc *RunState, args M, res *Result) (body M, truncated bool, cursor any, omitted int) {
	sens := t.Sensitive
	data := res.Data
	if data == nil {
		data = M{}
	}
	// Sanitize everything under any "untrusted" member, at any depth.
	sanitizeUntrusted(data, r.home, sens)
	body = M{"ok": true, "data": data}
	if res.Untrusted != nil {
		body["untrusted"] = sanitizeTree(res.Untrusted, r.home, sens)
	}
	budget := capFor(t, args) - metaReserve
	b, _ := marshal(body)
	if len(b) <= budget {
		return body, res.Truncated, nil, res.Omitted
	}
	list, set := listAt(data, res.ListPath)
	if list == nil {
		// Nothing to page: cut the biggest strings instead (never fails, BR-09).
		shrinkStrings(body, budget)
		return body, true, nil, 0
	}
	all := list
	lo, hi := 0, len(all)
	for lo < hi { // largest n whose envelope fits
		mid := (lo + hi + 1) / 2
		set(all[:mid])
		b, _ = marshal(body)
		if len(b) <= budget {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	set(all[:lo])
	if lo == 0 && len(all) > 0 {
		shrinkStrings(body, budget)
	}
	rest := all[lo:]
	if len(rest) > 0 {
		cursor = r.saveCursor(cc, t, args, res, rest)
	}
	return body, true, cursor, len(rest)
}

func sanitizeUntrusted(v any, home string, sens bool) {
	switch t := v.(type) {
	case M:
		for k, x := range t {
			if k == "untrusted" {
				t[k] = sanitizeTree(x, home, sens)
				continue
			}
			sanitizeUntrusted(x, home, sens)
		}
	case []any:
		for _, x := range t {
			sanitizeUntrusted(x, home, sens)
		}
	}
}

// listAt finds the []any at path in data and returns it with a setter.
func listAt(data M, path []string) ([]any, func([]any)) {
	if len(path) == 0 {
		return nil, nil
	}
	cur := data
	for _, p := range path[:len(path)-1] {
		next, ok := cur[p].(M)
		if !ok {
			return nil, nil
		}
		cur = next
	}
	last := path[len(path)-1]
	l, ok := cur[last].([]any)
	if !ok {
		return nil, nil
	}
	return l, func(x []any) { cur[last] = x }
}

// shrinkStrings halves the longest strings until the body fits.
func shrinkStrings(body M, budget int) {
	for i := 0; i < 40; i++ {
		b, _ := marshal(body)
		if len(b) <= budget {
			return
		}
		get, set := longestString(body)
		if get == nil {
			return
		}
		s := get()
		if len(s) < 64 {
			return
		}
		n := len(s) / 2
		for n > 0 && !isRuneStart(s[n]) {
			n--
		}
		set(s[:n] + fmt.Sprintf("…[+%d bytes]", len(s)-n))
	}
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// longestString finds the longest string value in v and returns accessors for it.
func longestString(v any) (get func() string, set func(string)) {
	var (
		bm   M
		bl   []any
		bkey string
		bidx int
		bn   int
	)
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case M:
			for k, x := range t {
				if s, ok := x.(string); ok {
					if len(s) > bn {
						bm, bl, bkey, bn = t, nil, k, len(s)
					}
					continue
				}
				walk(x)
			}
		case []any:
			for i, x := range t {
				if s, ok := x.(string); ok {
					if len(s) > bn {
						bm, bl, bidx, bn = nil, t, i, len(s)
					}
					continue
				}
				walk(x)
			}
		}
	}
	walk(v)
	if bn == 0 {
		return nil, nil
	}
	if bm != nil {
		return func() string { return bm[bkey].(string) }, func(s string) { bm[bkey] = s }
	}
	return func() string { return bl[bidx].(string) }, func(s string) { bl[bidx] = s }
}

func trimForMessage(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 {
			return -1
		}
		return r
	}, s)
}

func (r *Registry) writeAudit(ctx context.Context, t *Tool, name string, cc *RunState, args M, terr *Error, res *Result, envelope []byte, elapsed time.Duration) string {
	if r.audit == nil {
		return ""
	}
	tier := "T0"
	if t != nil {
		tier = t.Tier
	}
	outcome, reason, approvalID := "allowed", "", ""
	if terr == nil && res != nil {
		if st, _ := res.Data["status"].(string); st == "pending_approval" {
			outcome = "pending"
			approvalID, _ = res.Data["approval_id"].(string)
		}
	}
	if terr != nil {
		switch terr.Kind {
		case "refused":
			outcome = "refused"
			reason = terr.Code
			if rc, ok := terr.Details["reason_code"].(string); ok {
				reason = rc
			}
		case "invalid":
			outcome, reason = "invalid", terr.Code
		default:
			outcome, reason = "failed", terr.Code
		}
	}
	var params json.RawMessage
	if args != nil {
		params, _ = marshal(args)
	} else {
		params = json.RawMessage(`{}`)
	}
	sum := sha256.Sum256(envelope)
	result := M{"ok": terr == nil, "bytes": len(envelope), "sha256": hex.EncodeToString(sum[:]), "elapsed_ms": elapsed.Milliseconds()}
	if t != nil && t.Sensitive {
		head := envelope
		if len(head) > 2048 {
			head = head[:2048]
		}
		result["head"] = string(head)
	}
	if terr != nil {
		result["error"] = M{"kind": terr.Kind, "code": terr.Code}
	}
	resJSON, _ := marshal(result)
	ch := cc.Channel()
	if ch != "dashboard" && ch != "discord" {
		ch = "internal"
	}
	e, err := r.audit.Append(ctx, audit.Record{
		Kind: "tool_call", Tier: tier, SessionID: cc.SessionID, RunID: cc.RunID, Proposer: "claude",
		Channel: ch, Action: name, ApprovalID: approvalID, Outcome: outcome, Reason: reason, Params: params, Result: resJSON,
	})
	if err != nil {
		r.d.Log.Error("audit append", "tool", name, "err", err)
		return ""
	}
	return e.ID
}

func (r *Registry) publishActivity(cc *RunState, name, tier string, terr *Error, res *Result, auditID string, elapsed time.Duration, untrusted bool) {
	status, summary := "ok", ""
	if res != nil {
		summary = res.Summary
	}
	if terr != nil {
		status = "error"
		if terr.Kind == "refused" {
			status = "denied"
			if terr.Code == "stopped" {
				status = "stopped"
			}
		}
		summary = terr.Message
	}
	var approval any
	if res != nil {
		if id, _ := res.Data["approval_id"].(string); id != "" {
			approval = id
		}
	}
	var incident any
	if cc.IncidentID != "" {
		incident = cc.IncidentID
	}
	id := auditID
	if id == "" {
		id = "aud_unrecorded"
	}
	r.d.Bus.Publish("activity", M{"item": M{
		"id": id, "ts": r.d.Now().Format(time.RFC3339), "kind": "tool_call", "actor": "claude",
		"title": name, "summary": summary, "status": status, "tier": tier,
		"duration_ms": elapsed.Milliseconds(), "run_id": cc.RunID, "incident_id": incident,
		"approval_id": approval, "audit_id": nilIfEmpty(auditID), "untrusted": untrusted, "has_detail": auditID != "",
	}})
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
