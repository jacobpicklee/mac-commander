package policy

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Rules (policy.md §6). Triggers are parsed and validated but never fired in M4 (that is M6):
// a trigger rule matches only a proposal made by that same rule (Proposer{Kind: ByRule,
// RuleID}); a gate rule (no trigger) matches every proposal of its action.

const (
	ruleMaxName        = 80
	ruleMaxIn          = 20
	ruleMaxRegex       = 200
	ruleMaxDepth       = 3
	ruleMaxLeaves      = 10
	ruleDefaultPerDay  = 10
	ruleMaxPerDay      = 1000
	discordRuleExpiry  = 7 * 24 * time.Hour
	defaultRuleExpiry  = 30 * 24 * time.Hour
	discordExpirySlack = time.Minute
)

var (
	scheduleRe = regexp.MustCompile(`^(daily|weekly (mon|tue|wed|thu|fri|sat|sun)|monthly ([1-9]|1[0-9]|2[0-8])) ([01][0-9]|2[0-3]):[0-5][0-9]$`)
	hhmmRe     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	kindRe     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
)

var weekdays = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}

var ruleMessages = map[string]string{
	"RULE_E_SCHEMA":        "The rule isn't valid JSON for this schema: {detail}.",
	"RULE_E_ACTION":        `Unknown action "{name}".`,
	"RULE_E_WILDCARD":      `"action": "*" is only allowed for "never" rules.`,
	"RULE_E_T3":            "Rules can't cover forbidden actions.",
	"RULE_E_PRIVILEGED":    "Rules can't cover admin actions.",
	"RULE_E_PROTECTED":     "{target} is protected, so no rule can act on it.",
	"RULE_E_LOCAL_ONLY":    `"{name}" can only be approved in the dashboard, so an automatic rule isn't allowed. Use "ask".`,
	"RULE_E_NOT_RULEABLE":  `"{name}" can never run automatically.`,
	"RULE_E_UNCONSTRAINED": `An automatic rule for "{name}" must pin {params}.`,
	"RULE_E_DISCARD":       "No rule may press a button that discards unsaved work.",
	"RULE_E_REGEX":         "The pattern isn't valid, or is longer than 200 characters.",
	"RULE_E_CONDITION":     "Conditions can nest 3 deep and hold at most 10 checks.",
	"RULE_E_EXPIRY":        "The expiry is in the past. (Rules made from Discord always expire after 7 days; extend them in the dashboard.)",
	"RULE_E_CHANNEL":       `From Discord, "Always allow" can only create an exact-match rule. Edit rules in the dashboard.`,
	"RULE_E_TRIGGER":       `This trigger can't produce "{name}" (for example, a dialog trigger needs dialog_respond).`,
	"RULE_E_DUPLICATE":     `An identical rule already exists: "{rule}".`,
	"RULE_E_PROVENANCE":    "Claude's proposals can only be accepted by you in the dashboard.",
	"RULE_E_SELF":          "Rules can't change Commander's own settings or rules.",
}

func ruleErr(code string, args map[string]string) *RuleError {
	tpl := ruleMessages[code]
	msg := placeholderRe.ReplaceAllStringFunc(tpl, func(m string) string {
		k := m[1 : len(m)-1]
		v := args[k]
		if v == "" {
			v = placeholderDefaults[k]
		}
		return Sanitize(v, MaxMessageArg)
	})
	return &RuleError{Code: code, Message: msg}
}

func schemaErr(detail string) *RuleError {
	return ruleErr("RULE_E_SCHEMA", map[string]string{"detail": detail})
}

// RuleMessage is the §6.4 message for a RULE_E_* code.
func RuleMessage(code string, args map[string]string) string { return ruleErr(code, args).Message }

// ---------------------------------------------------------------------------- conditions

type condNode struct {
	op     string // all | any | not | idle_hours_gte | time_window | metric | no_protected_build | owner_active
	kids   []*condNode
	num    float64
	flag   bool
	days   map[time.Weekday]bool
	from   int // minutes after midnight
	to     int
	metric string
	cmp    string
	value  float64
}

type timeWindowJSON struct {
	Days []string `json:"days,omitempty"`
	From string   `json:"from"`
	To   string   `json:"to"`
}

type metricJSON struct {
	Name  string          `json:"name"`
	Op    string          `json:"op"`
	Value json.RawMessage `json:"value"`
}

var metricNames = map[string]bool{"disk_free_pct": true, "disk_free_gb": true, "memory_pressure": true, "swap_gb": true, "target_cpu_pct": true, "target_footprint_mb": true}

var pressureLevel = map[string]float64{"normal": 0, "warn": 1, "critical": 2}

func strictDecode(raw json.RawMessage, v any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && !d.More()
}

func hhmm(s string) (int, bool) {
	if !hhmmRe.MatchString(s) {
		return 0, false
	}
	h, _ := strconv.Atoi(s[:2])
	m, _ := strconv.Atoi(s[3:])
	return h*60 + m, true
}

// parseCond parses a condition tree; leaves counts the checks seen so far.
func parseCond(raw json.RawMessage, depth int, leaves *int) (*condNode, *RuleError) {
	var m map[string]json.RawMessage
	if !strictDecode(raw, &m) || len(m) != 1 {
		return nil, schemaErr("each condition is an object with exactly one key")
	}
	for k, v := range m {
		switch k {
		case "all", "any":
			if depth+1 > ruleMaxDepth {
				return nil, ruleErr("RULE_E_CONDITION", nil)
			}
			var list []json.RawMessage
			if !strictDecode(v, &list) || len(list) == 0 {
				return nil, schemaErr(k + " takes a non-empty list")
			}
			n := &condNode{op: k}
			for _, c := range list {
				kid, e := parseCond(c, depth+1, leaves)
				if e != nil {
					return nil, e
				}
				n.kids = append(n.kids, kid)
			}
			return n, nil
		case "not":
			if depth+1 > ruleMaxDepth {
				return nil, ruleErr("RULE_E_CONDITION", nil)
			}
			kid, e := parseCond(v, depth+1, leaves)
			if e != nil {
				return nil, e
			}
			return &condNode{op: "not", kids: []*condNode{kid}}, nil
		}
		*leaves++
		if *leaves > ruleMaxLeaves {
			return nil, ruleErr("RULE_E_CONDITION", nil)
		}
		n := &condNode{op: k}
		switch k {
		case "idle_hours_gte":
			if !strictDecode(v, &n.num) || n.num < 0 || n.num > 24*90 {
				return nil, schemaErr("idle_hours_gte takes a number of hours")
			}
		case "no_protected_build", "owner_active":
			if !strictDecode(v, &n.flag) {
				return nil, schemaErr(k + " takes true or false")
			}
		case "time_window":
			var tw timeWindowJSON
			if !strictDecode(v, &tw) {
				return nil, schemaErr("time_window takes days, from and to")
			}
			var ok1, ok2 bool
			n.from, ok1 = hhmm(tw.From)
			n.to, ok2 = hhmm(tw.To)
			if !ok1 || !ok2 {
				return nil, schemaErr("time_window from and to are HH:MM")
			}
			if len(tw.Days) > 7 {
				return nil, schemaErr("time_window days lists at most 7 days")
			}
			n.days = map[time.Weekday]bool{}
			for _, d := range tw.Days {
				wd, ok := weekdays[d]
				if !ok {
					return nil, schemaErr("time_window days are mon..sun")
				}
				n.days[wd] = true
			}
		case "metric":
			var mj metricJSON
			if !strictDecode(v, &mj) || !metricNames[mj.Name] {
				return nil, schemaErr("metric needs a known name, an op and a value")
			}
			switch mj.Op {
			case "<", "<=", ">", ">=", "==":
			default:
				return nil, schemaErr("metric op is one of < <= > >= ==")
			}
			n.metric, n.cmp = mj.Name, mj.Op
			if mj.Name == "memory_pressure" {
				var s string
				if !strictDecode(mj.Value, &s) {
					return nil, schemaErr("memory_pressure compares with normal, warn or critical")
				}
				lv, ok := pressureLevel[s]
				if !ok {
					return nil, schemaErr("memory_pressure compares with normal, warn or critical")
				}
				n.value = lv
			} else if !strictDecode(mj.Value, &n.value) {
				return nil, schemaErr("metric value is a number")
			}
		default:
			return nil, schemaErr("unknown condition")
		}
		return n, nil
	}
	return nil, schemaErr("empty condition")
}

func compare(a float64, op string, b float64) bool {
	switch op {
	case "<":
		return a < b
	case "<=":
		return a <= b
	case ">":
		return a > b
	case ">=":
		return a >= b
	case "==":
		return a == b
	}
	return false
}

// evalCond evaluates a condition over the machine facts and the local time in now's location.
func evalCond(n *condNode, bundle string, f *Facts, now time.Time) bool {
	switch n.op {
	case "all":
		for _, k := range n.kids {
			if !evalCond(k, bundle, f, now) {
				return false
			}
		}
		return true
	case "any":
		for _, k := range n.kids {
			if evalCond(k, bundle, f, now) {
				return true
			}
		}
		return false
	case "not":
		return !evalCond(n.kids[0], bundle, f, now)
	case "idle_hours_gte":
		h, ok := f.IdleHours[bundle] // unavailable in M4: never matches
		return ok && bundle != "" && h >= n.num
	case "no_protected_build":
		return !f.ProtectedBuildRunning == n.flag
	case "owner_active":
		return f.OwnerActive == n.flag
	case "time_window":
		min := now.Hour()*60 + now.Minute()
		day := func(d time.Weekday) bool { return len(n.days) == 0 || n.days[d] }
		if n.from <= n.to {
			return min >= n.from && min <= n.to && day(now.Weekday())
		}
		// Spans midnight: the window belongs to the day it started on.
		if min >= n.from {
			return day(now.Weekday())
		}
		if min <= n.to {
			return day((now.Weekday() + 6) % 7)
		}
		return false
	case "metric":
		var v float64
		switch n.metric {
		case "disk_free_pct":
			v = f.DiskFreePct
		case "disk_free_gb":
			v = f.DiskFreeGB
		case "swap_gb":
			v = f.SwapGB
		case "memory_pressure":
			lv, ok := pressureLevel[f.MemoryPressure]
			if !ok {
				return false
			}
			v = lv
		default:
			return false // per-target metrics are not in M4's facts
		}
		return compare(v, n.cmp, n.value)
	}
	return false
}

// ---------------------------------------------------------------------------- triggers

func checkTrigger(raw json.RawMessage, action, effect string) *RuleError {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil
	}
	name := map[string]string{"name": action}
	var m map[string]json.RawMessage
	if !strictDecode(raw, &m) || len(m) != 1 {
		return ruleErr("RULE_E_TRIGGER", name)
	}
	if effect == "deny" || action == "*" {
		return ruleErr("RULE_E_TRIGGER", name) // a trigger proposes; a never-rule proposes nothing
	}
	for k, v := range m {
		switch k {
		case "schedule":
			var s string
			if !strictDecode(v, &s) || !scheduleRe.MatchString(s) {
				return ruleErr("RULE_E_TRIGGER", name)
			}
		case "dialog":
			var o struct{}
			if !strictDecode(v, &o) || action != "dialog_respond" {
				return ruleErr("RULE_E_TRIGGER", name)
			}
		case "app_idle":
			var o struct{}
			if !strictDecode(v, &o) || action != "app_quit" {
				return ruleErr("RULE_E_TRIGGER", name)
			}
		case "incident":
			var o struct {
				Kind string `json:"kind"`
			}
			if !strictDecode(v, &o) || !kindRe.MatchString(o.Kind) {
				return ruleErr("RULE_E_TRIGGER", name)
			}
		default:
			return ruleErr("RULE_E_TRIGGER", name)
		}
	}
	return nil
}

func hasTrigger(r *Rule) bool {
	t := bytes.TrimSpace(r.Trigger)
	return len(t) > 0 && string(t) != "null"
}

// ---------------------------------------------------------------------------- constraints

func opCount(c Constraint) int {
	n := 0
	for _, set := range []bool{c.Eq != nil, c.In != nil, c.Prefix != nil, c.Regex != nil, c.Lte != nil, c.Gte != nil, c.SetEq != nil} {
		if set {
			n++
		}
	}
	return n
}

func decodeAny(raw json.RawMessage) (any, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil || d.More() {
		return nil, false
	}
	return v, true
}

func canonAny(v any) string {
	b, err := encodeCanonical(v)
	if err != nil {
		return "\x00invalid"
	}
	return string(b)
}

var targetKeys = map[string]bool{"bundle_id": true, "team_id": true, "path_prefix": true, "label": true}

var discardTitles = []string{"don't save", "dont save", "don’t save", "discard", "delete", "revert", "don't keep", "lose changes"}

func isDiscardTitle(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, d := range discardTitles {
		if s == d || strings.HasPrefix(s, d) {
			return true
		}
	}
	return false
}

func validateConstraint(key string, c Constraint, isPath, allowRegex, allowSetEq bool) *RuleError {
	if opCount(c) != 1 {
		return schemaErr("each constraint has exactly one operator")
	}
	switch {
	case c.Eq != nil:
		if _, ok := decodeAny(c.Eq); !ok {
			return schemaErr("eq holds a JSON value")
		}
	case c.In != nil:
		if len(c.In) == 0 || len(c.In) > ruleMaxIn {
			return schemaErr("in holds 1 to 20 values")
		}
		for _, v := range c.In {
			if _, ok := decodeAny(v); !ok {
				return schemaErr("in holds JSON values")
			}
		}
	case c.Prefix != nil:
		p := *c.Prefix
		if p == "" || checkText(p, "", false) != nil {
			return schemaErr("prefix is a non-empty string")
		}
		if isPath && (!strings.HasSuffix(p, "/") || checkPathInput("", strings.TrimSuffix(p, "/")) != nil) {
			return schemaErr("a path prefix is an absolute or ~/ path ending in /")
		}
	case c.Regex != nil:
		if len(*c.Regex) > ruleMaxRegex {
			return ruleErr("RULE_E_REGEX", nil)
		}
		if _, err := regexp.Compile("^(?:" + *c.Regex + ")$"); err != nil {
			return ruleErr("RULE_E_REGEX", nil)
		}
		if !allowRegex {
			return ruleErr("RULE_E_REGEX", nil) // only on dialog title/text (§6.1)
		}
	case c.SetEq != nil:
		if !allowSetEq || len(c.SetEq) == 0 || len(c.SetEq) > ruleMaxIn {
			return schemaErr("set_eq is only for a dialog's buttons")
		}
	}
	return nil
}

// constraintMatch tests one constraint against a param value (nil when absent).
func constraintMatch(c Constraint, v any, present bool, home string) bool {
	if !present {
		return false
	}
	switch {
	case c.Eq != nil:
		want, ok := decodeAny(c.Eq)
		if !ok {
			return false
		}
		if wa, ok := want.([]any); ok {
			if va, ok := v.([]any); ok {
				return sameSet(wa, va)
			}
		}
		return canonAny(want) == canonAny(v)
	case c.In != nil:
		set := make(map[string]bool, len(c.In))
		for _, raw := range c.In {
			if x, ok := decodeAny(raw); ok {
				set[canonAny(x)] = true
			}
		}
		if va, ok := v.([]any); ok {
			if len(va) == 0 {
				return false
			}
			for _, x := range va {
				if !set[canonAny(x)] {
					return false
				}
			}
			return true
		}
		return set[canonAny(v)]
	case c.Prefix != nil:
		pre := ExpandHome(*c.Prefix, home)
		test := func(x any) bool {
			s, ok := x.(string)
			return ok && strings.HasPrefix(ExpandHome(s, home), pre)
		}
		if va, ok := v.([]any); ok {
			if len(va) == 0 {
				return false
			}
			for _, x := range va {
				if !test(x) {
					return false
				}
			}
			return true
		}
		return test(v)
	case c.Regex != nil:
		s, ok := v.(string)
		if !ok {
			return false
		}
		re, err := regexp.Compile("^(?:" + *c.Regex + ")$")
		return err == nil && re.MatchString(s)
	case c.Lte != nil, c.Gte != nil:
		var f float64
		switch t := v.(type) {
		case json.Number:
			x, err := t.Float64()
			if err != nil {
				return false
			}
			f = x
		default:
			return false
		}
		if c.Lte != nil {
			return f <= *c.Lte
		}
		return f >= *c.Gte
	case c.SetEq != nil:
		va, ok := v.([]any)
		if !ok {
			return false
		}
		wa := make([]any, len(c.SetEq))
		for i, s := range c.SetEq {
			wa[i] = s
		}
		return sameSet(wa, va)
	}
	return false
}

func sameSet(a, b []any) bool {
	if len(a) != len(b) {
		return false
	}
	ka := make([]string, len(a))
	kb := make([]string, len(b))
	for i := range a {
		ka[i], kb[i] = canonAny(a[i]), canonAny(b[i])
	}
	sort.Strings(ka)
	sort.Strings(kb)
	for i := range ka {
		if ka[i] != kb[i] {
			return false
		}
	}
	return true
}

func targetField(t Target, key string) string {
	switch key {
	case "bundle_id":
		return t.BundleID
	case "team_id":
		return t.TeamID
	case "label":
		return t.Label
	case "path_prefix":
		return t.Path
	}
	return ""
}

// targetMatch: deny rules match when any target satisfies the constraint; ask and auto rules
// need every target that has the field to satisfy it, and at least one to have it.
func targetMatch(key string, c Constraint, targets []Target, any_ bool, home string) bool {
	seen := false
	for _, t := range targets {
		f := targetField(t, key)
		if f == "" {
			continue
		}
		seen = true
		var ok bool
		if key == "path_prefix" {
			switch {
			case c.Prefix != nil:
				// validateConstraint makes a path prefix end in "/", so this is a folder and
				// what is inside it.
				pre := ExpandHome(*c.Prefix, home)
				ok = pre != "" && (strings.HasPrefix(f, pre) || f == strings.TrimSuffix(pre, "/"))
			case c.Eq != nil:
				// eq is that one path, not a string prefix: for auto and ask rules "~/x" does
				// not match "~/xy" or "~/x/y". A deny rule also covers what is inside the path
				// (component-wise, never "~/xy"): a never-rule only makes things stricter.
				var want string
				if json.Unmarshal(c.Eq, &want) == nil && want != "" {
					w := strings.TrimSuffix(ExpandHome(want, home), "/")
					g := strings.TrimSuffix(f, "/")
					ok = w != "" && (g == w || (any_ && strings.HasPrefix(g, w+"/")))
				}
			}
		} else {
			ok = constraintMatch(c, f, true, home)
		}
		if ok && any_ {
			return true
		}
		if !ok && !any_ {
			return false
		}
	}
	return seen && !any_
}

// ---------------------------------------------------------------------------- matching

type ruleMatch struct {
	Deny, Ask, Auto *Rule
}

func ruleActive(r *Rule, now time.Time) bool {
	return r.Enabled && (r.ExpiresAt == nil || now.Before(*r.ExpiresAt))
}

func specificity(r *Rule) int {
	n := len(r.Match.Params) + len(r.Match.Target)
	if r.Match.Action != "*" {
		n += 100
	}
	return n
}

// newer reports whether rule a (at index ia) is newer than b (at ib). Rule ids are ULIDs,
// which sort by creation time; without ids the later list position wins.
func newer(a *Rule, ia int, b *Rule, ib int) bool {
	if a.ID != "" && b.ID != "" && a.ID != b.ID {
		return a.ID > b.ID
	}
	return ia > ib
}

func paramsMap(p Params) map[string]any {
	d := json.NewDecoder(bytes.NewReader(p))
	d.UseNumber()
	var m map[string]any
	if d.Decode(&m) != nil {
		return nil
	}
	return m
}

// ruleApplies tests match, trigger and conditions (not enabled or expiry).
func ruleApplies(r *Rule, spec *ActionSpec, a *Action, p Proposer, s *State, pm map[string]any, targets []Target, deny bool) bool {
	if r.Match.Action != a.Name && !(r.Match.Action == "*" && deny) {
		return false
	}
	if hasTrigger(r) && (p.Kind != ByRule || p.RuleID != r.ID || r.ID == "") {
		return false
	}
	home := ""
	if s.Env != nil {
		home = s.Env.Home
	}
	for k, c := range r.Match.Params {
		var v any
		present := false
		if k == "bytes" {
			v, present = json.Number(strconv.FormatInt(a.Impact.Bytes, 10)), true
		} else {
			v, present = pm[k]
		}
		if !constraintMatch(c, v, present, home) {
			return false
		}
		// Path prefixes are compared after realpath too: every resolved path must match.
		if c.Prefix != nil && spec != nil && contains(spec.PathParams, k) {
			pre := ExpandHome(*c.Prefix, home)
			for _, t := range a.Targets {
				if t.Kind == TargetPath && !strings.HasPrefix(t.Path, pre) {
					return false
				}
			}
		}
	}
	for k, c := range r.Match.Target {
		if !targetMatch(k, c, targets, deny, home) {
			return false
		}
	}
	if len(bytes.TrimSpace(r.When)) > 0 && string(bytes.TrimSpace(r.When)) != "null" {
		leaves := 0
		n, e := parseCond(r.When, 0, &leaves)
		if e != nil {
			return false
		}
		bundle := ""
		for _, t := range targets {
			if t.BundleID != "" {
				bundle = t.BundleID
				break
			}
		}
		if !evalCond(n, bundle, &s.Facts, s.Now) {
			return false
		}
	}
	return true
}

func matchRules(spec *ActionSpec, a *Action, p Proposer, s *State) ruleMatch {
	var m ruleMatch
	var idx [3]int
	pm := paramsMap(a.Params)
	var e *Env
	if s.Env != nil {
		e = s.Env
	}
	targets := allTargets(spec, a, envOr(e))
	scope := RuleNone
	if spec != nil {
		scope = ruleScope(spec, a)
	}
	pick := func(slot **Rule, k int, r *Rule, i int) {
		if *slot == nil || specificity(r) > specificity(*slot) ||
			(specificity(r) == specificity(*slot) && newer(r, i, *slot, idx[k])) {
			*slot, idx[k] = r, i
		}
	}
	for i := range s.Rules {
		r := &s.Rules[i]
		if !ruleActive(r, s.Now) {
			continue
		}
		switch r.Effect {
		case "deny":
			if ruleApplies(r, spec, a, p, s, pm, targets, true) {
				pick(&m.Deny, 0, r, i)
			}
		case "ask", "auto":
			if scope == RuleNone || !ruleApplies(r, spec, a, p, s, pm, targets, false) {
				continue
			}
			if r.Effect == "ask" || scope == RuleAskOnly {
				pick(&m.Ask, 1, r, i) // an auto rule on an ask-only action only asks
			} else {
				pick(&m.Auto, 2, r, i)
			}
		}
	}
	return m
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------- validation

func parseRule(body json.RawMessage, c RuleContext) (Rule, *RuleError) {
	if len(body) > maxParamsBytes || !utf8.Valid(body) {
		return Rule{}, schemaErr("the body is too large or not UTF-8")
	}
	var r Rule
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil || d.More() {
		return Rule{}, schemaErr("unknown field or wrong type")
	}
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(body, &keys)
	// Server-set fields are ignored on input (PI-26).
	r.ID, r.Version = "", 0
	src := "settings"
	switch c.CreatedVia {
	case "claude":
		src = "claude_proposal"
		r.Enabled = false // only an owner Accept in the dashboard enables it (POL-03)
	case "discord":
		src = "approval"
	}
	r.Provenance = &RuleProvenance{Source: src, CreatedVia: c.CreatedVia}
	if _, ok := keys["expires_at"]; !ok {
		exp := c.Now.Add(defaultRuleExpiry)
		if c.CreatedVia == "discord" {
			exp = c.Now.Add(discordRuleExpiry)
		}
		r.ExpiresAt = &exp
	}
	if e := validateRule(r, c); e != nil {
		return Rule{}, e
	}
	return r, nil
}

// exactKeys are the parameters an exact-match rule pins: the action's IdentParams, plus
// item_ids for a storage_clean of a category whose items are named one by one
// (storageNeedsItems). "Always allow" on one large file must not cover every large file.
// categoryIDs is the decoded category_ids value (a []any of strings), or nil.
func exactKeys(spec *ActionSpec, categoryIDs any) []string {
	keys := append([]string(nil), spec.IdentParams...)
	if spec.Name != "storage_clean" {
		return keys
	}
	cats, _ := categoryIDs.([]any)
	for _, c := range cats {
		if s, ok := c.(string); ok && storageNeedsItems[s] {
			return append(keys, "item_ids")
		}
	}
	return keys
}

// discordExact reports whether r has the only shape Discord may create (§4.4).
func discordExact(r *Rule, spec *ActionSpec, now time.Time) bool {
	if spec == nil || r.Effect != "auto" || hasTrigger(r) || len(r.Match.Target) > 0 {
		return false
	}
	if w := bytes.TrimSpace(r.When); len(w) > 0 && string(w) != "null" {
		return false
	}
	var cats any
	if c, ok := r.Match.Params["category_ids"]; ok && c.Eq != nil {
		cats, _ = decodeAny(c.Eq)
	}
	keys := exactKeys(spec, cats)
	if len(r.Match.Params) != len(keys) || len(keys) == 0 {
		return false
	}
	for _, k := range keys {
		c, ok := r.Match.Params[k]
		if !ok || c.Eq == nil || opCount(c) != 1 {
			return false
		}
	}
	return r.ExpiresAt != nil && !r.ExpiresAt.After(now.Add(discordRuleExpiry+discordExpirySlack))
}

func validateRule(r Rule, c RuleContext) *RuleError {
	e := envOr(c.Env)
	// Schema.
	name := strings.TrimSpace(r.Name)
	if name == "" || utf8.RuneCountInString(name) > ruleMaxName || checkText(name, "", false) != nil {
		return schemaErr("name is 1 to 80 plain characters")
	}
	switch r.Effect {
	case "auto", "ask", "deny":
	default:
		return schemaErr("effect is auto, ask or deny")
	}
	switch r.Notify {
	case "", "each", "summary", "none":
	default:
		return schemaErr("notify is each, summary or none")
	}
	if r.Limits != nil && (r.Limits.MaxPerDay < 0 || r.Limits.MaxPerDay > ruleMaxPerDay) {
		return schemaErr("limits.max_per_day is 1 to 1000")
	}
	if r.Match.Action == "" {
		return schemaErr("match.action is required")
	}
	act := r.Match.Action
	nameArg := map[string]string{"name": act}

	// Channel and provenance.
	var spec *ActionSpec
	if act != "*" {
		s, ok := lookup(act)
		if !ok {
			return ruleErr("RULE_E_ACTION", nameArg)
		}
		spec = s
	}
	if c.CreatedVia == "discord" && !discordExact(&r, spec, c.Now) {
		return ruleErr("RULE_E_CHANNEL", nil)
	}
	if c.Accepting && c.CreatedVia != "dashboard" {
		return ruleErr("RULE_E_PROVENANCE", nil)
	}
	if pv := r.Provenance; pv != nil && pv.Source == "claude_proposal" && r.Enabled && pv.AcceptedAt == nil &&
		!(c.Accepting && c.CreatedVia == "dashboard") {
		return ruleErr("RULE_E_PROVENANCE", nil)
	}

	// Action and wildcard.
	if act == "*" {
		if r.Effect != "deny" {
			return ruleErr("RULE_E_WILDCARD", nil)
		}
		if len(r.Match.Params) > 0 {
			return schemaErr(`"*" rules constrain targets only`)
		}
	}
	if e := checkTrigger(r.Trigger, act, r.Effect); e != nil {
		return e
	}

	// Constraints.
	for k, cn := range r.Match.Params {
		if k == "button" && cn.Eq != nil {
			var b string
			if json.Unmarshal(cn.Eq, &b) == nil && isDiscardTitle(b) {
				return ruleErr("RULE_E_DISCARD", nil)
			}
		}
	}
	for k, cn := range r.Match.Params {
		if spec != nil && k != "bytes" && !contains(spec.ParamNames, k) {
			return schemaErr("match.params names a parameter this action does not take")
		}
		isPath := spec != nil && contains(spec.PathParams, k)
		dialog := act == "dialog_respond"
		if e := validateConstraint(k, cn, isPath, dialog && (k == "title" || k == "text"), dialog && k == "buttons"); e != nil {
			return e
		}
		if (cn.Lte != nil || cn.Gte != nil) && k != "bytes" && spec != nil && !numericParam(k) {
			return schemaErr("lte and gte compare numbers")
		}
	}
	for k, cn := range r.Match.Target {
		if !targetKeys[k] {
			return schemaErr("match.target keys are bundle_id, team_id, path_prefix and label")
		}
		if e := validateConstraint(k, cn, k == "path_prefix", false, false); e != nil {
			return e
		}
		if k == "path_prefix" && cn.Prefix == nil && cn.Eq == nil {
			return schemaErr("path_prefix takes prefix or eq")
		}
	}
	if w := bytes.TrimSpace(r.When); len(w) > 0 && string(w) != "null" {
		leaves := 0
		if _, e := parseCond(r.When, 0, &leaves); e != nil {
			return e
		}
	}

	strict := r.Effect != "deny" // a never-rule only makes things stricter
	if strict {
		// Commander's own identities and T3 paths.
		ids, paths := constraintIdentities(&r, e)
		for _, t := range ids {
			if selfID(t.BundleID, e.CommanderBundleIDs) || selfID(t.Label, e.CommanderLabels) {
				return ruleErr("RULE_E_SELF", nil)
			}
		}
		kind := pathKind(act)
		if kind == noPaths {
			kind = homeScoped
		}
		for _, p := range paths {
			switch pathT3(strings.TrimSuffix(p, "/"), kind, e, c.Protected) {
			case "":
			case T3_SELF:
				return ruleErr("RULE_E_SELF", nil)
			default:
				return ruleErr("RULE_E_T3", nil)
			}
		}
		if spec != nil && isPrivileged(act) {
			return ruleErr("RULE_E_PRIVILEGED", nil)
		}
		if c.Protected != nil {
			targets := ids
			for _, p := range paths {
				targets = append(targets, Target{Kind: TargetPath, Path: strings.TrimSuffix(p, "/")})
			}
			if hits := c.Protected.Match(targets); len(hits) > 0 {
				return ruleErr("RULE_E_PROTECTED", map[string]string{"target": hits[0].Entry})
			}
		}
	}
	if r.Effect == "auto" && spec != nil {
		if codeLocalOnly(act) || contains(e.LocalOnlyExtra, act) {
			return ruleErr("RULE_E_LOCAL_ONLY", nameArg)
		}
	}
	if strict && spec != nil {
		scope := spec.Ruleable
		if act == "storage_clean" && pinsLeftovers(&r) {
			scope = RuleAskOnly // app_leftovers: one confirmed item at a time
		}
		if scope == RuleNone || (r.Effect == "auto" && scope != RuleAuto) {
			return ruleErr("RULE_E_NOT_RULEABLE", nameArg)
		}
		if r.Effect == "auto" {
			var missing []string
			for _, k := range spec.IdentParams {
				cn, ok := r.Match.Params[k]
				if !ok || (cn.Eq == nil && cn.In == nil) {
					missing = append(missing, k)
				}
			}
			if len(missing) > 0 {
				return ruleErr("RULE_E_UNCONSTRAINED", map[string]string{"name": act, "params": strings.Join(missing, ", ")})
			}
		}
	}
	if r.ExpiresAt != nil && !r.ExpiresAt.After(c.Now) {
		return ruleErr("RULE_E_EXPIRY", nil)
	}
	key := ruleKey(&r)
	for i := range c.Existing {
		x := &c.Existing[i]
		if (r.ID != "" && x.ID == r.ID) || ruleKey(x) != key {
			continue
		}
		return ruleErr("RULE_E_DUPLICATE", map[string]string{"rule": x.Name})
	}
	return nil
}

// codeLocalOnly is the code-defined local-only list as far as it is known from the name
// alone (§2.4, U5). startup_disable is local-only unless Commander made the item; it is
// ask-only at best, so NOT_RULEABLE refuses automatic rules for it.
func codeLocalOnly(name string) bool {
	return name == "shell_exec" || isPrivileged(name)
}

func numericParam(k string) bool {
	switch k {
	case "pid", "start_us", "timeout_s", "item":
		return true
	}
	return false
}

func pinsLeftovers(r *Rule) bool {
	cn, ok := r.Match.Params["category_ids"]
	if !ok {
		return true // unpinned categories could include app_leftovers
	}
	vals := []json.RawMessage{}
	if cn.Eq != nil {
		vals = append(vals, cn.Eq)
	}
	vals = append(vals, cn.In...)
	for _, raw := range vals {
		if bytes.Contains(raw, []byte(`"app_leftovers"`)) {
			return true
		}
	}
	return false
}

// constraintIdentities lists the bundle ids, labels and paths a rule's constraints name.
func constraintIdentities(r *Rule, e *Env) ([]Target, []string) {
	var ids []Target
	var paths []string
	strs := func(c Constraint) []string {
		var out []string
		add := func(raw json.RawMessage) {
			v, ok := decodeAny(raw)
			if !ok {
				return
			}
			switch t := v.(type) {
			case string:
				out = append(out, t)
			case []any:
				for _, x := range t {
					if s, ok := x.(string); ok {
						out = append(out, s)
					}
				}
			}
		}
		if c.Eq != nil {
			add(c.Eq)
		}
		for _, x := range c.In {
			add(x)
		}
		if c.Prefix != nil {
			out = append(out, *c.Prefix)
		}
		return out
	}
	collect := func(k string, c Constraint) {
		for _, s := range strs(c) {
			switch k {
			case "bundle_id":
				ids = append(ids, Target{Kind: TargetApp, BundleID: s})
			case "label":
				ids = append(ids, Target{Kind: TargetLaunchItem, Label: s})
			case "paths", "path_prefix":
				paths = append(paths, ExpandHome(s, e.Home))
			}
		}
	}
	for k, c := range r.Match.Params {
		collect(k, c)
	}
	for k, c := range r.Match.Target {
		collect(k, c)
	}
	return ids, paths
}

func ruleKey(r *Rule) string {
	type key struct {
		Effect  string          `json:"effect"`
		Trigger json.RawMessage `json:"trigger,omitempty"`
		Match   RuleMatch       `json:"match"`
		When    json.RawMessage `json:"when,omitempty"`
	}
	b, err := json.Marshal(key{r.Effect, nullIfEmpty(r.Trigger), r.Match, nullIfEmpty(r.When)})
	if err != nil {
		return "\x00" + r.ID
	}
	v, ok := decodeAny(b)
	if !ok {
		return string(b)
	}
	return canonAny(v)
}

func nullIfEmpty(r json.RawMessage) json.RawMessage {
	t := bytes.TrimSpace(r)
	if len(t) == 0 || string(t) == "null" {
		return nil
	}
	return t
}

// exactRule is ExactRule (§6.3, §4.4): action exact, every IdentParams entry as eq.
func exactRule(a Action, now time.Time, via string) (Rule, *RuleError) {
	spec, ok := lookup(a.Name)
	if !ok {
		return Rule{}, ruleErr("RULE_E_ACTION", map[string]string{"name": a.Name})
	}
	nameArg := map[string]string{"name": a.Name}
	if isPrivileged(a.Name) || a.Flags.Privileged {
		return Rule{}, ruleErr("RULE_E_PRIVILEGED", nil)
	}
	if a.Flags.LocalOnly || codeLocalOnly(a.Name) {
		return Rule{}, ruleErr("RULE_E_LOCAL_ONLY", nameArg)
	}
	if ruleScope(spec, &a) != RuleAuto {
		return Rule{}, ruleErr("RULE_E_NOT_RULEABLE", nameArg)
	}
	pm := paramsMap(a.Params)
	if pm == nil || len(spec.IdentParams) == 0 {
		return Rule{}, ruleErr("RULE_E_UNCONSTRAINED", map[string]string{"name": a.Name, "params": strings.Join(spec.IdentParams, ", ")})
	}
	keys := exactKeys(spec, pm["category_ids"])
	params := make(map[string]Constraint, len(keys))
	var shown []string
	for _, k := range keys {
		v, ok := pm[k]
		if !ok {
			return Rule{}, ruleErr("RULE_E_UNCONSTRAINED", map[string]string{"name": a.Name, "params": k})
		}
		raw, err := encodeCanonical(v)
		if err != nil {
			return Rule{}, schemaErr("parameter value")
		}
		params[k] = Constraint{Eq: raw}
		switch t := v.(type) {
		case string:
			shown = append(shown, t)
		case []any:
			for _, x := range t {
				if s, ok := x.(string); ok {
					shown = append(shown, s)
				}
			}
		}
	}
	exp := now.Add(defaultRuleExpiry)
	if via == "discord" {
		exp = now.Add(discordRuleExpiry)
	}
	name := truncRunes("Always allow "+a.Name+" for "+strings.Join(shown, ", "), ruleMaxName)
	return Rule{
		Name:       name,
		Effect:     "auto",
		Match:      RuleMatch{Action: a.Name, Params: params},
		Limits:     &RuleLimits{MaxPerDay: ruleDefaultPerDay},
		Notify:     "each",
		ExpiresAt:  &exp,
		Enabled:    true,
		Provenance: &RuleProvenance{Source: "approval", CreatedVia: via},
	}, nil
}

// maxPerDay is a rule's daily fire cap.
func maxPerDay(r *Rule) int {
	if r.Limits == nil || r.Limits.MaxPerDay <= 0 {
		return ruleDefaultPerDay
	}
	return r.Limits.MaxPerDay
}
