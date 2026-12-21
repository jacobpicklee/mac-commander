package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func ctx(via string) RuleContext {
	return RuleContext{Now: testNow, Env: testEnv(), Protected: testProtected(), CreatedVia: via}
}

func TestRuleValidationCodes(t *testing.T) {
	past := `"2026-01-01T00:00:00Z"`
	existing := Rule{ID: "rule_old", Name: "Quit Spotify", Effect: "auto", Enabled: true,
		Match: RuleMatch{Action: "app_quit", Params: map[string]Constraint{"bundle_id": eq(`"com.spotify.client"`)}}}
	cases := []struct {
		code string
		body string
		c    func(*RuleContext)
	}{
		{"RULE_E_SCHEMA", `{"name":"x","effect":"auto","match":{"action":"app_quit"},"bogus":1}`, nil},
		{"RULE_E_SCHEMA", `{"name":"","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b"}}}}`, nil},
		{"RULE_E_SCHEMA", `{"name":"x","effect":"sometimes","match":{"action":"app_quit"}}`, nil},
		{"RULE_E_SCHEMA", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b","prefix":"a"}}}}`, nil},
		{"RULE_E_SCHEMA", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"nope":{"eq":"a.b"}}}}`, nil},
		{"RULE_E_SCHEMA", `{"name":"x","effect":"ask","match":{"action":"files_trash","params":{"paths":{"prefix":"~/Downloads"}}}}`, nil},
		{"RULE_E_ACTION", `{"name":"x","effect":"auto","match":{"action":"shell_exec"}}`, nil},
		{"RULE_E_WILDCARD", `{"name":"x","effect":"ask","match":{"action":"*"}}`, nil},
		{"RULE_E_T3", `{"name":"x","effect":"ask","match":{"action":"files_trash","params":{"paths":{"prefix":"~/.ssh/"}}}}`, nil},
		{"RULE_E_T3", `{"name":"x","effect":"ask","match":{"action":"files_trash","params":{"paths":{"prefix":"/etc/"}}}}`, nil},
		{"RULE_E_PRIVILEGED", `{"name":"x","effect":"ask","match":{"action":"privileged_run.dns_flush"}}`, nil},
		{"RULE_E_PROTECTED", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.apple.Terminal"}}}}`, nil},
		{"RULE_E_PROTECTED", `{"name":"x","effect":"ask","match":{"action":"files_trash","params":{"paths":{"prefix":"~/.t3/"}}}}`, nil},
		{"RULE_E_LOCAL_ONLY", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b"}}}}`,
			func(c *RuleContext) { c.Env.LocalOnlyExtra = []string{"app_quit"} }},
		{"RULE_E_NOT_RULEABLE", `{"name":"x","effect":"auto","match":{"action":"app_force_quit","params":{"bundle_id":{"eq":"a.b"}}}}`, nil},
		{"RULE_E_NOT_RULEABLE", `{"name":"x","effect":"auto","match":{"action":"files_trash","params":{"paths":{"prefix":"~/Downloads/"}}}}`, nil},
		{"RULE_E_NOT_RULEABLE", `{"name":"x","effect":"auto","match":{"action":"storage_clean","params":{"category_ids":{"eq":["app_leftovers"]}}}}`, nil},
		{"RULE_E_NOT_RULEABLE", `{"name":"x","effect":"auto","match":{"action":"startup_disable","params":{"label":{"eq":"a.b"}}}}`, nil},
		{"RULE_E_UNCONSTRAINED", `{"name":"x","effect":"auto","match":{"action":"app_quit"}}`, nil},
		{"RULE_E_UNCONSTRAINED", `{"name":"x","effect":"auto","match":{"action":"storage_clean","params":{"item_ids":{"eq":["it_0000abcd"]},"category_ids":{"prefix":"user"}}}}`, nil},
		{"RULE_E_DISCARD", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"button":{"eq":"Don't Save"}}}}`, nil},
		{"RULE_E_REGEX", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"regex":"com\\..*"}}}}`, nil},
		{"RULE_E_REGEX", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"regex":"(unclosed"}}}}`, nil},
		{"RULE_E_REGEX", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"regex":"` + strings.Repeat("a", 201) + `"}}}}`, nil},
		{"RULE_E_CONDITION", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b"}}},
			"when":{"all":[{"any":[{"not":{"all":[{"owner_active":false}]}}]}]}}`, nil},
		{"RULE_E_CONDITION", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b"}}},
			"when":{"all":[` + strings.TrimSuffix(strings.Repeat(`{"owner_active":false},`, 11), ",") + `]}}`, nil},
		{"RULE_E_EXPIRY", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b"}}},"expires_at":` + past + `}`, nil},
		{"RULE_E_CHANNEL", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"prefix":"com."}}}}`,
			func(c *RuleContext) { c.CreatedVia = "discord" }},
		{"RULE_E_TRIGGER", `{"name":"x","effect":"auto","trigger":{"dialog":{}},"match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b"}}}}`, nil},
		{"RULE_E_TRIGGER", `{"name":"x","effect":"auto","trigger":{"schedule":"hourly"},"match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b"}}}}`, nil},
		{"RULE_E_TRIGGER", `{"name":"x","effect":"deny","trigger":{"app_idle":{}},"match":{"action":"app_quit"}}`, nil},
		{"RULE_E_DUPLICATE", `{"name":"Again","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.spotify.client"}}}}`,
			func(c *RuleContext) { c.Existing = []Rule{existing} }},
		{"RULE_E_PROVENANCE", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"a.b"}}}}`,
			func(c *RuleContext) { c.Accepting = true; c.CreatedVia = "claude" }},
		{"RULE_E_SELF", `{"name":"x","effect":"auto","match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.maccommander.helper"}}}}`, nil},
		{"RULE_E_SELF", `{"name":"x","effect":"ask","match":{"action":"files_trash","params":{"paths":{"prefix":"~/Library/Application Support/MacCommander/"}}}}`, nil},
	}
	for _, tc := range cases {
		c := ctx("dashboard")
		if tc.c != nil {
			tc.c(&c)
		}
		_, e := ParseRule(json.RawMessage(tc.body), c)
		if e == nil || e.Code != tc.code {
			t.Errorf("%s: got %v for %s", tc.code, e, tc.body)
			continue
		}
		if e.Message == "" || strings.Contains(e.Message, "{") {
			t.Errorf("%s: message %q", tc.code, e.Message)
		}
	}

	// Valid rules from §6.2 that fit the M4 catalog.
	valid := []string{
		`{"name":"Quit Spotify after 2 h idle","effect":"auto","trigger":{"app_idle":{}},
		  "match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.spotify.client"}}},
		  "when":{"all":[{"idle_hours_gte":2}]},"limits":{"max_per_day":3}}`,
		`{"name":"Never touch Logic Pro","effect":"deny","match":{"action":"*","target":{"bundle_id":{"eq":"com.apple.logic10"}}}}`,
		`{"name":"Clear DerivedData when low","effect":"auto","trigger":{"incident":{"kind":"low_disk"}},
		  "match":{"action":"storage_clean","params":{"category_ids":{"eq":["dev_xcode_derived_data"]}}},
		  "when":{"all":[{"metric":{"name":"disk_free_pct","op":"<","value":15}},{"no_protected_build":true}]},"limits":{"max_per_day":1}}`,
		`{"name":"Ask before quitting Chrome","effect":"ask","match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.google.Chrome"}}}}`,
		`{"name":"Weekend Slack","effect":"auto","trigger":{"schedule":"weekly sun 03:00"},
		  "match":{"action":"app_quit","params":{"bundle_id":{"eq":"com.tinyspeck.slackmacgap"}}},
		  "when":{"all":[{"idle_hours_gte":8},{"time_window":{"days":["sat","sun"],"from":"00:00","to":"23:59"}}]},
		  "expires_at":"2027-01-20T00:00:00Z"}`,
		`{"name":"Ask for small Downloads trash","effect":"ask","match":{"action":"files_trash","params":{"paths":{"prefix":"~/Downloads/"},"bytes":{"lte":1000000000}}}}`,
		`{"name":"Never kill Finder","effect":"deny","match":{"action":"app_force_quit","params":{"bundle_id":{"eq":"com.apple.finder"}}}}`,
	}
	for _, b := range valid {
		r, e := ParseRule(json.RawMessage(b), ctx("dashboard"))
		if e != nil {
			t.Errorf("valid rule refused: %v\n%s", e, b)
			continue
		}
		if r.ExpiresAt == nil {
			t.Errorf("no default expiry: %s", r.Name)
		}
	}
	// An explicit null expiry means never.
	r, e := ParseRule(json.RawMessage(`{"name":"x","effect":"deny","match":{"action":"app_quit"},"expires_at":null}`), ctx("dashboard"))
	if e != nil || r.ExpiresAt != nil {
		t.Fatalf("null expiry: %v %v", e, r.ExpiresAt)
	}
	r, _ = ParseRule(json.RawMessage(`{"name":"x","effect":"deny","match":{"action":"app_quit"}}`), ctx("dashboard"))
	if !r.ExpiresAt.Equal(testNow.Add(30 * 24 * time.Hour)) {
		t.Fatalf("default expiry %v", r.ExpiresAt)
	}
}

func TestRulePrecedence(t *testing.T) {
	broadAuto := rule("rule_01A", "auto", "storage_clean", map[string]Constraint{"category_ids": eq(`["user_caches"]`)})
	narrowAuto := rule("rule_01B", "auto", "storage_clean", map[string]Constraint{"category_ids": eq(`["user_caches"]`), "bytes": {Lte: ptrF(1e9)}})
	ask := rule("rule_01C", "ask", "storage_clean", map[string]Constraint{"category_ids": eq(`["user_caches"]`)})
	deny := rule("rule_01D", "deny", "storage_clean", map[string]Constraint{"category_ids": eq(`["user_caches"]`)})
	a := act(t, "storage_clean", `{"category_ids":["user_caches"]}`, bytesImpact(5e8))

	d := Decide(a, claude, st(Assist, withRules(broadAuto, narrowAuto)))
	if d.Reason != OK_RULE || d.RuleID != "rule_01B" {
		t.Fatalf("more constrained should win: %+v", d)
	}
	if d := Decide(a, claude, st(Assist, withRules(narrowAuto, ask))); d.Reason != ASK_RULE {
		t.Fatalf("ask beats auto: %+v", d)
	}
	if d := Decide(a, claude, st(Assist, withRules(deny, narrowAuto, ask))); d.Reason != RULE_DENY || d.RuleID != "rule_01D" {
		t.Fatalf("deny beats all: %+v", d)
	}
	// Ties go to the newest (ULIDs sort by time).
	older := rule("rule_01A", "auto", "storage_clean", map[string]Constraint{"category_ids": eq(`["user_caches"]`)})
	newer := rule("rule_01Z", "auto", "storage_clean", map[string]Constraint{"category_ids": eq(`["user_caches"]`)})
	if d := Decide(a, claude, st(Assist, withRules(newer, older))); d.RuleID != "rule_01Z" {
		t.Fatalf("newest should win: %+v", d)
	}
	// The narrow rule doesn't match a bigger clean; the broad one does.
	big := act(t, "storage_clean", `{"category_ids":["user_caches"]}`, bytesImpact(5e9))
	if d := Decide(big, claude, st(Assist, withRules(broadAuto, narrowAuto))); d.RuleID != "rule_01A" {
		t.Fatalf("lte: %+v", d)
	}
	// Expired and disabled rules are ignored.
	exp := testNow.Add(-time.Minute)
	gone := broadAuto
	gone.ExpiresAt = &exp
	off := narrowAuto
	off.Enabled = false
	if d := Decide(a, claude, st(Assist, withRules(gone, off))); d.Reason != ASK_TIER {
		t.Fatalf("inactive rules: %+v", d)
	}
	// A trigger rule only matches its own proposals (M4 never fires triggers).
	trig := rule("rule_T", "auto", "app_quit", map[string]Constraint{"bundle_id": eq(`"com.spotify.client"`)})
	trig.Trigger = json.RawMessage(`{"app_idle":{}}`)
	if d := Decide(quitSpotify(t), claude, st(Assist, withRules(trig))); d.Reason != ASK_TIER {
		t.Fatalf("trigger rule matched a Claude proposal: %+v", d)
	}
	if d := Decide(quitSpotify(t), Proposer{Kind: ByRule, RuleID: "rule_T"}, st(Assist, withRules(trig))); d.Reason != OK_RULE {
		t.Fatalf("trigger rule on its own proposal: %+v", d)
	}
	// Wildcard deny on a target.
	never := Rule{ID: "rule_N", Name: "Never Logic", Effect: "deny", Enabled: true,
		Match: RuleMatch{Action: "*", Target: map[string]Constraint{"bundle_id": eq(`"com.apple.logic10"`)}}}
	if d := Decide(act(t, "app_force_quit", `{"bundle_id":"com.apple.logic10"}`), claude, st(Observe, withRules(never))); d.Reason != RULE_DENY {
		t.Fatalf("wildcard deny: %+v", d)
	}
	// An auto rule on an ask-only action only asks.
	fq := rule("rule_F", "auto", "app_force_quit", nil)
	if d := Decide(act(t, "app_force_quit", `{"bundle_id":"a.b"}`), claude, st(Autopilot, withRules(fq))); d.Reason != ASK_RULE {
		t.Fatalf("auto on ask-only: %+v", d)
	}
	// Path prefixes are compared on realpaths too.
	dl := rule("rule_P", "ask", "files_trash", map[string]Constraint{"paths": {Prefix: ptrS("~/Downloads/")}})
	inside := act(t, "files_trash", `{"paths":["~/Downloads/a"]}`)
	out := act(t, "files_trash", `{"paths":["~/Downloads/a"]}`, func(a *Action) {
		a.Targets = []Target{{Kind: TargetPath, Path: home + "/Music/a"}}
	})
	if d := Decide(inside, claude, st(Assist, withRules(dl))); d.Reason != ASK_RULE {
		t.Fatalf("prefix: %+v", d)
	}
	if d := Decide(out, claude, st(Assist, withRules(dl))); d.Reason != ASK_TIER {
		t.Fatalf("prefix on realpath: %+v", d)
	}
	// startup_enable of an item Commander disabled is T1 and auto-ruleable; others are not.
	se := rule("rule_SE", "auto", "startup_enable", map[string]Constraint{"label": eq(`"com.x.agent"`)})
	if d := Decide(act(t, "startup_enable", `{"label":"com.x.agent"}`, managed), claude, st(Assist, withRules(se))); d.Reason != OK_RULE {
		t.Fatalf("managed enable: %+v", d)
	}
	if d := Decide(act(t, "startup_enable", `{"label":"com.x.agent"}`), claude, st(Assist, withRules(se))); d.Reason != ASK_TIER {
		t.Fatalf("unmanaged enable: %+v", d)
	}
}

func ptrF(f float64) *float64 { return &f }
func ptrS(s string) *string   { return &s }

func cond(t *testing.T, j string) *condNode {
	t.Helper()
	n := 0
	c, e := parseCond(json.RawMessage(j), 0, &n)
	if e != nil {
		t.Fatalf("%s: %v", j, e)
	}
	return c
}

func TestConditionEvaluator(t *testing.T) {
	f := Facts{DiskFreePct: 10, DiskFreeGB: 50, SwapGB: 3, MemoryPressure: "warn", OwnerActive: true, IdleHours: map[string]float64{"com.spotify.client": 3}}
	mon10 := testNow                                          // Monday 10:00 local
	sat23 := time.Date(2026, 12, 26, 23, 30, 0, 0, zone)      // Saturday 23:30
	sun0130 := time.Date(2026, 12, 27, 1, 30, 0, 0, zone)     // Sunday 01:30
	mon0130 := time.Date(2026, 12, 28, 1, 30, 0, 0, zone)     // Monday 01:30
	utcSat := time.Date(2026, 12, 26, 23, 30, 0, 0, time.UTC) // Sunday 00:30 in CET
	cases := []struct {
		j      string
		bundle string
		now    time.Time
		want   bool
	}{
		{`{"metric":{"name":"disk_free_pct","op":"<","value":15}}`, "", mon10, true},
		{`{"metric":{"name":"disk_free_gb","op":">=","value":60}}`, "", mon10, false},
		{`{"metric":{"name":"swap_gb","op":">","value":2}}`, "", mon10, true},
		{`{"metric":{"name":"memory_pressure","op":">=","value":"warn"}}`, "", mon10, true},
		{`{"metric":{"name":"memory_pressure","op":"==","value":"critical"}}`, "", mon10, false},
		{`{"metric":{"name":"target_cpu_pct","op":">","value":1}}`, "", mon10, false},
		{`{"owner_active":false}`, "", mon10, false},
		{`{"owner_active":true}`, "", mon10, true},
		{`{"no_protected_build":true}`, "", mon10, true},
		{`{"idle_hours_gte":2}`, "com.spotify.client", mon10, true},
		{`{"idle_hours_gte":4}`, "com.spotify.client", mon10, false},
		{`{"idle_hours_gte":0}`, "com.unknown", mon10, false},
		{`{"time_window":{"from":"09:00","to":"18:00"}}`, "", mon10, true},
		{`{"time_window":{"days":["sat","sun"],"from":"09:00","to":"18:00"}}`, "", mon10, false},
		{`{"time_window":{"days":["sat"],"from":"22:00","to":"02:00"}}`, "", sat23, true},
		{`{"time_window":{"days":["sat"],"from":"22:00","to":"02:00"}}`, "", sun0130, true},
		{`{"time_window":{"days":["sat"],"from":"22:00","to":"02:00"}}`, "", mon0130, false},
		{`{"time_window":{"days":["sun"],"from":"00:00","to":"01:00"}}`, "", utcSat.In(zone), true},
		{`{"time_window":{"days":["sun"],"from":"00:00","to":"01:00"}}`, "", utcSat, false},
		{`{"all":[{"owner_active":true},{"metric":{"name":"disk_free_pct","op":"<","value":15}}]}`, "", mon10, true},
		{`{"any":[{"owner_active":false},{"no_protected_build":false}]}`, "", mon10, false},
		{`{"not":{"owner_active":false}}`, "", mon10, true},
	}
	for _, c := range cases {
		if got := evalCond(cond(t, c.j), c.bundle, &f, c.now); got != c.want {
			t.Errorf("%s at %v: got %v", c.j, c.now, got)
		}
	}
	// A protected build makes no_protected_build false.
	f.ProtectedBuildRunning = true
	if evalCond(cond(t, `{"no_protected_build":true}`), "", &f, mon10) {
		t.Error("no_protected_build with a build running")
	}
	// The evaluator is wired into Decide: owner_active false fails while the owner is active.
	r := rule("rule_W", "auto", "app_quit", map[string]Constraint{"bundle_id": eq(`"com.spotify.client"`)})
	r.When = json.RawMessage(`{"all":[{"owner_active":false}]}`)
	s := st(Assist, withRules(r), func(s *State) { s.Facts.OwnerActive = true })
	if d := Decide(quitSpotify(t), claude, s); d.Reason != ASK_TIER {
		t.Fatalf("when ignored: %+v", d)
	}
	s.Facts.OwnerActive = false
	if d := Decide(quitSpotify(t), claude, s); d.Reason != OK_RULE {
		t.Fatalf("when not met: %+v", d)
	}
}

func TestExactRuleRefusals(t *testing.T) {
	for _, c := range []struct {
		a    Action
		code string
	}{
		{act(t, "privileged_run.dns_flush", `{}`), "RULE_E_PRIVILEGED"},
		{act(t, "startup_disable", `{"label":"a.b"}`), "RULE_E_LOCAL_ONLY"},
		{act(t, "app_force_quit", `{"bundle_id":"a.b"}`), "RULE_E_NOT_RULEABLE"},
		{act(t, "storage_clean", `{"category_ids":["app_leftovers"],"item_ids":["it_0000abcd"]}`), "RULE_E_NOT_RULEABLE"},
		{act(t, "startup_enable", `{"label":"a.b"}`), "RULE_E_NOT_RULEABLE"},
	} {
		a := c.a
		Classify(&a, testEnv())
		if _, e := ExactRule(a, testNow, "discord"); e == nil || e.Code != c.code {
			t.Errorf("%s: got %v, want %s", a.Name, e, c.code)
		}
	}
	a := act(t, "storage_clean", `{"category_ids":["user_caches","pkg_brew"]}`)
	Classify(&a, testEnv())
	r, e := ExactRule(a, testNow, "discord")
	if e != nil || string(r.Match.Params["category_ids"].Eq) != `["user_caches","pkg_brew"]` {
		t.Fatalf("storage exact: %v %+v", e, r)
	}
	if e := ValidateRule(r, ctx("discord")); e != nil {
		t.Fatalf("storage exact invalid: %v", e)
	}
}
