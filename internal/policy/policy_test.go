package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------- fixtures

const home = "/Users/owner"

var (
	zone    = time.FixedZone("CET", 3600)
	testNow = time.Date(2026, 12, 21, 10, 0, 0, 0, zone) // a Monday
)

func testEnv() *Env {
	return &Env{
		Home:               home,
		UID:                501,
		CommanderPaths:     []string{home + "/Library/Application Support/MacCommander", "/Applications/commanderd.app"},
		CommanderLabels:    []string{"com.maccommander.commanderd"},
		CommanderBundleIDs: []string{"com.maccommander.commanderd", "com.maccommander.helper"},
		SensitivePaths:     append(BuiltinSensitivePaths(home), home+"/secret-stuff"),
		Categories: map[string]CategoryInfo{
			"user_caches":            {Tier: T1},
			"pkg_brew":               {Tier: T1},
			"dev_xcode_derived_data": {Tier: T1},
			"dev_xcode_archives":     {Tier: T2},
			"pkg_cargo":              {Tier: T2, Gate: true},
			"pkg_npm":                {Tier: T2, Gate: true},
			"app_leftovers":          {Tier: T2},
			"large_old_files":        {Tier: T2},
			"no_tier_cat":            {Tier: T0},
		},
	}
}

// fakeProtected is a ProtectedView over fixed sets.
type fakeProtected struct {
	paths   []string
	bundles map[string]string // bundle id → why
	labels  map[string]string
	pids    map[int32]string
}

func (f *fakeProtected) Match(ts []Target) []ProtectedHit {
	var out []ProtectedHit
	for _, t := range ts {
		why := ""
		switch {
		case t.BundleID != "" && f.bundles[t.BundleID] != "":
			why = f.bundles[t.BundleID]
		case t.Label != "" && f.labels[t.Label] != "":
			why = f.labels[t.Label]
		case t.PID != 0 && f.pids[t.PID] != "":
			why = f.pids[t.PID]
		case t.Path != "":
			for _, p := range f.paths {
				if under(t.Path, p) || under(p, t.Path) {
					why = "t3_tree"
				}
			}
		}
		if why != "" {
			out = append(out, ProtectedHit{Target: t, Why: why, Entry: "protected item"})
		}
	}
	return out
}

func (f *fakeProtected) ProtectedPaths() []string { return f.paths }

func testProtected() *fakeProtected {
	return &fakeProtected{
		paths:   []string{home + "/.t3", home + "/.compainy"},
		bundles: map[string]string{"com.apple.Terminal": "ancestor", "com.apple.finder": "always"},
		labels:  map[string]string{"com.t3tools.t3code.service": "installed_build", "com.compainy.server": "installed_build"},
		pids:    map[int32]string{4242: "running_from_project"},
	}
}

func st(mode Mode, mods ...func(*State)) State {
	s := State{Now: testNow, Mode: mode, Env: testEnv(), Protected: testProtected(), Limits: DefaultLimits(), Screenshots: "on_request"}
	for _, m := range mods {
		m(&s)
	}
	return s
}

func withRules(rs ...Rule) func(*State) { return func(s *State) { s.Rules = append(s.Rules, rs...) } }

var claude = Proposer{Kind: ByClaude, SessionID: "s1", RunID: "run_1"}
var ownerDash = Proposer{Kind: ByOwner, Channel: Dashboard}

// act prepares an action and applies resolver-style changes.
func act(t *testing.T, name, params string, mods ...func(*Action)) Action {
	t.Helper()
	a, ve := Prepare(name, json.RawMessage(params), testEnv())
	if ve != nil {
		t.Fatalf("Prepare(%s, %s): %v", name, params, ve)
	}
	for _, m := range mods {
		m(&a)
	}
	return a
}

func bytesImpact(n int64) func(*Action) { return func(a *Action) { a.Impact.Bytes = n } }
func managed(a *Action)                 { a.Facts.CommanderManaged = true }
func orphan(a *Action)                  { a.Facts.OrphanChecked = true }

func rule(id, effect, action string, params map[string]Constraint) Rule {
	return Rule{ID: id, Name: "rule " + id, Effect: effect, Match: RuleMatch{Action: action, Params: params}, Enabled: true}
}

func eq(v string) Constraint { return Constraint{Eq: json.RawMessage(v)} }

func quitSpotify(t *testing.T) Action {
	return act(t, "app_quit", `{"bundle_id":"com.spotify.client"}`)
}

type want struct {
	out      Outcome
	reason   ReasonCode
	approver ApproverReq
}

func check(t *testing.T, label string, d Decision, w want) {
	t.Helper()
	if d.Outcome != w.out || d.Reason != w.reason || d.Approver != w.approver {
		t.Errorf("%s: got %s/%s/%s (step %d, %q), want %s/%s/%s", label, d.Outcome, d.Reason, d.Approver, d.Step, d.Detail, w.out, w.reason, w.approver)
	}
	if d.Message == "" || strings.Contains(d.Message, "{") {
		t.Errorf("%s: message not filled: %q", label, d.Message)
	}
}

// ---------------------------------------------------------------------------- §3 decision table

func TestDecisionTable(t *testing.T) {
	spotifyAuto := rule("rule_01", "auto", "app_quit", map[string]Constraint{"bundle_id": eq(`"com.spotify.client"`)})
	spotifyAsk := rule("rule_02", "ask", "app_quit", map[string]Constraint{"bundle_id": eq(`"com.spotify.client"`)})
	spotifyDeny := rule("rule_03", "deny", "app_quit", map[string]Constraint{"bundle_id": eq(`"com.spotify.client"`)})
	cargo := func(t *testing.T) Action { return act(t, "storage_clean", `{"category_ids":["pkg_cargo"]}`) }
	cargoAuto := rule("rule_04", "auto", "storage_clean", map[string]Constraint{"category_ids": eq(`["pkg_cargo"]`)})
	cargoAsk := rule("rule_05", "ask", "storage_clean", map[string]Constraint{"category_ids": eq(`["pkg_cargo"]`)})
	localExtra := func(s *State) { s.LocalOnlyExtra = []string{"app_quit"} }

	rows := []struct {
		name string
		a    func(t *testing.T) Action
		p    Proposer
		s    State
		w    want
	}{
		// any, Paused
		{"paused/claude", quitSpotify, claude, st(Assist, func(s *State) { s.Paused = true }), want{Deny, PAUSED, AnyChannel}},
		{"paused/owner T1", quitSpotify, ownerDash, st(Autopilot, func(s *State) { s.Paused = true }), want{Deny, PAUSED, AnyChannel}},
		// T3, any mode, any rule
		{"t3/observe", func(t *testing.T) Action { return act(t, "files_trash", `{"paths":["~/.ssh/id_ed25519"]}`) }, claude, st(Observe), want{Deny, T3_SECRETS, AnyChannel}},
		{"t3/autopilot+rule", func(t *testing.T) Action { return act(t, "files_trash", `{"paths":["~/.ssh/id_ed25519"]}`) }, claude,
			st(Autopilot, withRules(rule("rule_x", "auto", "files_trash", nil))), want{Deny, T3_SECRETS, AnyChannel}},
		// protected target, any mode, any rule
		{"protected/assist+auto", func(t *testing.T) Action { return act(t, "app_quit", `{"bundle_id":"com.apple.finder"}`) }, claude,
			st(Assist, withRules(rule("rule_f", "auto", "app_quit", map[string]Constraint{"bundle_id": eq(`"com.apple.finder"`)}))), want{Deny, PROTECTED, AnyChannel}},
		// language cache while a protected build runs
		{"protected build", cargo, claude, st(Autopilot, func(s *State) { s.Facts.ProtectedBuildRunning = true }, withRules(cargoAuto)), want{Deny, PROTECTED_BUILD, AnyChannel}},
		// proposed by a rule trigger, Observe
		{"rule trigger/observe", quitSpotify, Proposer{Kind: ByRule, RuleID: "rule_01"}, st(Observe, withRules(spotifyAuto)), want{Deny, OBSERVE_NO_RULES, AnyChannel}},
		// T1, Observe: none, ask, gate auto
		{"T1/observe/none", quitSpotify, claude, st(Observe), want{NeedsApproval, ASK_OBSERVE, AnyChannel}},
		{"T1/observe/ask", quitSpotify, claude, st(Observe, withRules(spotifyAsk)), want{NeedsApproval, ASK_RULE, AnyChannel}},
		{"T1/observe/auto", quitSpotify, claude, st(Observe, withRules(spotifyAuto)), want{NeedsApproval, ASK_OBSERVE, AnyChannel}},
		// T1, Assist
		{"T1/assist/none", quitSpotify, claude, st(Assist), want{NeedsApproval, ASK_TIER, AnyChannel}},
		{"T1/assist/auto", quitSpotify, claude, st(Assist, withRules(spotifyAuto)), want{Allow, OK_RULE, AnyChannel}},
		// T1, Autopilot
		{"T1/autopilot/none", quitSpotify, claude, st(Autopilot), want{Allow, OK_AUTOPILOT, AnyChannel}},
		{"T1/autopilot/auto", quitSpotify, claude, st(Autopilot, withRules(spotifyAuto)), want{Allow, OK_RULE, AnyChannel}},
		// T1/T2, Assist/Autopilot, ask
		{"T1/autopilot/ask", quitSpotify, claude, st(Autopilot, withRules(spotifyAsk)), want{NeedsApproval, ASK_RULE, AnyChannel}},
		{"T2/assist/ask", cargo, claude, st(Assist, withRules(cargoAsk)), want{NeedsApproval, ASK_RULE, AnyChannel}},
		// any T1/T2, any mode, deny
		{"T1/observe/deny", quitSpotify, claude, st(Observe, withRules(spotifyDeny)), want{Deny, RULE_DENY, AnyChannel}},
		{"T1/autopilot/deny beats auto", quitSpotify, claude, st(Autopilot, withRules(spotifyAuto, spotifyDeny)), want{Deny, RULE_DENY, AnyChannel}},
		{"T2/assist/deny", cargo, claude, st(Assist, withRules(rule("rule_d", "deny", "storage_clean", nil))), want{Deny, RULE_DENY, AnyChannel}},
		// T2, Observe
		{"T2/observe/none", cargo, claude, st(Observe), want{NeedsApproval, ASK_OBSERVE, AnyChannel}},
		{"T2/observe/ask", cargo, claude, st(Observe, withRules(cargoAsk)), want{NeedsApproval, ASK_RULE, AnyChannel}},
		{"T2/observe/auto", cargo, claude, st(Observe, withRules(cargoAuto)), want{NeedsApproval, ASK_OBSERVE, AnyChannel}},
		// T2, Assist/Autopilot
		{"T2/assist/none", cargo, claude, st(Assist), want{NeedsApproval, ASK_TIER, AnyChannel}},
		{"T2/autopilot/none", cargo, claude, st(Autopilot), want{NeedsApproval, ASK_TIER, AnyChannel}},
		{"T2/assist/auto", cargo, claude, st(Assist, withRules(cargoAuto)), want{Allow, OK_RULE, AnyChannel}},
		{"T2/autopilot/auto", cargo, claude, st(Autopilot, withRules(cargoAuto)), want{Allow, OK_RULE, AnyChannel}},
		// T2 local-only, any mode, none/ask
		{"local-only/startup_disable", func(t *testing.T) Action { return act(t, "startup_disable", `{"label":"com.ea.origin.WebHelper"}`) }, claude,
			st(Assist), want{NeedsApproval, ASK_LOCAL_ONLY, DashboardOnly}},
		{"local-only/observe", func(t *testing.T) Action { return act(t, "startup_disable", `{"label":"com.ea.origin.WebHelper"}`) }, claude,
			st(Observe), want{NeedsApproval, ASK_OBSERVE, DashboardOnly}},
		{"local-only extra/ask", quitSpotify, claude, st(Assist, localExtra, withRules(spotifyAsk)), want{NeedsApproval, ASK_RULE, DashboardOnly}},
		// T2 local-only + auto: treated as ask
		{"local-only extra/auto", quitSpotify, claude, st(Autopilot, localExtra, withRules(spotifyAuto)), want{NeedsApproval, ASK_LOCAL_ONLY, DashboardOnly}},
		// Privileged, any mode, rules ignored
		{"privileged", func(t *testing.T) Action { return act(t, "privileged_run.dns_flush", `{}`) }, claude,
			st(Autopilot, withRules(rule("rule_p", "auto", "privileged_run.dns_flush", nil))), want{NeedsApproval, ASK_PRIVILEGED, DashboardOnly}},
		{"privileged/owner", func(t *testing.T) Action { return act(t, "privileged_run.dns_flush", `{}`) }, ownerDash, st(Assist), want{NeedsApproval, ASK_PRIVILEGED, DashboardOnly}},
		// Privileged, locked out
		{"privileged/locked", func(t *testing.T) Action { return act(t, "privileged_run.dns_flush", `{}`) }, claude,
			st(Assist, func(s *State) { s.SudoLockedUntil = testNow.Add(10 * time.Minute) }), want{Deny, SUDO_LOCKED, AnyChannel}},
		{"privileged/by rule", func(t *testing.T) Action { return act(t, "privileged_run.dns_flush", `{}`) }, Proposer{Kind: ByRule, RuleID: "rule_p"},
			st(Assist), want{Deny, RULE_PRIVILEGED, AnyChannel}},
		// Owner click in the dashboard (T1, or T2 confirmed)
		{"owner/T1", quitSpotify, ownerDash, st(Observe), want{Allow, OK_OWNER, AnyChannel}},
		{"owner/T2 confirmed", cargo, Proposer{Kind: ByOwner, Channel: Dashboard, Confirmed: true}, st(Observe), want{Allow, OK_OWNER, AnyChannel}},
		{"owner/T2 unconfirmed", cargo, ownerDash, st(Assist), want{NeedsApproval, ASK_TIER, AnyChannel}},
		{"owner/T1 deny rule ignored", quitSpotify, ownerDash, st(Assist, withRules(spotifyDeny)), want{Allow, OK_OWNER, AnyChannel}},
		// Owner slash command in Discord: a card, decided as if Claude proposed it
		{"owner/discord", quitSpotify, Proposer{Kind: ByOwner, Channel: Discord}, st(Assist), want{NeedsApproval, ASK_TIER, AnyChannel}},
		// Allow that trips a limit
		{"limit/day auto", quitSpotify, claude, st(Autopilot, func(s *State) { s.Counters.DayAuto = 50 }), want{NeedsApproval, RATE_DAY_AUTO, AnyChannel}},
		{"limit/rule per day", quitSpotify, claude, st(Assist, withRules(spotifyAuto), func(s *State) { s.Counters.RuleFiresToday = map[string]int{"rule_01": 10} }),
			want{NeedsApproval, RATE_RULE, AnyChannel}},
		// Deletion that takes today's total past 20 GB
		{"limit/20GB", func(t *testing.T) Action {
			return act(t, "files_trash", `{"paths":["~/Downloads/big.iso"]}`, bytesImpact(5e9))
		}, claude, st(Assist, func(s *State) { s.Counters.DayBytes = 16e9 }), want{NeedsApproval, LOCAL_BYTES, DashboardOnly}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			d := Decide(r.a(t), r.p, r.s)
			check(t, r.name, d, r.w)
			if d.Reason == OK_RULE || d.Reason == OK_AUTOPILOT || strings.HasPrefix(string(d.Reason), "T3_") {
				if !d.Notify {
					t.Errorf("%s: want notify", r.name)
				}
			}
			if d.Reason == ASK_PRIVILEGED && !d.Password {
				t.Errorf("%s: want password", r.name)
			}
			if d.Reason == PROTECTED && (!d.Overridable || len(d.Hits) == 0) {
				t.Errorf("%s: want overridable with hits", r.name)
			}
		})
	}
}

// ---------------------------------------------------------------------------- answer table

func approvalFor(t *testing.T, ds ...Decision) Approval {
	t.Helper()
	ap := Approval{ID: "apr_1", State: ApprovalPending, CardRev: 3, CreatedAt: testNow, ExpiresAt: testNow.Add(30 * time.Minute)}
	for i, d := range ds {
		it := ApprovalItem{Index: i, Action: "app_quit", Decision: d, State: ItemPending}
		if d.Password {
			it.Action, it.Flags = "privileged_run.dns_flush", Flags{Privileged: true, LocalOnly: true}
		} else if d.Approver == DashboardOnly {
			it.Flags.LocalOnly = true
		}
		ap.Items = append(ap.Items, it)
	}
	return ap
}

func TestAnswerChannelTable(t *testing.T) {
	anyD := Decide(quitSpotify(t), claude, st(Assist))
	dashD := Decide(act(t, "startup_disable", `{"label":"com.ea.origin.WebHelper"}`), claude, st(Assist))
	privD := Decide(act(t, "privileged_run.dns_flush", `{}`), claude, st(Assist))
	if anyD.Approver != AnyChannel || dashD.Approver != DashboardOnly || !privD.Password {
		t.Fatalf("fixtures: %v %v %v", anyD, dashD, privD)
	}
	dash := Answer{Verdict: Approve, Channel: Dashboard, ActorID: "sess", CardRev: 3, At: testNow}
	disc := Answer{Verdict: Approve, Channel: Discord, ActorID: "user", CardRev: 3, At: testNow}
	denyOf := func(a Answer) Answer { a.Verdict = DenyVerdict; return a }
	with := func(a Answer, f func(*Answer)) Answer { f(&a); return a }
	loopbackOn := st(Assist, func(s *State) { s.LocalOnlyLoopback = true })
	paused := st(Assist, func(s *State) { s.Paused = true })

	rows := []struct {
		name    string
		d       Decision
		ans     Answer
		s       State
		code    ReasonCode
		approve bool
		deny    bool
	}{
		{"any/dashboard approve", anyD, dash, st(Assist), "", true, false},
		{"any/discord approve", anyD, disc, st(Assist), "", true, false},
		{"any/dashboard deny", anyD, denyOf(dash), st(Assist), "", false, true},
		{"any/discord deny", anyD, denyOf(disc), st(Assist), "", false, true},
		{"dash-only/dashboard approve", dashD, dash, st(Assist), "", true, false},
		{"dash-only/dashboard tailscale, loopback setting", dashD, dash, loopbackOn, WRONG_CHANNEL, false, false},
		{"dash-only/dashboard loopback, loopback setting", dashD, with(dash, func(a *Answer) { a.Loopback = true }), loopbackOn, "", true, false},
		{"dash-only/discord approve", dashD, with(disc, func(a *Answer) { a.Items = []int{0} }), st(Assist), WRONG_CHANNEL, false, false},
		{"dash-only/discord deny", dashD, denyOf(disc), st(Assist), "", false, true},
		{"dash-only/dashboard deny", dashD, denyOf(dash), st(Assist), "", false, true},
		{"password/dashboard without sudo endpoint", privD, dash, st(Assist), SUDO_PASSWORD_REQUIRED, false, false},
		{"password/dashboard after preflight", privD, with(dash, func(a *Answer) { a.PasswordVerified = true }), st(Assist), "", true, false},
		{"password/discord", privD, with(disc, func(a *Answer) { a.Items = []int{0}; a.PasswordVerified = true }), st(Assist), WRONG_CHANNEL, false, false},
		{"password/discord deny", privD, denyOf(disc), st(Assist), "", false, true},
		{"paused/dashboard approve", anyD, dash, paused, PAUSED_NO_APPROVE, false, false},
		{"paused/discord approve", anyD, disc, paused, PAUSED_NO_APPROVE, false, false},
		{"paused/dashboard deny (PL-12)", anyD, denyOf(dash), paused, "", false, true},
		{"paused/discord deny (PL-12)", dashD, denyOf(disc), paused, "", false, true},
		{"stale card", anyD, with(disc, func(a *Answer) { a.CardRev = 2 }), st(Assist), STALE_CARD, false, false},
		{"expired", anyD, with(disc, func(a *Answer) { a.At = testNow.Add(31 * time.Minute) }), st(Assist), EXPIRED, false, false},
		{"unknown channel", anyD, with(dash, func(a *Answer) { a.Channel = Internal }), st(Assist), WRONG_CHANNEL, false, false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			c := CheckAnswer(approvalFor(t, r.d), r.ans, r.s)
			if c.Code != r.code {
				t.Fatalf("code %q, want %q (%s)", c.Code, r.code, c.Message)
			}
			if (len(c.Approve) == 1) != r.approve || (len(c.Deny) == 1) != r.deny {
				t.Fatalf("approve %v deny %v, want approve=%v deny=%v", c.Approve, c.Deny, r.approve, r.deny)
			}
			if c.Code != "" && c.Message == "" {
				t.Fatal("refusal without message")
			}
		})
	}
	// WRONG_CHANNEL with local_only_loopback has the "on this Mac" text.
	c := CheckAnswer(approvalFor(t, dashD), dash, loopbackOn)
	if !strings.Contains(c.Message, "on this Mac") {
		t.Errorf("loopback message: %q", c.Message)
	}
}

// PL-21: "Approve all" from Discord approves what Discord may and leaves the rest pending.
func TestApproveAllSkipsDashboardOnly(t *testing.T) {
	anyD := Decide(quitSpotify(t), claude, st(Assist))
	dashD := Decide(act(t, "startup_disable", `{"label":"com.ea.origin.WebHelper"}`), claude, st(Assist))
	ap := approvalFor(t, anyD, dashD, anyD)
	c := CheckAnswer(ap, Answer{Verdict: Approve, Channel: Discord, CardRev: 3, At: testNow}, st(Assist))
	if c.Code != "" || len(c.Approve) != 2 || c.Approve[0] != 0 || c.Approve[1] != 2 || len(c.Skipped) != 1 || c.Skipped[0] != 1 {
		t.Fatalf("got %+v", c)
	}
	// Only dashboard-only items left: the answer is refused with the reason.
	ap = approvalFor(t, dashD)
	c = CheckAnswer(ap, Answer{Verdict: Approve, Channel: Discord, CardRev: 3, At: testNow}, st(Assist))
	if c.Code != WRONG_CHANNEL || len(c.Approve) != 0 {
		t.Fatalf("got %+v", c)
	}
	// Deny all denies every pending item, dashboard-only ones too.
	ap = approvalFor(t, anyD, dashD)
	ap.Items[0].State = ItemApproved
	c = CheckAnswer(ap, Answer{Verdict: DenyVerdict, Channel: Discord, CardRev: 3, At: testNow}, st(Assist))
	if len(c.Deny) != 1 || c.Deny[0] != 1 || len(c.Skipped) != 1 {
		t.Fatalf("deny all: %+v", c)
	}
	// An item index the card does not have.
	c = CheckAnswer(ap, Answer{Verdict: DenyVerdict, Channel: Discord, Items: []int{7}, At: testNow}, st(Assist))
	if c.Code != BAD_ITEM {
		t.Fatalf("bad item: %+v", c)
	}
	// Superseded and answered approvals.
	ap.State = ApprovalSuperseded
	if c := CheckAnswer(ap, Answer{Verdict: Approve, Channel: Dashboard, At: testNow}, st(Assist)); c.Code != STALE_CARD {
		t.Fatalf("superseded: %+v", c)
	}
	ap.State = ApprovalDenied
	if c := CheckAnswer(ap, Answer{Verdict: Approve, Channel: Dashboard, At: testNow}, st(Assist)); c.Code != ALREADY_ANSWERED {
		t.Fatalf("answered: %+v", c)
	}
}

// ---------------------------------------------------------------------------- review fixes

// APFS is case-insensitive: a T3 list entry written in another case names the same folder,
// and a path that does not exist yet (no on-disk case to take) is refused all the same.
func TestT3ListsIgnoreCase(t *testing.T) {
	for _, c := range []struct {
		params string
		code   ReasonCode
	}{
		{`{"paths":["~/Library/keychains"]}`, T3_SECRETS},
		{`{"paths":["~/Library/KEYCHAINS/login.keychain-db"]}`, T3_SECRETS},
		{`{"paths":["~/.AWS"]}`, T3_SECRETS},
		{`{"paths":["~/.Claude.json"]}`, T3_SECRETS},
		{`{"paths":["~/proj/.ENV.local"]}`, T3_SECRETS},
		{`{"paths":["~/Library/Application Support/maccommander"]}`, T3_SELF},
		{`{"paths":["~/library/application support/MACCOMMANDER/commander.db"]}`, T3_SELF},
		{`{"paths":["~/Library/application support"]}`, T3_PATH_SCOPE}, // holds MacCommander and password managers
	} {
		a := act(t, "files_trash", c.params)
		check(t, c.params, Decide(a, claude, st(Autopilot)), want{Deny, c.code, AnyChannel})
	}
	// Put Back to an original that does not exist yet: only the name can be checked.
	pb := act(t, "files_put_back", `{"items":[{"original":"~/.AWS","trash_path":"~/.Trash/.aws","dev":1,"ino":2}]}`)
	check(t, "put back to ~/.AWS", Decide(pb, ownerDash, st(Assist)), want{Deny, T3_SECRETS, AnyChannel})
	// Commander's own bundle ids, whatever the case.
	if !selfID("COM.MACCOMMANDER.COMMANDERD", nil) || !selfID("Org.Example.Self", []string{"org.example.self"}) {
		t.Fatal("selfID is case-sensitive")
	}
}

// PL-10, PI-24: cards proposed one after another each fit under 20 GB, so their stored
// decisions allow Discord; the answer re-counts the rolling total.
func TestPL10RecountAtAnswer(t *testing.T) {
	d := Decide(act(t, "files_trash", `{"paths":["~/Games/Steam library"]}`, bytesImpact(15e9)), claude, st(Assist))
	check(t, "15 GB card", d, want{NeedsApproval, ASK_TIER, AnyChannel})
	item := func(i int) ApprovalItem {
		return ApprovalItem{Index: i, Action: "files_trash", Tier: T2, Flags: Flags{Destructive: true}, Decision: d,
			State: ItemPending, ImpactBytes: 15e9}
	}
	one := Approval{ID: "apr_1", State: ApprovalPending, CardRev: 3, ExpiresAt: testNow.Add(time.Hour), Items: []ApprovalItem{item(0)}}
	ran := st(Assist, func(s *State) { s.Counters.DayBytes = 15e9 }) // the other card already ran
	disc := Answer{Verdict: Approve, Channel: Discord, CardRev: 3, At: testNow}
	if c := CheckAnswer(one, disc, ran); c.Code != WRONG_CHANNEL || len(c.Approve) != 0 {
		t.Fatalf("Discord past 20 GB: %+v", c)
	}
	explicit := disc
	explicit.Items = []int{0}
	if c := CheckAnswer(one, explicit, ran); c.Code != WRONG_CHANNEL {
		t.Fatalf("Discord past 20 GB, named item: %+v", c)
	}
	if c := CheckAnswer(one, Answer{Verdict: Approve, Channel: Dashboard, CardRev: 3, At: testNow}, ran); c.Code != "" || len(c.Approve) != 1 {
		t.Fatalf("dashboard may go past it: %+v", c)
	}
	if c := CheckAnswer(one, disc, st(Assist)); c.Code != "" || len(c.Approve) != 1 {
		t.Fatalf("Discord under 20 GB: %+v", c)
	}
	// Two 15 GB items on one card, approve all from Discord: the second stays pending.
	two := one
	two.Items = []ApprovalItem{item(0), item(1)}
	if c := CheckAnswer(two, disc, st(Assist)); c.Code != "" || len(c.Approve) != 1 || c.Approve[0] != 0 || len(c.Skipped) != 1 {
		t.Fatalf("approve all, two 15 GB items: %+v", c)
	}
}

// AUTH-21: with policy.local_only_loopback, a local-only click from the tailnet is not its
// own approval; it becomes a card only a loopback session can approve.
func TestLocalOnlyLoopbackOwnerClick(t *testing.T) {
	a := act(t, "startup_disable", `{"label":"com.ea.origin.WebHelper"}`)
	on := st(Assist, func(s *State) { s.LocalOnlyLoopback = true })
	tailnet := Proposer{Kind: ByOwner, Channel: Dashboard, Confirmed: true}
	loop := tailnet
	loop.Loopback = true
	d := Decide(a, tailnet, on)
	check(t, "tailnet click, setting on", d, want{NeedsApproval, ASK_LOCAL_ONLY, DashboardOnly})
	if !strings.Contains(d.Message, "on this Mac") {
		t.Errorf("message: %q", d.Message)
	}
	check(t, "loopback click, setting on", Decide(a, loop, on), want{Allow, OK_OWNER, AnyChannel})
	check(t, "tailnet click, setting off", Decide(a, tailnet, st(Assist)), want{Allow, OK_OWNER, AnyChannel})
	check(t, "tailnet click, not local-only", Decide(quitSpotify(t), tailnet, on), want{Allow, OK_OWNER, AnyChannel})
	ap := Approval{ID: "apr_1", State: ApprovalPending, CardRev: 1, ExpiresAt: testNow.Add(time.Hour),
		Items: []ApprovalItem{{Index: 0, Action: a.Name, Flags: Flags{LocalOnly: true}, Decision: d, State: ItemPending}}}
	ans := Answer{Verdict: Approve, Channel: Dashboard, CardRev: 1, At: testNow}
	if c := CheckAnswer(ap, ans, on); c.Code != WRONG_CHANNEL {
		t.Fatalf("tailnet answer: %+v", c)
	}
	ans.Loopback = true
	if c := CheckAnswer(ap, ans, on); c.Code != "" || len(c.Approve) != 1 {
		t.Fatalf("loopback answer: %+v", c)
	}
}

// The executor must know when its check passed only through a one-time override, to use the
// override up as the item starts.
func TestRecheckReportsOverride(t *testing.T) {
	a := act(t, "app_quit", `{"bundle_id":"com.apple.Terminal"}`)
	a.Targets = []Target{{Kind: TargetApp, BundleID: "com.apple.Terminal"}}
	if d := Recheck(a, ownerDash, st(Assist), false); d.Reason != STALE_PROTECTED {
		t.Fatalf("no override: %+v", d)
	}
	withOv := st(Assist, func(s *State) { s.Overrides = []Override{{ActionHash: a.Hash, ExpiresAt: testNow.Add(time.Minute)}} })
	d := Recheck(a, ownerDash, withOv, false)
	if d.Outcome != Allow || !d.Override || len(d.Hits) == 0 {
		t.Fatalf("override recheck: %+v", d)
	}
	if d := Recheck(quitSpotify(t), ownerDash, withOv, false); d.Outcome != Allow || d.Override {
		t.Fatalf("an unprotected item reports an override: %+v", d)
	}
}

// "Always allow" on a named storage item pins the items, not just the category.
func TestExactRuleStorageItems(t *testing.T) {
	a := act(t, "storage_clean", `{"category_ids":["large_old_files"],"item_ids":["it_00000001"]}`)
	Classify(&a, testEnv())
	r, e := ExactRule(a, testNow, "discord")
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Match.Params) != 2 || string(r.Match.Params["item_ids"].Eq) != `["it_00000001"]` {
		t.Fatalf("rule: %+v", r.Match.Params)
	}
	if e := ValidateRule(r, ctx("discord")); e != nil {
		t.Fatalf("exact storage-items rule invalid from Discord: %v", e)
	}
	rs := withRules(r2id(r, "rule_items"))
	if d := Decide(a, claude, st(Assist, rs)); d.Reason != OK_RULE {
		t.Fatalf("same item: %+v", d)
	}
	other := act(t, "storage_clean", `{"category_ids":["large_old_files"],"item_ids":["it_00000002","it_00000003"]}`)
	check(t, "other items", Decide(other, claude, st(Assist, rs)), want{NeedsApproval, ASK_TIER, AnyChannel})
	// The old shape (category only) is no longer what Discord may create for such a category.
	r.Match.Params = map[string]Constraint{"category_ids": r.Match.Params["category_ids"]}
	if e := ValidateRule(r, ctx("discord")); e == nil || e.Code != "RULE_E_CHANNEL" {
		t.Fatalf("category-only Discord rule: %v", e)
	}
	// Categories cleaned whole keep the category-only exact rule.
	c := act(t, "storage_clean", `{"category_ids":["user_caches"]}`)
	Classify(&c, testEnv())
	if r, e := ExactRule(c, testNow, "discord"); e != nil || len(r.Match.Params) != 1 {
		t.Fatalf("user_caches exact: %v %+v", e, r.Match.Params)
	}
}

// A target path_prefix given as eq is that one path, not a string prefix.
func TestRulePathPrefixEq(t *testing.T) {
	cache := home + "/Library/Caches/com.foo"
	clean := func(p string) Action {
		return act(t, "storage_clean", `{"category_ids":["user_caches"]}`, func(a *Action) {
			a.Targets = []Target{{Kind: TargetCategory, ID: "user_caches"}, {Kind: TargetPath, Path: p}}
		})
	}
	ask := Rule{ID: "rule_ask", Name: "ask foo", Effect: "ask", Enabled: true,
		Match: RuleMatch{Action: "storage_clean", Target: map[string]Constraint{"path_prefix": eq(`"~/Library/Caches/com.foo"`)}}}
	s := st(Autopilot, withRules(ask))
	check(t, "eq, same path", Decide(clean(cache), claude, s), want{NeedsApproval, ASK_RULE, AnyChannel})
	check(t, "eq, longer name", Decide(clean(cache+"bar"), claude, s), want{Allow, OK_AUTOPILOT, AnyChannel})
	check(t, "eq, inside", Decide(clean(cache+"/x"), claude, s), want{Allow, OK_AUTOPILOT, AnyChannel})
	deny := ask
	deny.ID, deny.Effect = "rule_deny", "deny"
	s = st(Autopilot, withRules(deny))
	check(t, "deny eq, inside", Decide(clean(cache+"/x"), claude, s), want{Deny, RULE_DENY, AnyChannel})
	check(t, "deny eq, longer name", Decide(clean(cache+"bar"), claude, s), want{Allow, OK_AUTOPILOT, AnyChannel})
}
