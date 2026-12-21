package protected

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

func baseProcs(f *fixture) *fakeProcs {
	p := newFake()
	p.add(1, 0, 1, "launchd", "/sbin/launchd", "/")
	return p
}

func TestFilesystemMembers(t *testing.T) {
	f := newFixture(t)
	s := f.computed(f.set(baseProcs(f), Options{}))
	if !s.Ready() {
		t.Fatal("not ready after the first pass")
	}
	x := f.path(".t3", "projects", "x")
	cases := []struct {
		name string
		t    policy.Target
		why  string
	}{
		{"project root", pathT(x), WhyT3Tree},
		{"file inside a project", pathT(x + "/src/deep/file.rs"), WhyT3Tree},
		{"worktree", pathT(f.path(".t3", "worktrees", "x", "wt1")), WhyT3Tree},
		{"runtime tree", pathT(f.path(".t3", "runtime", "launcher", "t3")), WhyT3Tree},
		{"the T3 folder itself", pathT(f.path(".t3")), WhyT3Tree},
		{"compAIny data", pathT(f.path(".compainy", "start.sh")), WhyT3Tree},
		{"case folded", pathT(f.path(".T3", "Projects", "X")), WhyT3Tree},
		{"ancestor of a protected path", pathT(f.path(".cargo")), WhyInstalled},
		{"home contains protected paths", pathT(f.home), WhyAlways},
		{"installed build by hash", pathT(f.path(".local", "bin", "xtool")), WhyInstalled},
		{"installed build by crates2", pathT(f.path(".cargo", "bin", "xcargo")), WhyInstalled},
		{"plist of a linked agent", pathT(f.path("Library", "LaunchAgents", "com.example.server.plist")), WhyInstalled},
		{"label via script", policy.Target{Kind: policy.TargetLaunchItem, Label: "com.example.server"}, WhyInstalled},
		{"label via program hash", policy.Target{Kind: policy.TargetLaunchItem, Label: "local.xtool"}, WhyInstalled},
		{"T3 launch agent", policy.Target{Kind: policy.TargetLaunchItem, Label: "com.t3tools.t3code.service"}, WhyT3Tree},
		{"label is case-insensitive", policy.Target{Kind: policy.TargetLaunchItem, Label: "COM.T3TOOLS.T3CODE.SERVICE"}, WhyT3Tree},
		{"commander label", policy.Target{Kind: policy.TargetLaunchItem, Label: "com.maccommander.commanderd"}, WhyAlways},
		{"commander bundle", policy.Target{Kind: policy.TargetApp, BundleID: "com.maccommander.Commander"}, WhyAlways},
		{"Finder", policy.Target{Kind: policy.TargetApp, BundleID: "com.apple.finder"}, WhyAlways},
		{"launchd pid", policy.Target{Kind: policy.TargetProcess, PID: 1}, WhyAlways},
		{"commander folder", pathT(s.d.Paths.Root), WhyAlways},
	}
	for _, c := range cases {
		if got := hitWhy(s, c.t); got != c.why {
			t.Errorf("%s: why = %q, want %q", c.name, got, c.why)
		}
	}
	for _, c := range []struct {
		name string
		t    policy.Target
	}{
		{"unrelated binary", pathT(f.path(".local", "bin", "unrelated"))},
		{"registry-installed crate", pathT(f.path(".cargo", "bin", "cargo-about"))},
		{"name-only match", pathT(f.path(".local", "bin", "xpy"))},
		{"a sibling folder", pathT(f.path("Documents", "notes"))},
		{"unrelated label", policy.Target{Kind: policy.TargetLaunchItem, Label: "com.other.helper"}},
		{"unrelated bundle", policy.Target{Kind: policy.TargetApp, BundleID: "com.example.nothing"}},
		{"snapshot kind", policy.Target{Kind: policy.TargetSnapshot, ID: "x"}},
	} {
		if got := hitWhy(s, c.t); got != "" {
			t.Errorf("%s: protected as %q", c.name, got)
		}
	}
}

func TestIdentitiesFromManifests(t *testing.T) {
	f := newFixture(t)
	s := f.set(baseProcs(f), Options{})
	fs := s.scanFS(context.Background())
	var x root
	for _, r := range fs.roots {
		if r.Name == "x" {
			x = r
		}
	}
	if x.Real == "" {
		t.Fatalf("project x not found among %d roots", len(fs.roots))
	}
	names := map[string]bool{}
	var dirs []string
	s.fc.scanDir(x.Real, 0, names, &dirs)
	for _, want := range []string{"xtool", "x-alpha", "xtask", "x-web", "xweb", "xgo", "xpy"} {
		if !names[want] {
			t.Errorf("identity %q missing from %v", want, names)
		}
	}
	if len(fs.roots) != 2 { // the project and its one worktree
		t.Errorf("roots = %d", len(fs.roots))
	}
	for _, sg := range fs.sugg {
		if strings.Contains(sg.Reason, "super-secret") || strings.Contains(sg.Key, "super-secret") {
			t.Fatal("an MCP env value leaked into a suggestion")
		}
	}
}

func TestProcessPropagation(t *testing.T) {
	f := newFixture(t)
	term := f.path("Applications", "Term.app", "Contents", "MacOS", "term")
	write(t, term, "bin")
	write(t, f.path("Applications", "Term.app", "Contents", "Info.plist"), infoPlist("com.example.term"))
	x := f.path(".t3", "projects", "x")

	p := baseProcs(f)
	p.add(100, 1, 1000, "term", term, "/")
	p.add(101, 100, 1100, "zsh", "/bin/zsh", f.home)
	p.add(102, 101, 1200, "bun", "/opt/homebrew/bin/bun", x)
	p.add(103, 102, 1300, "rustc", "/opt/homebrew/bin/rustc", "/tmp")
	p.add(104, 1, 1400, "unrelated", "/usr/bin/unrelated", "/tmp")
	p.add(105, 101, 1500, "claude", "/opt/homebrew/bin/claude", f.home) // started in the same shell, cwd ~
	s := f.computed(f.set(p, Options{}))
	proc := func(pid int32, start int64) policy.Target {
		return policy.Target{Kind: policy.TargetProcess, PID: pid, StartUS: start}
	}

	for _, c := range []struct {
		pid   int32
		start int64
		why   string
	}{
		{102, 1200, WhyRunning},
		{103, 1300, WhyDescendant},
		{101, 1100, WhyAncestor},
		{100, 1000, WhyAncestor},
		{1, 1, WhyAlways},
		{104, 1400, ""},
		{105, 1500, ""}, // a claude session with cwd ~ is not protected (§8.5)
	} {
		if got := hitWhy(s, proc(c.pid, c.start)); got != c.why {
			t.Errorf("pid %d: why = %q, want %q", c.pid, got, c.why)
		}
	}
	// The app that started a protected process is protected as a bundle and as a path.
	if got := hitWhy(s, policy.Target{Kind: policy.TargetApp, BundleID: "com.example.term"}); got != WhyAncestor {
		t.Errorf("terminal bundle: %q", got)
	}
	if got := hitWhy(s, pathT(f.path("Applications", "Term.app"))); got != WhyAncestor {
		t.Errorf("terminal path: %q", got)
	}
	var pids []int32
	for _, h := range s.Processes() {
		pids = append(pids, h.Target.PID)
	}
	if len(pids) != 4 { // launchd (always) is not listed
		t.Errorf("Processes() = %v, want 100 101 102 103", pids)
	}
	if !s.Running() || !s.BuildRunning() {
		t.Errorf("running=%v build=%v, want both true (rustc is a protected descendant)", s.Running(), s.BuildRunning())
	}

	// Pid reuse: the pid comes back with another start time; the old entry must not match.
	if got := hitWhy(s, proc(102, 9999)); got != "" {
		t.Errorf("reused pid matched the old entry: %q", got)
	}
	p.remove(102)
	p.remove(103)
	p.add(102, 1, 5000, "other", "/usr/bin/other", "/tmp")
	s.procTick(context.Background())
	if got := hitWhy(s, proc(102, 1200)); got != "" {
		t.Errorf("old identity still protected after pid reuse: %q", got)
	}
	if got := hitWhy(s, proc(102, 5000)); got != "" {
		t.Errorf("the new unrelated process got the old entry: %q", got)
	}
	if s.BuildRunning() {
		t.Error("BuildRunning stayed true after the build ended")
	}
}

func TestLiveAncestryAndTombstones(t *testing.T) {
	f := newFixture(t)
	x := f.path(".t3", "projects", "x")
	p := baseProcs(f)
	p.add(200, 1, 2000, "server", f.path(".t3", "runtime", "server"), x)
	p.add(201, 200, 2100, "sh", "/bin/sh", "/tmp")
	s := f.computed(f.set(p, Options{}))

	// A short-lived build process that started after the last poll (PS-02).
	p.add(210, 201, 2200, "cc", "/usr/bin/cc", "/tmp")
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 210, StartUS: 2200}); got != WhyDescendant {
		t.Errorf("new child of a protected process: %q", got)
	}
	// ... and one that is not below any protected process.
	p.add(211, 1, 2300, "cc", "/usr/bin/cc", "/tmp")
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 211, StartUS: 2300}); got != "" {
		t.Errorf("unrelated new process: %q", got)
	}
	// A new process whose cwd is inside a project.
	p.add(212, 1, 2400, "tool", "/usr/bin/tool", x+"/sub")
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 212, StartUS: 2400}); got != WhyRunning {
		t.Errorf("new process with a project cwd: %q", got)
	}
	// A wrong start time for a live pid is not the process the caller meant.
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 210, StartUS: 1}); got != "" {
		t.Errorf("stale start time matched: %q", got)
	}

	// Tombstone: the parent exits, the child is re-parented to launchd and stays protected.
	s.procTick(context.Background())
	p.remove(200)
	p.m[201].PPID = 1
	s.procTick(context.Background())
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 201, StartUS: 2100}); got != WhyDescendant {
		t.Errorf("re-parented child lost its protection: %q", got)
	}
	// With a different start time it is a different process.
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 201, StartUS: 7}); got != "" {
		t.Errorf("tombstone matched another identity: %q", got)
	}
}

func TestExeInsideBundleAndApps(t *testing.T) {
	f := newFixture(t)
	x := f.path(".t3", "projects", "x")
	studio := f.path("Applications", "Studio.app", "Contents", "MacOS", "studio")
	helper := f.path("Applications", "Studio.app", "Contents", "MacOS", "studio-mcp")
	write(t, studio, "bin")
	write(t, helper, "bin")
	write(t, f.path("Applications", "Studio.app", "Contents", "Info.plist"), infoPlist("com.example.studio"))
	p := baseProcs(f)
	p.add(300, 1, 3000, "claude", f.path(".t3", "runtime", "claude"), x)
	p.add(301, 300, 3100, "studio-mcp", helper, "/tmp") // an MCP server living inside an app
	p.add(302, 1, 3200, "studio", studio, "/")          // the app's GUI process: not a child of anything protected
	s := f.computed(f.set(p, Options{}))
	if got := hitWhy(s, policy.Target{Kind: policy.TargetApp, BundleID: "com.example.studio"}); got != WhyDependency {
		t.Errorf("app of a protected MCP server: %q", got)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 302, StartUS: 3200}); got != WhyDependency {
		t.Errorf("the app's GUI process: %q", got)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetApp, PID: 302, StartUS: 3200}); got != WhyDependency {
		t.Errorf("app target by pid: %q", got)
	}
}

func TestSocketDependencies(t *testing.T) {
	f := newFixture(t)
	x := f.path(".t3", "projects", "x")
	blender := f.path("Applications", "Blender.app", "Contents", "MacOS", "Blender")
	write(t, blender, "bin")
	write(t, f.path("Applications", "Blender.app", "Contents", "Info.plist"), infoPlist("org.example.blender"))
	p := baseProcs(f)
	p.add(400, 1, 4000, "claude", f.path(".t3", "runtime", "claude"), x).socks = []Sock{
		{TCP: true, Est: true, Local: true, LPort: 55000, FPort: 9876},
		{TCP: true, Est: true, Local: false, LPort: 55001, FPort: 8080}, // a remote peer: ignored
		{TCP: true, Est: true, Local: true, LPort: 55002, FPort: 5353},  // a system listener: ignored
	}
	p.add(401, 1, 4100, "Blender", blender, "/")
	p.add(402, 1, 4200, "other", "/Applications/Other.app/Contents/MacOS/other", "/")
	p.add(403, 1, 4300, "somedaemon", "/usr/sbin/somedaemon", "/")
	ls := []Listener{{Port: 9876, PID: 401, Exe: blender}, {Port: 8080, PID: 402, Exe: "/Applications/Other.app/Contents/MacOS/other"},
		{Port: 5353, PID: 403, Exe: "/usr/sbin/somedaemon"}}
	s := f.computed(f.set(p, Options{Listeners: func(context.Context) []Listener { return ls }}))
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 401, StartUS: 4100}); got != WhyDependency {
		t.Errorf("listener a protected process connects to: %q", got)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetApp, BundleID: "org.example.blender"}); got != WhyDependency {
		t.Errorf("its app: %q", got)
	}
	for _, pid := range []int32{402, 403} {
		if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: pid, StartUS: int64(pid-402)*100 + 4200}); got != "" {
			t.Errorf("pid %d is not a dependency: %q", pid, got)
		}
	}
	// The listener pid was reused by another program since the ports inventory: no match.
	p.m[401].exe = "/usr/bin/else"
	ls = []Listener{{Port: 9876, PID: 401, Exe: blender}}
	p.m[401].StartUS = 4101
	f.computed(s)
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 401, StartUS: 4101}); got != "" {
		t.Errorf("a reused listener pid became a dependency: %q", got)
	}
}

func TestTailscaleServe(t *testing.T) {
	f := newFixture(t)
	x := f.path(".t3", "projects", "x")
	p := baseProcs(f)
	p.add(500, 1, 5000, "server", f.path(".t3", "runtime", "server"), x)
	p.add(501, 1, 5100, "io.tailscale.ipn", "", "")
	ls := []Listener{{Port: 3773, PID: 500, Exe: f.path(".t3", "runtime", "server")}}
	s := f.computed(f.set(p, Options{Listeners: func(context.Context) []Listener { return ls },
		ServePorts: func(context.Context) []int { return []int{3773} }}))
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 501, StartUS: 5100}); got != WhyDependency {
		t.Errorf("tailscale while a protected server is served: %q", got)
	}
	s2 := f.computed(f.set(p, Options{Listeners: func(context.Context) []Listener { return ls },
		ServePorts: func(context.Context) []int { return []int{9999} }}))
	if got := hitWhy(s2, policy.Target{Kind: policy.TargetProcess, PID: 501, StartUS: 5100}); got != "" {
		t.Errorf("tailscale serving something else: %q", got)
	}
}

func TestParseServePorts(t *testing.T) {
	doc := `{"TCP":{"443":{"HTTPS":true},"4600":{"HTTPS":true}},
	 "Web":{"host.example.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3773"}}},
	        "host.example.ts.net:4600":{"Handlers":{"/":{"Proxy":"http://localhost:4600"},"/x":{"Proxy":"https://10.0.0.5:99"}}}}}`
	got := parseServePorts([]byte(doc))
	if len(got) != 2 || got[0] != 3773 || got[1] != 4600 {
		t.Fatalf("ports = %v", got)
	}
}

func TestBuildToolDetection(t *testing.T) {
	f := newFixture(t)
	x := f.path(".t3", "projects", "x")
	p := baseProcs(f)
	p.add(600, 1, 6000, "server", f.path(".t3", "runtime", "server"), x)
	bun := p.add(601, 600, 6100, "bun", "/opt/homebrew/bin/bun", x)
	bun.args = []string{"bun", "src/server/main.ts"}
	s := f.computed(f.set(p, Options{}))
	if !s.Running() {
		t.Fatal("Running false with a protected server")
	}
	if s.BuildRunning() {
		t.Fatal("a bun server counted as a build")
	}
	bun.args = []string{"bun", "build", "src/index.ts"}
	bun.StartUS = 6101
	s.procTick(context.Background())
	if !s.BuildRunning() {
		t.Fatal("bun build not detected")
	}
	bun.args = []string{"bun", "run", "build"}
	bun.StartUS = 6102
	s.procTick(context.Background())
	if !s.BuildRunning() {
		t.Fatal("bun run build not detected")
	}
	p.remove(601)
	p.add(602, 600, 6200, "go", "/usr/local/go/bin/go", x).args = []string{"go", "build", "./..."}
	s.procTick(context.Background())
	if !s.BuildRunning() {
		t.Fatal("go build not detected")
	}
	// A build that nothing protected started is not counted.
	p.remove(602)
	p.add(603, 1, 6300, "cargo", "/opt/homebrew/bin/cargo", "/tmp")
	s.procTick(context.Background())
	if s.BuildRunning() {
		t.Fatal("an unrelated cargo counted")
	}
}

func TestManualEntries(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	p := baseProcs(f)
	pinExe := f.path("Applications", "Pin.app", "Contents", "MacOS", "pin")
	write(t, pinExe, "bin")
	write(t, f.path("Applications", "Pin.app", "Contents", "Info.plist"), infoPlist("com.example.pin"))
	p.add(700, 1, 7000, "pin", pinExe, "/")
	s := f.computed(f.set(p, Options{}))

	docs := f.path("Documents", "thesis")
	for _, c := range []struct{ kind, value string }{{"path", docs}, {"bundle", "com.example.pin"}, {"launch_label", "com.example.agent"}} {
		raw, err := s.AddManual(ctx, c.kind, c.value)
		if err != nil {
			t.Fatalf("add %s: %v", c.kind, err)
		}
		var e listEntry
		if json.Unmarshal(raw, &e) != nil || e.ID == 0 || !e.Removable || e.Why != WhyManual {
			t.Fatalf("add %s returned %s", c.kind, raw)
		}
	}
	if got := hitWhy(s, pathT(docs+"/chapter1.txt")); got != WhyManual {
		t.Errorf("manual path: %q", got)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetApp, BundleID: "com.example.pin"}); got != WhyManual {
		t.Errorf("manual bundle: %q", got)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 700, StartUS: 7000}); got != WhyManual {
		t.Errorf("a manual bundle's running process: %q", got)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetLaunchItem, Label: "com.example.agent"}); got != WhyManual {
		t.Errorf("manual label: %q", got)
	}

	// invalid values
	for _, c := range []struct{ kind, value string }{{"path", "relative/dir"}, {"path", "/"}, {"path", f.home}, {"bundle", "not a bundle"},
		{"launch_label", ""}, {"nonsense", "x"}} {
		_, err := s.AddManual(ctx, c.kind, c.value)
		var ae *app.ActionError
		if err == nil || !asAction(err, &ae) || ae.Code != "validation" {
			t.Errorf("AddManual(%s,%q) = %v, want a validation error", c.kind, c.value, err)
		}
	}

	// A new Set on the same database loads the entries before it has computed anything.
	s2 := f.set(p, Options{})
	if s2.Ready() {
		t.Fatal("ready before a pass")
	}
	if got := hitWhy(s2, pathT(docs)); got != WhyManual {
		t.Errorf("manual entry lost after a restart: %q", got)
	}
	if got := hitWhy(s2, pathT(f.path(".t3", "projects", "x"))); got != WhyT3Tree {
		t.Errorf("the T3 tree must protect before the first pass: %q", got)
	}

	// Remove: manual entries go, computed ones cannot be removed.
	var rows []listEntry
	raw, _ := s.List(ctx)
	var doc struct {
		Entries []listEntry `json:"entries"`
	}
	_ = json.Unmarshal(raw, &doc)
	rows = doc.Entries
	var manualID, computedID int64
	for _, e := range rows {
		if e.Source == WhyManual && e.Ref == "com.example.agent" {
			manualID = e.ID
		}
		if e.Source == "t3_project" {
			computedID = e.ID
		}
	}
	if manualID == 0 || computedID == 0 {
		t.Fatalf("ids: manual %d computed %d in %s", manualID, computedID, raw)
	}
	var ae *app.ActionError
	if err := s.RemoveManual(ctx, computedID); err == nil || !asAction(err, &ae) || ae.Code != "protected" {
		t.Errorf("removing a computed entry: %v", err)
	}
	if err := s.RemoveManual(ctx, 99999); err == nil || !asAction(err, &ae) || ae.Code != "not_found" {
		t.Errorf("removing a missing entry: %v", err)
	}
	if err := s.RemoveManual(ctx, manualID); err != nil {
		t.Fatal(err)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetLaunchItem, Label: "com.example.agent"}); got != "" {
		t.Errorf("removed manual entry still protects: %q", got)
	}
	if got := hitWhy(s, pathT(f.path(".t3", "projects", "x"))); got != WhyT3Tree {
		t.Errorf("computed entry gone after RemoveManual: %q", got)
	}
}

func asAction(err error, out **app.ActionError) bool {
	ae, ok := err.(*app.ActionError)
	if ok {
		*out = ae
	}
	return ok
}

func TestSuggestedToConfirmed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := f.computed(f.set(baseProcs(f), Options{}))
	xpy := f.path(".local", "bin", "xpy")
	fake := f.path("Applications", "Fake.app")

	// Suggested entries are shown but do not protect (name-only match, MCP command).
	if got := hitWhy(s, pathT(xpy)); got != "" {
		t.Fatalf("suggested binary protects before confirmation: %q", got)
	}
	var doc struct {
		Suggestions []listSuggestion `json:"suggestions"`
	}
	raw, _ := s.List(ctx)
	_ = json.Unmarshal(raw, &doc)
	var xpyID, fakeID int64
	for _, sg := range doc.Suggestions {
		if strings.HasSuffix(sg.Ref, "/xpy") {
			xpyID = sg.ID
		}
		if sg.Ref == "com.example.fake" {
			fakeID = sg.ID
		}
	}
	if xpyID == 0 || fakeID == 0 {
		t.Fatalf("suggestions missing (xpy %d, fake %d): %s", xpyID, fakeID, raw)
	}
	chk := checkOne(t, s, "path", xpy)
	if chk["protected"] != false || chk["suggested"] != true {
		t.Errorf("check on a suggested path = %v", chk)
	}

	if _, err := s.SetLinkDecision(ctx, xpyID, "confirm"); err != nil {
		t.Fatal(err)
	}
	if got := hitWhy(s, pathT(xpy)); got != WhyInstalled {
		t.Errorf("confirmed binary: %q", got)
	}
	if _, err := s.SetLinkDecision(ctx, fakeID, "ignore"); err != nil {
		t.Fatal(err)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetApp, BundleID: "com.example.fake"}); got != "" {
		t.Errorf("ignored suggestion protects: %q", got)
	}
	_ = fake
	raw, _ = s.List(ctx)
	doc.Suggestions = nil
	_ = json.Unmarshal(raw, &doc)
	if len(doc.Suggestions) != 0 {
		t.Errorf("answered suggestions still listed: %s", raw)
	}
	var ae *app.ActionError
	if _, err := s.SetLinkDecision(ctx, 424242, "confirm"); err == nil || !asAction(err, &ae) || ae.Code != "not_found" {
		t.Errorf("unknown suggestion: %v", err)
	}
	if _, err := s.SetLinkDecision(ctx, xpyID, "maybe"); err == nil {
		t.Error("a bad decision was accepted")
	}

	// The decisions survive a restart and a recompute (the pass must not reset them).
	s2 := f.set(baseProcs(f), Options{})
	f.computed(s2)
	if got := hitWhy(s2, pathT(xpy)); got != WhyInstalled {
		t.Errorf("confirmed binary after restart: %q", got)
	}
	raw, _ = s2.List(ctx)
	doc.Suggestions = nil
	_ = json.Unmarshal(raw, &doc)
	if len(doc.Suggestions) != 0 {
		t.Errorf("ignored suggestion came back: %s", raw)
	}
}

func checkOne(t *testing.T, s *Set, kind, value string) map[string]any {
	t.Helper()
	raw, err := s.Check(context.Background(), []app.ProtectedQuery{{Kind: kind, Value: value}})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Results []map[string]any `json:"results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Results) != 1 {
		t.Fatalf("check output %s: %v", raw, err)
	}
	return doc.Results[0]
}

func TestCheckShape(t *testing.T) {
	f := newFixture(t)
	p := baseProcs(f)
	x := f.path(".t3", "projects", "x")
	p.add(800, 1, 8000, "bun", "/opt/homebrew/Cellar/bun/1.4.0/bin/bun", x)
	s := f.computed(f.set(p, Options{}))
	raw, err := s.Check(context.Background(), []app.ProtectedQuery{
		{Kind: "label", Value: "local.xtool"},
		{Kind: "pid", Value: "800"},
		{Kind: "path", Value: f.path("Documents")},
		{Kind: "bundle_id", Value: "com.apple.finder"},
		{Kind: "brew_package", Value: "bun"},
		{Kind: "brew_package", Value: "wget"},
		{Kind: "pid", Value: "123456"},
		{Kind: "path", Value: "relative"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Ready   bool             `json:"ready"`
		Results []map[string]any `json:"results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Ready || len(doc.Results) != 8 {
		t.Fatalf("doc = %s", raw)
	}
	r := doc.Results
	if r[0]["protected"] != true || r[0]["reason_code"] != "PROTECTED" || r[0]["why"] != WhyInstalled || r[0]["entry"] != "local.xtool" ||
		r[0]["overridable"] != "dashboard_only" || r[0]["reason"] == "" || r[0]["index"] != float64(0) {
		t.Errorf("label result = %v", r[0])
	}
	if r[1]["protected"] != true || r[1]["why"] != WhyRunning {
		t.Errorf("pid result = %v", r[1])
	}
	if r[2]["protected"] != false || r[2]["reason_code"] != nil {
		t.Errorf("unprotected result = %v", r[2])
	}
	if r[3]["why"] != WhyAlways {
		t.Errorf("bundle result = %v", r[3])
	}
	if r[4]["protected"] != true || r[4]["why"] != WhyToolchain {
		t.Errorf("brew package a protected process runs from = %v", r[4])
	}
	if r[5]["protected"] != false {
		t.Errorf("brew package nothing runs from = %v", r[5])
	}
	if r[6]["unresolved"] != "no_such_process" || r[7]["unresolved"] != "relative_path" {
		t.Errorf("unresolved results = %v %v", r[6], r[7])
	}
	if strings.Contains(string(raw), f.home) {
		t.Errorf("the check output leaks the home folder: %s", raw)
	}
}

func TestListShapeAndPersistence(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	p := baseProcs(f)
	p.add(900, 1, 9000, "bun", "/opt/homebrew/bin/bun", f.path(".t3", "projects", "x"))
	s := f.computed(f.set(p, Options{}))
	raw, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Ready       bool             `json:"ready"`
		Rev         int64            `json:"rev"`
		Count       int              `json:"count"`
		ByWhy       map[string]int   `json:"by_why"`
		Entries     []listEntry      `json:"entries"`
		Suggestions []listSuggestion `json:"suggestions"`
		Refusals    []any            `json:"refusals"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Ready || doc.Rev == 0 || doc.Count != len(doc.Entries) || doc.Refusals == nil {
		t.Fatalf("doc header: %s", raw[:200])
	}
	if strings.Contains(string(raw), f.home) {
		t.Errorf("List leaks the home folder")
	}
	sources := map[string]bool{}
	for _, e := range doc.Entries {
		sources[e.Source] = true
		if e.Why == "" || e.Name == "" || e.Reason == "" || e.Kind == "" {
			t.Errorf("incomplete entry %+v", e)
		}
	}
	for _, want := range []string{"t3_project", "t3_worktree", WhyT3Tree, WhyInstalled, WhyRunning, WhyAlways} {
		if !sources[want] {
			t.Errorf("source %q missing from the list", want)
		}
	}
	// Durable members are stored, processes are not.
	rows, err := f.d.DB.R.QueryContext(ctx, `SELECT origin, kind, COUNT(*) FROM protected_entries GROUP BY origin, kind`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for rows.Next() {
		var o, k string
		var n int
		_ = rows.Scan(&o, &k, &n)
		got[o+"/"+k] = n
	}
	rows.Close()
	for _, want := range []string{"computed/project", "computed/worktree", "computed/t3", "computed/launch_label", "computed/binary", "suggested/binary"} {
		if got[want] == 0 {
			t.Errorf("no %s rows stored: %v", want, got)
		}
	}
	for k := range got {
		if strings.Contains(k, "process") || strings.Contains(k, "dependency") {
			t.Errorf("a live member was stored: %s", k)
		}
	}
	// Stored rows are not rewritten while nothing changed.
	var last1 int64
	_ = f.d.DB.R.QueryRowContext(ctx, `SELECT MAX(last_seen_at) FROM protected_entries WHERE origin='computed'`).Scan(&last1)
	f.computed(s)
	var last2 int64
	_ = f.d.DB.R.QueryRowContext(ctx, `SELECT MAX(last_seen_at) FROM protected_entries WHERE origin='computed'`).Scan(&last2)
	if last1 != last2 {
		t.Errorf("last_seen_at rewritten within 10 minutes: %d -> %d", last1, last2)
	}
}

func TestProtectT3ProjectsOff(t *testing.T) {
	f := newFixture(t)
	f.d.Cfg.Policy.ProtectT3Projects = false
	s := f.computed(f.set(baseProcs(f), Options{}))
	if got := hitWhy(s, pathT(f.path(".t3", "projects", "x"))); got != "" {
		t.Errorf("tree protected with protect_t3_projects = false: %q", got)
	}
	if got := hitWhy(s, policy.Target{Kind: policy.TargetApp, BundleID: "com.apple.finder"}); got != WhyAlways {
		t.Errorf("essentials must always be protected: %q", got)
	}
}

func TestSelfPidIsAlways(t *testing.T) {
	f := newFixture(t)
	p := baseProcs(f)
	p.add(950, 1, 9500, "commanderd", "/usr/local/bin/commanderd", "/")
	p.add(951, 1, 9600, "someapp", "/usr/bin/someapp", "/")
	s := f.computed(f.set(p, Options{Self: 951}))
	if got := hitWhy(s, policy.Target{Kind: policy.TargetProcess, PID: 951, StartUS: 9600}); got != WhyAlways {
		t.Errorf("own pid: %q", got)
	}
	if s.Running() {
		t.Error("Running counts macOS essentials and Commander")
	}
}

func TestConcurrentUse(t *testing.T) {
	f := newFixture(t)
	p := baseProcs(f)
	p.add(1000, 1, 10000, "bun", "/opt/homebrew/bin/bun", f.path(".t3", "projects", "x"))
	s := f.computed(f.set(p, Options{}))
	var wg sync.WaitGroup
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 60; j++ {
				s.View().Match([]policy.Target{pathT(f.path(".t3", "projects", "x")), {Kind: policy.TargetProcess, PID: 1000, StartUS: 10000}})
				_, _ = s.List(ctx)
				_, _ = s.Check(ctx, []app.ProtectedQuery{{Kind: "pid", Value: "1000"}})
				_ = s.Running()
				if i == 0 {
					s.procTick(ctx)
				}
				if i == 1 && j%20 == 0 {
					_ = s.Refresh(ctx)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestRunLoopMakesReady(t *testing.T) {
	f := newFixture(t)
	s := f.set(baseProcs(f), Options{ProcEvery: int64(20e6), FullEvery: int64(50e6)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	for i := 0; !s.Ready(); i++ {
		if i > 500 {
			t.Fatal("Run never became ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
