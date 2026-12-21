package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"maccommander/internal/sysutil"
)

var fixtureNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// mk creates path (a file when it has an extension-like leaf, else a folder with one file in it)
// and ages everything below root to when.
func mk(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(f, "/") {
			_ = os.MkdirAll(p, 0o755)
			continue
		}
		if err := os.WriteFile(p, []byte(strings.Repeat("x", 5000)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func age(t *testing.T, root string, when time.Time) {
	t.Helper()
	var paths []string
	_ = filepath.Walk(root, func(p string, _ os.FileInfo, _ error) error { paths = append(paths, p); return nil })
	for i := len(paths) - 1; i >= 0; i-- {
		_ = os.Chtimes(paths[i], when, when)
	}
}

func realWalk(ctx context.Context) func(string) (int64, time.Time) {
	return func(p string) (int64, time.Time) {
		r, _ := sysutil.DirSize(ctx, p, sysutil.WalkOpt{})
		return r.Bytes, r.Newest
	}
}

func fixtureEnv(t *testing.T) (*loEnv, string) {
	t.Helper()
	home := t.TempDir()
	lib := filepath.Join(home, "Library")
	as, ca, gc := filepath.Join(lib, "Application Support"), filepath.Join(lib, "Caches"), filepath.Join(lib, "Group Containers")
	old := fixtureNow.AddDate(-2, 0, 0)

	// F-07 Spotify, F-08 JetBrains, F-09 Firefox
	mk(t, ca, "com.spotify.client/Data/a.bin")
	mk(t, as, "Spotify/prefs/p.bin")
	mk(t, lib, "Preferences/com.spotify.client.plist")
	mk(t, ca, "JetBrains/IdeaIC2024.1/idx.bin", "JetBrains/IntelliJIdea2023.1/idx.bin")
	mk(t, as, "JetBrains/IdeaIC2024.1/o.bin")
	mk(t, lib, "Preferences/com.jetbrains.intellij.ce.plist")
	mk(t, ca, "Firefox/cache2/a.bin")
	mk(t, as, "Firefox/Profiles/x.default/places.sqlite")
	// F-13 Battle.net, F-11 Steam
	mk(t, as, "Battle.net/Account/a.bin", "Battle.net/Cache/c.bin")
	mk(t, as, "Steam/steamapps/appmanifest_1.acf", "Steam/steamapps/common/RuneScape/bin/rs.bin", "Steam/steamapps/common/Counter-Strike Global Offensive/x.bin")
	if err := os.WriteFile(filepath.Join(as, "Steam/steamapps/appmanifest_1.acf"), []byte(`"AppState" { "name" "RuneScape" "installdir" "RuneScape" "SizeOnDisk" "5400000000" }`), 0o644); err != nil {
		t.Fatal(err)
	}
	// F-12 Sims packs
	mk(t, home, "Applications/The Sims 4 Packs/EP01/ClientFullBuild0.package", "Applications/The Sims 4 Packs/EP02/ClientFullBuild0.package")
	// F-10 DerivedData
	mk(t, lib, "Developer/Xcode/DerivedData/App-abc/Build/o.bin")
	// F-14 Corporate Clash (the app lives inside the folder), F-15 tools, F-16, F-17, F-18, F-19, F-20
	mk(t, as, "Corporate Clash/CorporateClash.app/Contents/Info.plist", "go/x", "trunk/x", "bun/x", "BlenderMCP/x", "virtualenv/x", "turso/x",
		"MobileSync/x", "AddressBook/x", "Dock/x", "com.apple.akd/x", "Roblox/x", "Google/Chrome for Testing/x")
	mk(t, ca, "gopls/x", "go-build/x", "ms-playwright/x", "pypoetry/x", "lima/x", "BytecodeAlliance.wasmtime/x", "cargo-xwin/x")
	mk(t, gc, "6N38VWS5BX.ru.keepcoder.Telegram/x", "H7V7XYVQ7D.iTerm/x", "G69SCX94XU.duck/x", "HUAQ24HBR6.dev.orbstack/x")
	mk(t, as, "Corporate Clash/CorporateClash.app/Contents/MacOS/x")

	// age everything, then make a few things recent
	age(t, home, old)
	recent := fixtureNow.AddDate(0, 0, -3)
	for _, p := range []string{filepath.Join(as, "Google"), filepath.Join(as, "Google/Chrome for Testing"), filepath.Join(as, "Google/Chrome for Testing/x"), filepath.Join(as, "BlenderMCP/x"), filepath.Join(as, "BlenderMCP")} {
		_ = os.Chtimes(p, recent, recent)
	}

	ix := newIndex([]appInfo{
		{BundleID: "org.blenderfoundation.blender", Name: "Blender", Path: "/Applications/Blender.app", TeamID: "68UA947AUU"},
		{BundleID: "dev.kdrag0n.MacVirt", Name: "OrbStack", Path: "/Applications/OrbStack.app", TeamID: "HUAQ24HBR6"},
		{BundleID: "com.Roblox.RobloxStudio", Name: "Roblox Studio", Path: "/Applications/RobloxStudio.app", TeamID: "2CFABCH843"},
		{BundleID: "net.corporateclash.mac", Name: "Corporate Clash", Path: filepath.Join(as, "Corporate Clash/CorporateClash.app"), TeamID: "GM3GD72GYP"},
		{BundleID: "com.apple.Safari", Name: "Safari", Path: "/Applications/Safari.app", System: true},
	})
	env := &loEnv{
		Home: home, SysLibrary: filepath.Join(home, "SysLibrary"), AppFolders: []string{filepath.Join(home, "Applications")}, Now: fixtureNow, Index: ix,
		Binaries:     map[string]bool{"go": true, "trunk": true, "bun": true, "cargoxwin": true},
		ProjectNames: map[string]bool{},
		Receipts:     []receipt{{ID: "com.nordvpn.macos", Apps: []string{"/Applications/NordVPN.app"}, AppsMissing: true}},
	}
	i := -1
	_ = i
	oldT := fixtureNow.AddDate(-2, 0, 0)
	env.Startup = []StartupItem{
		// F-01 AltTab: program missing, crash loop
		{Key: "com.lwouis.alt-tab-macos", Label: "com.lwouis.alt-tab-macos", Source: "user_agent", Path: filepath.Join(home, "Library/LaunchAgents/com.lwouis.alt-tab-macos.plist"),
			Program: "/Applications/AltTab.app/Contents/MacOS/AltTab", State: "spawn scheduled", CrashLoop: true, LastExitS: "78: EX_CONFIG",
			OwnerIDs: []string{"com.lwouis.alt-tab-macos"}, mtime: fixtureNow.AddDate(0, 0, -17)},
		// F-02 Origin WebHelper
		{Key: "com.ea.origin.WebHelper", Label: "com.ea.origin.WebHelper", Source: "user_agent", Path: filepath.Join(home, "Library/LaunchAgents/com.ea.origin.WebHelper.plist"),
			Program: "/Applications/Origin.app/Contents/MacOS/OriginWebHelper", State: "not running", OwnerIDs: []string{"com.ea.origin.WebHelper"}, mtime: oldT},
		// F-03 ESHelper: program exists and runs, owner gone
		{Key: "com.ea.origin.ESHelper", Label: "com.ea.origin.ESHelper", Source: "daemon", Path: "/Library/LaunchDaemons/com.ea.origin.ESHelper.plist", Program: "/Library/PrivilegedHelperTools/com.ea.origin.ESHelper",
			ProgramExists: true, State: "running", Privileged: true, Sockets: []string{"/var/run/com.ea.origin.eshelper.sock"}, OwnerIDs: []string{"com.ea.Origin", "com.ea.origin.ESHelper"}, mtime: oldT},
		// F-04 NordVPN helper with an unreadable plist
		{Key: "com.nordvpn.macos.helper", Label: "com.nordvpn.macos.helper", Source: "daemon", Path: "/Library/LaunchDaemons/com.nordvpn.macos.helper.plist", Program: "/Library/PrivilegedHelperTools/com.nordvpn.macos.helper",
			ProgramExists: true, PlistUnreadable: true, State: "running", Privileged: true, OwnerIDs: []string{"com.nordvpn.macos", "com.nordvpn.macos.helper"}, mtime: oldT},
		// F-05 OrbStack privileged helper, owner installed
		{Key: "dev.orbstack.OrbStack.privhelper", Label: "dev.orbstack.OrbStack.privhelper", Source: "daemon", Path: "/Library/LaunchDaemons/dev.orbstack.OrbStack.privhelper.plist",
			Program: "/Library/PrivilegedHelperTools/dev.orbstack.OrbStack.privhelper", ProgramExists: true, Privileged: true, OwnerInstalled: true, OwnerIDs: []string{"dev.kdrag0n.MacVirt"}, mtime: oldT},
		// F-06 our own services
		{Key: "com.compainy.server", Label: "com.compainy.server", Source: "user_agent", Program: "/Users/x/.compainy/bin/server", ProgramExists: true, State: "running", OwnerIDs: []string{"com.compainy.server"}},
		{Key: "local.file-server", Label: "local.file-server", Source: "user_agent", Program: "/Users/x/.local/bin/file-server", ProgramExists: true, OwnerIDs: []string{"local.file-server"}},
	}
	return env, home
}

func find(ls []Leftover, owner string) *Leftover {
	for i := range ls {
		if ls[i].Owner == owner || ls[i].OwnerName == owner {
			return &ls[i]
		}
	}
	return nil
}

func hasPath(ls []Leftover, sub string, minConf string) bool {
	for _, l := range ls {
		for _, p := range l.Paths {
			if strings.Contains(p, sub) && confRank(l.Confidence) >= confRank(minConf) {
				return true
			}
		}
	}
	return false
}

func TestLeftoverFixtures(t *testing.T) {
	env, _ := fixtureEnv(t)
	ctx := context.Background()
	ls := env.detect(ctx, realWalk(ctx))
	for _, l := range ls {
		t.Logf("%-6s %-12s %2d %-34s %v", l.Confidence, l.Kind, l.Score, l.Owner, l.Evidence)
	}

	// startup items (F-01 to F-06)
	for owner, wantPriv := range map[string]bool{"com.lwouis.alt-tab-macos": false, "com.ea.origin.WebHelper": false, "com.ea.Origin": true, "com.nordvpn.macos": true} {
		var got *Leftover
		for i := range ls {
			if ls[i].Kind == "startup" && ls[i].Owner == owner {
				got = &ls[i]
			}
		}
		if got == nil || got.Confidence != "HIGH" || got.Privileged != wantPriv {
			t.Errorf("startup %s: %+v", owner, got)
		}
	}
	if l := find(ls, "com.lwouis.alt-tab-macos"); l == nil || !l.CrashLoop {
		t.Errorf("F-01 crash loop hint missing: %+v", l)
	}
	nord := find(ls, "com.nordvpn.macos")
	if nord == nil || !strings.Contains(strings.Join(nord.Evidence, "|"), "plist_unreadable") || !strings.Contains(strings.Join(nord.Evidence, "|"), "receipt com.nordvpn.macos") {
		t.Errorf("F-04 evidence: %+v", nord)
	}
	for _, neg := range []string{"dev.kdrag0n.MacVirt", "com.compainy.server", "local.file-server", "dev.orbstack.OrbStack.privhelper"} {
		if find(ls, neg) != nil {
			t.Errorf("negative fixture listed: %s", neg)
		}
	}

	// F-07 Spotify: one HIGH group of three locations
	sp := find(ls, "com.spotify.client")
	if sp == nil || sp.Confidence != "HIGH" || len(sp.Paths) != 3 || !sp.UserData || sp.Action != "storage_clean(app_leftovers)" {
		t.Errorf("F-07: %+v", sp)
	}
	// F-08 JetBrains
	if jb := find(ls, "com.jetbrains.intellij.ce"); jb == nil || jb.Confidence != "HIGH" || len(jb.Paths) < 3 {
		t.Errorf("F-08: %+v", jb)
	}
	// F-09 Firefox: caches HIGH and regenerable, profiles MEDIUM user data
	var ffCache, ffData *Leftover
	for i := range ls {
		if ls[i].OwnerName == "Firefox" && ls[i].Regenerable {
			ffCache = &ls[i]
		}
		if ls[i].OwnerName == "Firefox" && ls[i].UserData {
			ffData = &ls[i]
		}
	}
	if ffCache == nil || ffCache.Confidence != "HIGH" || ffData == nil || ffData.Confidence != "MEDIUM" {
		t.Errorf("F-09: cache=%+v data=%+v", ffCache, ffData)
	}
	// F-10 DerivedData is a dev_cache of a missing Xcode
	if dd := find(ls, "com.apple.dt.Xcode"); dd == nil || dd.Kind != "dev_cache" || dd.Confidence != "HIGH" {
		t.Errorf("F-10: %+v", dd)
	}
	// F-11 Steam: launcher gone, stray folder reported, review only
	st := find(ls, "Steam")
	if st == nil || st.Kind != "game_library" || st.Confidence != "HIGH" || st.Action != "files_trash" ||
		!strings.Contains(strings.Join(st.Evidence, "|"), "stray folder with no manifest: Counter-Strike Global Offensive") || !strings.Contains(strings.Join(st.Evidence, "|"), "game: RuneScape") {
		t.Errorf("F-11: %+v", st)
	}
	// F-12 Sims packs
	if sims := find(ls, "The Sims 4"); sims == nil || sims.Kind != "game_data" || sims.Confidence != "HIGH" {
		t.Errorf("F-12: %+v", sims)
	}
	// F-13 Battle.net
	if bn := find(ls, "Battle.net"); bn == nil || bn.Confidence != "HIGH" || !bn.UserData {
		t.Errorf("F-13: %+v", bn)
	}
	// F-14 Corporate Clash is an installed app
	if hasPath(ls, "Corporate Clash", "LOW") {
		t.Error("F-14: Corporate Clash listed as a leftover")
	}
	// F-15 binaries, F-16 recent/installed, F-17 prefix, F-19 Apple, F-21 dev caches
	for _, sub := range []string{"Application Support/go", "Application Support/trunk", "Application Support/bun", "Caches/gopls", "Caches/go-build", "Application Support/Roblox",
		"BlenderMCP", "MobileSync", "AddressBook", "Dock", "com.apple.akd", "cargo-xwin", "ms-playwright", "pypoetry", "Caches/lima", "wasmtime", "HUAQ24HBR6"} {
		if hasPath(ls, sub+"/", "LOW") || hasPath(ls, sub, "LOW") && !strings.HasSuffix(sub, "go") {
			t.Errorf("vetoed fixture listed: %s", sub)
		}
	}
	// F-16 Google was written 3 days ago: never above LOW
	if hasPath(ls, "Application Support/Google", "MEDIUM") {
		t.Error("F-16: Google must stay LOW (recently active)")
	}
	// F-18 tool-style names stay LOW
	for _, n := range []string{"virtualenv", "turso"} {
		if l := find(ls, n); l == nil || l.Confidence != "LOW" {
			t.Errorf("F-18 %s: %+v", n, l)
		}
	}
	// F-20 group containers
	if tg := find(ls, "ru.keepcoder.Telegram"); tg == nil || confRank(tg.Confidence) < confRank("MEDIUM") {
		t.Errorf("F-20 Telegram: %+v", tg)
	}
	if it := find(ls, "iTerm"); it == nil || confRank(it.Confidence) < confRank("MEDIUM") {
		t.Errorf("F-20 iTerm: %+v", it)
	}
}

func TestStartupOrphanScoring(t *testing.T) {
	env, _ := fixtureEnv(t)
	by := map[string]Leftover{}
	for _, l := range env.startupLeftovers() {
		by[l.Owner] = l
	}
	if got := by["com.lwouis.alt-tab-macos"]; got.Score != 7 { // 3 owner + 1 no app + 2 missing program + 1 crash loop
		t.Errorf("AltTab score %d: %v", got.Score, got.Evidence)
	}
	if got := by["com.ea.origin.WebHelper"]; got.Score != 9 { // 3+1+2 + 3 (plist older than a year)
		t.Errorf("WebHelper score %d: %v", got.Score, got.Evidence)
	}
	if got := by["com.ea.Origin"]; !got.Privileged || got.Score < 6 {
		t.Errorf("ESHelper: %+v", got)
	}
	// a program that exists with an installed owner is never a leftover
	for _, l := range by {
		if l.Owner == "dev.kdrag0n.MacVirt" {
			t.Error("owner-installed helper listed")
		}
	}
}

func TestConfidenceBands(t *testing.T) {
	for score, want := range map[int]string{0: "LOW", 2: "LOW", 3: "MEDIUM", 5: "MEDIUM", 6: "HIGH", 12: "HIGH"} {
		if got := confidence(score); got != want {
			t.Errorf("score %d: %s want %s", score, got, want)
		}
	}
}

func TestBoundaryPrefix(t *testing.T) {
	cases := []struct {
		short, long string
		want        bool
	}{
		{"Blender", "BlenderMCP", true}, {"Roblox", "RobloxStudio", true}, {"Google", "Google Chrome", true},
		{"Steam", "Steamer", false}, {"Go", "GoLand", false}, {"Arc", "Archive", false},
	}
	for _, c := range cases {
		if got := boundaryPrefix(c.short, c.long); got != c.want {
			t.Errorf("%s/%s = %v", c.short, c.long, got)
		}
	}
}

func TestParseLaunchctlPrint(t *testing.T) {
	r := parseLaunchctlPrint("gui/501/com.lwouis.alt-tab-macos = {\n\tactive count = 0\n\tstate = spawn scheduled\n\n\tprogram = /Applications/AltTab.app/Contents/MacOS/AltTab\n\tenvironment = {\n\t\tstate = nope\n\t}\n\truns = 1\n\tlast exit code = 78: EX_CONFIG\n")
	if r.State != "spawn scheduled" || r.Program != "/Applications/AltTab.app/Contents/MacOS/AltTab" || r.Runs != 1 || r.LastExit == nil || *r.LastExit != 78 {
		t.Fatalf("%+v", r)
	}
}
