package storage

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

func TestCategoryTiers(t *testing.T) {
	// U4 / U36: Homebrew T1; language and build caches T2 and gated; app_leftovers T2.
	want := map[string]string{
		"pkg_brew": "T1", "pkg_go_build": "T2", "pkg_cargo": "T2", "pkg_bun": "T2", "pkg_uv": "T2", "pkg_pip": "T2",
		"pkg_npm": "T2", "pkg_pnpm": "T2", "pkg_yarn": "T2", "app_leftovers": "T2", "user_caches": "T1",
		"dev_xcode_derived_data": "T1", "dev_xcode_archives": "T2", "dev_xcode_device_support": "T1", "dev_sim_unavailable": "T1",
		"trash": "T2", "old_installers": "T2", "mail_attachments": "", "system_data": "",
	}
	for id, tier := range want {
		c := catByID[id]
		if c == nil || c.Tier != tier {
			t.Errorf("%s: %+v want tier %q", id, c, tier)
		}
		if strings.HasPrefix(id, "pkg_") && id != "pkg_brew" && !c.Gate {
			t.Errorf("%s must be refused while a protected build runs", id)
		}
	}
	if catByID["pkg_brew"].Gate {
		t.Error("the Homebrew cache is gated only by the keg-path check, not the build gate")
	}
}

func TestSensitive(t *testing.T) {
	for p, want := range map[string]bool{
		"/Users/x/Library/Mail/V10": true, "/Users/x/Library/Messages/chat.db": true, "/Users/x/Library/Safari/History.db": true,
		"/Users/x/Library/Keychains/login.keychain-db": true, "/Users/x/.ssh/id_ed25519": true, "/Users/x/proj/.env.local": true,
		"/Users/x/Library/Application Support/1Password": true, "/Users/x/Library/Caches/Homebrew": false, "/Users/x/Library/Caches/go-build": false,
	} {
		if got := Sensitive(p); got != want {
			t.Errorf("%s = %v", p, got)
		}
	}
}

func newAnalyzer(t *testing.T) (*Analyzer, string) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	_ = os.MkdirAll(home, 0o755)
	db, err := store.Open(ctx, filepath.Join(root, "commander.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := bus.New("t")
	d := app.Deps{Cfg: config.Defaults(), Paths: paths.At(home, root, root), DB: db, Bus: b, State: state.New(b),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now}
	a, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	a.SkipProtectedFolders = true
	return a, home
}

func write(t *testing.T, p string, n int) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScanAndOverview(t *testing.T) {
	ctx := context.Background()
	a, home := newAnalyzer(t)
	cache := filepath.Join(home, "Library", "Caches")
	write(t, filepath.Join(cache, "Homebrew", "downloads", "a.tar.gz"), 200_000)
	write(t, filepath.Join(cache, "go-build", "ab", "x"), 100_000)
	write(t, filepath.Join(cache, "cargo-xwin", "x"), 300_000)
	write(t, filepath.Join(cache, "com.example.app", "x"), 50_000)
	write(t, filepath.Join(cache, "com.apple.Safari", "x"), 70_000) // never listed
	write(t, filepath.Join(home, "Library", "Mail", "V10", "msg.emlx"), 90_000)
	write(t, filepath.Join(home, ".ssh", "id_ed25519"), 5_000)
	write(t, filepath.Join(home, "Library", "Developer", "Xcode", "DerivedData", "A", "o"), 40_000)
	a.Only = []string{"pkg_brew", "pkg_go_build", "pkg_cargo", "user_caches", "dev_xcode_derived_data", "mail_attachments", "app_leftovers"}

	id, err := a.Scan(ctx, true)
	if err != nil || id == 0 {
		t.Fatal(id, err)
	}
	raw, err := a.Overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ov struct {
		Volumes     []map[string]any `json:"volumes"`
		Reclaimable []struct {
			ID          string
			Bytes       int64
			Items       int
			Tier        *string
			Gated       bool
			Unavailable string
			Sample      []string
		}
		Scan map[string]any
	}
	if err := json.Unmarshal(raw, &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.Volumes) == 0 {
		t.Error("no volumes")
	}
	got := map[string]int64{}
	tier := map[string]string{}
	for _, r := range ov.Reclaimable {
		got[r.ID] = r.Bytes
		if r.Tier != nil {
			tier[r.ID] = *r.Tier
		}
	}
	if got["pkg_brew"] < 200_000 || tier["pkg_brew"] != "T1" {
		t.Errorf("pkg_brew %d %s", got["pkg_brew"], tier["pkg_brew"])
	}
	if got["pkg_cargo"] < 300_000 || tier["pkg_cargo"] != "T2" {
		t.Errorf("pkg_cargo %d %s", got["pkg_cargo"], tier["pkg_cargo"])
	}
	// user_caches counts only the app cache: Homebrew, go-build, cargo-xwin and com.apple.* belong elsewhere
	if got["user_caches"] < 50_000 || got["user_caches"] >= 100_000 {
		t.Errorf("user_caches %d", got["user_caches"])
	}
	if got["dev_xcode_derived_data"] < 40_000 {
		t.Errorf("derived data %d", got["dev_xcode_derived_data"])
	}
	// the denylist: Mail is reported as sensitive with no size, and nothing was read from it
	var mailSeen bool
	for _, r := range ov.Reclaimable {
		if r.ID == "mail_attachments" {
			mailSeen = r.Bytes == 0
		}
	}
	if !mailSeen {
		t.Error("mail_attachments should be listed with no size")
	}
	var n int
	_ = a.d.DB.R.QueryRow(`SELECT COUNT(*) FROM storage_items WHERE path LIKE '%.ssh%' OR path LIKE '%Safari%'`).Scan(&n)
	if n != 0 {
		t.Errorf("%d denylisted items stored", n)
	}
	rec, err := a.Reclaimable(ctx, "pkg_cargo")
	if err != nil || !strings.Contains(string(rec), "cargo-xwin") {
		t.Fatalf("%s %v", rec, err)
	}
	if _, err := a.Reclaimable(ctx, "nope"); err == nil {
		t.Error("unknown category accepted")
	}
	// the size cache makes the second scan reuse measurements
	var cached int
	_ = a.d.DB.R.QueryRow(`SELECT COUNT(*) FROM storage_size_cache`).Scan(&cached)
	if cached == 0 {
		t.Error("size cache empty")
	}
	if _, err := a.Scan(ctx, false); err != nil {
		t.Fatal(err)
	}
}

func TestParseAPFS(t *testing.T) {
	x := `<?xml version="1.0"?><plist version="1.0"><dict><key>Containers</key><array><dict>
<key>ContainerReference</key><string>disk3</string><key>CapacityCeiling</key><integer>494384795648</integer><key>CapacityFree</key><integer>110000000000</integer>
<key>Volumes</key><array><dict><key>Name</key><string>Macintosh HD</string><key>Roles</key><array><string>System</string></array><key>CapacityInUse</key><integer>13800000000</integer></dict>
<dict><key>Name</key><string>Data</string><key>Roles</key><array><string>Data</string></array><key>CapacityInUse</key><integer>363000000000</integer></dict></array></dict></array></dict></plist>`
	v := parseAPFS([]byte(x))
	if len(v) != 1 || v[0].Name != "Data" || v[0].Total != 494384795648 || v[0].UsedPct != 77 || len(v[0].Volumes) != 2 {
		t.Fatalf("%+v", v)
	}
}
