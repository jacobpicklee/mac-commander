package inventory

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

func testScanner(t *testing.T) (*Scanner, *time.Time) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(root, "commander.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := bus.New("t")
	clock := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	d := app.Deps{Cfg: config.Defaults(), Paths: paths.At(root, root, root), DB: db, Bus: b, State: state.New(b),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return clock }}
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return s, &clock
}

func mustItems(t *testing.T, v any) []item {
	t.Helper()
	it, err := toItems(v)
	if err != nil {
		t.Fatal(err)
	}
	return it
}

type chRow struct {
	Section, Kind, Key string
	Security           int
}

func changes(t *testing.T, s *Scanner) []chRow {
	t.Helper()
	rows, err := s.d.DB.R.Query(`SELECT section, kind, key, security FROM inventory_changes ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []chRow
	for rows.Next() {
		var c chRow
		rows.Scan(&c.Section, &c.Kind, &c.Key, &c.Security)
		out = append(out, c)
	}
	return out
}

func snapCount(t *testing.T, s *Scanner, section string) (n, heartbeats int) {
	t.Helper()
	_ = s.d.DB.R.QueryRow(`SELECT COUNT(*), COALESCE(SUM(heartbeat),0) FROM inventory_snapshots WHERE section=?`, section).Scan(&n, &heartbeats)
	return
}

func TestChangeDetection(t *testing.T) {
	ctx := context.Background()
	s, clock := testScanner(t)
	sec := s.byKey["apps"]
	step := func(d time.Duration, apps []appInfo) {
		*clock = clock.Add(d)
		if err := s.store(ctx, sec, mustItems(t, apps), "ok", "", *clock); err != nil {
			t.Fatal(err)
		}
	}
	a := appInfo{Key: "com.a", BundleID: "com.a", Name: "A", Version: "1.0", Path: "/Applications/A.app", TeamID: "TEAM1", SizeBytes: 100}
	b := appInfo{Key: "com.b", BundleID: "com.b", Name: "B", Version: "2.0", Path: "/Applications/B.app", TeamID: "TEAM2"}

	step(0, []appInfo{a, b}) // baseline: no events (IV-02)
	if c := changes(t, s); len(c) != 0 {
		t.Fatalf("baseline raised events: %v", c)
	}
	// only volatile fields differ: no new snapshot, no events
	a2 := a
	a2.SizeBytes, a2.LastUsed = 999, "2026-12-21T09:00:00Z"
	step(time.Hour, []appInfo{a2, b})
	if n, _ := snapCount(t, s, "apps"); n != 1 || len(changes(t, s)) != 0 {
		t.Fatalf("volatile change produced a snapshot or event (n=%d)", n)
	}
	// the stored body was refreshed in place
	var body string
	_ = s.d.DB.R.QueryRow(`SELECT body FROM inventory_snapshots WHERE section='apps' AND body IS NOT NULL`).Scan(&body)
	var doc struct{ Items []appInfo }
	_ = json.Unmarshal([]byte(body), &doc)
	if doc.Items[0].SizeBytes != 999 {
		t.Fatalf("volatile refresh lost: %+v", doc.Items[0])
	}
	// a day later and still unchanged: one heartbeat row
	step(25*time.Hour, []appInfo{a2, b})
	if n, h := snapCount(t, s, "apps"); n != 2 || h != 1 {
		t.Fatalf("snapshots=%d heartbeats=%d", n, h)
	}
	// version change, a removal, an addition, and a team ID change on the same bundle id
	a3, b3 := a2, b
	a3.Version = "1.1"
	b3.TeamID = "EVIL"
	c := appInfo{Key: "com.c", BundleID: "com.c", Name: "C", Version: "1", Path: "/Applications/C.app"}
	step(time.Hour, []appInfo{a3, b3, c})
	step(time.Hour, []appInfo{a3, b3}) // c removed
	got := changes(t, s)
	want := []chRow{{"apps", "changed", "com.a", 0}, {"apps", "changed", "com.b", 1}, {"apps", "added", "com.c", 0}, {"apps", "removed", "com.c", 0}}
	if len(got) != len(want) {
		t.Fatalf("changes %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("change %d: %+v want %+v", i, got[i], want[i])
		}
	}
	// the feed shows the security change as critical
	raw, _ := s.Changes(ctx, 0, 50)
	var feed struct {
		Items []struct{ Type, Severity, Section string }
	}
	_ = json.Unmarshal(raw, &feed)
	crit := 0
	for _, it := range feed.Items {
		if it.Severity == "crit" {
			crit++
		}
	}
	if len(feed.Items) != 4 || crit != 1 {
		t.Fatalf("feed: %s", raw)
	}
}

func TestStartupSeverityAndHijack(t *testing.T) {
	ctx := context.Background()
	s, clock := testScanner(t)
	sec := s.byKey["startup"]
	put := func(items []StartupItem) {
		*clock = clock.Add(time.Hour)
		if err := s.store(ctx, sec, mustItems(t, items), "ok", "", *clock); err != nil {
			t.Fatal(err)
		}
	}
	base := StartupItem{Key: "com.x", Label: "com.x", Source: "user_agent", Program: "/bin/x", ProgramExists: true, RunAtLoad: true, PlistHash: "aa"}
	put([]StartupItem{base})
	// runtime state flaps: not a change
	r := base
	r.State, r.PID = "running", 42
	put([]StartupItem{r})
	if len(changes(t, s)) != 0 {
		t.Fatalf("runtime state raised events: %v", changes(t, s))
	}
	// new item: warn; program replaced: security
	n := StartupItem{Key: "com.new", Label: "com.new", Source: "user_agent", Program: "/tmp/new", ProgramExists: true, PlistHash: "bb"}
	h := base
	h.Program, h.PlistHash = "/tmp/evil", "cc"
	put([]StartupItem{h, n})
	got := changes(t, s)
	if len(got) != 2 || got[0].Key != "com.new" || got[0].Kind != "added" || got[0].Security != 0 || got[1].Key != "com.x" || got[1].Security != 1 {
		t.Fatalf("%v", got)
	}
	if severityOf("startup", "added", false) != "warn" || severityOf("startup", "changed", true) != "crit" || severityOf("ports", "added", false) != "info" {
		t.Fatal("severity")
	}
}

func TestUnavailableAndSectionDoc(t *testing.T) {
	ctx := context.Background()
	s, clock := testScanner(t)
	sec := s.byKey["brew"]
	raw, err := s.Section(ctx, "brew")
	if err != nil {
		t.Fatal(err)
	}
	var doc sectionDoc
	_ = json.Unmarshal(raw, &doc)
	if doc.Status != "unavailable" || doc.Unavailable == nil {
		t.Fatalf("empty section: %s", raw)
	}
	if _, err := s.Section(ctx, "nope"); err != ErrUnknownSection {
		t.Fatalf("err %v", err)
	}
	if err := s.store(ctx, sec, mustItems(t, []brewPkg{{Key: "formula:go", Kind: "formula", Name: "go", Versions: []string{"1.27.4", "1.27.5"}}}), "ok", "", *clock); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(time.Minute)
	if err := s.store(ctx, sec, nil, "unavailable", "timed out", *clock); err != nil {
		t.Fatal(err)
	}
	raw, _ = s.Section(ctx, "brew")
	doc = sectionDoc{}
	_ = json.Unmarshal(raw, &doc)
	var items []map[string]any
	_ = json.Unmarshal(doc.Items, &items)
	// the reason is shown next to the last good data, never an empty list (IV-04)
	if doc.Status != "unavailable" || doc.Unavailable.Needs != "timed out" || len(items) != 1 {
		t.Fatalf("%s", raw)
	}
	// recovered with the same content: baseline preserved, no events
	*clock = clock.Add(time.Minute)
	_ = s.store(ctx, sec, mustItems(t, []brewPkg{{Key: "formula:go", Kind: "formula", Name: "go", Versions: []string{"1.27.4", "1.27.5"}}}), "ok", "", *clock)
	if len(changes(t, s)) != 0 {
		t.Fatalf("recovery raised events: %v", changes(t, s))
	}
}

func TestRefreshRateLimit(t *testing.T) {
	s, clock := testScanner(t)
	if err := s.Refresh(context.Background(), "apps"); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(context.Background(), "apps"); err != ErrTooSoon {
		t.Fatalf("err %v", err)
	}
	*clock = clock.Add(61 * time.Second)
	if err := s.Refresh(context.Background(), "apps"); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(context.Background(), "zzz"); err != ErrUnknownSection {
		t.Fatalf("err %v", err)
	}
}

func TestLeftoversPersistence(t *testing.T) {
	ctx := context.Background()
	s, clock := testScanner(t)
	l := Leftover{ID: "lo_a", Kind: "cache", Owner: "com.x", OwnerName: "X", Paths: []string{"/p"}, Bytes: 10, Confidence: "HIGH", Score: 8, Evidence: []string{"e"}}
	other := Leftover{ID: "lo_b", Kind: "cache", Owner: "com.y", OwnerName: "Y", Paths: []string{"/q"}, Bytes: 5, Confidence: "MEDIUM", Score: 4, Evidence: []string{"e"}}
	if err := s.storeLeftovers(ctx, []Leftover{other}); err != nil { // baseline
		t.Fatal(err)
	}
	*clock = clock.Add(time.Hour)
	if err := s.storeLeftovers(ctx, []Leftover{other, l}); err != nil {
		t.Fatal(err)
	}
	if c := changes(t, s); len(c) != 1 || c[0].Key != "lo_a" || c[0].Section != "leftovers" {
		t.Fatalf("events only when a candidate first reaches HIGH: %v", c)
	}
	// gone, then dismissed stays dismissed
	*clock = clock.Add(time.Hour)
	_ = s.storeLeftovers(ctx, []Leftover{other})
	var st string
	_ = s.d.DB.R.QueryRow(`SELECT state FROM leftovers WHERE id='lo_a'`).Scan(&st)
	if st != "gone" {
		t.Fatalf("state %s", st)
	}
	ls, _ := s.Leftovers(ctx, true)
	if len(ls) != 1 || ls[0].ID != "lo_b" {
		t.Fatalf("%+v", ls)
	}
}
