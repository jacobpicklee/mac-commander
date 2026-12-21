package ops

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/policy"
	"maccommander/internal/state"
)

func (e *tenv) scan(rows ...[3]any) int64 {
	r, err := e.db.W.Exec(`INSERT INTO storage_scans(kind,state,started_at,budget_s) VALUES('reclaimable','complete',?,120)`, time.Now().UnixMilli())
	if err != nil {
		e.t.Fatal(err)
	}
	id, _ := r.LastInsertId()
	for _, rw := range rows {
		tier := rw[2]
		if tier == "" {
			tier = nil
		}
		if _, err := e.db.W.Exec(`INSERT INTO storage_items(scan_id,category,path,bytes,files,clean_tier) VALUES(?,?,?,?,?,?)`,
			id, rw[0], rw[1], 100_000, 3, tier); err != nil {
			e.t.Fatal(err)
		}
	}
	return id
}

func TestStorageCleanCaches(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	caches := filepath.Join(e.home, "Library", "Caches")
	app := filepath.Join(caches, "com.example.app")
	writeFile(t, filepath.Join(app, "a", "b", "blob"), strings.Repeat("x", 50_000))
	writeFile(t, filepath.Join(app, "top"), "y")
	// A symlink inside the cache pointing outside: the link is removed, never its target.
	outside := filepath.Join(e.dir, "precious")
	writeFile(t, outside, "keep me")
	if err := os.Symlink(outside, filepath.Join(app, "link")); err != nil {
		t.Fatal(err)
	}
	npm := filepath.Join(e.home, ".npm", "_cacache")
	writeFile(t, filepath.Join(npm, "index"), "z")
	e.scan([3]any{"user_caches", app, "T1"}, [3]any{"pkg_npm", npm, "T2"})
	freed := []int64{1000, 1000 + 80_000}
	e.set.freeBytes = func(string) int64 { v := freed[0]; freed = freed[1:]; return v }

	op := e.op("storage_clean")
	a := act("storage_clean", `{"category_ids":["user_caches","pkg_npm"]}`)
	d := mustResolve(t, op, a)
	if a.Impact.Bytes != 200_000 || !strings.Contains(d.Detail, "2 item(s)") || d.Untrusted[ItemID("user_caches", app)] != "~/Library/Caches/com.example.app" {
		t.Fatalf("resolve %+v %+v", a.Impact, d)
	}
	plan, err := op.Plan(ctx, a)
	if err != nil || !strings.Contains(string(plan), `"action":"tool_clean"`) || !strings.Contains(string(plan), `/bin/npm","cache","clean","--force"]`) {
		t.Fatalf("plan %s %v", plan, err)
	}
	a = roundTrip(t, a)
	if code, det := op.Check(ctx, a); code != "" {
		t.Fatalf("check %s %s", code, det)
	}
	out, err := op.Run(ctx, a, e.rc(nil))
	if err != nil {
		t.Fatalf("run %v %s", err, out.Result)
	}
	ents, _ := os.ReadDir(app)
	if len(ents) != 0 || !exists(app) || !exists(outside) {
		t.Fatalf("contents left: %v (folder kept: %v, outside kept: %v)", ents, exists(app), exists(outside))
	}
	if !strings.Contains(e.log("tool.log"), "npm cache clean --force") {
		t.Fatal("npm clean not run")
	}
	if out.FreedBytes != 80_000 || out.Undo != nil || !strings.Contains(string(out.Result), `"reclaimed_bytes":80000`) {
		t.Fatalf("freed %d %s", out.FreedBytes, out.Result)
	}
	if op.Probe(ctx, a, nil) != actions.ProbeNotDone { // caches regenerate: safe to re-run
		t.Fatal("probe")
	}
}

func TestStorageCleanLeftoversAndGate(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	lo := filepath.Join(e.home, "Library", "Application Support", "Steam")
	writeFile(t, filepath.Join(lo, "steamapps", "big"), strings.Repeat("s", 10_000))
	e.leftover("com.valvesoftware.steam", "Steam", lo)
	yarn := filepath.Join(e.home, "Library", "Caches", "Yarn")
	writeFile(t, filepath.Join(yarn, "v6", "x"), "y")
	// An item whose parent became a symlink leaving the root.
	evil := filepath.Join(e.dir, "evil")
	writeFile(t, filepath.Join(evil, "Cache", "f"), "x")
	if err := os.Symlink(evil, filepath.Join(e.home, "Library", "Caches", "Evil")); err != nil {
		t.Fatal(err)
	}
	e.scan([3]any{"app_leftovers", lo, "T2"}, [3]any{"pkg_yarn", yarn, "T2"}, [3]any{"user_caches", filepath.Join(e.home, "Library", "Caches", "Evil", "Cache"), "T1"})
	op := e.op("storage_clean")

	if r := refusal(t, op, act("storage_clean", `{"category_ids":["app_leftovers"]}`)); r.Details["reason_code"] != "storage.needs_items" {
		t.Fatalf("needs items %+v", r)
	}
	if r := refusal(t, op, act("storage_clean", `{"category_ids":["app_leftovers"],"item_ids":["it_00000000"]}`)); r.Code != "not_found" {
		t.Fatalf("unknown item %+v", r)
	}
	// The symlink escape is left out of a category clean.
	if r := refusal(t, op, act("storage_clean", `{"category_ids":["user_caches"]}`)); r.Code != "not_found" {
		t.Fatalf("symlink escape not excluded %+v", r)
	}
	if !exists(filepath.Join(evil, "Cache", "f")) {
		t.Fatal("outside file touched")
	}
	id := ItemID("app_leftovers", lo)
	if !regexp.MustCompile(`^it_[0-9a-f]{8}$`).MatchString(id) {
		t.Fatalf("item id %q", id)
	}
	a := act("storage_clean", `{"category_ids":["app_leftovers"],"item_ids":["`+id+`"]}`)
	mustResolve(t, op, a)
	a = roundTrip(t, a)
	loIno := ino(t, lo)
	out, err := op.Run(ctx, a, e.rc(nil))
	if err != nil || exists(lo) || ino(t, e.trash[0]) != loIno {
		t.Fatalf("leftover trash: %v %s", err, out.Result)
	}
	if out.Undo == nil || out.Undo.Kind != policy.UndoPutBack || !strings.Contains(string(out.Result), `"moved_to_trash_bytes":100000`) {
		t.Fatalf("undo %+v %s", out.Undo, out.Result)
	}
	if op.Probe(ctx, a, nil) != actions.ProbeDone {
		t.Fatal("probe")
	}

	// Gated language caches: left out while a protected build runs, refused when named.
	e.prot.setBuild(true)
	if r := refusal(t, op, act("storage_clean", `{"category_ids":["pkg_yarn"]}`)); r.Code != "not_found" || r.Details["excluded"] != 1 {
		t.Fatalf("gate auto %+v", r)
	}
	yid := ItemID("pkg_yarn", yarn)
	if r := refusal(t, op, act("storage_clean", `{"category_ids":["pkg_yarn"],"item_ids":["`+yid+`"]}`)); r.Reason != "PROTECTED_BUILD" {
		t.Fatalf("gate explicit %+v", r)
	}
	e.prot.setBuild(false)
	ya := act("storage_clean", `{"category_ids":["pkg_yarn"]}`)
	mustResolve(t, op, ya)
	e.prot.setBuild(true)
	if code, _ := op.Check(ctx, roundTrip(t, ya)); code != "PROTECTED_BUILD" {
		t.Fatalf("gate at run %q", code)
	}
	e.prot.setBuild(false)

	// Categories storage_clean never cleans.
	for cat, code := range map[string]string{"trash": "not_allowed", "apfs_snapshots": "not_allowed", "system_data": "not_allowed",
		"mail_attachments": "not_allowed", "container_prune": "not_supported", "container_volumes": "not_supported"} {
		if r := refusal(t, op, act("storage_clean", `{"category_ids":["`+cat+`"]}`)); r.Code != code {
			t.Fatalf("%s: %+v", cat, r)
		}
	}
}

func TestFacts(t *testing.T) {
	e := newEnv(t)
	var m state.Metrics
	m.Disk.Free, m.Disk.Total = 100e9, 500e9
	m.Swap.Used = 3e9
	m.Mem.Pressure = "warn"
	e.set.d.State.SetMetrics(m)
	e.prot.mu.Lock()
	e.prot.running, e.prot.build = true, true
	e.prot.mu.Unlock()
	f := e.set.Facts(context.Background())
	if f.DiskFreePct != 20 || f.DiskFreeGB != 100 || f.SwapGB != 3 || f.MemoryPressure != "warn" || !f.OwnerActive ||
		f.ScreenLocked || !f.ProtectedRunning || !f.ProtectedBuildRunning || f.IdleHours != nil {
		t.Fatalf("facts %+v", f)
	}
	e.set.idle = func() float64 { return 900 }
	e.set.locked = func() (bool, bool) { return true, true }
	if f := e.set.Facts(context.Background()); f.OwnerActive || !f.ScreenLocked {
		t.Fatalf("idle facts %+v", f)
	}
	// The real sources answer without a TCC prompt.
	if v := sysIdleSeconds(); v < 0 {
		t.Fatalf("idle %v", v)
	}
	_, _ = sysScreenLocked()
}
