package ops

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"maccommander/internal/actions"
	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/paths"
	"maccommander/internal/policy"
	"maccommander/internal/secret"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

const testPassword = "correct horse battery"

// tenv is a sandbox: a fake home, Commander root, /Library, root quarantine and bin folder
// with the fake sudo, launchctl and tools. Nothing outside it is touched.
type tenv struct {
	t     *testing.T
	dir   string
	home  string
	root  string
	lib   string
	qroot string
	bin   string
	db    *store.DB
	set   *Set
	inv   *fakeInv
	prot  *fakeProt
	mu    sync.Mutex
	trash []string
}

func newEnv(t *testing.T) *tenv {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &tenv{t: t, dir: dir, home: filepath.Join(dir, "home"), root: filepath.Join(dir, "mcroot"), lib: filepath.Join(dir, "Library"),
		qroot: filepath.Join(dir, "rootside", "quarantine"), bin: filepath.Join(dir, "bin"), inv: &fakeInv{}, prot: &fakeProt{}}
	for _, d := range []string{
		filepath.Join(e.home, "Library", "LaunchAgents"), filepath.Join(e.home, "Library", "Caches"), filepath.Join(e.home, ".Trash"),
		filepath.Join(e.home, "Library", "Application Support"), filepath.Join(e.home, "Library", "Preferences"),
		e.root, filepath.Join(e.lib, "LaunchDaemons"), filepath.Join(e.lib, "PrivilegedHelperTools"), filepath.Join(e.lib, "Application Support"),
		e.bin, filepath.Join(e.bin, "loaded"),
	} {
		mustMkdir(t, d)
	}
	cp := func(src, name string) string {
		b, err := os.ReadFile(filepath.Join("testdata", src))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(e.bin, name)
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sudo := cp("fakesudo.sh", "sudo")
	lc := cp("fakelaunchctl.sh", "launchctl")
	tools := map[string]string{}
	for _, n := range []string{"tmutil", "sfltool", "dscacheutil", "killall", "brew", "npm", "go", "uv", "bun", "pnpm", "yarn"} {
		tools[n] = cp("faketool.sh", n)
	}
	tools["pip3"], tools["xcrun"] = "", ""
	writeFile(t, filepath.Join(e.bin, "password"), testPassword)

	db, err := store.Open(context.Background(), filepath.Join(dir, "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e.db = db
	d := app.Deps{DB: db, Paths: paths.At(e.home, e.root, filepath.Join(dir, "logs")), Now: time.Now,
		State: state.New(bus.New("test")), Inventory: e.inv, Protected: e.prot}
	set, err := New(d, Options{Sudo: sudo, Launchctl: lc, Tmutil: tools["tmutil"], Sfltool: tools["sfltool"], Dscacheutil: tools["dscacheutil"],
		Killall: tools["killall"], Brew: tools["brew"], Tools: tools, QuarantineRoot: e.qroot, LibraryRoot: e.lib,
		KillGrace: 300 * time.Millisecond, PreflightTimeout: 2 * time.Second, QuitPoll: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	set.rootUID = os.Getuid()
	set.codesign = func(string) signInfo { return signInfo{Signed: true} }
	set.trash = e.fakeTrash
	set.idle = func() float64 { return 5 }
	set.locked = func() (bool, bool) { return false, true }
	e.set = set
	return e
}

// fakeTrash renames into the sandbox Trash, as NSFileManager does on the same volume.
func (e *tenv) fakeTrash(p string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	dst := filepath.Join(e.home, ".Trash", filepath.Base(p))
	for i := 2; ; i++ {
		if _, err := os.Lstat(dst); err != nil {
			break
		}
		dst = filepath.Join(e.home, ".Trash", filepath.Base(p)+" "+strconv.Itoa(i))
	}
	if err := os.Rename(p, dst); err != nil {
		return "", err
	}
	e.trash = append(e.trash, dst)
	return dst, nil
}

func (e *tenv) op(name string) actions.Op {
	e.t.Helper()
	op, ok := e.set.Op(name)
	if !ok {
		e.t.Fatalf("no op %s", name)
	}
	return op
}

// loaded makes the fake launchctl report target as loaded.
func (e *tenv) loaded(target, body string) {
	writeFile(e.t, filepath.Join(e.bin, "loaded", strings.ReplaceAll(target, "/", "_")), body)
}

func (e *tenv) log(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.bin, name))
	return string(b)
}

func (e *tenv) pw() *secret.Buffer {
	b := secret.New(1024)
	if _, err := b.ReadFrom(strings.NewReader(testPassword)); err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *tenv) rc(sudo actions.Sudo) actions.RunContext {
	return actions.RunContext{JournalID: "act_TEST", Now: time.Now, Sudo: sudo, Step: func(int) error { return nil }}
}

func act(name, params string) *policy.Action {
	return &policy.Action{Name: name, Params: json.RawMessage(params)}
}

// roundTrip simulates the journal: the action is stored as JSON and read back before Run.
func roundTrip(t *testing.T, a *policy.Action) *policy.Action {
	t.Helper()
	type stored struct {
		Name     string
		Params   json.RawMessage
		Targets  []policy.Target
		Impact   policy.Impact
		Preconds []policy.Precondition
		Facts    policy.ItemFacts
	}
	b, err := json.Marshal(stored{a.Name, a.Params, a.Targets, a.Impact, a.Preconds, a.Facts})
	if err != nil {
		t.Fatal(err)
	}
	var st stored
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return &policy.Action{Name: st.Name, Params: st.Params, Targets: st.Targets, Impact: st.Impact, Preconds: st.Preconds, Facts: st.Facts}
}

func mustResolve(t *testing.T, op actions.Op, a *policy.Action) actions.Display {
	t.Helper()
	d, r := op.Resolve(context.Background(), a)
	if r != nil {
		t.Fatalf("Resolve %s refused: %s %s %s %v", a.Name, r.Code, r.Reason, r.Message, r.Details)
	}
	return d
}

func refusal(t *testing.T, op actions.Op, a *policy.Action) *app.Refusal {
	t.Helper()
	_, r := op.Resolve(context.Background(), a)
	if r == nil {
		t.Fatalf("Resolve %s: expected a refusal", a.Name)
	}
	return r
}

func mustMkdir(t *testing.T, d string) {
	t.Helper()
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	mustMkdir(t, filepath.Dir(p))
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func ino(t *testing.T, p string) uint64 {
	t.Helper()
	id, err := lstatID(p)
	if err != nil {
		t.Fatal(err)
	}
	return id.Ino
}

func plistXML(label, program string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>` + label + `</string>
<key>ProgramArguments</key><array><string>` + program + `</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>`
}

// ---------------------------------------------------------------------------- fakes

type fakeInv struct {
	mu   sync.Mutex
	apps []installedApp
	err  error
}

func (f *fakeInv) set(apps ...installedApp) { f.mu.Lock(); f.apps = apps; f.mu.Unlock() }
func (f *fakeInv) Sections() []string       { return []string{"apps"} }
func (f *fakeInv) Section(ctx context.Context, name string) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return json.Marshal(map[string]any{"section": name, "status": "ok", "items": f.apps})
}
func (f *fakeInv) Refresh(ctx context.Context, name string) error { return nil }
func (f *fakeInv) Changes(ctx context.Context, sinceMs int64, limit int) (json.RawMessage, error) {
	return json.RawMessage(`[]`), nil
}

type fakeProt struct {
	mu      sync.Mutex
	running bool
	build   bool
}

func (f *fakeProt) setBuild(b bool)            { f.mu.Lock(); f.build = b; f.mu.Unlock() }
func (f *fakeProt) View() policy.ProtectedView { return nil }
func (f *fakeProt) Ready() bool                { return true }
func (f *fakeProt) Running() bool              { f.mu.Lock(); defer f.mu.Unlock(); return f.running }
func (f *fakeProt) BuildRunning() bool         { f.mu.Lock(); defer f.mu.Unlock(); return f.build }
func (f *fakeProt) Check(ctx context.Context, q []app.ProtectedQuery) (json.RawMessage, error) {
	return nil, nil
}
func (f *fakeProt) List(ctx context.Context) (json.RawMessage, error) { return nil, nil }
func (f *fakeProt) SetLinkDecision(ctx context.Context, id int64, decision string) (json.RawMessage, error) {
	return nil, nil
}
func (f *fakeProt) AddManual(ctx context.Context, kind, value string) (json.RawMessage, error) {
	return nil, nil
}
func (f *fakeProt) RemoveManual(ctx context.Context, id int64) error { return nil }
func (f *fakeProt) Refresh(ctx context.Context) error                { return nil }
