package protected

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/policy"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

// ---- fake process table ----

type fakeProc struct {
	Proc
	exe, cwd string
	args     []string
	socks    []Sock
}

type fakeProcs struct {
	mu sync.Mutex
	m  map[int32]*fakeProc
}

func newFake() *fakeProcs { return &fakeProcs{m: map[int32]*fakeProc{}} }

var testUID = int32(os.Getuid())

// add registers a process. start is its start time in µs.
func (f *fakeProcs) add(pid, ppid int32, start int64, comm, exe, cwd string) *fakeProc {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := &fakeProc{Proc: Proc{PID: pid, PPID: ppid, UID: testUID, StartUS: start, Comm: comm}, exe: exe, cwd: cwd}
	f.m[pid] = p
	return p
}

func (f *fakeProcs) remove(pid int32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, pid)
}

func (f *fakeProcs) List() ([]Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Proc, 0, len(f.m))
	for _, p := range f.m {
		out = append(out, p.Proc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

func (f *fakeProcs) One(pid int32) (Proc, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.m[pid]; p != nil {
		return p.Proc, true
	}
	return Proc{}, false
}

func (f *fakeProcs) Exe(pid int32) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.m[pid]; p != nil && p.UID == testUID {
		return p.exe
	}
	return ""
}

func (f *fakeProcs) Cwd(pid int32) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.m[pid]; p != nil && p.UID == testUID {
		return p.cwd
	}
	return ""
}

func (f *fakeProcs) Sockets(pid int32) []Sock {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.m[pid]; p != nil {
		return p.socks
	}
	return nil
}

func (f *fakeProcs) Args(pid int32) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.m[pid]; p != nil {
		return p.args
	}
	return nil
}

// ---- fixture home ----

type fixture struct {
	t    *testing.T
	home string
	d    app.Deps
}

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func plistXML(label string, args []string, workdir string) string {
	s := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>` + label + `</string>`
	if len(args) > 0 {
		s += `<key>ProgramArguments</key><array>`
		for _, a := range args {
			s += `<string>` + a + `</string>`
		}
		s += `</array>`
	}
	if workdir != "" {
		s += `<key>WorkingDirectory</key><string>` + workdir + `</string>`
	}
	// An environment block that must never be read into the set.
	s += `<key>EnvironmentVariables</key><dict><key>SECRET_TOKEN</key><string>hunter2</string></dict>`
	return s + `</dict></plist>`
}

func infoPlist(id string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>` + id + `</string></dict></plist>`
}

// newFixture builds a fake home with a T3 project that has a Cargo workspace, a package.json,
// a go.mod and a pyproject, a worktree, launch agents and installed binaries.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	x := filepath.Join(home, ".t3", "projects", "x")
	write(t, filepath.Join(x, "Cargo.toml"), "[workspace]\nmembers = [\"crates/*\", \"xtask\"]\n")
	write(t, filepath.Join(x, "crates", "alpha", "Cargo.toml"), "[package]\nname = \"x-alpha\"\nversion = \"0.1.0\"\n[[bin]]\nname = \"xtool\"\npath = \"src/main.rs\"\n")
	write(t, filepath.Join(x, "crates", "alpha", "src", "main.rs"), "fn main(){}")
	write(t, filepath.Join(x, "xtask", "Cargo.toml"), "[package]\nname = \"xtask\"\nversion = \"0.1.0\"\n")
	write(t, filepath.Join(x, "xtask", "src", "main.rs"), "fn main(){}")
	write(t, filepath.Join(x, "package.json"), `{"name":"@acme/x-web","bin":{"xweb":"cli.js"}}`)
	write(t, filepath.Join(x, "go.mod"), "module example.com/acme/xgo\n\ngo 1.22\n")
	write(t, filepath.Join(x, "pyproject.toml"), "[project]\nname = \"xpy\"\n")
	write(t, filepath.Join(x, "target", "release", "xtool"), "xtool build output v1")
	write(t, filepath.Join(x, ".mcp.json"), fmt.Sprintf(`{"mcpServers":{"fake":{"command":%q,"args":["--flag"],"env":{"API_KEY":"super-secret-value"}}}}`,
		filepath.Join(home, "Applications", "Fake.app", "Contents", "MacOS", "fake")))
	write(t, filepath.Join(home, "Applications", "Fake.app", "Contents", "MacOS", "fake"), "bin")
	write(t, filepath.Join(home, "Applications", "Fake.app", "Contents", "Info.plist"), infoPlist("com.example.fake"))
	if err := os.MkdirAll(filepath.Join(home, ".t3", "worktrees", "x", "wt1"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(home, ".t3", "runtime", "launcher", "t3"), "launcher")
	write(t, filepath.Join(home, ".compainy", "start.sh"), "#!/bin/sh\ncd ~/.t3/projects/x && exec bun src/main.ts\n")

	la := filepath.Join(home, "Library", "LaunchAgents")
	write(t, filepath.Join(la, "com.example.server.plist"), plistXML("com.example.server", []string{"/bin/sh", filepath.Join(home, ".compainy", "start.sh")}, ""))
	write(t, filepath.Join(la, "com.t3tools.t3code.service.plist"), plistXML("com.t3tools.t3code.service", []string{filepath.Join(home, ".t3", "runtime", "launcher", "t3"), "run"}, home))
	write(t, filepath.Join(la, "local.xtool.plist"), plistXML("local.xtool", []string{filepath.Join(home, ".local", "bin", "xtool"), "run"}, ""))
	write(t, filepath.Join(la, "com.other.helper.plist"), plistXML("com.other.helper", []string{"/Applications/Other.app/Contents/MacOS/helper"}, ""))
	write(t, filepath.Join(la, "com.maccommander.commanderd.plist"), plistXML("com.maccommander.commanderd", []string{"/usr/local/bin/commanderd"}, ""))

	// installed builds
	write(t, filepath.Join(home, ".local", "bin", "xtool"), "xtool build output v1")    // same bytes: strong
	write(t, filepath.Join(home, ".local", "bin", "xpy"), "something else")             // name only: suggested
	write(t, filepath.Join(home, ".local", "bin", "unrelated"), "other")                // nothing
	write(t, filepath.Join(home, ".cargo", "bin", "xcargo"), "cargo installed")         // crates2 path source
	write(t, filepath.Join(home, ".cargo", "bin", "cargo-about"), "registry installed") // registry source: nothing
	write(t, filepath.Join(home, ".cargo", ".crates2.json"), fmt.Sprintf(`{"installs":{
	  "xcargo 0.1.0 (path+file://%s)":{"bins":["xcargo"]},
	  "cargo-about 0.9.3 (registry+https://github.com/rust-lang/crates.io-index)":{"bins":["cargo-about"]}}}`, x))

	root := filepath.Join(home, "mc")
	p := paths.At(home, root, filepath.Join(root, "logs"))
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(context.Background(), p.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := bus.New("t")
	d := app.Deps{Cfg: config.Defaults(), Paths: p, DB: db, Bus: b, State: state.New(b), Now: time.Now}
	return &fixture{t: t, home: home, d: d}
}

func (f *fixture) path(rel ...string) string {
	return filepath.Join(append([]string{f.home}, rel...)...)
}

// set builds a Set on a fake process table with no listeners.
func (f *fixture) set(procs ProcSource, opt Options) *Set {
	f.t.Helper()
	opt.Procs = procs
	if opt.Self == 0 {
		opt.Self = -1
	}
	if opt.Exe == "" {
		opt.Exe = filepath.Join(f.home, "mc-bin", "commanderd")
	}
	s, err := NewWith(f.d, opt)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *fixture) computed(s *Set) *Set {
	f.t.Helper()
	if err := s.Compute(context.Background()); err != nil {
		f.t.Fatal(err)
	}
	return s
}

func pathT(p string) policy.Target { return policy.Target{Kind: policy.TargetPath, Path: p} }

func hitWhy(s *Set, t policy.Target) string {
	h := s.View().Match([]policy.Target{t})
	if len(h) == 0 {
		return ""
	}
	return h[0].Why
}
