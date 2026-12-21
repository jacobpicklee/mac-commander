package protected

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"maccommander/internal/policy"
)

// TestLiveSmokeEmptyHome runs New against the real process table, read-only, with a fixture
// home that has no T3 folders. Nothing real is under that home, so nothing but the macOS
// essentials and Commander can be protected: launchd (pid 1) is "always" and the test process,
// whose real ancestors may well be T3 sessions, is not protected.
func TestLiveSmokeEmptyHome(t *testing.T) {
	f := newFixture(t)
	for _, rel := range []string{".t3", ".compainy", "Library", ".local", ".cargo", "Applications"} {
		if err := os.RemoveAll(f.path(rel)); err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(f.d)
	if err != nil {
		t.Fatal(err)
	}
	s.self = 0 // the test binary is not "Commander itself"
	start := time.Now()
	if err := s.Compute(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Logf("first pass on the live table: %v", time.Since(start).Round(time.Millisecond))
	if !s.Ready() {
		t.Fatal("not ready")
	}
	v := s.View()
	if h := v.Match([]policy.Target{{Kind: policy.TargetProcess, PID: 1}}); len(h) != 1 || h[0].Why != WhyAlways {
		t.Fatalf("launchd: %+v", h)
	}
	me := int32(os.Getpid())
	p, ok := s.procs.One(me)
	if !ok {
		t.Fatal("own pid not in the process table")
	}
	if h := v.Match([]policy.Target{{Kind: policy.TargetProcess, PID: me, StartUS: p.StartUS}}); len(h) != 0 {
		t.Fatalf("the test process is protected: %+v", h)
	}
	if h := v.Match([]policy.Target{pathT("/Users/someone/Documents")}); len(h) != 0 {
		t.Fatalf("an arbitrary path is protected: %+v", h)
	}
	if s.Running() {
		t.Error("Running with nothing protected but essentials")
	}
	t.Logf("members by why (empty home): %v", s.Counts())
}

// TestLiveSmokeRealHome computes the real set read-only (it does not touch the real database:
// the fixture's temporary one is used) and logs today's members by why. It checks only
// invariants that hold on any Mac.
func TestLiveSmokeRealHome(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	f := newFixture(t)
	f.d.Paths.Home = home
	s, err := New(f.d)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := s.Compute(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Logf("first full pass on the real home: %v", time.Since(start).Round(time.Millisecond))
	start = time.Now()
	s.procTick(context.Background())
	t.Logf("process tick: %v", time.Since(start).Round(100*time.Microsecond))
	counts := s.Counts()
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + itoa(counts[k]) + " ")
	}
	t.Logf("real members by why: %s", b.String())
	if h := s.View().Match([]policy.Target{{Kind: policy.TargetProcess, PID: 1}}); len(h) != 1 || h[0].Why != WhyAlways {
		t.Fatalf("launchd: %+v", h)
	}
	if h := s.View().Match([]policy.Target{{Kind: policy.TargetProcess, PID: int32(os.Getpid())}}); len(h) != 1 || h[0].Why != WhyAlways {
		t.Fatalf("Commander's own pid must be always: %+v", h)
	}
	if s.opt.ServePorts != nil {
		t.Logf("tailscale serve ports: %v", s.opt.ServePorts(context.Background()))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for ; n > 0; n /= 10 {
		d = append([]byte{byte('0' + n%10)}, d...)
	}
	return string(d)
}
