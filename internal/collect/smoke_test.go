package collect

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

func testDeps(t testing.TB, withDB bool) app.Deps {
	t.Helper()
	d := app.Deps{Cfg: config.Defaults(), State: state.New(bus.New("test")), Now: time.Now}
	if withDB {
		db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "commander.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		d.DB = db
	}
	return d
}

// TestSmokeRealSample takes one real sample of every group and checks the values are sane.
func TestSmokeRealSample(t *testing.T) {
	d := testDeps(t, true)
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	s.seed(t0)
	time.Sleep(1100 * time.Millisecond)
	now := time.Now()
	s.slowTick(now)
	s.selfTick(now)
	s.procTick(now)
	s.fastTick(now)

	if s.st.ncpu != runtime.NumCPU() {
		t.Errorf("cores = %d, runtime.NumCPU = %d", s.st.ncpu, runtime.NumCPU())
	}
	if runtime.GOARCH == "arm64" && s.st.ncpu != 10 {
		t.Logf("note: expected 10 cores on the target Mac mini, got %d", s.st.ncpu)
	}
	if s.st.memsize != 16<<30 {
		t.Logf("note: memsize %d (target Mac has 16 GiB)", s.st.memsize)
	}
	if s.st.memsize < 1<<30 {
		t.Fatalf("memsize %d", s.st.memsize)
	}
	if s.st.tbNumer == 0 || s.st.tbDenom == 0 {
		t.Fatalf("timebase %d/%d", s.st.tbNumer, s.st.tbDenom)
	}
	m := d.State.Metrics()
	if m == nil {
		t.Fatal("no metrics published")
	}
	if m.CPU.Total < 0 || m.CPU.Total > 100 || len(m.CPU.Cores) != s.st.ncpu {
		t.Errorf("cpu %+v", m.CPU)
	}
	if m.CPU.Load1 <= 0 {
		t.Errorf("load1 %v", m.CPU.Load1)
	}
	if m.Mem.Total != s.st.memsize || m.Mem.Used == 0 || m.Mem.Used > m.Mem.Total || m.Mem.Wired == 0 {
		t.Errorf("mem %+v", m.Mem)
	}
	if m.Mem.Pressure != "normal" && m.Mem.Pressure != "warn" && m.Mem.Pressure != "critical" {
		t.Errorf("pressure %q", m.Mem.Pressure)
	}
	if m.Mem.LevelPct <= 0 || m.Mem.LevelPct > 100 {
		t.Errorf("level %v", m.Mem.LevelPct)
	}
	if m.Disk.Total < 50e9 || m.Disk.Free == 0 || m.Disk.Free >= m.Disk.Total {
		t.Errorf("disk %+v", m.Disk)
	}
	if m.Uptime <= 0 {
		t.Errorf("uptime %v", m.Uptime)
	}
	if m.Self.CommanderdRSS < 1<<20 || m.Self.CommanderdRSS > 1<<30 {
		t.Errorf("self rss %d", m.Self.CommanderdRSS)
	}
	if m.Thermal == "" {
		t.Error("thermal empty")
	}
	if m.Headline.Status == "" || m.Headline.Text == "" {
		t.Errorf("headline %+v", m.Headline)
	}
	rows, _ := d.State.Procs()
	if len(rows) < 50 || len(rows) > maxRows {
		t.Errorf("procs rows %d", len(rows))
	}
	for i := 1; i < len(rows); i++ {
		if !rows[i-1].Denied && !rows[i].Denied && rows[i].CPU > rows[i-1].CPU {
			t.Fatalf("rows not sorted by cpu at %d", i)
		}
	}
	if s.pt.nVis < 50 {
		t.Errorf("visible procs %d", s.pt.nVis)
	}
	t.Logf("cores=%d memsize=%d pagesize=%d timebase=%d/%d", s.st.ncpu, s.st.memsize, s.st.pagesize, s.st.tbNumer, s.st.tbDenom)
	t.Logf("cpu total=%.1f user=%.1f sys=%.1f unattributed=%.1f load=%.2f/%.2f/%.2f cores=%v",
		m.CPU.Total, m.CPU.User, m.CPU.Sys, m.CPU.Unattributed, m.CPU.Load1, m.CPU.Load5, m.CPU.Load15, m.CPU.Cores)
	t.Logf("mem used=%.2fG app=%.2fG wired=%.2fG compressed=%.2fG cached=%.2fG free=%.2fG unattributed=%.2fG pressure=%s level=%.0f%%",
		gib(m.Mem.Used), gib(m.Mem.App), gib(m.Mem.Wired), gib(m.Mem.Compressed), gib(m.Mem.Cached), gib(m.Mem.Free), gib(m.Mem.Unattributed), m.Mem.Pressure, m.Mem.LevelPct)
	t.Logf("swap used=%d total=%d in=%.0f out=%.0f B/s", m.Swap.Used, m.Swap.Total, m.Swap.InPS, m.Swap.OutPS)
	t.Logf("disk free=%.2f GB total=%.2f GB read=%.0f B/s write=%.0f B/s", float64(m.Disk.Free)/1e9, float64(m.Disk.Total)/1e9, m.Disk.ReadBps, m.Disk.WriteBps)
	t.Logf("net down=%.0f up=%.0f B/s gpu=%.0f%% thermal=%s uptime=%.0fs", m.Net.DownBps, m.Net.UpBps, m.GPU, m.Thermal, m.Uptime)
	t.Logf("self footprint=%.1f MB cpu=%.2f%% headline=%q", float64(m.Self.CommanderdRSS)/1e6, m.Self.CPU, m.Headline.Text)
	t.Logf("procs visible=%d denied=%d", s.pt.nVis, s.pt.nDen)
	for i := 0; i < 3; i++ {
		time.Sleep(200 * time.Millisecond)
		a := time.Now()
		s.procTick(a)
		p := time.Since(a)
		a = time.Now()
		s.fastTick(a)
		f := time.Since(a)
		a = time.Now()
		s.slowTick(a)
		t.Logf("tick cost: proc %v (visible %d, denied %d), fast %v, slow %v", p, s.pt.nVis, s.pt.nDen, f, time.Since(a))
	}
	for _, r := range rows[:min(8, len(rows))] {
		t.Logf("  %6d %-28s cpu=%5.1f mem=%7.1fMB energy=%7.1fmW %s threads=%d", r.PID, r.Name, r.CPU, float64(r.Mem)/1e6, r.EnergyMW, r.Energy, r.Threads)
	}
}

func gib(b uint64) float64 { return float64(b) / (1 << 30) }

// TestSweepPartialListing checks that sweeps between full kern.proc.all reads still see
// new processes (proc_listpids + kern.proc.pid) and drop exited ones.
func TestSweepPartialListing(t *testing.T) {
	s, err := New(app.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	pt := s.pt
	mono := func() int64 { return int64(time.Since(s.base)) }
	pt.sweep(&s.st, mono(), false, 5*time.Second) // full
	full := len(pt.idx)
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := int32(cmd.Process.Pid)
	time.Sleep(100 * time.Millisecond)           // let the child exec
	pt.sweep(&s.st, mono(), true, 5*time.Second) // partial
	if pt.sweeps%fullEvery == 1 {
		t.Fatal("expected a partial sweep")
	}
	j, ok := pt.byPid[pid]
	if !ok {
		t.Fatal("new process not seen by a partial sweep")
	}
	if e := pt.ents[j]; e.name != "sleep" || e.denied || e.key.start == 0 {
		t.Fatalf("entry %+v", e)
	}
	if d := len(pt.idx) - full; d < -20 || d > 20 {
		t.Fatalf("partial sweep sees %d processes, full saw %d", len(pt.idx), full)
	}
	cmd.Process.Kill()
	cmd.Wait()
	pt.sweep(&s.st, mono(), true, 5*time.Second)
	if _, ok := pt.byPid[pid]; ok {
		t.Fatal("exited process still listed")
	}
}
