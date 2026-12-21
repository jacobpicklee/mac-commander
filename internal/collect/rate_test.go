package collect

import (
	"math"
	"testing"
	"time"
)

func TestCounterSeedResetWrap(t *testing.T) {
	var c counter
	if _, ok := c.delta(100); ok {
		t.Fatal("first reading must only seed")
	}
	if d, ok := c.delta(150); !ok || d != 50 {
		t.Fatalf("delta = %d %v, want 50", d, ok)
	}
	if _, ok := c.delta(10); ok {
		t.Fatal("a reading below the previous one is a reset: no delta")
	}
	if d, ok := c.delta(30); !ok || d != 20 {
		t.Fatalf("after reseed delta = %d %v, want 20", d, ok)
	}
	// A 64-bit counter near the top that wraps is treated as a reset, not a huge delta.
	c = counter{}
	c.delta(math.MaxUint64 - 5)
	if _, ok := c.delta(3); ok {
		t.Fatal("64-bit wrap must reseed")
	}
}

func TestTickClockGaps(t *testing.T) {
	base := time.Now()
	var k tickClock
	if _, ok := k.step(base, 2*time.Second); ok {
		t.Fatal("first step has no rate")
	}
	if dt, ok := k.step(base.Add(2*time.Second), 2*time.Second); !ok || math.Abs(dt-2) > 1e-9 {
		t.Fatalf("normal step dt=%v ok=%v", dt, ok)
	}
	// More than 3x the nominal interval: a gap (sleep, stall).
	if _, ok := k.step(base.Add(9*time.Second), 2*time.Second); ok {
		t.Fatal("dt of 7 s at a 2 s cadence must be a gap")
	}
	// Switching from background (15 s) to live (2 s): the first live step is not a gap.
	k = tickClock{}
	k.step(base, 15*time.Second)
	if _, ok := k.step(base.Add(14*time.Second), 2*time.Second); !ok {
		t.Fatal("cadence switch must use the larger interval for the gap limit")
	}
	// Too short.
	if _, ok := k.step(base.Add(14*time.Second+10*time.Millisecond), 2*time.Second); ok {
		t.Fatal("dt under 250 ms must not carry a rate")
	}
}

func TestCPUPercentsUint32Wrap(t *testing.T) {
	// Core 0: user ticks wrap past 2^32. Core 1: plain.
	prev := []uint32{math.MaxUint32 - 9, 0, 100, 0, 1000, 500, 1000, 0}
	cur := []uint32{20, 10, 160, 0, 1030, 510, 1060, 0} // core0: +30 user, +10 sys, +60 idle
	cores := make([]float64, 2)
	total, user, sys, ok := cpuPercents(prev, cur, 2, cores)
	if !ok {
		t.Fatal("not ok")
	}
	if math.Abs(cores[0]-40) > 1e-9 { // (30+10)/100
		t.Errorf("core0 = %v, want 40", cores[0])
	}
	if math.Abs(cores[1]-40) > 1e-9 { // (30+10)/100
		t.Errorf("core1 = %v, want 40", cores[1])
	}
	if math.Abs(total-40) > 1e-9 || math.Abs(user-30) > 1e-9 || math.Abs(sys-10) > 1e-9 {
		t.Errorf("total=%v user=%v sys=%v", total, user, sys)
	}
	if _, _, _, ok := cpuPercents(cur, cur, 2, cores); ok {
		t.Error("no ticks elapsed must not be ok")
	}
}

func TestProcCPUTimebase(t *testing.T) {
	// 125/3 timebase: 24,000,000 ticks = 1 s of CPU. Over 2 s of wall time that is 50%.
	if got := procCPUPct(24_000_000, 125, 3, 2e9); math.Abs(got-50) > 1e-9 {
		t.Fatalf("got %v, want 50", got)
	}
	// Two cores busy for the whole interval: 200% of one core.
	if got := procCPUPct(48_000_000, 125, 3, 1e9); math.Abs(got-200) > 1e-9 {
		t.Fatalf("got %v, want 200", got)
	}
	// Identity timebase (Intel).
	if got := procCPUPct(5e8, 1, 1, 1e9); math.Abs(got-50) > 1e-9 {
		t.Fatalf("got %v, want 50", got)
	}
}

func TestEnergyLabel(t *testing.T) {
	for _, c := range []struct {
		mw   float64
		want string
	}{{0, "low"}, {50, "low"}, {150, "medium"}, {2500, "high"}} {
		if got := energyLabel(c.mw, false); got != c.want {
			t.Errorf("energyLabel(%v) = %q, want %q", c.mw, got, c.want)
		}
	}
}

func TestHeadline(t *testing.T) {
	const total = 494e9
	h := headline(nil, 100e9, total, "normal", 0)
	if h.Status != "ok" || h.Text != "All normal · 100 GB free · pressure normal" {
		t.Errorf("%+v", h)
	}
	if h := headline(nil, 60e9, total, "normal", 0); h.Status != "warn" || h.Text != "Disk low · 60 GB free · pressure normal" {
		t.Errorf("%+v", h)
	}
	if h := headline(nil, 8e9, total, "warn", 0); h.Status != "crit" || h.Text != "Disk critically low · 8.0 GB free · pressure warn" {
		t.Errorf("%+v", h)
	}
	if h := headline(nil, 100e9, total, "critical", 0); h.Status != "crit" {
		t.Errorf("%+v", h)
	}
	if h := headline(nil, 100e9, total, "normal", 5<<30); h.Status != "warn" || h.Text != "Swap high · 100 GB free · pressure normal · swap 5.4 GB" {
		t.Errorf("%+v", h)
	}
}

func TestProcName(t *testing.T) {
	if got := procName("spotlightknowle", "/System/x/spotlightknowledged.updater"); got != "spotlightknowledged.updater" {
		t.Error(got)
	}
	if got := procName("claude", "/Users/x/.local/share/claude/versions/2.1.353"); got != "claude" {
		t.Error(got)
	}
	if got := procName("launchd", ""); got != "launchd" {
		t.Error(got)
	}
}
