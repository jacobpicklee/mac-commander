package collect

import (
	"os"
	"sort"
	"testing"
	"time"
)

// TestColdCost times each collector the way the daemon runs them: one call after an idle
// gap, so caches and core clocks are cold. Run with MC_COLD_COST=1.
func TestColdCost(t *testing.T) {
	if os.Getenv("MC_COLD_COST") == "" {
		t.Skip("set MC_COLD_COST=1")
	}
	d := testDeps(t, false)
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	s.seed(time.Now())
	parts := map[string]func(){
		"cpuTicks":  func() { cpuTicks(s.cpuCur) },
		"sysRead":   func() { sysRead(&s.sys) },
		"net":       func() { netRead(s.ifs) },
		"thermal":   func() { thermalState() },
		"statfs":    func() { statfsData() },
		"disk":      func() { diskRead(&s.disk) },
		"gpu":       func() { gpuUtil() },
		"procsList": func() { procsList(s.pt.raw) },
		"rusageAll": func() { n := procsList(s.pt.raw); procsRusage(s.pt.raw[:n]) },
		"fastTick":  func() { s.fastTick(time.Now()) },
		"procTick":  func() { s.procTick(time.Now()) },
		"slowTick":  func() { s.slowTick(time.Now()) },
	}
	names := make([]string, 0, len(parts))
	for k := range parts {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		f := parts[name]
		var ds []time.Duration
		for i := 0; i < 9; i++ {
			time.Sleep(700 * time.Millisecond)
			a := time.Now()
			f()
			ds = append(ds, time.Since(a))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		t.Logf("%-10s median %8v  min %8v  max %8v", name, ds[4], ds[0], ds[8])
	}
}
