package collect

import (
	"testing"
	"time"

	"maccommander/internal/app"
)

func benchSampler(b *testing.B, publish bool) *Sampler {
	b.Helper()
	var d app.Deps
	if publish {
		d = testDeps(b, false)
	}
	s, err := New(d)
	if err != nil {
		b.Fatal(err)
	}
	s.seed(time.Now())
	time.Sleep(300 * time.Millisecond)
	return s
}

// BenchmarkFastTick: CPU, VM, load, swap, pressure, network, thermal, ring push.
func BenchmarkFastTick(b *testing.B) {
	s := benchSampler(b, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.fastTick(time.Now())
	}
}

// BenchmarkFastTickPublish adds building state.Metrics and SetMetrics (JSON on the bus).
func BenchmarkFastTickPublish(b *testing.B) {
	s := benchSampler(b, true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.fastTick(time.Now())
	}
}

// BenchmarkProcSweep: kern.proc.all, proc_pid_rusage for non-denied pids, rates, sort, rows.
func BenchmarkProcSweep(b *testing.B) {
	s := benchSampler(b, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.procTick(time.Now())
	}
}

func BenchmarkSlowTick(b *testing.B) {
	s := benchSampler(b, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.slowTick(time.Now())
	}
}

func BenchmarkSelfTick(b *testing.B) {
	s := benchSampler(b, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.selfTick(time.Now())
	}
}
