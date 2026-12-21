package collect

import (
	"context"
	"math"
	"testing"
	"time"
)

func TestRingWraparound(t *testing.T) {
	r := newRing(2, 5)
	for i := 1; i <= 7; i++ {
		r.push(int64(i*1000), []float32{float32(i), float32(-i)})
	}
	if r.n != 5 {
		t.Fatalf("n = %d", r.n)
	}
	for i := 0; i < 5; i++ { // oldest is sample 3
		if got := r.valAt(0, i); got != float32(i+3) {
			t.Fatalf("valAt(0,%d) = %v, want %d", i, got, i+3)
		}
		if got := r.valAt(1, i); got != -float32(i+3) {
			t.Fatalf("valAt(1,%d) = %v", i, got)
		}
		if got := r.tsAt(i); got != int64((i+3)*1000) {
			t.Fatalf("tsAt(%d) = %d", i, got)
		}
	}
	lo, hi := r.span(4000, 6500)
	if lo != 1 || hi != 4 { // samples 4, 5, 6
		t.Fatalf("span = [%d,%d)", lo, hi)
	}
	// Timestamps stay strictly increasing if the wall clock steps back.
	r.push(1000, []float32{8, -8})
	if r.latest() != 7001 {
		t.Fatalf("latest = %d", r.latest())
	}
	if r.oldest() != 4000 {
		t.Fatalf("oldest = %d", r.oldest())
	}
	// Appending never allocates.
	if a := testing.AllocsPerRun(100, func() { r.push(r.latest()+1, []float32{1, 2}[:]) }); a > 0 {
		t.Fatalf("push allocates %v", a)
	}
}

// testSampler builds a Sampler with rings and registered series but no collectors.
func testSampler(t *testing.T, withDB bool) *Sampler {
	t.Helper()
	d := testDeps(t, withDB)
	s := &Sampler{d: d, st: sysStatic{ncpu: 2, tbNumer: 125, tbDenom: 3}, pt: newProcTable(), pathIDs: map[string]int64{}}
	s.initSeries(2)
	if withDB {
		if err := registerSeries(context.Background(), d.DB, s.defs); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func (s *Sampler) pushFast(tMs int64, cpu float32, memBytes float32) {
	v := s.cur[gFast]
	fillNaN(v)
	v[cCPU] = cpu
	v[cMemUsed] = memBytes
	v[cCore0] = cpu
	s.rings[gFast].push(tMs, v)
}

func TestRollupAggregation(t *testing.T) {
	s := testSampler(t, true)
	ctx := context.Background()
	m0 := int64(29_446_380) // a unix minute that starts a quarter (divisible by 15)
	if m0%15 != 0 {
		t.Fatal("bad fixture")
	}
	s.roll = newRollup(len(s.defs), m0)
	s.roll.lastMin = m0 - 1
	// 15 minutes, 4 samples each (15 s cadence). Minute k has cpu values 10k+{0,1,2,3},
	// with one NaN gap in minute 0.
	for k := int64(0); k < 15; k++ {
		for j := int64(0); j < 4; j++ {
			cpu := float32(10*k + j)
			if k == 0 && j == 2 {
				cpu = nan32
			}
			s.pushFast((m0+k)*60000+j*15000, cpu, float32((k+1)*(1<<20)))
		}
	}
	s.flushTo(ctx, m0+14)

	var n, avg, mn, mx, last int64
	err := s.d.DB.R.QueryRow(`SELECT n, avg, min, max, last FROM metrics_1m WHERE series = ? AND ts = ?`,
		s.defs[s.byID["cpu"]].dbID, m0).Scan(&n, &avg, &mn, &mx, &last)
	if err != nil {
		t.Fatal(err)
	}
	// minute 0: values 0, 1, 3 (NaN skipped): n 3, avg 1.333 -> 133, min 0, max 300, last 300
	if n != 3 || avg != 133 || mn != 0 || mx != 300 || last != 300 {
		t.Fatalf("1m row n=%d avg=%d min=%d max=%d last=%d", n, avg, mn, mx, last)
	}
	// Memory is stored in KiB.
	var memAvg int64
	if err := s.d.DB.R.QueryRow(`SELECT avg FROM metrics_1m WHERE series = ? AND ts = ?`,
		s.defs[s.byID["mem_used"]].dbID, m0+4).Scan(&memAvg); err != nil {
		t.Fatal(err)
	}
	if memAvg != 5*1024 {
		t.Fatalf("mem avg %d KiB, want %d", memAvg, 5*1024)
	}
	// Tier 2 (per core) has no 1-minute rows.
	var cnt int
	s.d.DB.R.QueryRow(`SELECT count(*) FROM metrics_1m WHERE series = ?`, s.defs[s.byID["cpu_core_0"]].dbID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("tier-2 series has %d 1m rows", cnt)
	}

	// The quarter closed after minute 14.
	var p95 int64
	err = s.d.DB.R.QueryRow(`SELECT n, avg, min, max, last, p95 FROM metrics_15m WHERE series = ? AND ts = ?`,
		s.defs[s.byID["cpu"]].dbID, m0/15).Scan(&n, &avg, &mn, &mx, &last, &p95)
	if err != nil {
		t.Fatal(err)
	}
	// 59 samples; sum = sum_k (40k+6) - 2 = 40*105 + 90 - 2 = 4288; avg 72.68 -> 7268
	if n != 59 || avg != 7268 || mn != 0 || mx != 14300 || last != 14300 {
		t.Fatalf("15m row n=%d avg=%d min=%d max=%d last=%d", n, avg, mn, mx, last)
	}
	// p95 of minute avgs {1.33, 11.5, ..., 141.5}: nearest rank 15 -> 141.5
	if p95 != 14150 {
		t.Fatalf("p95 = %d", p95)
	}
	s.d.DB.R.QueryRow(`SELECT count(*) FROM metrics_15m WHERE series = ?`, s.defs[s.byID["cpu_core_0"]].dbID).Scan(&cnt)
	if cnt != 1 {
		t.Fatalf("tier-2 series has %d 15m rows, want 1", cnt)
	}

	// A restart inside a minute merges into the existing row.
	s.roll.lastMin = m0 - 1
	s.rings[gFast] = newRing(s.rings[gFast].ncols, ringCap[gFast])
	s.pushFast(m0*60000+50000, 100, 1<<20)
	s.roll.foldMinutes(s.defs, &s.rings, m0, nil)
	if err := s.roll.write(ctx, s.d.DB.W, s.pathIDs); err != nil {
		t.Fatal(err)
	}
	s.d.DB.R.QueryRow(`SELECT n, avg, max, last FROM metrics_1m WHERE series = ? AND ts = ?`,
		s.defs[s.byID["cpu"]].dbID, m0).Scan(&n, &avg, &mx, &last)
	// (133*3 + 10000*1)/4 = 2599
	if n != 4 || avg != 2599 || mx != 10000 || last != 10000 {
		t.Fatalf("merged row n=%d avg=%d max=%d last=%d", n, avg, mx, last)
	}
}

func TestProcTopRows(t *testing.T) {
	s := testSampler(t, true)
	pt := s.pt
	add := func(pid int32, comm, path string, ticks, foot, io, nj uint64, denied bool) {
		j := pt.alloc()
		pt.ents[j] = procEntry{key: procKey{pid, 1}, comm: comm, path: path, uid: 501, denied: denied,
			qTicks: ticks, qDtNs: 900e9, qFootMax: foot, qIO: io, qEnergyNJ: nj}
		pt.idx[pt.ents[j].key] = j
	}
	// 24e6 ticks * 125/3 = 1 s of CPU over 900 s = 0.111%
	add(1, "a", "/bin/a", 24_000_000*90, 1<<30, 10, 5e9, false)  // 10% cpu
	add(2, "b", "/bin/b", 24_000_000*9, 2<<30, 1000, 1e9, false) // 1% cpu
	add(3, "root", "/sbin/root", 0, 0, 0, 0, true)
	rows := pt.topRows(29_000_000/15, &s.st, nil)
	if len(rows) != 8 {
		t.Fatalf("rows = %d: %+v", len(rows), rows)
	}
	if rows[0].kind != 0 || rows[0].comm != "a" || rows[0].cpuAvg != 1000 {
		t.Fatalf("cpu top %+v", rows[0])
	}
	if rows[2].kind != 1 || rows[2].comm != "b" || rows[2].footMaxKiB != 2<<20 {
		t.Fatalf("mem top %+v", rows[2])
	}
	if rows[6].kind != 3 || rows[6].energyMJ != 5000 {
		t.Fatalf("energy top %+v", rows[6])
	}
	s.roll = newRollup(len(s.defs), 0)
	s.roll.procRows = rows
	if err := s.roll.write(context.Background(), s.d.DB.W, s.pathIDs); err != nil {
		t.Fatal(err)
	}
	var n, paths int
	s.d.DB.R.QueryRow(`SELECT count(*) FROM proc_top_15m`).Scan(&n)
	s.d.DB.R.QueryRow(`SELECT count(*) FROM path_dict`).Scan(&paths)
	if n != 8 || paths != 2 {
		t.Fatalf("proc_top_15m rows %d, path_dict %d", n, paths)
	}
	if pt.ents[0].qTicks != 0 {
		t.Fatal("quarter accumulators not reset")
	}
}

func ptrVal(p *float64) float64 {
	if p == nil {
		return math.NaN()
	}
	return *p
}

func TestSeriesStitching(t *testing.T) {
	s := testSampler(t, true)
	ctx := context.Background()
	now := time.Unix(1_766_311_200, 0) // a quarter-hour boundary
	nowS := now.Unix()
	cpu := s.defs[s.byID["cpu"]]

	// Ring: the last 30 minutes at 15 s, cpu = 50.
	for ts := nowS - 1800; ts <= nowS; ts += 15 {
		s.pushFast(ts*1000, 50, 1)
	}
	// metrics_1m: 3 h before the ring, cpu = 20 (stored x100).
	tx, _ := s.d.DB.W.Begin()
	for m := (nowS - 1800 - 3*3600) / 60; m < (nowS-1800)/60; m++ {
		tx.Exec(`INSERT INTO metrics_1m VALUES(?, ?, 4, 2000, 2000, 2000, 2000)`, cpu.dbID, m)
	}
	// metrics_15m: the last 30 days, cpu = 10.
	for q := (nowS - 30*86400) / 900; q < nowS/900; q++ {
		tx.Exec(`INSERT INTO metrics_15m VALUES(?, ?, 60, 1000, 1000, 1000, 1000, 1000)`, cpu.dbID, q)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// 5 minutes: ring only, step = sample interval (15 s).
	sr, err := s.series(ctx, "cpu", 5*time.Minute, 2*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	if sr.Step != 15 || len(sr.V) > maxPoints+1 || ptrVal(sr.V[len(sr.V)-1]) != 50 {
		t.Fatalf("5m: step %v, %d points, last %v", sr.Step, len(sr.V), ptrVal(sr.V[len(sr.V)-1]))
	}

	// 1 hour: the first half from metrics_1m (20), the second from the ring (50), 60 s steps.
	sr, _ = s.series(ctx, "cpu", time.Hour, 0, now)
	if sr.Step != 60 || len(sr.V) != 61 {
		t.Fatalf("1h: step %v, %d points", sr.Step, len(sr.V))
	}
	if ptrVal(sr.V[0]) != 20 || ptrVal(sr.V[29]) != 20 || ptrVal(sr.V[31]) != 50 || ptrVal(sr.V[60]) != 50 {
		t.Fatalf("1h values %v %v %v %v", ptrVal(sr.V[0]), ptrVal(sr.V[29]), ptrVal(sr.V[31]), ptrVal(sr.V[60]))
	}

	// 24 hours: 300 s steps; the time before the 1m data is a gap (no 15m read below 900 s
	// steps), then 20, then 50.
	sr, _ = s.series(ctx, "cpu", 24*time.Hour, 0, now)
	if sr.Step != 300 || len(sr.V) > maxPoints+1 {
		t.Fatalf("24h: step %v, %d points", sr.Step, len(sr.V))
	}
	if sr.V[0] != nil || ptrVal(sr.V[len(sr.V)-10]) != 20 || ptrVal(sr.V[len(sr.V)-1]) != 50 {
		t.Fatalf("24h values first=%v -10=%v last=%v", ptrVal(sr.V[0]), ptrVal(sr.V[len(sr.V)-10]), ptrVal(sr.V[len(sr.V)-1]))
	}

	// 30 days: 15-minute rows (10) for the bulk; finer sources win at the end.
	sr, _ = s.series(ctx, "cpu", 30*24*time.Hour, 0, now)
	if sr.Step < 900 || len(sr.V) > maxPoints+1 {
		t.Fatalf("30d: step %v, %d points", sr.Step, len(sr.V))
	}
	if ptrVal(sr.V[1]) != 10 || ptrVal(sr.V[len(sr.V)-1]) != 50 {
		t.Fatalf("30d values %v ... %v", ptrVal(sr.V[1]), ptrVal(sr.V[len(sr.V)-1]))
	}

	// Per-core series is tier 2: history beyond the ring comes from metrics_15m.
	if _, err := s.series(ctx, "cpu_core_0", 24*time.Hour, 0, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.series(ctx, "nope", time.Hour, 0, now); err == nil {
		t.Fatal("unknown id must fail")
	}
	ids := s.SeriesIDs()
	for _, want := range apiIDs {
		if !contains(ids, want) {
			t.Fatalf("SeriesIDs missing %s", want)
		}
	}
}

func TestPrune(t *testing.T) {
	s := testSampler(t, true)
	now := time.Now()
	cpu := s.defs[s.byID["cpu"]].dbID
	tx, _ := s.d.DB.W.Begin()
	oldMin := now.Add(-8*24*time.Hour).Unix() / 60
	for m := oldMin - 6000; m < oldMin; m++ { // 6000 expired rows: two batches
		tx.Exec(`INSERT INTO metrics_1m VALUES(?, ?, 1, 1, 1, 1, 1)`, cpu, m)
	}
	tx.Exec(`INSERT INTO metrics_1m VALUES(?, ?, 1, 1, 1, 1, 1)`, cpu, now.Unix()/60)
	tx.Exec(`INSERT INTO metrics_15m VALUES(?, ?, 1, 1, 1, 1, 1, 1)`, cpu, now.Add(-91*24*time.Hour).Unix()/900)
	tx.Exec(`INSERT INTO path_dict(id, path) VALUES(7, '/old')`)
	tx.Exec(`INSERT INTO proc_top_15m VALUES(?, 0, 1, 'x', 7, 501, 1, 1, 1, 1)`, now.Add(-31*24*time.Hour).Unix()/900)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	s.prune(context.Background(), now)
	var n1, n15, nt, np int
	s.d.DB.R.QueryRow(`SELECT count(*) FROM metrics_1m`).Scan(&n1)
	s.d.DB.R.QueryRow(`SELECT count(*) FROM metrics_15m`).Scan(&n15)
	s.d.DB.R.QueryRow(`SELECT count(*) FROM proc_top_15m`).Scan(&nt)
	s.d.DB.R.QueryRow(`SELECT count(*) FROM path_dict`).Scan(&np)
	if n1 != 1 || n15 != 0 || nt != 0 || np != 0 {
		t.Fatalf("after prune: 1m %d, 15m %d, top %d, paths %d", n1, n15, nt, np)
	}
}
