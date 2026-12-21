// Package collect is the metric collectors, RAM rings and SQLite rollups
// (docs/spec/observe.md §1–§2, SPEC §6.1).
//
// One goroutine runs every cadence group from a single timer (§1.4). Collectors read
// sysctl, Mach, libproc, the routing socket and IOKit in-process through a small cgo shim
// (shim_darwin.c); nothing forks (OBS-01). Raw samples live in fixed rings (1 h at the
// live rate), are folded into metrics_1m once a minute and into metrics_15m and
// proc_top_15m every quarter hour, and old rows are pruned hourly in small batches.
package collect

/*
#include "shim_darwin.h"
*/
import "C"

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/state"
)

// Cadence groups (observe.md §1.4).
const (
	kFast = iota
	kProc
	kSlow
	kRare
	kSelf
	nKinds
)

var cadence = [nKinds]struct{ live, bg time.Duration }{
	kFast: {2 * time.Second, 15 * time.Second},
	kProc: {5 * time.Second, 30 * time.Second},
	kSlow: {15 * time.Second, 60 * time.Second},
	kRare: {5 * time.Minute, 5 * time.Minute},
	kSelf: {30 * time.Second, 30 * time.Second},
}

var kindNames = [nKinds]string{"fast", "proc", "slow", "rare", "self"}

const (
	liveLinger   = 60 * time.Second // OB-06: stay live this long after the last viewer leaves
	pruneEvery   = time.Hour
	firstPrune   = 10 * time.Minute
	costLogEvery = 10 * time.Minute
)

// ifSlot tracks one network interface's 64-bit counters by name.
type ifSlot struct {
	name   [16]byte
	used   bool
	seen   uint32
	rx, tx counter
}

// Sampler collects metrics and answers history queries (app.MetricsSource).
type Sampler struct {
	d    app.Deps
	st   sysStatic
	defs []seriesDef
	byID map[string]int
	ids  []string

	mu    sync.RWMutex // guards rings (written by Run, read by Series)
	rings [nGroups]*ring
	cur   [nGroups][]float32

	// fast group
	cpuPrev, cpuCur []uint32
	cpuSeeded       bool
	cores           []float64
	sys             C.mc_sys
	vm              [6]counter // pageins, pageouts, swapins, swapouts, compressions, decompressions
	ifs             []C.mc_if
	ifSlots         [maxIfs]ifSlot
	ifEpoch         uint32
	fastClk         tickClock

	// slow group
	disk                C.mc_disk
	diskC               [6]counter
	diskDrivers         int32
	slowClk             tickClock
	diskFree, diskTotal uint64
	diskRBps, diskWBps  float64
	gpu                 float64
	gpuOK               bool

	// rare group
	rare   C.mc_rare
	bootUS int64
	wakeUS int64

	// self group
	selfCPU counter
	selfClk tickClock
	selfRSS uint64
	selfPct float64

	// proc group
	pt      *procTable
	procClk tickClock
	base    time.Time // monotonic base for per-process dt

	thermal int

	roll    *rollup
	pathIDs map[string]int64

	// schedule
	live      bool
	liveUntil time.Time
	next      [nKinds]time.Time
	last      [nKinds]time.Time
	nextPrune time.Time
	pruneRuns int
	nextCost  time.Time
	cost      [nKinds]costStat
}

type costStat struct {
	n          int
	total, max time.Duration
}

// New prepares the sampler: reads static facts, registers the series and preallocates
// every ring and buffer.
func New(d app.Deps) (*Sampler, error) {
	st := readStatic()
	if st.ncpu <= 0 || st.ncpu > maxCores {
		return nil, errors.New("host_processor_info failed")
	}
	s := &Sampler{
		d: d, st: st,
		cpuPrev: make([]uint32, 4*st.ncpu),
		cpuCur:  make([]uint32, 4*st.ncpu),
		cores:   make([]float64, st.ncpu),
		ifs:     make([]C.mc_if, maxIfs),
		pt:      newProcTable(),
		base:    time.Now(),
		thermal: -1,
		pathIDs: make(map[string]int64, 256),
	}
	s.initSeries(st.ncpu)
	s.roll = newRollup(len(s.defs), time.Now().Unix()/60)
	if d.DB != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := registerSeries(ctx, d.DB, s.defs); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// initSeries builds the registry and preallocates the rings.
func (s *Sampler) initSeries(ncpu int) {
	s.defs = buildDefs(ncpu)
	s.byID = make(map[string]int, len(s.defs))
	for i, df := range s.defs {
		s.byID[df.id] = i
	}
	s.ids = append(append(s.ids[:0], apiIDs...), extraAPIIDs...)
	ncols := [nGroups]int{gFast: cCore0 + ncpu, gSlow: nSlowCols, gSelf: nSelfCols}
	for g := 0; g < nGroups; g++ {
		s.rings[g] = newRing(ncols[g], ringCap[g])
		s.cur[g] = make([]float32, ncols[g])
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func (s *Sampler) interval(k int) time.Duration {
	if s.live {
		return cadence[k].live
	}
	return cadence[k].bg
}

// Run samples until ctx is done, then flushes the partial minute and quarter.
func (s *Sampler) Run(ctx context.Context) error {
	now := time.Now()
	s.seed(now)
	s.live = s.d.State != nil && s.d.State.Viewers() > 0
	for k := range s.next {
		s.last[k] = now
		s.next[k] = now.Add(time.Second) // first real sample one second after the seed
	}
	s.next[kRare] = now.Add(cadence[kRare].bg)
	s.next[kSelf] = now.Add(time.Second)
	s.nextPrune = now.Add(firstPrune)
	s.nextCost = now.Add(costLogEvery)

	var viewers <-chan struct{}
	if s.d.State != nil {
		viewers = s.d.State.ViewersChanged()
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			s.finalFlush()
			return nil
		case <-viewers:
		case <-timer.C:
		}
		now := time.Now()
		s.updateLive(now)
		s.runDue(now)
		s.maybeFlush(ctx, now)
		if !now.Before(s.nextPrune) {
			s.prune(ctx, now)
			s.nextPrune = now.Add(pruneEvery)
		}
		if !now.Before(s.nextCost) {
			s.logCost()
			s.nextCost = now.Add(costLogEvery)
		}
		timer.Reset(max(time.Until(s.earliest(now)), 10*time.Millisecond))
	}
}

func (s *Sampler) earliest(now time.Time) time.Time {
	e := s.nextPrune
	for _, t := range s.next {
		if t.Before(e) {
			e = t
		}
	}
	if !s.liveUntil.IsZero() && s.liveUntil.Before(e) {
		e = s.liveUntil
	}
	if f := s.nextFlushAt(now); f.Before(e) {
		e = f
	}
	return e
}

// updateLive applies OB-06: live while a viewer exists, back to background 60 s after the
// last one leaves.
func (s *Sampler) updateLive(now time.Time) {
	v := 0
	if s.d.State != nil {
		v = s.d.State.Viewers()
	}
	switch {
	case v > 0:
		s.liveUntil = time.Time{}
		if !s.live {
			s.setLive(true, now)
		}
	case s.live && s.liveUntil.IsZero():
		s.liveUntil = now.Add(liveLinger)
	case s.live && !now.Before(s.liveUntil):
		s.liveUntil = time.Time{}
		s.setLive(false, now)
	}
}

func (s *Sampler) setLive(live bool, now time.Time) {
	s.live = live
	for k := range s.next {
		n := s.last[k].Add(s.interval(k))
		if n.Before(now) {
			n = now
		}
		if live && n.After(s.next[k]) {
			continue // already due sooner
		}
		s.next[k] = n
	}
}

// runOrder puts the fast group last so the metrics it publishes carry the newest disk,
// GPU, self and per-process values taken in the same wakeup.
var runOrder = [nKinds]int{kSlow, kRare, kSelf, kProc, kFast}

func (s *Sampler) runDue(now time.Time) {
	for _, k := range runOrder {
		if now.Before(s.next[k]) {
			continue
		}
		t0 := time.Now()
		switch k {
		case kFast:
			s.fastTick(t0)
		case kProc:
			s.procTick(t0)
		case kSlow:
			s.slowTick(t0)
		case kRare:
			s.rareTick()
		case kSelf:
			s.selfTick(t0)
		}
		el := time.Since(t0)
		c := &s.cost[k]
		c.n++
		c.total += el
		c.max = max(c.max, el)
		s.last[k] = t0
		// OB-02: an overrun tick is skipped, not queued.
		n := s.next[k].Add(s.interval(k))
		if !n.After(now) {
			n = now.Add(s.interval(k))
		}
		s.next[k] = n
	}
}

func (s *Sampler) logCost() {
	if s.d.Log == nil {
		return
	}
	args := make([]any, 0, 2*nKinds+2)
	for k := 0; k < nKinds; k++ {
		c := s.cost[k]
		if c.n == 0 {
			continue
		}
		args = append(args, kindNames[k], (c.total/time.Duration(c.n)).String()+" avg, "+c.max.String()+" max")
		s.cost[k] = costStat{}
	}
	args = append(args, "live", s.live)
	s.d.Log.Debug("collect tick cost", args...)
}

// seed takes the first reading of every counter so the first real tick has a rate.
func (s *Sampler) seed(now time.Time) {
	s.rareTick()
	if n := cpuTicks(s.cpuPrev); n == s.st.ncpu {
		s.cpuSeeded = true
	}
	sysRead(&s.sys)
	s.vmCounters(0, false)
	s.netRates(0, false)
	s.fastClk.step(now, s.interval(kFast))
	if diskRead(&s.disk) {
		s.diskDrivers = int32(s.disk.drivers)
		s.diskRates(0, false)
	}
	s.slowClk.step(now, s.interval(kSlow))
	if _, c, ok := selfRead(); ok {
		s.selfCPU.delta(c)
	}
	s.selfClk.step(now, cadence[kSelf].bg)
	s.pt.sweep(&s.st, int64(now.Sub(s.base)), false, s.interval(kProc))
	s.procClk.step(now, s.interval(kProc))
}

func f32(v float64) float32 { return float32(v) }

func fillNaN(v []float32) {
	for i := range v {
		v[i] = nan32
	}
}

// ---- fast ----

func (s *Sampler) vmCounters(dt float64, ok bool) (rates [6]float64, valid bool) {
	vals := [6]uint64{
		uint64(s.sys.pageins), uint64(s.sys.pageouts), uint64(s.sys.swapins),
		uint64(s.sys.swapouts), uint64(s.sys.compressions), uint64(s.sys.decompressions),
	}
	valid = ok && s.sys.err&1 == 0
	for i, v := range vals {
		if s.sys.err&1 != 0 {
			s.vm[i].reset()
			continue
		}
		d, dok := s.vm[i].delta(v)
		if valid && dok && dt > 0 {
			rates[i] = float64(d) / dt
		} else if !dok {
			rates[i] = math.NaN()
		}
	}
	return rates, valid
}

// netRates returns summed rx/tx bytes per second over the recorded interfaces.
func (s *Sampler) netRates(dt float64, ok bool) (rx, tx float64, valid bool) {
	n := netRead(s.ifs)
	if n < 0 {
		for i := range s.ifSlots {
			s.ifSlots[i] = ifSlot{}
		}
		return 0, 0, false
	}
	s.ifEpoch++
	for i := 0; i < n; i++ {
		f := &s.ifs[i]
		name := ifName(&f.name)
		sl := s.ifSlot(name)
		if sl == nil {
			continue
		}
		sl.seen = s.ifEpoch
		drx, okr := sl.rx.delta(uint64(f.ibytes))
		dtx, okt := sl.tx.delta(uint64(f.obytes))
		if ok && dt > 0 {
			if okr {
				rx += float64(drx) / dt
			}
			if okt {
				tx += float64(dtx) / dt
			}
		}
	}
	for i := range s.ifSlots {
		if s.ifSlots[i].used && s.ifSlots[i].seen != s.ifEpoch {
			s.ifSlots[i] = ifSlot{} // gone or down: forget its counters
		}
	}
	return rx, tx, ok
}

func (s *Sampler) ifSlot(name [16]byte) *ifSlot {
	var free *ifSlot
	for i := range s.ifSlots {
		sl := &s.ifSlots[i]
		if sl.used && sl.name == name {
			return sl
		}
		if !sl.used && free == nil {
			free = sl
		}
	}
	if free != nil {
		*free = ifSlot{name: name, used: true}
	}
	return free
}

func pressureState(level int32) (string, float64) {
	switch level {
	case 4:
		return "critical", 2
	case 2:
		return "warn", 1
	default:
		return "normal", 0
	}
}

var thermalNames = [...]string{"nominal", "fair", "serious", "critical"}

func (s *Sampler) fastTick(now time.Time) {
	dt, ok := s.fastClk.step(now, s.interval(kFast))
	v := s.cur[gFast]
	fillNaN(v)
	var m state.Metrics
	m.T = float64(now.UnixMilli()) / 1000

	// CPU (host_processor_info, 32-bit ticks)
	cores := make([]float64, s.st.ncpu)
	if n := cpuTicks(s.cpuCur); n == s.st.ncpu {
		if s.cpuSeeded && ok {
			if total, user, sys, cok := cpuPercents(s.cpuPrev, s.cpuCur, n, s.cores); cok {
				m.CPU.Total, m.CPU.User, m.CPU.Sys = round1(total), round1(user), round1(sys)
				v[cCPU], v[cCPUUser], v[cCPUSys] = f32(total), f32(user), f32(sys)
				for i, c := range s.cores {
					cores[i] = round1(c)
					v[cCore0+i] = f32(c)
				}
			}
		}
		s.cpuPrev, s.cpuCur = s.cpuCur, s.cpuPrev
		s.cpuSeeded = true
	} else {
		s.cpuSeeded = false
	}
	m.CPU.Cores = cores

	// Memory, load, swap, pressure
	sysRead(&s.sys)
	e := s.sys.err
	pg := s.st.pagesize
	if e&1 == 0 {
		internal, purge := uint64(s.sys.internal_page_count), uint64(s.sys.purgeable_count)
		appPages := uint64(0)
		if internal > purge {
			appPages = internal - purge
		}
		m.Mem.App = appPages * pg
		m.Mem.Cached = (uint64(s.sys.external_page_count) + purge) * pg
		m.Mem.Wired = uint64(s.sys.wire_count) * pg
		m.Mem.Compressed = uint64(s.sys.compressor_page_count) * pg
		m.Mem.Used = m.Mem.App + m.Mem.Wired + m.Mem.Compressed
		if fc, sc := uint64(s.sys.free_count), uint64(s.sys.speculative_count); fc > sc {
			m.Mem.Free = (fc - sc) * pg
		}
		v[cMemUsed], v[cMemApp], v[cMemWired] = f32(float64(m.Mem.Used)), f32(float64(m.Mem.App)), f32(float64(m.Mem.Wired))
		v[cMemCompressed], v[cMemCached], v[cMemFree] = f32(float64(m.Mem.Compressed)), f32(float64(m.Mem.Cached)), f32(float64(m.Mem.Free))
	}
	m.Mem.Total = s.st.memsize
	if e&2 == 0 {
		m.CPU.Load1, m.CPU.Load5, m.CPU.Load15 = round2(float64(s.sys.load[0])), round2(float64(s.sys.load[1])), round2(float64(s.sys.load[2]))
		v[cLoad1], v[cLoad5], v[cLoad15] = f32(float64(s.sys.load[0])), f32(float64(s.sys.load[1])), f32(float64(s.sys.load[2]))
	}
	if e&4 == 0 {
		m.Swap.Used, m.Swap.Total = uint64(s.sys.swap_used), uint64(s.sys.swap_total)
		v[cSwapUsed] = f32(float64(m.Swap.Used))
	}
	if e&8 == 0 {
		m.Mem.LevelPct = float64(s.sys.mem_level)
		v[cMemLevel] = f32(m.Mem.LevelPct)
	}
	m.Mem.Pressure = "normal"
	if e&16 == 0 {
		var pv float64
		m.Mem.Pressure, pv = pressureState(int32(s.sys.pressure_level))
		v[cMemPressure] = f32(pv)
	}
	if r, rok := s.vmCounters(dt, ok); rok {
		m.Swap.InPS, m.Swap.OutPS = r[2]*float64(pg), r[3]*float64(pg)
		v[cPageins], v[cPageouts], v[cSwapIn], v[cSwapOut] = f32(r[0]), f32(r[1]), f32(m.Swap.InPS), f32(m.Swap.OutPS)
		v[cCompress], v[cDecompress] = f32(r[4]), f32(r[5])
		if math.IsNaN(m.Swap.InPS) {
			m.Swap.InPS = 0
		}
		if math.IsNaN(m.Swap.OutPS) {
			m.Swap.OutPS = 0
		}
	}

	// Network (NET_RT_IFLIST2)
	if rx, tx, nok := s.netRates(dt, ok); nok {
		m.Net.DownBps, m.Net.UpBps = math.Round(rx), math.Round(tx)
		v[cNetDown], v[cNetUp] = f32(rx), f32(tx)
	}

	// Thermal (interim: NSProcessInfo.thermalState)
	s.thermal = thermalState()
	m.Thermal = "unknown"
	if s.thermal >= 0 && s.thermal < len(thermalNames) {
		m.Thermal = thermalNames[s.thermal]
		v[cThermal] = f32(float64(s.thermal))
	}

	// Unattributed (OB-04): busy CPU and used memory not seen per process.
	if s.pt.swept && !isNaN32(v[cCPU]) {
		u := max(m.CPU.Total-s.pt.visCPU/float64(s.st.ncpu), 0)
		m.CPU.Unattributed = round1(u)
		v[cCPUUnattr] = f32(u)
	}
	if s.pt.swept && e&1 == 0 {
		if m.Mem.Used > s.pt.visMem {
			m.Mem.Unattributed = m.Mem.Used - s.pt.visMem
		}
		v[cMemUnattr] = f32(float64(m.Mem.Unattributed))
	}

	// Values from the other groups.
	m.Disk.Free, m.Disk.Total = s.diskFree, s.diskTotal
	m.Disk.ReadBps, m.Disk.WriteBps = math.Round(s.diskRBps), math.Round(s.diskWBps)
	if s.gpuOK {
		m.GPU = s.gpu
	}
	if s.bootUS > 0 {
		m.Uptime = math.Round(float64(now.UnixMicro()-s.bootUS) / 1e6)
	}
	m.Self.CommanderdRSS = s.selfRSS
	m.Self.CPU = round2(s.selfPct)
	m.Headline = headline(s.d.Cfg, m.Disk.Free, m.Disk.Total, m.Mem.Pressure, m.Swap.Used)

	s.push(gFast, now)
	if s.d.State != nil {
		s.d.State.SetMetrics(m)
	}
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func (s *Sampler) push(g int, now time.Time) {
	s.mu.Lock()
	s.rings[g].push(now.UnixMilli(), s.cur[g])
	s.mu.Unlock()
}

// ---- slow ----

func (s *Sampler) diskRates(dt float64, ok bool) (r [6]float64, valid bool) {
	vals := [6]uint64{
		uint64(s.disk.bytes_r), uint64(s.disk.bytes_w), uint64(s.disk.ops_r),
		uint64(s.disk.ops_w), uint64(s.disk.time_r_ns), uint64(s.disk.time_w_ns),
	}
	if int32(s.disk.drivers) != s.diskDrivers { // a disk came or went: the sums are not comparable
		s.diskDrivers = int32(s.disk.drivers)
		for i := range s.diskC {
			s.diskC[i].reset()
		}
	}
	var d [6]uint64
	valid = ok && dt > 0
	for i, x := range vals {
		dd, dok := s.diskC[i].delta(x)
		d[i] = dd
		valid = valid && dok
	}
	if !valid {
		return r, false
	}
	for i := 0; i < 4; i++ {
		r[i] = float64(d[i]) / dt
	}
	if d[2] > 0 {
		r[4] = float64(d[4]) / float64(d[2]) / 1e6 // ms per read
	}
	if d[3] > 0 {
		r[5] = float64(d[5]) / float64(d[3]) / 1e6
	}
	return r, true
}

func (s *Sampler) slowTick(now time.Time) {
	dt, ok := s.slowClk.step(now, s.interval(kSlow))
	v := s.cur[gSlow]
	fillNaN(v)
	if free, total, fok := statfsData(); fok {
		s.diskFree, s.diskTotal = free, total
		v[sDiskFree] = f32(float64(free))
	}
	s.diskRBps, s.diskWBps = 0, 0
	if diskRead(&s.disk) {
		if r, rok := s.diskRates(dt, ok); rok {
			s.diskRBps, s.diskWBps = r[0], r[1]
			v[sDiskRead], v[sDiskWrite], v[sDiskReadOps], v[sDiskWriteOps] = f32(r[0]), f32(r[1]), f32(r[2]), f32(r[3])
			v[sDiskReadLat], v[sDiskWriteLat] = f32(r[4]), f32(r[5])
		}
	}
	if g := gpuUtil(); g >= 0 {
		s.gpu, s.gpuOK = g, true
		v[sGPU] = f32(g)
	} else {
		s.gpuOK = false
	}
	s.push(gSlow, now)
}

// ---- rare ----

func (s *Sampler) rareTick() {
	if rareRead(&s.rare) != 0 {
		return
	}
	s.bootUS = int64(s.rare.boottime_us)
	if w := int64(s.rare.waketime_us); w != s.wakeUS {
		if s.wakeUS != 0 {
			// The Mac slept since the last look: drop the deltas that span it (OB-03 rule 3).
			s.fastClk.ok, s.slowClk.ok, s.procClk.ok, s.selfClk.ok = false, false, false, false
		}
		s.wakeUS = w
	}
}

// ---- self ----

func (s *Sampler) selfTick(now time.Time) {
	dt, ok := s.selfClk.step(now, cadence[kSelf].bg)
	v := s.cur[gSelf]
	fillNaN(v)
	if fp, c, sok := selfRead(); sok {
		s.selfRSS = fp
		v[fSelfRSS] = f32(float64(fp))
		if d, dok := s.selfCPU.delta(c); dok && ok {
			s.selfPct = procCPUPct(d, s.st.tbNumer, s.st.tbDenom, dt*1e9)
			v[fSelfCPU] = f32(s.selfPct)
		}
	}
	s.push(gSelf, now)
}

// ---- proc ----

func (s *Sampler) procTick(now time.Time) {
	nominal := s.interval(kProc)
	_, ok := s.procClk.step(now, nominal)
	rows := s.pt.sweep(&s.st, int64(now.Sub(s.base)), ok, max(nominal, cadence[kProc].bg))
	if s.d.State != nil && rows != nil {
		// state keeps the slice, so hand it a copy it owns (readers may hold it a while).
		out := make([]state.Proc, len(rows))
		copy(out, rows)
		s.d.State.SetProcs(out, now)
	}
}

// ---- rollups ----

// nextFlushAt is when the minute that is now in progress can be folded (1 s after it ends),
// or now when an earlier minute is still pending.
func (s *Sampler) nextFlushAt(now time.Time) time.Time {
	curMin := now.Unix() / 60
	if curMin-1 > s.roll.lastMin {
		return time.Unix(curMin*60+1, 0)
	}
	return time.Unix((curMin+1)*60+1, 0)
}

func (s *Sampler) maybeFlush(ctx context.Context, now time.Time) {
	curMin := now.Unix() / 60
	if curMin-1 <= s.roll.lastMin || now.Unix()%60 < 1 {
		return
	}
	s.flushTo(ctx, curMin-1)
}

func (s *Sampler) flushTo(ctx context.Context, upTo int64) {
	s.roll.foldMinutes(s.defs, &s.rings, upTo, func(q int64) {
		s.roll.procRows = s.pt.topRows(q, &s.st, s.roll.procRows)
	})
	if s.d.DB == nil {
		s.roll.rows1m, s.roll.rows15m, s.roll.procRows = s.roll.rows1m[:0], s.roll.rows15m[:0], s.roll.procRows[:0]
		return
	}
	if err := s.roll.write(ctx, s.d.DB.W, s.pathIDs); err != nil {
		clear(s.pathIDs)
		if s.d.Log != nil {
			s.d.Log.Warn("collect: rollup write failed", "err", err)
		}
	}
}

// finalFlush stores the partial minute and quarter on shutdown; a restart merges into them.
func (s *Sampler) finalFlush() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cur := time.Now().Unix() / 60
	s.roll.foldMinutes(s.defs, &s.rings, cur, func(q int64) {
		s.roll.procRows = s.pt.topRows(q, &s.st, s.roll.procRows)
	})
	s.roll.closeQuarter(s.defs, func(q int64) {
		s.roll.procRows = s.pt.topRows(q, &s.st, s.roll.procRows)
	})
	if s.d.DB != nil {
		if err := s.roll.write(ctx, s.d.DB.W, s.pathIDs); err != nil && s.d.Log != nil {
			s.d.Log.Warn("collect: final rollup write failed", "err", err)
		}
	}
}
