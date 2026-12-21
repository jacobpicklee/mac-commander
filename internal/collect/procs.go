package collect

/*
#include "shim_darwin.h"
*/
import "C"

import (
	"cmp"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"maccommander/internal/state"
)

// Per-process collection (observe.md §1.5, OB-04, OB-05).

const (
	maxRows      = 200 // rows handed to state.SetProcs
	fullEvery    = 12  // kern.proc.all once per this many sweeps (1 min live, 6 min background)
	threadsTopN  = 25  // thread counts are read only for these (§1.5 step 3)
	topPerKind   = 10  // proc_top_15m rows per kind (§2.3)
	rawProcsInit = 2048
)

// procKey is a process's identity: pid plus start time (OB-05).
type procKey struct {
	pid   int32
	start int64 // p_starttime, microseconds
}

type procEntry struct {
	key       procKey
	ppid, uid int32
	comm      string // p_comm
	name      string // executable base name, else comm
	path      string
	startISO  string
	denied    bool // EPERM: another user's process (the denied-set, OB-04)
	startAbs  uint64
	seen      uint32

	have                   bool
	prevCPU, prevR, prevW  uint64
	prevE                  uint64
	prevAt                 int64 // monotonic ns
	cpu                    float64
	mem                    uint64
	diskR, diskW, energyMW float64
	threads                int

	// Accumulators for the current quarter (proc_top_15m).
	qTicks, qIO, qEnergyNJ, qFootMax uint64
	qDtNs                            int64
}

type procTable struct {
	ents  []procEntry
	free  []int32
	idx   map[procKey]int32
	byPid map[int32]int32
	pids  []int32
	raw   []C.mc_proc
	order []int32
	jidx  []int32 // raw index -> ents index for the current sweep
	rows  [2][]state.Proc
	flip  int
	epoch uint32

	sweeps    int
	forceFull bool

	pathBuf []byte
	intern  map[string]string

	// Sums over visible processes from the last sweep (OB-04 unattributed series).
	visCPU float64 // percent of one core
	visMem uint64
	nVis   int
	nDen   int
	swept  bool
}

func newProcTable() *procTable {
	return &procTable{
		ents:    make([]procEntry, 0, 1024),
		idx:     make(map[procKey]int32, 1024),
		byPid:   make(map[int32]int32, 1024),
		pids:    make([]int32, rawProcsInit),
		raw:     make([]C.mc_proc, rawProcsInit),
		order:   make([]int32, 0, 1024),
		jidx:    make([]int32, 0, rawProcsInit),
		rows:    [2][]state.Proc{make([]state.Proc, 0, maxRows), make([]state.Proc, 0, maxRows)},
		pathBuf: make([]byte, 4096), // PROC_PIDPATHINFO_MAXSIZE; 256 bytes fails (§1.5)
		intern:  make(map[string]string, 512),
	}
}

func (t *procTable) internStr(b []byte) string {
	if s, ok := t.intern[string(b)]; ok { // no allocation for the lookup
		return s
	}
	if len(t.intern) > 4096 {
		clear(t.intern)
	}
	s := string(b)
	t.intern[s] = s
	return s
}

// sweep runs one proc tick: list, read rusage for pids outside the denied-set, compute
// rates, and return rows sorted by CPU (at most maxRows). gapOK is the tick clock's verdict
// (a gap reseeds every process). The returned slice is valid until the next-but-one sweep.
func (t *procTable) sweep(st *sysStatic, monoNs int64, gapOK bool, nominal time.Duration) []state.Proc {
	n := t.list()
	if n < 0 {
		return nil
	}
	raw := t.raw[:n]
	t.jidx = t.jidx[:0]
	t.epoch++
	ep := t.epoch

	// Pass 1: identity; new (pid, start) pairs get their path once.
	for i := range raw {
		p := &raw[i]
		k := procKey{int32(p.pid), int64(p.start_us)}
		j, ok := t.idx[k]
		if !ok {
			j = t.alloc()
			e := &t.ents[j]
			*e = procEntry{key: k, ppid: int32(p.ppid), uid: int32(p.uid)}
			e.comm = commString(&p.comm)
			if l := pidPath(int(p.pid), t.pathBuf); l > 0 {
				e.path = t.internStr(t.pathBuf[:l])
			}
			e.name = procName(e.comm, e.path)
			e.startISO = time.UnixMicro(k.start).UTC().Format("2006-01-02T15:04:05.000000Z")
			t.idx[k] = j
			t.byPid[k.pid] = j
		}
		t.jidx = append(t.jidx, j)
		e := &t.ents[j]
		e.seen = ep
		e.ppid = int32(p.ppid)
		if e.denied {
			p.want = 0
		} else {
			p.want = 1
		}
	}

	// Pass 2: proc_pid_rusage(V6) for everything not denied, in one cgo call.
	procsRusage(raw)

	maxDt := float64(3 * nominal)
	t.visCPU, t.visMem, t.nVis, t.nDen = 0, 0, 0, 0
	for i := range raw {
		p := &raw[i]
		e := &t.ents[t.jidx[i]]
		if e.denied {
			t.nDen++
			continue
		}
		if p.err != 0 {
			if p.err == C.int32_t(errEPERM) {
				e.denied = true // never retried for this (pid, start)
				e.cpu, e.mem, e.diskR, e.diskW, e.energyMW = 0, 0, 0, 0, 0
				t.nDen++
			}
			continue
		}
		if sa := uint64(p.start_abs); e.startAbs != sa {
			if e.startAbs != 0 {
				// Same pid, different process since the last full listing: re-key it on the
				// next sweep, and do not mix its counters with the old one's (OB-05).
				t.forceFull = true
				e.have = false
			}
			e.startAbs = sa
		}
		cpuT, rd, wr, en := uint64(p.cpu_ticks), uint64(p.diskr), uint64(p.diskw), uint64(p.energy_nj)
		e.mem = uint64(p.footprint)
		if e.mem > e.qFootMax {
			e.qFootMax = e.mem
		}
		dt := float64(monoNs - e.prevAt)
		if e.have && gapOK && dt > 0 && dt <= maxDt && cpuT >= e.prevCPU && rd >= e.prevR && wr >= e.prevW && en >= e.prevE {
			dTicks := cpuT - e.prevCPU
			e.cpu = procCPUPct(dTicks, st.tbNumer, st.tbDenom, dt)
			sec := dt / 1e9
			e.diskR = float64(rd-e.prevR) / sec
			e.diskW = float64(wr-e.prevW) / sec
			e.energyMW = float64(en-e.prevE) / sec / 1e6 // nJ/s -> mW
			e.qTicks += dTicks
			e.qDtNs += int64(dt)
			e.qIO += (rd - e.prevR) + (wr - e.prevW)
			e.qEnergyNJ += en - e.prevE
		} else {
			e.cpu, e.diskR, e.diskW, e.energyMW = 0, 0, 0, 0
		}
		e.prevCPU, e.prevR, e.prevW, e.prevE, e.prevAt, e.have = cpuT, rd, wr, en, monoNs, true
		t.visCPU += e.cpu
		t.visMem += e.mem
		t.nVis++
	}

	// Drop processes that exited.
	for k, j := range t.idx {
		if t.ents[j].seen != ep {
			delete(t.idx, k)
			if t.byPid[k.pid] == j {
				delete(t.byPid, k.pid)
			}
			t.ents[j] = procEntry{}
			t.free = append(t.free, j)
		}
	}
	t.swept = true
	return t.buildRows(st)
}

// procName prefers the executable's base name, which is not cut at 16 characters, when it
// extends p_comm; otherwise (a versioned binary such as ".../versions/2.1.353") p_comm.
func procName(comm, path string) string {
	if path == "" {
		return comm
	}
	base := filepath.Base(path)
	if comm == "" || strings.HasPrefix(base, comm) {
		return base
	}
	return comm
}

// list fills t.raw with the identity of every process and returns the count. Every
// fullEvery-th sweep (and after a suspected pid reuse) it reads kern.proc.all; in between
// it takes the pid set from proc_listpids, reuses the identity of known pids and looks up
// only new ones with kern.proc.pid.<pid>. That saves most of the kern.proc.all copy
// (about 1 ms of a 5 ms sweep).
func (t *procTable) list() int {
	full := t.forceFull || t.sweeps%fullEvery == 0
	t.sweeps++
	if !full {
		np := listPids(t.pids)
		if np >= len(t.pids) {
			t.pids = make([]int32, 2*len(t.pids)) // may be truncated: grow and list fully
			full = true
		} else if np < 0 {
			full = true
		} else {
			n := 0
			for _, pid := range t.pids[:np] {
				if n >= len(t.raw) {
					t.forceFull = true
					break
				}
				o := &t.raw[n]
				if j, ok := t.byPid[pid]; ok {
					e := &t.ents[j]
					o.pid, o.ppid, o.uid, o.start_us = C.int32_t(pid), C.int32_t(e.ppid), C.int32_t(e.uid), C.int64_t(e.key.start)
					o.want, o.err = 0, 0
					n++
				} else if procOne(pid, o) {
					n++
				}
			}
			return n
		}
	}
	t.forceFull = false
	n := procsList(t.raw)
	if n > len(t.raw) {
		t.raw = make([]C.mc_proc, n+n/4)
		n = procsList(t.raw)
	}
	return min(n, len(t.raw))
}

func (t *procTable) alloc() int32 {
	if n := len(t.free); n > 0 {
		j := t.free[n-1]
		t.free = t.free[:n-1]
		return j
	}
	t.ents = append(t.ents, procEntry{})
	return int32(len(t.ents) - 1)
}

func (t *procTable) live() []int32 {
	t.order = t.order[:0]
	for _, j := range t.idx {
		t.order = append(t.order, j)
	}
	return t.order
}

func (t *procTable) buildRows(st *sysStatic) []state.Proc {
	order := t.live()
	ents := t.ents
	slices.SortFunc(order, func(a, b int32) int {
		ea, eb := &ents[a], &ents[b]
		if ea.denied != eb.denied {
			if ea.denied {
				return 1
			}
			return -1
		}
		if c := cmp.Compare(eb.cpu, ea.cpu); c != 0 {
			return c
		}
		if c := cmp.Compare(eb.mem, ea.mem); c != 0 {
			return c
		}
		return cmp.Compare(ea.key.pid, eb.key.pid)
	})
	if len(order) > maxRows {
		order = order[:maxRows]
	}
	t.flip ^= 1
	rows := t.rows[t.flip][:0]
	for i, j := range order {
		e := &ents[j]
		if i < threadsTopN && !e.denied {
			e.threads = max(threadCount(int(e.key.pid)), 0)
		} else {
			e.threads = 0
		}
		rows = append(rows, state.Proc{
			PID: int(e.key.pid), Start: e.startISO, StartUS: e.key.start, PPID: int(e.ppid), UID: int(e.uid),
			Name: e.name, Path: e.path, CPU: round1(e.cpu), Mem: e.mem, DiskR: e.diskR, DiskW: e.diskW,
			EnergyMW: e.energyMW, Energy: energyLabel(e.energyMW, e.denied), Threads: e.threads, Denied: e.denied,
		})
	}
	t.rows[t.flip] = rows
	return rows
}

// energyLabel buckets the energy rate (ri_energy_nj delta) for the Processes table.
func energyLabel(mw float64, denied bool) string {
	switch {
	case denied:
		return ""
	case mw >= 1000:
		return "high"
	case mw >= 100:
		return "medium"
	default:
		return "low"
	}
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

// procTopRow is one proc_top_15m row.
type procTopRow struct {
	ts                 int64
	kind, rank         int
	comm, path         string
	uid                int32
	cpuAvg, footMaxKiB int64
	ioBytes, energyMJ  int64
}

// topRows appends the top 10 of each kind for quarter q to out and resets the quarter
// accumulators (§2.3).
func (t *procTable) topRows(q int64, st *sysStatic, out []procTopRow) []procTopRow {
	order := t.live()
	ents := t.ents
	cpuAvg := func(e *procEntry) float64 {
		if e.qDtNs <= 0 {
			return 0
		}
		return procCPUPct(e.qTicks, st.tbNumer, st.tbDenom, float64(e.qDtNs))
	}
	keys := [4]func(e *procEntry) float64{
		func(e *procEntry) float64 { return cpuAvg(e) },
		func(e *procEntry) float64 { return float64(e.qFootMax) },
		func(e *procEntry) float64 { return float64(e.qIO) },
		func(e *procEntry) float64 { return float64(e.qEnergyNJ) },
	}
	for kind, key := range keys {
		slices.SortFunc(order, func(a, b int32) int { return cmp.Compare(key(&ents[b]), key(&ents[a])) })
		for r := 0; r < topPerKind && r < len(order); r++ {
			e := &ents[order[r]]
			if e.denied || key(e) <= 0 {
				break
			}
			out = append(out, procTopRow{
				ts: q, kind: kind, rank: r + 1, comm: e.comm, path: e.path, uid: e.uid,
				cpuAvg: int64(cpuAvg(e)*100 + 0.5), footMaxKiB: int64(e.qFootMax / 1024),
				ioBytes: int64(e.qIO), energyMJ: int64(e.qEnergyNJ / 1e6),
			})
		}
	}
	for _, j := range order {
		e := &ents[j]
		e.qTicks, e.qIO, e.qEnergyNJ, e.qFootMax, e.qDtNs = 0, 0, 0, 0, 0
	}
	return out
}
