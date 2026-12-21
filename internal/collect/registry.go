package collect

import (
	"context"
	"fmt"
	"strconv"

	"maccommander/internal/store"
)

// Cadence groups that keep a ring (observe.md §1.4). The rare group has no series.
const (
	gFast = iota
	gSlow
	gSelf
	nGroups
)

// Ring capacities (observe.md §2.1): 1 h at the live rate, with headroom for slow/self.
var ringCap = [nGroups]int{gFast: 1800, gSlow: 480, gSelf: 480}

// Fast-group columns. Per-core columns follow cCore0.
const (
	cCPU = iota
	cCPUUser
	cCPUSys
	cCPUUnattr
	cLoad1
	cLoad5
	cLoad15
	cMemUsed
	cMemApp
	cMemWired
	cMemCompressed
	cMemCached
	cMemFree
	cMemUnattr
	cMemLevel
	cMemPressure
	cSwapUsed
	cSwapIn
	cSwapOut
	cPageins
	cPageouts
	cCompress
	cDecompress
	cNetDown
	cNetUp
	cThermal
	cCore0
)

// Slow-group columns.
const (
	sDiskFree = iota
	sDiskRead
	sDiskWrite
	sDiskReadOps
	sDiskWriteOps
	sDiskReadLat
	sDiskWriteLat
	sGPU
	nSlowCols
)

// Self-group columns.
const (
	fSelfRSS = iota
	fSelfCPU
	nSelfCols
)

// unit describes how a value (in base units: bytes, bytes/s, percent, count) is stored
// as a scaled integer in metrics_1m/metrics_15m (observe.md §2.2).
type unit struct {
	name  string  // series.unit
	scale int64   // series.scale: stored = real * scale (for kib, real is in KiB)
	conv  float64 // stored = value * conv, value in base units
}

var (
	uPct   = unit{"pct100", 100, 100}
	uKiB   = unit{"kib", 1, 1.0 / 1024}
	uBps   = unit{"Bps", 1, 1}
	uPerS  = unit{"per_s", 100, 100}
	uCount = unit{"count", 100, 100}
	uState = unit{"state", 1, 1}
	uMs    = unit{"ms", 100, 100}
)

// seriesDef is one registered series.
type seriesDef struct {
	id   string // API id (dashboard.md §11.3)
	name string // series.name
	u    unit
	tier int // 1 = 1m and 15m rows, 2 = 15m only
	grp  int
	col  int
	dbID int64
}

// apiIDs are the documented GET /api/metrics ids, in order.
var apiIDs = []string{
	"cpu", "cpu_user", "cpu_sys", "load1", "mem_used", "mem_wired", "mem_compressed",
	"mem_pressure", "swap_used", "swap_in", "swap_out", "disk_free", "disk_read", "disk_write",
	"net_down", "net_up", "gpu", "thermal", "self_rss", "self_cpu",
}

// extraAPIIDs are also listed by SeriesIDs (OB-04 says both are stored and charted). The
// other registered ids (per core, load5/15, VM rates, disk IOPS and latency) are answered
// by Series but not listed, so a request without ?series= stays under the web's 32-series
// cap.
var extraAPIIDs = []string{"cpu_unattributed", "mem_unattributed"}

func buildDefs(ncpu int) []seriesDef {
	f := func(id, name string, u unit, col int) seriesDef {
		return seriesDef{id: id, name: name, u: u, tier: 1, grp: gFast, col: col}
	}
	defs := []seriesDef{
		f("cpu", "cpu.total", uPct, cCPU),
		f("cpu_user", "cpu.user", uPct, cCPUUser),
		f("cpu_sys", "cpu.sys", uPct, cCPUSys),
		f("cpu_unattributed", "cpu.unattributed_pct", uPct, cCPUUnattr),
		f("load1", "load.1", uCount, cLoad1),
		f("load5", "load.5", uCount, cLoad5),
		f("load15", "load.15", uCount, cLoad15),
		f("mem_used", "mem.used", uKiB, cMemUsed),
		f("mem_app", "mem.app", uKiB, cMemApp),
		f("mem_wired", "mem.wired", uKiB, cMemWired),
		f("mem_compressed", "mem.compressed", uKiB, cMemCompressed),
		f("mem_cached", "mem.cached", uKiB, cMemCached),
		f("mem_free", "mem.free", uKiB, cMemFree),
		f("mem_unattributed", "mem.unattributed", uKiB, cMemUnattr),
		f("mem_level", "mem.level_pct", uPct, cMemLevel),
		f("mem_pressure", "mem.pressure", uState, cMemPressure),
		f("swap_used", "swap.used", uKiB, cSwapUsed),
		f("swap_in", "swap.in_Bps", uBps, cSwapIn),
		f("swap_out", "swap.out_Bps", uBps, cSwapOut),
		f("vm_pageins", "vm.pageins_s", uPerS, cPageins),
		f("vm_pageouts", "vm.pageouts_s", uPerS, cPageouts),
		f("vm_compress", "vm.compress_s", uPerS, cCompress),
		f("vm_decompress", "vm.decompress_s", uPerS, cDecompress),
		f("net_down", "net.rx_Bps", uBps, cNetDown),
		f("net_up", "net.tx_Bps", uBps, cNetUp),
		f("thermal", "thermal.state", uState, cThermal),
	}
	for i := 0; i < ncpu; i++ {
		d := f("cpu_core_"+strconv.Itoa(i), "cpu.core."+strconv.Itoa(i), uPct, cCore0+i)
		d.tier = 2
		defs = append(defs, d)
	}
	s := func(id, name string, u unit, col int) seriesDef {
		return seriesDef{id: id, name: name, u: u, tier: 1, grp: gSlow, col: col}
	}
	defs = append(defs,
		s("disk_free", "disk.free", uKiB, sDiskFree),
		s("disk_read", "disk.read_Bps", uBps, sDiskRead),
		s("disk_write", "disk.write_Bps", uBps, sDiskWrite),
		s("disk_read_iops", "disk.read_iops", uPerS, sDiskReadOps),
		s("disk_write_iops", "disk.write_iops", uPerS, sDiskWriteOps),
		s("disk_read_lat", "disk.read_lat_ms", uMs, sDiskReadLat),
		s("disk_write_lat", "disk.write_lat_ms", uMs, sDiskWriteLat),
		s("gpu", "gpu.device_pct", uPct, sGPU),
		seriesDef{id: "self_rss", name: "self.footprint", u: uKiB, tier: 1, grp: gSelf, col: fSelfRSS},
		seriesDef{id: "self_cpu", name: "self.cpu_pct", u: uPct, tier: 1, grp: gSelf, col: fSelfCPU},
	)
	return defs
}

// registerSeries upserts every series into the series table and records its id.
func registerSeries(ctx context.Context, db *store.DB, defs []seriesDef) error {
	tx, err := db.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.PrepareContext(ctx, `INSERT INTO series(name, unit, scale, tier) VALUES(?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET unit = excluded.unit, scale = excluded.scale, tier = excluded.tier
		RETURNING id`)
	if err != nil {
		return err
	}
	defer st.Close()
	for i := range defs {
		d := &defs[i]
		if err := st.QueryRowContext(ctx, d.name, d.u.name, d.u.scale, d.tier).Scan(&d.dbID); err != nil {
			return fmt.Errorf("series %s: %w", d.name, err)
		}
	}
	return tx.Commit()
}
