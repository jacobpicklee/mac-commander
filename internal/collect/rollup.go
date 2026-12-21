package collect

import (
	"context"
	"database/sql"
	"math"
	"sort"
)

// Rollups (observe.md §2.2): once a minute the ring is folded into metrics_1m rows, and
// every fifteenth minute the fifteen 1-minute aggregates become a metrics_15m row. Values
// are scaled integers (seriesDef.u). Writes are upserts that merge, so a restart inside a
// minute or a quarter adds to the row instead of replacing it.

type row struct {
	series, ts, n            int64
	avg, min, max, last, p95 int64
}

// quarterAgg accumulates the 1-minute aggregates of one series for the current quarter.
type quarterAgg struct {
	n              int64
	wsum           float64 // sum of minute avg * minute n
	min, max, last float64
	avgs           [15]float64
	na             int
}

func (q *quarterAgg) add(a agg) {
	if a.n == 0 {
		return
	}
	if q.n == 0 || a.min < q.min {
		q.min = a.min
	}
	if q.n == 0 || a.max > q.max {
		q.max = a.max
	}
	q.n += int64(a.n)
	q.wsum += a.avg() * float64(a.n)
	q.last = a.last
	if q.na < len(q.avgs) {
		q.avgs[q.na] = a.avg()
		q.na++
	}
}

// p95 is the 95th percentile of the 1-minute averages (nearest rank).
func (q *quarterAgg) p95() float64 {
	if q.na == 0 {
		return 0
	}
	var tmp [15]float64
	copy(tmp[:], q.avgs[:q.na])
	s := tmp[:q.na]
	sort.Float64s(s)
	k := int(math.Ceil(0.95*float64(len(s)))) - 1
	return s[max(k, 0)]
}

func scaled(v float64, u unit) int64 { return int64(math.Round(v * u.conv)) }

type rollup struct {
	lastMin  int64 // newest unix minute already flushed
	quarter  int64 // quarter the accumulators belong to (-1 none)
	qa       []quarterAgg
	rows1m   []row
	rows15m  []row
	procRows []procTopRow
}

func newRollup(nseries int, nowMin int64) *rollup {
	return &rollup{
		lastMin: nowMin - 1,
		quarter: -1,
		qa:      make([]quarterAgg, nseries),
		rows1m:  make([]row, 0, nseries*2),
		rows15m: make([]row, 0, nseries),
	}
}

// foldMinutes aggregates minutes (lastMin, upTo] from the rings into rows1m and the quarter
// accumulators, and closes quarters into rows15m. top is called when a quarter closes,
// with the quarter number, to collect the per-process rows. The caller writes the rows.
func (r *rollup) foldMinutes(defs []seriesDef, rings *[nGroups]*ring, upTo int64, top func(q int64)) {
	if upTo <= r.lastMin {
		return
	}
	from := max(r.lastMin+1, upTo-60) // the ring holds at most about an hour
	for m := from; m <= upTo; m++ {
		q := m / 15
		if r.quarter >= 0 && r.quarter != q {
			r.closeQuarter(defs, top)
		}
		r.quarter = q
		var spans [nGroups][2]int
		for g := 0; g < nGroups; g++ {
			lo, hi := rings[g].span(m*60000, (m+1)*60000)
			spans[g] = [2]int{lo, hi}
		}
		for i := range defs {
			d := &defs[i]
			sp := spans[d.grp]
			a := rings[d.grp].aggregate(d.col, sp[0], sp[1])
			if a.n == 0 {
				continue
			}
			r.qa[i].add(a)
			if d.tier == 1 {
				r.rows1m = append(r.rows1m, row{
					series: d.dbID, ts: m, n: int64(a.n),
					avg: scaled(a.avg(), d.u), min: scaled(a.min, d.u), max: scaled(a.max, d.u), last: scaled(a.last, d.u),
				})
			}
		}
		if (m+1)%15 == 0 {
			r.closeQuarter(defs, top)
		}
	}
	r.lastMin = upTo
}

// closeQuarter turns the accumulators into rows15m and resets them.
func (r *rollup) closeQuarter(defs []seriesDef, top func(q int64)) {
	if r.quarter < 0 {
		return
	}
	for i := range defs {
		qa := &r.qa[i]
		if qa.n == 0 {
			continue
		}
		u := defs[i].u
		r.rows15m = append(r.rows15m, row{
			series: defs[i].dbID, ts: r.quarter, n: qa.n,
			avg: scaled(qa.wsum/float64(qa.n), u), min: scaled(qa.min, u), max: scaled(qa.max, u),
			last: scaled(qa.last, u), p95: scaled(qa.p95(), u),
		})
		*qa = quarterAgg{}
	}
	if top != nil {
		top(r.quarter)
	}
	r.quarter = -1
}

const (
	upsert1m = `INSERT INTO metrics_1m(series, ts, n, avg, min, max, last) VALUES(?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(series, ts) DO UPDATE SET
  avg = (avg * n + excluded.avg * excluded.n) / (n + excluded.n),
  min = min(min, excluded.min), max = max(max, excluded.max),
  last = excluded.last, n = n + excluded.n`
	upsert15m = `INSERT INTO metrics_15m(series, ts, n, avg, min, max, last, p95) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(series, ts) DO UPDATE SET
  avg = (avg * n + excluded.avg * excluded.n) / (n + excluded.n),
  min = min(min, excluded.min), max = max(max, excluded.max),
  last = excluded.last, p95 = max(p95, excluded.p95), n = n + excluded.n`
	insertProcTop = `INSERT OR REPLACE INTO proc_top_15m(ts, kind, rank, comm, path_id, uid, cpu_avg, footprint_max_kib, io_bytes, energy_mj)
VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	upsertPath = `INSERT INTO path_dict(path) VALUES(?) ON CONFLICT(path) DO UPDATE SET path = excluded.path RETURNING id`
)

// write stores the pending rows in one transaction and clears them. pathIDs caches
// path_dict ids.
func (r *rollup) write(ctx context.Context, db *sql.DB, pathIDs map[string]int64) error {
	if len(r.rows1m) == 0 && len(r.rows15m) == 0 && len(r.procRows) == 0 {
		return nil
	}
	defer func() {
		r.rows1m, r.rows15m, r.procRows = r.rows1m[:0], r.rows15m[:0], r.procRows[:0]
	}()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(r.rows1m) > 0 {
		st, err := tx.PrepareContext(ctx, upsert1m)
		if err != nil {
			return err
		}
		for _, w := range r.rows1m {
			if _, err := st.ExecContext(ctx, w.series, w.ts, w.n, w.avg, w.min, w.max, w.last); err != nil {
				st.Close()
				return err
			}
		}
		st.Close()
	}
	if len(r.rows15m) > 0 {
		st, err := tx.PrepareContext(ctx, upsert15m)
		if err != nil {
			return err
		}
		for _, w := range r.rows15m {
			if _, err := st.ExecContext(ctx, w.series, w.ts, w.n, w.avg, w.min, w.max, w.last, w.p95); err != nil {
				st.Close()
				return err
			}
		}
		st.Close()
	}
	if len(r.procRows) > 0 {
		st, err := tx.PrepareContext(ctx, insertProcTop)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, p := range r.procRows {
			var pathID any
			if p.path != "" && len(p.path) <= 1024 {
				id, ok := pathIDs[p.path]
				if !ok {
					if err := tx.QueryRowContext(ctx, upsertPath, p.path).Scan(&id); err != nil {
						return err
					}
					if len(pathIDs) > 4096 {
						clear(pathIDs)
					}
					pathIDs[p.path] = id
				}
				pathID = id
			}
			if _, err := st.ExecContext(ctx, p.ts, p.kind, p.rank, p.comm, pathID, p.uid,
				p.cpuAvg, p.footMaxKiB, p.ioBytes, p.energyMJ); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
