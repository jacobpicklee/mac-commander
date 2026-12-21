package collect

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"maccommander/internal/app"
)

// ErrUnknownSeries is returned by Series for an id that is not registered (HTTP 422).
var ErrUnknownSeries = errors.New("unknown series")

const (
	maxPoints   = 300
	ringHorizon = time.Hour // rings answer at most the last hour (OBS-02)
	oneMinKeep  = 7 * 24 * time.Hour
)

// niceSteps are the resolutions Series picks from, in seconds.
var niceSteps = [...]int64{2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400}

// SeriesIDs lists the documented API ids (dashboard.md §11.3) plus the unattributed pair.
func (s *Sampler) SeriesIDs() []string { return append([]string(nil), s.ids...) }

// Series returns id over the last rng, stitched from the ring, metrics_1m and metrics_15m
// (OB-14). The step is the larger of the requested one, rng/300 and the sampling interval,
// rounded up to a nice value; finer sources win where they overlap. Values are in base
// units (bytes, bytes/s, percent, state numbers); missing buckets are nil.
func (s *Sampler) Series(ctx context.Context, id string, rng, step time.Duration) (app.Series, error) {
	return s.series(ctx, id, rng, step, time.Now())
}

type buckets struct {
	sum  []float64
	n    []int32
	rank []int8
	t0   int64 // seconds
	step int64
}

func (b *buckets) add(tSec int64, v float64, rank int8) {
	if tSec < b.t0 {
		return
	}
	i := (tSec - b.t0) / b.step
	if i >= int64(len(b.sum)) {
		return
	}
	switch {
	case rank > b.rank[i]:
		b.rank[i], b.sum[i], b.n[i] = rank, v, 1
	case rank == b.rank[i]:
		b.sum[i] += v
		b.n[i]++
	}
}

const (
	rank15m  int8 = 1
	rank1m   int8 = 2
	rankRing int8 = 3
)

func (s *Sampler) series(ctx context.Context, id string, rng, step time.Duration, now time.Time) (app.Series, error) {
	idx, ok := s.byID[id]
	if !ok {
		return app.Series{}, fmt.Errorf("%w %q", ErrUnknownSeries, id)
	}
	d := &s.defs[idx]
	if rng <= 0 {
		rng = time.Hour
	}
	nowMs := now.UnixMilli()
	nowSec := nowMs / 1000
	fromMs := nowMs - rng.Milliseconds()

	s.mu.RLock()
	r := s.rings[d.grp]
	ringFrom := nowMs - ringHorizon.Milliseconds()
	if o := r.oldest(); r.n == 0 || o > ringFrom {
		ringFrom = o
		if r.n == 0 {
			ringFrom = nowMs
		}
	}
	lo, hi := r.span(max(fromMs, ringFrom), nowMs+1)

	// Resolution.
	stepSec := max(step.Seconds(), rng.Seconds()/maxPoints)
	if cnt := hi - lo; cnt > 1 {
		stepSec = max(stepSec, float64(r.tsAt(hi-1)-r.tsAt(lo))/1000/float64(cnt-1))
	}
	needDB := fromMs < ringFrom
	if needDB {
		stepSec = max(stepSec, 60)
		if d.tier == 2 || fromMs < nowMs-oneMinKeep.Milliseconds() {
			stepSec = max(stepSec, 900)
		}
	}
	st := niceSteps[len(niceSteps)-1]
	for _, n := range niceSteps {
		if float64(n) >= stepSec-1e-9 {
			st = n
			break
		}
	}
	if float64(st) < stepSec { // beyond the table: whole days
		st = int64(math.Ceil(stepSec/86400)) * 86400
	}
	t0 := (fromMs / 1000) / st * st
	npts := int((nowSec-t0)/st) + 1
	b := buckets{sum: make([]float64, npts), n: make([]int32, npts), rank: make([]int8, npts), t0: t0, step: st}

	for i := lo; i < hi; i++ {
		v := r.valAt(d.col, i)
		if isNaN32(v) {
			continue
		}
		b.add(r.tsAt(i)/1000, float64(v), rankRing)
	}
	s.mu.RUnlock() // never hold the ring lock across SQLite

	if needDB && s.d.DB != nil && d.dbID != 0 {
		toSec := ringFrom / 1000
		fromSec := fromMs / 1000
		if d.tier == 2 || st >= 900 {
			if err := s.queryRows(ctx, &b, d, "metrics_15m", 900, fromSec/900, toSec/900, rank15m); err != nil {
				return app.Series{}, err
			}
		}
		if d.tier == 1 {
			lo1 := fromSec / 60
			if st >= 900 {
				lo1 = max(lo1, nowSec/900*15) // only the quarter not yet rolled up
			}
			if err := s.queryRows(ctx, &b, d, "metrics_1m", 60, lo1, toSec/60, rank1m); err != nil {
				return app.Series{}, err
			}
		}
	}

	out := app.Series{ID: id, T0: float64(t0), Step: float64(st), V: make([]*float64, npts)}
	vals := make([]float64, npts)
	for i := range vals {
		if b.n[i] == 0 {
			continue
		}
		vals[i] = b.sum[i] / float64(b.n[i])
		out.V[i] = &vals[i]
	}
	return out, nil
}

// queryRows adds avg values of table rows with lo <= ts <= hi (ts in units of unitSec).
func (s *Sampler) queryRows(ctx context.Context, b *buckets, d *seriesDef, table string, unitSec, lo, hi int64, rank int8) error {
	if hi < lo {
		return nil
	}
	rows, err := s.d.DB.R.QueryContext(ctx,
		"SELECT ts, avg FROM "+table+" WHERE series = ? AND ts >= ? AND ts <= ? ORDER BY ts", d.dbID, lo, hi)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ts, avg int64
		if err := rows.Scan(&ts, &avg); err != nil {
			return err
		}
		b.add(ts*unitSec, float64(avg)/d.u.conv, rank)
	}
	return rows.Err()
}
