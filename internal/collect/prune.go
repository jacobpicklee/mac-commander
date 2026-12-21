package collect

import (
	"context"
	"time"
)

// Retention (OB-13, data.md §4): metrics_1m, metrics_15m and proc_top_15m rows older than
// the [retention] keys are deleted hourly, in batches of at most 5,000 rows per
// transaction, with a wall-time budget so a run never stalls sampling. Deletes go by
// cutoff, so a run that stops early resumes on the next one.

const (
	pruneBatch  = 5000
	pruneBudget = 2 * time.Second
	pathDictDay = 24 // path_dict cleanup every 24th run
)

func (s *Sampler) prune(ctx context.Context, now time.Time) {
	if s.d.DB == nil || s.d.Cfg == nil {
		return
	}
	deadline := time.Now().Add(pruneBudget)
	r := s.d.Cfg.Retention
	keep := func(d time.Duration, def time.Duration) time.Duration {
		if d <= 0 {
			return def
		}
		return d
	}
	cut1m := now.Add(-keep(r.Metrics1m.Duration, 7*24*time.Hour)).Unix() / 60
	cut15m := now.Add(-keep(r.Metrics15m.Duration, 90*24*time.Hour)).Unix() / 900
	cutTop := now.Add(-keep(r.ProcTop.Duration, 30*24*time.Hour)).Unix() / 900

	total := 0
	for i := range s.defs {
		id := s.defs[i].dbID
		total += s.pruneLoop(ctx, deadline,
			`DELETE FROM metrics_1m WHERE series = ?1 AND ts IN
			   (SELECT ts FROM metrics_1m WHERE series = ?1 AND ts < ?2 ORDER BY ts LIMIT ?3)`, id, cut1m, pruneBatch)
		total += s.pruneLoop(ctx, deadline,
			`DELETE FROM metrics_15m WHERE series = ?1 AND ts IN
			   (SELECT ts FROM metrics_15m WHERE series = ?1 AND ts < ?2 ORDER BY ts LIMIT ?3)`, id, cut15m, pruneBatch)
	}
	// proc_top_15m has at most 4 x 25 rows per ts; 50 quarters per batch stays under 5,000.
	total += s.pruneLoop(ctx, deadline,
		`DELETE FROM proc_top_15m WHERE ts IN
		   (SELECT DISTINCT ts FROM proc_top_15m WHERE ts < ?2 ORDER BY ts LIMIT ?3 / 100)`, nil, cutTop, 1)

	s.pruneRuns++
	if s.pruneRuns%pathDictDay == 1 && time.Now().Before(deadline) {
		res, err := s.d.DB.W.ExecContext(ctx, `DELETE FROM path_dict WHERE id NOT IN
			(SELECT path_id FROM proc_top_15m WHERE path_id IS NOT NULL)`)
		if err == nil {
			n, _ := res.RowsAffected()
			total += int(n)
		}
		clear(s.pathIDs) // ids may be gone
	}
	if total > 0 && s.d.Log != nil {
		s.d.Log.Info("collect: pruned metric rows", "rows", total, "took", time.Since(deadline.Add(-pruneBudget)).String())
	}
}

// pruneLoop runs one batched delete until a batch removes fewer than full rows or the
// budget ends.
func (s *Sampler) pruneLoop(ctx context.Context, deadline time.Time, q string, series any, cutoff int64, full int64) int {
	total := 0
	for time.Now().Before(deadline) {
		res, err := s.d.DB.W.ExecContext(ctx, q, series, cutoff, pruneBatch)
		if err != nil {
			if s.d.Log != nil {
				s.d.Log.Warn("collect: prune", "err", err)
			}
			return total
		}
		n, _ := res.RowsAffected()
		total += int(n)
		if n < full || n == 0 {
			return total
		}
	}
	return total
}
