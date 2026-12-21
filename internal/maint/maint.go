// Package maint runs the nightly retention jobs and database maintenance
// (docs/spec/data.md §4). Metrics rollups are pruned by internal/collect and dashboard
// sessions by internal/web; this package handles the remaining tables. Audit pruning
// (which needs a prune checkpoint in the hash chain) arrives with the policy engine;
// its retention is a year, so nothing is lost meanwhile.
package maint

import (
	"context"
	"time"

	"maccommander/internal/app"
)

const (
	batchRows   = 5000
	batchPause  = 20 * time.Millisecond
	jobBudget   = 30 * time.Second
	windowLimit = 3 * time.Minute
)

// Job deletes rows matching Where (with Args computed at run time) in batches by Key.
type Job struct {
	Name  string
	Table string
	Key   string // "rowid", or the primary key of a WITHOUT ROWID table
	Where string
	Args  func(now time.Time, d app.Deps) []any
	// Update, when set, runs instead of a delete (for example to clear bodies).
	Update string
}

func cutoff(age time.Duration) func(time.Time, app.Deps) []any {
	return func(now time.Time, _ app.Deps) []any { return []any{now.Add(-age).UnixMilli()} }
}

// Jobs returns the job list for the current config.
func Jobs(d app.Deps) []Job {
	r := d.Cfg.Retention
	day := 24 * time.Hour
	return []Job{
		{Name: "chat_prune", Table: "chat_messages", Key: "rowid", Where: "created_at < ?", Args: cutoff(r.Chat.Duration)},
		{Name: "inventory_changes", Table: "inventory_changes", Key: "rowid", Where: "ts < ?", Args: cutoff(r.Inventory.Duration)},
		{Name: "inventory_snapshots", Table: "inventory_snapshots", Key: "rowid",
			Where: "ts < ? AND id NOT IN (SELECT max(id) FROM inventory_snapshots GROUP BY section)", Args: cutoff(r.Inventory.Duration)},
		{Name: "inventory_bodies", Table: "inventory_snapshots", Key: "rowid",
			Update: "body = NULL",
			Where:  "body IS NOT NULL AND ts < ? AND id NOT IN (SELECT max(id) FROM inventory_snapshots GROUP BY section)",
			Args:   cutoff(r.InventoryBodies.Duration)},
		{Name: "storage_size_cache", Table: "storage_size_cache", Key: "path", Where: "scanned_at < ?", Args: cutoff(30 * day)},
		{Name: "dialogs", Table: "dialogs", Key: "rowid", Where: "first_seen_at < ?", Args: cutoff(30 * day)},
		{Name: "questions", Table: "questions", Key: "rowid", Where: "created_at < ?", Args: cutoff(30 * day)},
		{Name: "protected_overrides", Table: "protected_overrides", Key: "rowid", Where: "created_at < ?", Args: cutoff(30 * day)},
		{Name: "notebook_history", Table: "notebook_history", Key: "rowid", Where: "changed_at < ?", Args: cutoff(90 * day)},
		{Name: "notification_log", Table: "notification_log", Key: "rowid", Where: "at < ?", Args: cutoff(90 * day)},
		{Name: "discord_identify_log", Table: "discord_identify_log", Key: "rowid", Where: "at < ?", Args: cutoff(7 * day)},
		{Name: "auth_events", Table: "auth_events", Key: "rowid", Where: "at < ?", Args: cutoff(90 * day)},
	}
}

// Runner is the maintenance component.
type Runner struct {
	d    app.Deps
	jobs []Job
}

func New(d app.Deps) (*Runner, error) { return &Runner{d: d, jobs: Jobs(d)}, nil }

// Run waits for the nightly window (03:15 local) and also runs once 10 minutes after
// start, so a Mac that is off at night still gets pruned.
func (r *Runner) Run(ctx context.Context) error {
	next := r.d.Now().Add(10 * time.Minute)
	for {
		t := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
		r.RunOnce(ctx)
		next = nextWindow(r.d.Now())
	}
}

func nextWindow(now time.Time) time.Time {
	w := time.Date(now.Year(), now.Month(), now.Day(), 3, 15, 0, 0, now.Location())
	if !w.After(now) {
		w = w.AddDate(0, 0, 1)
	}
	return w
}

// RunOnce runs every job, then checkpoints and optimizes. It is safe to call any time.
func (r *Runner) RunOnce(ctx context.Context) {
	if m := r.d.State.Metrics(); m != nil && (m.Mem.Pressure != "normal" && m.Mem.Pressure != "") {
		r.d.Log.Info("maint: skipped under memory pressure")
		return
	}
	start := time.Now()
	for _, j := range r.jobs {
		if ctx.Err() != nil || time.Since(start) > windowLimit {
			break
		}
		n, err := r.runJob(ctx, j)
		if err != nil {
			r.d.Log.Warn("maint: job failed", "job", j.Name, "err", err)
			continue
		}
		if n > 0 {
			r.d.Log.Info("maint: pruned", "job", j.Name, "rows", n)
		}
	}
	for _, q := range []string{"PRAGMA wal_checkpoint(TRUNCATE)", "PRAGMA incremental_vacuum(2000)", "PRAGMA optimize"} {
		if _, err := r.d.DB.W.ExecContext(ctx, q); err != nil && ctx.Err() == nil {
			r.d.Log.Warn("maint", "pragma", q, "err", err)
		}
	}
}

func (r *Runner) runJob(ctx context.Context, j Job) (int64, error) {
	args := j.Args(r.d.Now(), r.d)
	sel := "SELECT " + j.Key + " FROM " + j.Table + " WHERE " + j.Where + " LIMIT " + itoa(batchRows)
	var q string
	if j.Update != "" {
		q = "UPDATE " + j.Table + " SET " + j.Update + " WHERE " + j.Key + " IN (" + sel + ")"
	} else {
		q = "DELETE FROM " + j.Table + " WHERE " + j.Key + " IN (" + sel + ")"
	}
	var total int64
	deadline := time.Now().Add(jobBudget)
	for time.Now().Before(deadline) {
		res, err := r.d.DB.W.ExecContext(ctx, q, args...)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < batchRows {
			return total, nil
		}
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(batchPause):
		}
	}
	return total, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
