package maint

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

func TestJobsRunAgainstSchema(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b := bus.New("t")
	d := app.Deps{Cfg: config.Defaults(), DB: db, Bus: b, State: state.New(b), Now: time.Now,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	now := time.Now().UnixMilli()
	old := time.Now().Add(-400 * 24 * time.Hour).UnixMilli()
	for _, at := range []int64{old, now} {
		if _, err := db.W.Exec(`INSERT INTO auth_events(at, kind, channel) VALUES(?, 'login_ok', 'loopback')`, at); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	r, _ := New(d)
	for _, j := range r.jobs {
		if _, err := r.runJob(ctx, j); err != nil {
			t.Errorf("job %s: %v", j.Name, err)
		}
	}
	var n int
	db.W.QueryRow(`SELECT count(*) FROM auth_events`).Scan(&n)
	if n != 1 {
		t.Fatalf("auth_events left = %d, want 1 (the recent row)", n)
	}
	r.RunOnce(ctx)
}

func TestNextWindow(t *testing.T) {
	loc := time.Local
	if got := nextWindow(time.Date(2026, 12, 21, 2, 0, 0, 0, loc)); got.Day() != 21 || got.Hour() != 3 {
		t.Fatalf("before window: %v", got)
	}
	if got := nextWindow(time.Date(2026, 12, 21, 3, 15, 0, 0, loc)); got.Day() != 22 {
		t.Fatalf("at window: %v", got)
	}
}
