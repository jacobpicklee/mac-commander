package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"maccommander/internal/bus"
	"maccommander/internal/config"
	"maccommander/internal/paths"
	"maccommander/internal/state"
	"maccommander/internal/store"
)

func testDeps(t *testing.T) Deps {
	t.Helper()
	dir := t.TempDir()
	p := paths.At(dir, filepath.Join(dir, "root"), filepath.Join(dir, "logs"))
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(context.Background(), p.DB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b := bus.New("t")
	return Deps{Cfg: config.Defaults(), Paths: p, DB: db, Bus: b, State: state.New(b), Now: time.Now}
}

func TestModeLifecycle(t *testing.T) {
	ctx := context.Background()
	d := testDeps(t)
	m, err := LoadMode(ctx, d)
	if err != nil || m.Mode != ModeAssist {
		t.Fatalf("first start: %+v %v", m, err)
	}
	d.State.SetMode(m)
	if err := SetMode(ctx, d, ModeAutopilot, "discord"); err == nil {
		t.Fatal("autopilot from Discord must be refused (U6)")
	}
	if err := SetMode(ctx, d, ModeAutopilot, "dashboard"); err != nil {
		t.Fatal(err)
	}
	if err := Pause(ctx, d, "discord"); err != nil || !Paused(d) {
		t.Fatal("pause failed")
	}
	if err := Resume(ctx, d, "menubar"); err == nil {
		t.Fatal("resume from the menu bar must be refused (POL-06)")
	}
	// A restart while paused comes back paused, remembering autopilot (U34: mode persists).
	m, _ = LoadMode(ctx, d)
	if m.Mode != ModePaused || m.Previous != ModeAutopilot {
		t.Fatalf("after restart: %+v", m)
	}
	if err := Resume(ctx, d, "dashboard"); err != nil || d.State.Mode().Mode != ModeAutopilot {
		t.Fatalf("resume: %v %+v", err, d.State.Mode())
	}
}

func TestPauseFile(t *testing.T) {
	ctx := context.Background()
	d := testDeps(t)
	if err := os.WriteFile(d.Paths.Pause, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m, _ := LoadMode(ctx, d)
	if m.Mode != ModePaused || m.PausedBy == nil || *m.PausedBy != "file" {
		t.Fatalf("PAUSE file ignored: %+v", m)
	}
	d.State.SetMode(m)
	if err := Resume(ctx, d, "dashboard"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.Paths.Pause); !os.IsNotExist(err) {
		t.Fatal("resume must remove the PAUSE file")
	}
}
