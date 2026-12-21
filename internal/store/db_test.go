package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestOpenMigrateReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "c.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	ms, _ := migrations()
	var v, tables int
	db.W.QueryRow("PRAGMA user_version").Scan(&v)
	db.W.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table'").Scan(&tables)
	if v != len(ms) || tables < 40 {
		t.Fatalf("user_version=%d (want %d), tables=%d", v, len(ms), tables)
	}
	if err := db.SetSetting(ctx, "mode", `"observe"`, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(ctx, "mode", `"assist"`, 2); err != nil {
		t.Fatal(err)
	}
	db.Close()

	db, err = Open(ctx, path) // reopen: no migration re-run, data kept
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if s, ok, err := db.Setting(ctx, "mode"); err != nil || !ok || s != `"assist"` {
		t.Fatalf("setting = %q %v %v", s, ok, err)
	}
	if _, err := db.R.Exec("DELETE FROM settings"); err == nil {
		t.Fatal("reader connection must be read-only")
	}
	var fk int
	db.W.QueryRow("PRAGMA foreign_keys").Scan(&fk)
	if fk != 1 {
		t.Fatal("foreign_keys off on the writer")
	}
}
