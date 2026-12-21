// Package store owns the SQLite database (docs/spec/data.md §2): one writer connection,
// two read-only readers, the pragmas, and forward-only embedded migrations.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/mattn/go-sqlite3"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

const applicationID = 0x4D434D44 // "MCMD"

// DB is the daemon's database. W is the single writer; R serves reads.
type DB struct {
	W    *sql.DB
	R    *sql.DB
	Path string
}

var registerOnce sync.Once

func register() {
	registerOnce.Do(func() {
		sql.Register("sqlite3_mc_w", &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
			return pragmas(c, []string{
				"PRAGMA foreign_keys = ON",
				"PRAGMA synchronous = FULL",
				"PRAGMA cache_size = -2048",
				"PRAGMA busy_timeout = 5000",
				"PRAGMA mmap_size = 0",
				"PRAGMA secure_delete = FAST",
				"PRAGMA trusted_schema = OFF",
				"PRAGMA hard_heap_limit = 8388608",
				"PRAGMA soft_heap_limit = 6291456",
				"PRAGMA wal_autocheckpoint = 1000",
				"PRAGMA journal_size_limit = 4194304",
				"PRAGMA analysis_limit = 400",
			})
		}})
		sql.Register("sqlite3_mc_r", &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
			return pragmas(c, []string{
				"PRAGMA foreign_keys = ON",
				"PRAGMA query_only = ON",
				"PRAGMA cache_size = -512",
				"PRAGMA busy_timeout = 5000",
				"PRAGMA mmap_size = 0",
				"PRAGMA trusted_schema = OFF",
			})
		}})
	})
}

func pragmas(c *sqlite3.SQLiteConn, ps []string) error {
	for _, p := range ps {
		if _, err := c.Exec(p, nil); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// Open opens (creating if needed) the database at path and applies migrations.
func Open(ctx context.Context, path string) (*DB, error) {
	register()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	fresh := false
	if _, err := os.Stat(path); os.IsNotExist(err) {
		fresh = true
	}
	dsn := "file:" + path + "?_txlock=immediate"
	w, err := sql.Open("sqlite3_mc_w", dsn)
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)

	if fresh {
		for _, p := range []string{
			"PRAGMA page_size = 4096",
			"PRAGMA auto_vacuum = INCREMENTAL",
			fmt.Sprintf("PRAGMA application_id = %d", applicationID),
			"PRAGMA journal_mode = WAL",
		} {
			if _, err := w.ExecContext(ctx, p); err != nil {
				w.Close()
				return nil, fmt.Errorf("%s: %w", p, err)
			}
		}
	} else {
		var app int64
		if err := w.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil {
			w.Close()
			return nil, err
		}
		if app != applicationID {
			w.Close()
			return nil, fmt.Errorf("%s is not a Mac Commander database (application_id %#x)", path, app)
		}
		if _, err := w.ExecContext(ctx, "PRAGMA journal_mode = WAL"); err != nil {
			w.Close()
			return nil, err
		}
	}

	if err := migrate(ctx, w); err != nil {
		w.Close()
		return nil, err
	}

	r, err := sql.Open("sqlite3_mc_r", "file:"+path+"?mode=ro")
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(2)
	r.SetMaxIdleConns(2)
	return &DB{W: w, R: r, Path: path}, nil
}

// Close runs PRAGMA optimize and closes both pools.
func (db *DB) Close() error {
	_, _ = db.W.Exec("PRAGMA optimize")
	err1 := db.R.Close()
	err2 := db.W.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

type migration struct {
	n    int
	name string
	sql  string
}

func migrations() ([]migration, error) {
	ents, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return nil, err
	}
	var ms []migration
	for _, e := range ents {
		name := e.Name()
		num, _, ok := strings.Cut(name, "_")
		n, err := strconv.Atoi(num)
		if !ok || err != nil || !strings.HasSuffix(name, ".sql") {
			return nil, fmt.Errorf("bad migration file name %q", name)
		}
		b, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return nil, err
		}
		ms = append(ms, migration{n, name, string(b)})
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].n < ms[j].n })
	for i, m := range ms {
		if m.n != i+1 {
			return nil, fmt.Errorf("migrations must be numbered 1..N without gaps; found %s", m.name)
		}
	}
	return ms, nil
}

// migrate applies every embedded migration newer than user_version, one transaction each.
func migrate(ctx context.Context, w *sql.DB) error {
	ms, err := migrations()
	if err != nil {
		return err
	}
	var cur int
	if err := w.QueryRowContext(ctx, "PRAGMA user_version").Scan(&cur); err != nil {
		return err
	}
	if cur > len(ms) {
		return fmt.Errorf("database is at version %d, newer than this build (%d)", cur, len(ms))
	}
	for _, m := range ms[cur:] {
		tx, err := w.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.n)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
	}
	return nil
}

// Setting reads one row of the settings table. ok is false when the key is absent.
func (db *DB) Setting(ctx context.Context, key string) (value string, ok bool, err error) {
	err = db.R.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return value, err == nil, err
}

// SetSetting upserts one settings row. value must be JSON.
func (db *DB) SetSetting(ctx context.Context, key, value string, nowMs int64) error {
	_, err := db.W.ExecContext(ctx, `INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, key, value, nowMs)
	return err
}

// DeleteSetting removes one settings row.
func (db *DB) DeleteSetting(ctx context.Context, key string) error {
	_, err := db.W.ExecContext(ctx, "DELETE FROM settings WHERE key = ?", key)
	return err
}
