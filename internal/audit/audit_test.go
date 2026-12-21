package audit

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"maccommander/internal/store"
)

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestChainAppendVerify(t *testing.T) {
	db := openDB(t)
	clock := time.UnixMilli(1766311265000)
	w := New(db, func() time.Time { clock = clock.Add(time.Millisecond); return clock }, "/Users/owner")
	ctx := context.Background()
	var last Entry
	for i := 0; i < 5; i++ {
		e, err := w.Append(ctx, Record{Kind: "tool_call", Tier: "T0", RunID: "run_x", Proposer: "claude", Channel: "dashboard",
			Action: "system_snapshot", Outcome: "allowed",
			Params: json.RawMessage(`{"z":1,"a":"/Users/owner/Library","token":"Bearer abcdefghijklmnop"}`),
			Result: json.RawMessage(`{"ok":true}`)})
		if err != nil {
			t.Fatal(err)
		}
		if e.Seq != int64(i+1) {
			t.Fatalf("seq %d", e.Seq)
		}
		seq, at, err := ParseID(e.ID)
		if err != nil || seq != e.Seq || at != e.At || len(e.ID) != 30 {
			t.Fatalf("id %s → %d %d %v", e.ID, seq, at, err)
		}
		last = e
	}
	// A second writer continues the same chain.
	w2 := New(db, nil, "")
	e, err := w2.Append(ctx, Record{Kind: "mode_change", Proposer: "owner", Channel: "dashboard", Outcome: "done"})
	if err != nil || e.Seq != last.Seq+1 {
		t.Fatalf("second writer %v %v", e, err)
	}
	v, err := Verify(ctx, db.R)
	if err != nil || !v.OK || v.Rows != 6 || v.Through != 6 {
		t.Fatalf("verify %+v %v", v, err)
	}
	// Payloads are canonical, redacted and use ~.
	var params string
	db.R.QueryRow(`SELECT params FROM audit WHERE seq = 1`).Scan(&params)
	if params != `{"a":"~/Library","token":"Bearer [redacted]","z":1}` {
		t.Fatalf("params %s", params)
	}
}

func TestChainDetectsTampering(t *testing.T) {
	db := openDB(t)
	w := New(db, nil, "")
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := w.Append(ctx, Record{Kind: "tool_call", Action: "x", Params: json.RawMessage(`{"n":"abcdef"}`)}); err != nil {
			t.Fatal(err)
		}
	}
	// The trigger forbids changing chained columns.
	if _, err := db.W.Exec(`UPDATE audit SET kind = 'decision' WHERE seq = 2`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("trigger: %v", err)
	}
	if _, err := db.W.Exec(`DELETE FROM audit WHERE seq = 1`); err == nil {
		t.Fatal("delete allowed")
	}
	// Shortening a payload is allowed by the trigger but caught by the digest when the
	// row is not marked compacted.
	if _, err := db.W.Exec(`UPDATE audit SET params = '{"n":"a"}' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	v, err := Verify(ctx, db.R)
	if err != nil || v.OK || v.BrokenAt != 2 {
		t.Fatalf("verify %+v %v", v, err)
	}
	// Compaction (compacted = 1) keeps the chain valid: digests, not text, are chained.
	if _, err := db.W.Exec(`UPDATE audit SET compacted = 1 WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	if v, _ := Verify(ctx, db.R); !v.OK {
		t.Fatalf("after compaction %+v", v)
	}
	// Simulate a forged row: drop the trigger and rewrite a chained field.
	if _, err := db.W.Exec(`DROP TRIGGER audit_no_update`); err != nil {
		t.Fatal(err)
	}
	db.W.Exec(`UPDATE audit SET action = 'y', at = at + 1 WHERE seq = 3`)
	if v, _ := Verify(ctx, db.R); v.OK || v.BrokenAt != 3 {
		t.Fatalf("forged row not detected %+v", v)
	}
}

func TestCanonicalStable(t *testing.T) {
	a, _ := Canonical([]byte(` { "b" : [1, 2.50, {"y":true,"x":null}], "a":"<tag> & co" } `))
	if string(a) != `{"a":"<tag> & co","b":[1,2.50,{"x":null,"y":true}]}` {
		t.Fatal(string(a))
	}
	b, _ := Canonical(a)
	if string(a) != string(b) {
		t.Fatal("not stable")
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"key sk-ant-api03-abcdefghijklmnop end": "key [redacted] end",
		"ghp_abcdefghijklmnopqrstuvwxyz0123":    "[redacted]",
		"password=hunter2 next":                 "password=[redacted] next",
		"/Users/o/x":                            "~/x",
		"plain text":                            "plain text",
	} {
		if got := Redact(in, "/Users/o"); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}
