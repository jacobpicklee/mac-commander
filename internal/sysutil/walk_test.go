package sysutil

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDirSizeMatchesDu(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		d := filepath.Join(dir, "a", strconv.Itoa(i), "b")
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "f"), make([]byte, 10000+i*5000), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "a", strconv.Itoa(i), "g"), []byte("x"), 0o644)
	}
	_ = os.Link(filepath.Join(dir, "a", "0", "g"), filepath.Join(dir, "a", "1", "g2"))
	_ = os.Symlink(dir, filepath.Join(dir, "loop"))
	r, err := DirSize(context.Background(), dir, WalkOpt{})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("du", "-sk", dir).Output()
	kb, _ := strconv.ParseInt(strings.Fields(string(out))[0], 10, 64)
	// du counts directory blocks too; allow that slack
	if r.Bytes <= 0 || r.Files != 40 || r.Bytes/1024 > kb+16 || kb-r.Bytes/1024 > 200 {
		t.Fatalf("walk=%+v du=%dK", r, kb)
	}
	skip, _ := DirSize(context.Background(), dir, WalkOpt{Skip: []string{filepath.Join(dir, "a")}})
	if skip.Files != 0 {
		t.Fatalf("skip not honoured: %+v", skip)
	}
}

// A walk blocked in a syscall must not hold up its caller past a cancel or the deadline, and
// a second walk of the same root must not park another thread behind it.
func TestDirSizeAbandonsStuckWalk(t *testing.T) {
	old := stuckGrace
	stuckGrace = 100 * time.Millisecond
	defer func() { stuckGrace = old }()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "f"), make([]byte, 5000), 0o644)

	setHang(true)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start := time.Now()
	r, err := DirSize(ctx, dir, WalkOpt{})
	if err != context.Canceled || !r.Partial || time.Since(start) > 2*time.Second {
		t.Fatalf("cancel: r=%+v err=%v after %v", r, err, time.Since(start))
	}
	start = time.Now()
	r, err = DirSize(context.Background(), dir, WalkOpt{})
	if err != nil || r.Denied != 1 || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("second walk of a stuck root: r=%+v err=%v after %v", r, err, time.Since(start))
	}
	other := t.TempDir()
	start = time.Now()
	r, err = DirSize(context.Background(), other, WalkOpt{Deadline: time.Now().Add(50 * time.Millisecond)})
	if err != nil || !r.Partial || r.Denied != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("deadline: r=%+v err=%v after %v", r, err, time.Since(start))
	}

	setHang(false)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, a := stuck.Load(dir)
		_, b := stuck.Load(other)
		if !a && !b {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("abandoned walks never cleared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r, err = DirSize(context.Background(), dir, WalkOpt{})
	if err != nil || r.Files != 1 || r.Partial {
		t.Fatalf("after recovery: r=%+v err=%v", r, err)
	}
}
