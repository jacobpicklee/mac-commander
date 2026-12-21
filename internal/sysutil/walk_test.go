package sysutil

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
