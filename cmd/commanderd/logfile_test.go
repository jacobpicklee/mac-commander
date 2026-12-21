package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.log")
	r, err := openRotating(p, 100, 3)
	if err != nil {
		t.Fatal(err)
	}
	line := make([]byte, 40)
	for i := 0; i < 20; i++ {
		r.Write(line)
	}
	r.Close()
	for _, f := range []string{p, p + ".1", p + ".2"} {
		if st, err := os.Stat(f); err != nil || st.Size() > 100 {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if _, err := os.Stat(p + ".3"); !os.IsNotExist(err) {
		t.Fatal("kept more files than allowed")
	}
}
