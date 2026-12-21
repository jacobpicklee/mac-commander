package secret

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
)

const pwText = "hunter2-CANARY-91f3"

func filled(t *testing.T, s string) *Buffer {
	t.Helper()
	b := New(64)
	if _, err := b.ReadFrom(strings.NewReader(s)); err != nil {
		t.Fatal(err)
	}
	return b
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func TestRedaction(t *testing.T) {
	b := filled(t, pwText)
	// Exported fields get the methods; unexported ones are printed by reflection, which is
	// where a bad verb (%s on a pointer) makes fmt dereference one pointer.
	type holder struct {
		PW       *Buffer
		Value    Buffer
		List     []*Buffer
		inner    *Buffer
		innerVal Buffer
		innerLst []*Buffer
	}
	h := holder{PW: b, Value: *b, List: []*Buffer{b}, inner: b, innerVal: *b, innerLst: []*Buffer{b}}
	var out []string
	for _, v := range []string{"%v", "%s", "%+v", "%#v", "%q", "%x", "%X", "%d"} {
		out = append(out, fmt.Sprintf(v, b), fmt.Sprintf(v, *b), fmt.Sprintf(v, h), fmt.Sprintf(v, &h))
	}
	out = append(out, fmt.Sprint(b), fmt.Sprintln(b, *b), b.String(), b.GoString(), fmt.Errorf("wrap: %v", b).Error())

	var logs bytes.Buffer
	for _, hd := range []slog.Handler{slog.NewTextHandler(&logs, nil), slog.NewJSONHandler(&logs, nil)} {
		l := slog.New(hd)
		l.Info("x", "pw", b, "value", *b, "holder", h)
		l.Info("y", slog.Any("pw", b), slog.Group("g", "pw", b))
	}
	out = append(out, logs.String())
	if !strings.Contains(logs.String(), "[redacted]") {
		t.Fatalf("slog did not use LogValue: %s", logs.String())
	}

	for _, v := range []any{b, *b, h, struct{ P *Buffer }{b}, map[string]any{"pw": b}} {
		if j, err := json.Marshal(v); err == nil {
			t.Fatalf("json.Marshal(%T) succeeded: %s", v, j)
		} else {
			out = append(out, string(j), err.Error())
		}
	}
	if _, err := b.MarshalText(); !errors.Is(err, ErrRedacted) {
		t.Fatalf("MarshalText: %v", err)
	}
	for _, s := range out {
		if strings.Contains(s, pwText) || strings.Contains(s, fmt.Sprintf("%x", pwText)) || strings.Contains(s, "104 117 110") {
			t.Fatalf("password leaked: %q", s)
		}
	}
	if b.Len() != len(pwText) {
		t.Fatal("formatting changed the buffer")
	}
}

// errReader returns some bytes, then a non-EOF error.
type errReader struct{ done bool }

func (r *errReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, errors.New("connection reset")
	}
	r.done = true
	return copy(p, "partial"), nil
}

func TestReadFromLimits(t *testing.T) {
	b := New(8)
	if n, err := b.ReadFrom(strings.NewReader("12345678")); err != nil || n != 8 || b.Len() != 8 {
		t.Fatalf("exactly max: %d %v", n, err)
	}
	if !b.ContainedIn([]byte("x12345678y")) || b.ContainedIn([]byte("1234567")) {
		t.Fatal("ContainedIn")
	}
	if len(b.pl().b) != 9 || cap(b.pl().b) != 9 {
		t.Fatal("buffer is not fixed size")
	}
	for name, c := range map[string]struct {
		in  io.Reader
		err error
	}{
		"max+1":     {strings.NewReader("123456789"), ErrTooLong},
		"much more": {strings.NewReader(strings.Repeat("a", 4096)), ErrTooLong},
		"empty":     {strings.NewReader(""), ErrEmpty},
		"newline":   {strings.NewReader("ab\ncd"), ErrBadByte},
		"cr":        {strings.NewReader("ab\r"), ErrBadByte},
		"nul":       {strings.NewReader("a\x00b"), ErrBadByte},
		"read err":  {&errReader{}, nil},
	} {
		// The buffer held an earlier value: a failed read must leave nothing of either.
		buf := New(8)
		if _, err := buf.ReadFrom(strings.NewReader("previous")); err != nil {
			t.Fatal(err)
		}
		_, err := buf.ReadFrom(c.in)
		if err == nil || (c.err != nil && !errors.Is(err, c.err)) {
			t.Fatalf("%s: err %v, want %v", name, err, c.err)
		}
		if buf.Len() != 0 || !allZero(buf.pl().b) {
			t.Fatalf("%s: buffer not zeroed", name)
		}
	}
	// The buffer never grows past max+1, even for a long body.
	big := New(4)
	_, _ = big.ReadFrom(strings.NewReader(strings.Repeat("z", 1<<16)))
	if len(big.pl().b) != 5 || cap(big.pl().b) != 5 {
		t.Fatal("buffer grew")
	}
}

func TestWriteLineAndZero(t *testing.T) {
	b := filled(t, pwText)
	var w bytes.Buffer
	if err := b.WriteLine(&w); err != nil || w.String() != pwText+"\n" {
		t.Fatalf("WriteLine: %q %v", w.String(), err)
	}
	if b.pl().b[b.pl().n] != 0 {
		t.Fatal("the newline slot was not cleared")
	}
	b.Zero()
	if b.Len() != 0 || !allZero(b.pl().b) {
		t.Fatal("Zero left bytes behind")
	}
	if err := b.WriteLine(&w); !errors.Is(err, ErrEmpty) {
		t.Fatalf("WriteLine after Zero: %v", err)
	}
	var nilBuf *Buffer
	var zeroBuf Buffer
	for _, nb := range []*Buffer{nilBuf, &zeroBuf} {
		nb.Zero() // must not panic
		if nb.Len() != 0 || nb.ContainedIn([]byte("x")) || nb.WriteLine(&w) == nil {
			t.Fatal("nil or zero buffer")
		}
		if _, err := nb.ReadFrom(strings.NewReader("x")); err == nil {
			t.Fatal("ReadFrom into a zero buffer")
		}
	}
}
