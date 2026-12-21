// Package secret holds the one kind of secret commanderd ever touches in memory: the owner's
// admin password, for one privileged batch (policy.md §5.4). A Buffer can't be converted,
// printed, logged or marshalled.
//
// Limits of zeroing in Go, stated here as the spec asks:
//   - Go's garbage collector does not move heap objects, so the fixed-size heap buffer is the
//     only copy this code creates. Copies outside our control still exist: net/http's
//     per-connection bufio.Reader the body passed through, kernel socket buffers, and the pipe
//     to sudo until sudo reads it.
//   - A value that ever lived on a goroutine stack can leave stale copies when the stack grows.
//     The bytes live only in the heap slice; never copy them into an array value.
//   - runtime/secret is linux-only in Go 1.27 (it just calls f on darwin), so it is not used.
//   - The browser's copy is a JS string that can't be zeroed; the page clears the field.
package secret

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime"
)

var (
	ErrTooLong  = errors.New("secret: too long")
	ErrEmpty    = errors.New("secret: empty")
	ErrBadByte  = errors.New("secret: contains a newline, carriage return or NUL")
	ErrRedacted = errors.New("secret: not serialisable")
)

// Buffer holds one password.
//
// The bytes sit two pointers away from Buffer's only field. When fmt prints a value whose
// methods it can't call (an unexported field) or hits a bad verb (%s on a pointer), it
// dereferences at most one pointer and prints anything further as an address, so even
// fmt.Sprintf("%s", structWithAnUnexportedBufferField) shows no bytes.
type Buffer struct {
	p **payload
}

type payload struct {
	b []byte // fixed size: max+1 (room for the '\n' WriteLine adds)
	n int
}

// New allocates a buffer for at most max bytes.
func New(max int) *Buffer {
	pl := &payload{b: make([]byte, max+1)}
	return &Buffer{p: &pl}
}

// pl is the payload, or nil for a nil or zero-value Buffer.
func (s *Buffer) pl() *payload {
	if s == nil || s.p == nil {
		return nil
	}
	return *s.p
}

// Len is the password length.
func (s *Buffer) Len() int {
	if p := s.pl(); p != nil {
		return p.n
	}
	return 0
}

// ReadFrom fills the buffer from r without ever growing it. More than max bytes, an empty
// value, or a value containing \n, \r or \0 zeroes the buffer and returns an error.
func (s *Buffer) ReadFrom(r io.Reader) (int64, error) {
	p := s.pl()
	if p == nil {
		return 0, ErrEmpty
	}
	s.Zero()
	for {
		k, err := r.Read(p.b[p.n:])
		p.n += k
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.Zero()
			return 0, err
		}
		if p.n == len(p.b) {
			// One byte past max: the value is too long (we read into the '\n' slot).
			s.Zero()
			return 0, ErrTooLong
		}
	}
	if p.n == 0 {
		return 0, ErrEmpty
	}
	if bytes.ContainsAny(p.b[:p.n], "\n\r\x00") {
		s.Zero()
		return 0, ErrBadByte
	}
	return int64(p.n), nil
}

// WriteLine writes password+"\n" in one Write, then removes the '\n'.
func (s *Buffer) WriteLine(w io.Writer) error {
	p := s.pl()
	if p == nil || p.n == 0 {
		return ErrEmpty
	}
	p.b[p.n] = '\n'
	_, err := w.Write(p.b[:p.n+1])
	p.b[p.n] = 0
	return err
}

// ContainedIn reports whether p contains the password, for scrubbing stderr defensively.
func (s *Buffer) ContainedIn(b []byte) bool {
	p := s.pl()
	return p != nil && p.n > 0 && bytes.Contains(b, p.b[:p.n])
}

// Zero clears the buffer.
func (s *Buffer) Zero() {
	p := s.pl()
	if p == nil {
		return
	}
	clear(p.b)
	p.n = 0
	runtime.KeepAlive(p.b)
}

// The redaction methods have value receivers, so a dereferenced copy (*pw) is redacted too;
// with pointer receivers fmt would print a Buffer value's fields, bytes included.
func (Buffer) String() string               { return "[redacted]" }
func (Buffer) GoString() string             { return "[redacted]" }
func (Buffer) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, "[redacted]") }
func (Buffer) LogValue() slog.Value         { return slog.StringValue("[redacted]") }
func (Buffer) MarshalJSON() ([]byte, error) { return nil, ErrRedacted }
func (Buffer) MarshalText() ([]byte, error) { return nil, ErrRedacted }
