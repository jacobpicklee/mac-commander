// Package ids makes the prefixed ULID ids described in docs/spec/data.md §1.1.
package ids

import (
	"crypto/rand"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
)

// Prefixes in use. data.md §1.1 is the source of truth.
const (
	Approval   = "apr"
	Incident   = "inc"
	Run        = "run"
	Dialog     = "dlg"
	Rule       = "rule"
	Memory     = "mem"
	Quarantine = "qtn"
	Question   = "qst"
	Action     = "act"
	Proposal   = "prp"
	Audit      = "aud"
	Message    = "msg"
	Stream     = "s"
	Item       = "it"
	Job        = "job"
	Toast      = "t"
)

var (
	mu      sync.Mutex
	entropy = ulid.Monotonic(rand.Reader, 0)
)

// New returns "<prefix>_<ULID>", monotonic within a millisecond.
func New(prefix string) string {
	return NewAt(prefix, time.Now())
}

// NewAt is New with an explicit time (tests, back-dated imports).
func NewAt(prefix string, t time.Time) string {
	mu.Lock()
	id := ulid.MustNew(ulid.Timestamp(t), entropy)
	mu.Unlock()
	return prefix + "_" + id.String()
}

// Valid reports whether s is "<prefix>_<26 Crockford base32 chars>".
func Valid(prefix, s string) bool {
	p := prefix + "_"
	if !strings.HasPrefix(s, p) {
		return false
	}
	_, err := ulid.ParseStrict(strings.ToUpper(s[len(p):]))
	return err == nil
}

// Normalize upper-cases the ULID part, as lookups require.
func Normalize(s string) string {
	i := strings.IndexByte(s, '_')
	if i < 0 {
		return s
	}
	return s[:i+1] + strings.ToUpper(s[i+1:])
}
