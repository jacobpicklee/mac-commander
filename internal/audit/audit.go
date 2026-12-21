// Package audit is the append-only, hash-chained audit log (docs/spec/policy.md §9,
// data.md §3.5). Every tool call, decision and owner answer becomes one row of `audit`.
//
// Chain (policy.md §9.2):
//
//	digest_i = SHA256(name_i || 0x00 || canonical(payload_i))   for each payload present
//	hash_n   = SHA256(hash_{n-1} || seq || at || kind || action_hash || slots || digests)
//
// Encoding of the hash input, fixed here so a verifier can recompute it: prev_hash (32
// bytes), seq as uint64 big-endian, at (unix ms) as uint64 big-endian, kind bytes then a
// 0x00 separator, action_hash (32 bytes, or 32 zero bytes when absent), slots (1 byte),
// digests (32 bytes per set bit, in bit order). The first row's prev_hash is 32 zero bytes.
//
// The chain covers slots and digests, not payload text, so redaction and compaction
// (which only clear or shorten payload columns) keep it valid.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"

	"maccommander/internal/store"
)

// Payload slot names, in bit order (policy.md §9.1).
var slotNames = [5]string{"params", "decision", "answer", "result", "undo"}

// Record is one entry to append. Empty strings are stored as NULL. A nil payload is
// absent (its slot bit stays clear).
type Record struct {
	Kind       string // tool_call | decision | approval_answer | exec_start | … (data.md CHECK list)
	Tier       string // T0 | T1 | T1-read | T2 | T3
	SessionID  string
	RunID      string
	Proposer   string // claude | playbook:<id> | rule:<id> | owner | system
	Channel    string // dashboard | discord | menubar | pausefile | internal
	Action     string
	ActionHash []byte // 32 bytes or nil
	ApprovalID string
	Item       *int
	JournalID  string
	Outcome    string // allowed | pending | refused | done | failed | …
	Reason     string

	Params, Decision, Answer, Result, Undo json.RawMessage
}

// Entry identifies an appended row.
type Entry struct {
	Seq  int64
	At   int64 // unix ms
	ID   string
	Hash [32]byte
}

// Writer appends records. It is safe for concurrent use, and several Writers on the
// same database are safe too: each append reads the chain head inside its own
// IMMEDIATE transaction on the single writer connection.
type Writer struct {
	db   *store.DB
	now  func() time.Time
	home string
}

// New returns a writer. home is the owner's home folder, written as "~" (policy.md §9.3).
func New(db *store.DB, now func() time.Time, home string) *Writer {
	if now == nil {
		now = time.Now
	}
	return &Writer{db: db, now: now, home: home}
}

// Append redacts and canonicalizes the payloads, links the row to the chain and inserts it.
func (w *Writer) Append(ctx context.Context, r Record) (Entry, error) {
	if r.Kind == "" {
		return Entry{}, errors.New("audit: kind is required")
	}
	if r.ActionHash != nil && len(r.ActionHash) != 32 {
		return Entry{}, errors.New("audit: action_hash must be 32 bytes")
	}
	var (
		payloads [5][]byte
		slots    uint8
		digests  []byte
	)
	for i, p := range [5]json.RawMessage{r.Params, r.Decision, r.Answer, r.Result, r.Undo} {
		if p == nil {
			continue
		}
		c, err := CanonicalRedacted(p, w.home)
		if err != nil {
			return Entry{}, fmt.Errorf("audit: %s: %w", slotNames[i], err)
		}
		payloads[i] = c
		slots |= 1 << i
		d := Digest(slotNames[i], c)
		digests = append(digests, d[:]...)
	}
	if digests == nil {
		digests = []byte{}
	}

	tx, err := w.db.W.BeginTx(ctx, nil)
	if err != nil {
		return Entry{}, err
	}
	defer tx.Rollback()

	var (
		lastSeq  int64
		lastHash []byte
	)
	err = tx.QueryRowContext(ctx, "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").Scan(&lastSeq, &lastHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Entry{}, err
	}
	var prev [32]byte
	copy(prev[:], lastHash)
	seq := lastSeq + 1
	at := w.now().UnixMilli()
	h := ChainHash(prev, seq, at, r.Kind, r.ActionHash, slots, digests)

	var item any
	if r.Item != nil {
		item = *r.Item
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit(seq, at, kind, tier, session_id, run_id, proposer, channel, action,
		action_hash, approval_id, item, journal_id, outcome, reason, params, decision, answer, result, undo,
		compacted, slots, digests, prev_hash, hash)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?,?)`,
		seq, at, r.Kind, nz(r.Tier), nz(r.SessionID), nz(r.RunID), nz(r.Proposer), nz(r.Channel), nz(r.Action),
		blobOrNil(r.ActionHash), nz(r.ApprovalID), item, nz(r.JournalID), nz(r.Outcome), nz(r.Reason),
		textOrNil(payloads[0]), textOrNil(payloads[1]), textOrNil(payloads[2]), textOrNil(payloads[3]), textOrNil(payloads[4]),
		int(slots), digests, prev[:], h[:])
	if err != nil {
		return Entry{}, err
	}
	if err := tx.Commit(); err != nil {
		return Entry{}, err
	}
	return Entry{Seq: seq, At: at, ID: ID(at, seq), Hash: h}, nil
}

// Digest is SHA256(name || 0x00 || canonical payload).
func Digest(name string, canonical []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0})
	h.Write(canonical)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ChainHash computes hash_n from the previous hash and the row's chained fields.
func ChainHash(prev [32]byte, seq, at int64, kind string, actionHash []byte, slots uint8, digests []byte) [32]byte {
	h := sha256.New()
	h.Write(prev[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(seq))
	h.Write(b[:])
	binary.BigEndian.PutUint64(b[:], uint64(at))
	h.Write(b[:])
	h.Write([]byte(kind))
	h.Write([]byte{0})
	if len(actionHash) == 32 {
		h.Write(actionHash)
	} else {
		h.Write(make([]byte, 32))
	}
	h.Write([]byte{slots})
	h.Write(digests)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ID builds the public id aud_<ULID>: the timestamp part is at, the 80-bit entropy part
// is seq (data.md §1.1).
func ID(atMs, seq int64) string {
	var u ulid.ULID
	_ = u.SetTime(uint64(atMs))
	var e [10]byte
	binary.BigEndian.PutUint64(e[2:], uint64(seq))
	_ = u.SetEntropy(e[:])
	return "aud_" + u.String()
}

// ParseID returns the seq and at encoded in an aud_ id.
func ParseID(id string) (seq, atMs int64, err error) {
	if !strings.HasPrefix(id, "aud_") {
		return 0, 0, errors.New("not an audit id")
	}
	u, err := ulid.ParseStrict(strings.ToUpper(id[4:]))
	if err != nil {
		return 0, 0, err
	}
	e := u.Entropy()
	if e[0] != 0 || e[1] != 0 {
		return 0, 0, errors.New("audit id out of range")
	}
	return int64(binary.BigEndian.Uint64(e[2:])), int64(u.Time()), nil
}

// VerifyResult reports a chain check.
type VerifyResult struct {
	OK       bool
	Rows     int
	Through  int64 // last seq verified
	BrokenAt int64 // first bad seq, 0 when OK
	Problem  string
}

// Verify walks the whole chain. It starts from the oldest row present: when older rows
// were pruned, that row's prev_hash is taken as given (the prune checkpoint vouches for
// it, policy.md §9.2). Payload digests are recomputed where the payload is present and
// the row is not compacted.
func Verify(ctx context.Context, db *sql.DB) (VerifyResult, error) {
	rows, err := db.QueryContext(ctx, `SELECT seq, at, kind, action_hash, slots, digests, prev_hash, hash, compacted,
		params, decision, answer, result, undo FROM audit ORDER BY seq`)
	if err != nil {
		return VerifyResult{}, err
	}
	defer rows.Close()
	var (
		res   = VerifyResult{OK: true}
		prev  [32]byte
		first = true
	)
	for rows.Next() {
		var (
			seq, at        int64
			kind           string
			ah             []byte
			slots          int
			dg, ph, hh     []byte
			compacted      int
			p0, p1, p2, p3 sql.NullString
			p4             sql.NullString
		)
		if err := rows.Scan(&seq, &at, &kind, &ah, &slots, &dg, &ph, &hh, &compacted, &p0, &p1, &p2, &p3, &p4); err != nil {
			return res, err
		}
		fail := func(why string) (VerifyResult, error) {
			res.OK, res.BrokenAt, res.Problem = false, seq, why
			return res, nil
		}
		if first {
			if seq == 1 && !bytes.Equal(ph, make([]byte, 32)) {
				return fail("first row has a non-zero prev_hash")
			}
			copy(prev[:], ph)
			first = false
		} else if !bytes.Equal(ph, prev[:]) {
			return fail("prev_hash does not match the previous row")
		}
		if want := ChainHash(prev, seq, at, kind, ah, uint8(slots), dg); !bytes.Equal(hh, want[:]) {
			return fail("hash mismatch")
		}
		// Digests of payloads still present.
		if compacted == 0 {
			ps := [5]sql.NullString{p0, p1, p2, p3, p4}
			k := 0
			for i := 0; i < 5; i++ {
				if slots&(1<<i) == 0 {
					if ps[i].Valid {
						return fail(slotNames[i] + " present without a slot")
					}
					continue
				}
				if (k+1)*32 > len(dg) {
					return fail("digests too short")
				}
				if ps[i].Valid {
					c, err := Canonical([]byte(ps[i].String))
					if err != nil {
						return fail(slotNames[i] + " is not valid JSON")
					}
					d := Digest(slotNames[i], c)
					if !bytes.Equal(d[:], dg[k*32:(k+1)*32]) {
						// A shortened payload (redaction) no longer matches; that is allowed
						// only when a redaction record exists. Treat a mismatch as broken.
						return fail(slotNames[i] + " digest mismatch")
					}
				}
				k++
			}
		}
		copy(prev[:], hh)
		res.Rows++
		res.Through = seq
	}
	return res, rows.Err()
}

func nz(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func blobOrNil(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

func textOrNil(b []byte) any {
	if b == nil {
		return nil
	}
	return string(b)
}
