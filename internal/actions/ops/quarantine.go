package ops

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Quarantine records (policy.md §5.2, data.md §3.6). Quarantine is never purged
// automatically (U32); nothing here deletes a file or a row.

// quarantineDirName is q_<UTC yyyymmddThhmmssZ>_<4 hex>.
func quarantineDirName(t time.Time) string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return "q_" + t.UTC().Format("20060102T150405Z") + "_" + hex.EncodeToString(b[:])
}

// launchdInfo is quarantine_items.launchd_json.
type launchdInfo struct {
	Domain    string `json:"domain"`
	Label     string `json:"label"`
	WasLoaded bool   `json:"was_loaded"`
}

// qItem is one quarantine_items row and one manifest entry.
type qItem struct {
	Original    string       `json:"original"`
	Quarantined string       `json:"quarantined"`
	Dev         uint64       `json:"dev"`
	Inode       uint64       `json:"inode"`
	Size        int64        `json:"size"`
	Mtime       int64        `json:"mtime"` // seconds, as in the manifest example
	MtimeMS     int64        `json:"-"`
	UID         int          `json:"uid"`
	Mode        string       `json:"mode"` // "0700"
	TeamID      string       `json:"team_id,omitempty"`
	SHA256      string       `json:"sha256,omitempty"` // hex; only for files readable without root
	Launchd     *launchdInfo `json:"launchd,omitempty"`
}

// qBatch is one quarantine row.
type qBatch struct {
	ID           string // qtn_<ULID>
	Kind         string // user_startup | privileged
	DirName      string
	Root         string
	ApprovalID   string
	JournalID    string
	Reason       string // daemon-composed
	ManifestPath string
	CreatedAt    time.Time
}

func qItemFrom(id fileID, quarantined string) qItem {
	return qItem{Original: id.Path, Quarantined: quarantined, Dev: id.Dev, Inode: id.Ino, Size: id.Size,
		Mtime: id.MtimeNS / 1e9, MtimeMS: id.MtimeNS / 1e6, UID: id.UID, Mode: fmt.Sprintf("%04o", id.Mode&0o7777)}
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// writeQuarantine inserts the batch and its items in one transaction.
func (s *Set) writeQuarantine(ctx context.Context, b qBatch, items []qItem) error {
	if s.d.DB == nil {
		return fmt.Errorf("quarantine: no database")
	}
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO quarantine(id,kind,dir_name,root,approval_id,journal_id,reason,manifest_path,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		b.ID, b.Kind, b.DirName, b.Root, nullStr(b.ApprovalID), nullStr(b.JournalID), b.Reason, nullStr(b.ManifestPath), b.CreatedAt.UnixMilli()); err != nil {
		return err
	}
	for _, it := range items {
		var sum any
		if it.SHA256 != "" {
			if raw, err := hex.DecodeString(it.SHA256); err == nil && len(raw) == 32 {
				sum = raw
			}
		}
		var lj any
		if it.Launchd != nil {
			lj = string(mustJSON(it.Launchd))
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO quarantine_items(quarantine_id,original_path,quarantined_path,dev,inode,size_bytes,mtime_ms,uid,mode,sha256,team_id,launchd_json,state)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'held')`,
			b.ID, it.Original, it.Quarantined, int64(it.Dev), int64(it.Inode), it.Size, it.MtimeMS, it.UID, it.Mode, sum, nullStr(it.TeamID), lj); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// markRestored sets items restored.
func (s *Set) markRestored(ctx context.Context, rowIDs []int64) error {
	if len(rowIDs) == 0 {
		return nil
	}
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now().UnixMilli()
	for _, id := range rowIDs {
		if _, err := tx.ExecContext(ctx, `UPDATE quarantine_items SET state='restored', restored_at=? WHERE id=? AND state='held'`, now, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// heldItem is a quarantine_items row that is still held.
type heldItem struct {
	RowID        int64        `json:"row_id"`
	QuarantineID string       `json:"quarantine_id"`
	Kind         string       `json:"kind"`
	Original     string       `json:"original"`
	Quarantined  string       `json:"quarantined"`
	Dev          uint64       `json:"dev"`
	Inode        uint64       `json:"inode"`
	UID          int          `json:"uid"` // owner when it was quarantined; -1 if unknown
	ManifestPath string       `json:"manifest_path,omitempty"`
	Launchd      *launchdInfo `json:"launchd,omitempty"`
}

// heldItems lists held items, optionally of one batch or one launchd label, in row order.
func (s *Set) heldItems(ctx context.Context, kind, qid, label string) ([]heldItem, error) {
	if s.d.DB == nil {
		return nil, fmt.Errorf("quarantine: no database")
	}
	q := `SELECT qi.id, q.id, q.kind, qi.original_path, qi.quarantined_path, COALESCE(qi.dev,0), COALESCE(qi.inode,0), COALESCE(qi.uid,-1), COALESCE(q.manifest_path,''), COALESCE(qi.launchd_json,'')
		FROM quarantine_items qi JOIN quarantine q ON q.id = qi.quarantine_id
		WHERE qi.state='held' AND q.purged_at IS NULL AND q.kind=?`
	args := []any{kind}
	if qid != "" {
		q += ` AND q.id=?`
		args = append(args, qid)
	}
	if label != "" {
		q += ` AND json_extract(qi.launchd_json,'$.label')=?`
		args = append(args, label)
	}
	q += ` ORDER BY qi.id LIMIT 200`
	rows, err := s.d.DB.R.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []heldItem
	for rows.Next() {
		var h heldItem
		var dev, ino int64
		var lj string
		if err := rows.Scan(&h.RowID, &h.QuarantineID, &h.Kind, &h.Original, &h.Quarantined, &dev, &ino, &h.UID, &h.ManifestPath, &lj); err != nil {
			return nil, err
		}
		h.Dev, h.Inode = uint64(dev), uint64(ino)
		if lj != "" {
			var li launchdInfo
			if json.Unmarshal([]byte(lj), &li) == nil {
				h.Launchd = &li
			}
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// restoredByCommander reports whether Commander put this file back from its quarantine.
func (s *Set) restoredByCommander(ctx context.Context, path string) bool {
	if s.d.DB == nil {
		return false
	}
	var one int
	err := s.d.DB.R.QueryRowContext(ctx, `SELECT 1 FROM quarantine_items WHERE original_path=? AND state='restored' LIMIT 1`, path).Scan(&one)
	return err == nil
}

// manifest is the user-owned JSON mirror of a privileged batch (§5.2).
type manifest struct {
	QuarantineID string  `json:"quarantine_id"`
	DirName      string  `json:"dir_name"`
	ApprovalID   string  `json:"approval_id,omitempty"`
	CreatedAt    string  `json:"created_at"`
	Reason       string  `json:"reason"`
	State        string  `json:"state"` // planned | done | partial
	Items        []qItem `json:"items"`
}

func (s *Set) manifestPath(qid string) string {
	return filepath.Join(s.o.UserRoot, "quarantine", "privileged", qid+".json")
}

// writeManifest writes the manifest atomically (temp file + rename), mode 0600.
func (s *Set) writeManifest(m manifest) (string, error) {
	p := s.manifestPath(m.QuarantineID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return p, nil
}

// fileSHA256 hashes a regular file Commander can read, up to 64 MiB; "" otherwise.
func fileSHA256(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<20 {
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// mirror maps an original path under LibraryRoot (or Home) to its place inside a quarantine
// folder, keeping the original layout so a person can restore by hand.
func (s *Set) mirror(q, orig string) string {
	switch {
	case within(orig, s.o.LibraryRoot):
		return filepath.Join(q, "Library", strings.TrimPrefix(orig, s.o.LibraryRoot))
	case within(orig, s.o.Home):
		return filepath.Join(q, strings.TrimPrefix(orig, s.o.Home))
	}
	return filepath.Join(q, orig)
}

var _ = sql.ErrNoRows
