package protected

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"maccommander/internal/app"
)

// Persistence (data.md §3.6, protected_entries). Durable members and the owner's decisions
// are stored; processes, runtime dependencies and toolchains are live state and never are.
// Rows are written only when an entry changed, and last_seen_at is refreshed at most every
// 10 minutes. After a restart the stored rows stand in as the last known set until the first
// pass has finished.

const lastSeenEvery = 10 * time.Minute
const expireAfter = time.Hour

type manualRow struct {
	ID      int64
	Kind    string // bundle | path | launch_label
	Key     string
	Created time.Time
}

func (r manualRow) member(home string) *member {
	return &member{Why: WhyManual, Source: WhyManual, Kind: r.Kind, Name: clean(r.Key, home, 96), Ref: r.Key,
		Reason: "you added it to the protected set", Strength: "manual", ID: r.ID, Removable: true, Confirmed: true}
}

type suggRow struct {
	ID       int64
	Decision string // none | confirmed | ignored
}

type persistedInfo struct {
	hash string
	at   time.Time
}

// row is one stored entry as loaded at start.
type row struct {
	id                                    int64
	origin, kind, key, strength, decision string
	reason                                string
	evidence                              string
	since, last                           int64
}

type durable struct {
	kind, key, strength, reason string
	evidence                    []string
}

func (s *Set) loadRows(ctx context.Context) error {
	if s.d.DB == nil {
		return nil
	}
	rs, err := s.d.DB.R.QueryContext(ctx, `SELECT id, origin, kind, key, strength, decision, reason, COALESCE(evidence_json,''), since_at, last_seen_at FROM protected_entries`)
	if err != nil {
		return err
	}
	defer rs.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for rs.Next() {
		var r row
		if err := rs.Scan(&r.id, &r.origin, &r.kind, &r.key, &r.strength, &r.decision, &r.reason, &r.evidence, &r.since, &r.last); err != nil {
			return err
		}
		switch r.origin {
		case "manual":
			s.manual = append(s.manual, manualRow{ID: r.id, Kind: r.kind, Key: r.key, Created: time.UnixMilli(r.since)})
		case "suggested":
			s.suggRows[r.kind+"\x00"+r.key] = suggRow{ID: r.id, Decision: r.decision}
		case "computed":
			s.loadedRows = append(s.loadedRows, r)
			s.compIDs[r.kind+"\x00"+r.key] = r.id
		}
	}
	s.syncManualBundlesLocked()
	return rs.Err()
}

func (s *Set) syncManualBundlesLocked() {
	s.manualBundles = map[string]*member{}
	for _, mr := range s.manual {
		if mr.Kind == "bundle" {
			s.manualBundles[strings.ToLower(mr.Key)] = mr.member(s.home)
		}
	}
}

// addLoadedRows puts the stored computed rows (and the T3 folders themselves) into a snapshot
// built before the first pass, so protection holds right after a start.
func (s *Set) addLoadedRows(sn *snapshot, all *[]*member, addPath func(string, *member), addLabel func(string, *member)) {
	if s.d.Cfg == nil || s.d.Cfg.Policy.ProtectT3Projects {
		for _, t := range []string{filepath.Join(s.home, ".t3"), filepath.Join(s.home, ".compainy")} {
			m := &member{Why: WhyT3Tree, Source: WhyT3Tree, Kind: "path", Name: filepath.Base(t), Ref: t, Reason: "everything under " + clean(t, s.home, 128) + " is protected", Strength: "rule"}
			addPath(t, m)
			*all = append(*all, m)
		}
		m := &member{Why: WhyT3Tree, Source: WhyT3Tree, Kind: "launch_label", Name: "com.t3tools.t3code.service", Ref: "com.t3tools.t3code.service", Reason: "T3 Code launch agent", Strength: "rule"}
		addLabel(m.Ref, m)
		*all = append(*all, m)
	}
	for _, r := range s.loadedRows {
		m := &member{Why: WhyT3Tree, Source: WhyT3Tree, Kind: "path", Name: clean(filepath.Base(r.key), s.home, 96), Ref: r.key, Reason: r.reason, Strength: r.strength, ID: r.id}
		switch r.kind {
		case "project":
			m.Source = "t3_project"
			addPath(r.key, m)
		case "worktree":
			m.Source = "t3_worktree"
			addPath(r.key, m)
		case "binary", "path":
			m.Why, m.Source = WhyInstalled, WhyInstalled
			addPath(r.key, m)
		case "launch_label":
			m.Why, m.Source, m.Kind, m.Name = WhyInstalled, WhyInstalled, "launch_label", clean(r.key, s.home, 96)
			addLabel(r.key, m)
		default:
			continue
		}
		*all = append(*all, m)
	}
}

// durables lists what a filesystem pass found that is worth keeping.
func durables(fs *fsResult) []durable {
	var out []durable
	seen := map[string]bool{}
	add := func(d durable) {
		if k := d.kind + "\x00" + d.key; !seen[k] {
			seen[k] = true
			out = append(out, d)
		}
	}
	for _, t := range fs.trees {
		if real := realOrSame(t); real == t {
			add(durable{kind: "t3", key: t, strength: "rule", reason: "T3 or compAIny folder: everything under it is protected"})
		}
	}
	for _, r := range fs.roots {
		kind, reason := "project", "T3 project"
		if r.Kind == "worktree" {
			kind, reason = "worktree", "T3 worktree of the "+r.Project+" project"
		}
		add(durable{kind: kind, key: r.Real, strength: "rule", reason: reason})
	}
	for _, l := range fs.labels {
		add(durable{kind: "launch_label", key: l.Label, strength: l.Strength, reason: l.Reason})
	}
	for _, b := range fs.builds {
		add(durable{kind: "binary", key: b.Real, strength: b.Strength, reason: b.Reason, evidence: evidenceOf(b.Hash)})
	}
	return out
}

func (s *Set) persist(ctx context.Context, fs *fsResult) error {
	if s.d.DB == nil {
		return nil
	}
	now := s.now()
	ms := now.UnixMilli()
	ds := durables(fs)
	type pending struct {
		d durable
		k string
		h string
	}
	var todo []pending
	for _, d := range ds {
		ev, _ := json.Marshal(d.evidence)
		h := d.strength + "|" + d.reason + "|" + string(ev)
		k := "computed\x00" + d.kind + "\x00" + d.key
		if p, ok := s.persisted[k]; ok && p.hash == h && now.Sub(p.at) < lastSeenEvery {
			continue
		}
		todo = append(todo, pending{d, k, h})
	}
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	up, err := tx.PrepareContext(ctx, `INSERT INTO protected_entries (origin, kind, key, strength, decision, reason, evidence_json, since_at, last_seen_at)
		VALUES ('computed', ?, ?, ?, 'none', ?, ?, ?, ?)
		ON CONFLICT (kind, key, origin) DO UPDATE SET strength = excluded.strength, reason = excluded.reason,
		  evidence_json = excluded.evidence_json, last_seen_at = excluded.last_seen_at`)
	if err != nil {
		return err
	}
	defer up.Close()
	for _, p := range todo {
		var ev any
		if len(p.d.evidence) > 0 {
			b, _ := json.Marshal(p.d.evidence)
			ev = string(b)
		}
		if _, err := up.ExecContext(ctx, p.d.kind, p.d.key, p.d.strength, p.d.reason, ev, ms, ms); err != nil {
			return err
		}
	}
	// Suggestions keep the owner's decision: only the text and last_seen_at are refreshed.
	sg, err := tx.PrepareContext(ctx, `INSERT INTO protected_entries (origin, kind, key, strength, decision, reason, evidence_json, since_at, last_seen_at)
		VALUES ('suggested', ?, ?, 'suggested', 'none', ?, ?, ?, ?)
		ON CONFLICT (kind, key, origin) DO UPDATE SET reason = excluded.reason, evidence_json = excluded.evidence_json, last_seen_at = excluded.last_seen_at`)
	if err != nil {
		return err
	}
	defer sg.Close()
	for _, x := range fs.sugg {
		var ev any
		if len(x.Evidence) > 0 {
			b, _ := json.Marshal(x.Evidence)
			ev = string(b)
		}
		if _, err := sg.ExecContext(ctx, x.Kind, x.Key, x.Reason, ev, ms, ms); err != nil {
			return err
		}
	}
	// Entries that stopped being found expire after an hour; owner decisions stay.
	cut := now.Add(-expireAfter).UnixMilli()
	if _, err := tx.ExecContext(ctx, `DELETE FROM protected_entries WHERE origin = 'computed' AND last_seen_at < ?`, cut); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM protected_entries WHERE origin = 'suggested' AND decision = 'none' AND last_seen_at < ?`, cut); err != nil {
		return err
	}
	rs, err := tx.QueryContext(ctx, `SELECT id, origin, kind, key, decision FROM protected_entries WHERE origin IN ('suggested','computed')`)
	if err != nil {
		return err
	}
	rows := map[string]suggRow{}
	comp := map[string]int64{}
	for rs.Next() {
		var id int64
		var origin, kind, key, dec string
		if err := rs.Scan(&id, &origin, &kind, &key, &dec); err != nil {
			rs.Close()
			return err
		}
		if origin == "computed" {
			comp[kind+"\x00"+key] = id
		} else {
			rows[kind+"\x00"+key] = suggRow{ID: id, Decision: dec}
		}
	}
	rs.Close()
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, p := range todo {
		s.persisted[p.k] = persistedInfo{hash: p.h, at: now}
	}
	s.mu.Lock()
	s.suggRows = rows
	s.compIDs = comp
	for _, x := range fs.sugg {
		r := rows[x.Kind+"\x00"+x.Key]
		x.ID, x.Decision = r.ID, r.Decision
	}
	s.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------- owner edits

var (
	bundleRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,254}$`)
	labelRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{1,254}$`)
)

func validation(msg string) *app.ActionError {
	return &app.ActionError{Code: "validation", Message: msg}
}

// normalizeManual validates one manual entry and returns the stored key.
func (s *Set) normalizeManual(kind, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch kind {
	case "bundle":
		if !bundleRe.MatchString(value) {
			return "", validation("That is not a bundle id (letters, digits, dots and dashes).")
		}
		return value, nil
	case "launch_label":
		if !labelRe.MatchString(value) {
			return "", validation("That is not a launchd label.")
		}
		return value, nil
	case "path":
		p := s.expand(value)
		if !filepath.IsAbs(p) || len(p) > 1024 || strings.ContainsAny(p, "\x00\n\r") {
			return "", validation("Give an absolute path.")
		}
		p = realOrSame(filepath.Clean(p))
		if p == "/" || p == s.home || strings.HasPrefix(s.home, p+"/") {
			return "", validation("That folder is too broad to protect as one entry.")
		}
		return p, nil
	}
	return "", validation("The kind must be bundle, path or launch_label.")
}

// AddManual protects one more thing (dashboard Protected page). More protection is always
// allowed; the entry is stored and the set rebuilt before it returns.
func (s *Set) AddManual(ctx context.Context, kind, value string) (json.RawMessage, error) {
	key, err := s.normalizeManual(kind, value)
	if err != nil {
		return nil, err
	}
	if s.d.DB == nil {
		return nil, validation("No database.")
	}
	ms := s.now().UnixMilli()
	if _, err := s.d.DB.W.ExecContext(ctx, `INSERT INTO protected_entries (origin, kind, key, strength, decision, reason, since_at, last_seen_at, created_by)
		VALUES ('manual', ?, ?, 'manual', 'none', 'Added by you', ?, ?, 'dashboard')
		ON CONFLICT (kind, key, origin) DO UPDATE SET last_seen_at = excluded.last_seen_at`, kind, key, ms, ms); err != nil {
		return nil, err
	}
	var id int64
	if err := s.d.DB.W.QueryRowContext(ctx, `SELECT id FROM protected_entries WHERE origin='manual' AND kind=? AND key=?`, kind, key).Scan(&id); err != nil {
		return nil, err
	}
	s.mu.Lock()
	replaced := false
	for i := range s.manual {
		if s.manual[i].ID == id {
			replaced = true
		}
	}
	if !replaced {
		s.manual = append(s.manual, manualRow{ID: id, Kind: kind, Key: key, Created: time.UnixMilli(ms)})
	}
	s.syncManualBundlesLocked()
	s.rebuildLocked(ctx, false)
	s.mu.Unlock()
	return json.Marshal(s.entryJSON(s.snap.Load(), manualRow{ID: id, Kind: kind, Key: key}.member(s.home)))
}

// RemoveManual deletes a manual entry. Computed entries cannot be removed (ActionError
// "protected"): the set is computed.
func (s *Set) RemoveManual(ctx context.Context, id int64) error {
	if s.d.DB == nil {
		return validation("No database.")
	}
	res, err := s.d.DB.W.ExecContext(ctx, `DELETE FROM protected_entries WHERE id = ? AND origin = 'manual'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var one int
		err := s.d.DB.R.QueryRowContext(ctx, `SELECT 1 FROM protected_entries WHERE id = ?`, id).Scan(&one)
		if err == nil {
			return &app.ActionError{Code: "protected", Message: "Computed entries cannot be removed. Only manual entries can."}
		}
		return &app.ActionError{Code: "not_found", Message: "No such entry."}
	}
	s.mu.Lock()
	kept := s.manual[:0]
	for _, m := range s.manual {
		if m.ID != id {
			kept = append(kept, m)
		}
	}
	s.manual = kept
	s.syncManualBundlesLocked()
	s.rebuildLocked(ctx, false)
	s.mu.Unlock()
	return nil
}

// SetLinkDecision confirms (protects from now on) or ignores (never shown again) a suggested
// link.
func (s *Set) SetLinkDecision(ctx context.Context, id int64, decision string) (json.RawMessage, error) {
	var dec string
	switch decision {
	case "confirm":
		dec = "confirmed"
	case "ignore":
		dec = "ignored"
	default:
		return nil, validation("The decision must be confirm or ignore.")
	}
	if s.d.DB == nil {
		return nil, validation("No database.")
	}
	var kind, key string
	err := s.d.DB.W.QueryRowContext(ctx, `SELECT kind, key FROM protected_entries WHERE id = ? AND origin = 'suggested'`, id).Scan(&kind, &key)
	if err == sql.ErrNoRows {
		return nil, &app.ActionError{Code: "not_found", Message: "No such suggestion."}
	} else if err != nil {
		return nil, err
	}
	if _, err := s.d.DB.W.ExecContext(ctx, `UPDATE protected_entries SET decision = ?, last_seen_at = ? WHERE id = ?`, dec, s.now().UnixMilli(), id); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.suggRows[kind+"\x00"+key] = suggRow{ID: id, Decision: dec}
	s.rebuildLocked(ctx, false)
	sn := s.snap.Load()
	s.mu.Unlock()
	out := map[string]any{"id": id, "decision": dec, "kind": kind, "ref": clean(key, s.home, 256), "confirmed": dec == "confirmed"}
	for _, m := range sn.members {
		if m.ID == id {
			return json.Marshal(s.entryJSON(sn, m))
		}
	}
	return json.Marshal(out)
}
