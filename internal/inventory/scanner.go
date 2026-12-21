// Package inventory is the inventory sections and change detection (docs/spec/observe.md §3)
// and the orphaned-leftovers detector (§4). It implements app.InventorySource.
package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"maccommander/internal/app"
)

// ErrUnknownSection is returned for a section name that does not exist (HTTP 404).
var ErrUnknownSection = errors.New("unknown section")

// ErrTooSoon is returned by Refresh when the section was refreshed less than a minute ago
// (HTTP 429, dashboard.md §11.3).
var ErrTooSoon = errors.New("refreshed less than 60 s ago")

// unavailableErr marks a section that cannot be collected, with the reason shown to the user.
type unavailableErr struct{ reason string }

func (e *unavailableErr) Error() string { return "unavailable: " + e.reason }

func unavailable(reason string) error { return &unavailableErr{reason} }

// section is one inventory section (observe.md §3.2).
type section struct {
	name    string
	every   time.Duration
	timeout time.Duration
	rules   diffRules
	collect func(ctx context.Context, s *Scanner) (any, error)
	// watch lists folders whose mtime change schedules a rescan 2 s later (IV-08).
	watch func(s *Scanner) []string
	// typeOf names the change type shown in the feed, e.g. "startup_item".
	noEvents bool
}

// Scanner runs the sections on their cadences and serves them.
type Scanner struct {
	d   app.Deps
	log interface{ Warn(string, ...any) }

	secs  []*section
	byKey map[string]*section

	mu      sync.Mutex // guards the fields below
	lastRun map[string]time.Time
	lastReq map[string]time.Time
	due     map[string]time.Time // forced-due times (watch, refresh requests)
	wmtime  map[string]int64
	idx     *installedIndex
	csCache map[string]codesignInfo
	runMu   sync.Mutex // serializes collectors
	reqs    chan string

	// StartDelay is how long Run waits before the first scheduled pass.
	StartDelay time.Duration
}

// New builds the scanner. It does no I/O.
func New(d app.Deps) (*Scanner, error) {
	s := &Scanner{
		d: d, log: d.Log,
		lastRun: map[string]time.Time{}, lastReq: map[string]time.Time{}, due: map[string]time.Time{},
		wmtime: map[string]int64{}, csCache: map[string]codesignInfo{},
		reqs: make(chan string, 16), StartDelay: 20 * time.Second,
	}
	s.secs = s.buildSections()
	s.byKey = make(map[string]*section, len(s.secs))
	for _, sec := range s.secs {
		s.byKey[sec.name] = sec
	}
	return s, nil
}

func (s *Scanner) now() time.Time {
	if s.d.Now != nil {
		return s.d.Now()
	}
	return time.Now()
}

// Sections lists the section names in display order.
func (s *Scanner) Sections() []string {
	out := make([]string, len(s.secs))
	for i, sec := range s.secs {
		out[i] = sec.name
	}
	return out
}

// Run collects each section when it is due and answers refresh requests. It blocks until ctx ends.
func (s *Scanner) Run(ctx context.Context) error {
	// A restart must not rescan everything: start each clock at the newest stored snapshot.
	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT section, MAX(ts) FROM inventory_snapshots GROUP BY section`)
	if err == nil {
		for rows.Next() {
			var n string
			var ts int64
			if rows.Scan(&n, &ts) == nil {
				s.mu.Lock()
				s.lastRun[n] = time.UnixMilli(ts)
				s.mu.Unlock()
			}
		}
		rows.Close()
	}
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(s.StartDelay):
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		s.runDue(ctx, false)
		select {
		case <-ctx.Done():
			return nil
		case name := <-s.reqs:
			if sec := s.byKey[name]; sec != nil {
				s.collectAndStore(ctx, sec)
			}
		case <-tick.C:
		}
	}
}

func (s *Scanner) underPressure() bool {
	m := s.d.State.Metrics()
	if m == nil {
		return false
	}
	return m.Thermal == "serious" || m.Thermal == "critical" || m.Mem.Pressure == "warn" || m.Mem.Pressure == "critical"
}

// runDue collects the sections whose cadence has elapsed or that were marked due.
func (s *Scanner) runDue(ctx context.Context, force bool) {
	s.checkWatches()
	now := s.now()
	for _, sec := range s.secs {
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		last, ran := s.lastRun[sec.name]
		forced, hasForced := s.due[sec.name]
		s.mu.Unlock()
		isDue := force || !ran || now.Sub(last) >= sec.every || (hasForced && !now.Before(forced))
		if !isDue {
			continue
		}
		if !force && !hasForced && ran && s.underPressure() { // IV-03: keep the previous snapshot
			continue
		}
		s.collectAndStore(ctx, sec)
	}
}

// checkWatches notices changed plist and app folders and schedules a rescan 2 s later (IV-08).
func (s *Scanner) checkWatches() {
	for _, sec := range s.secs {
		if sec.watch == nil {
			continue
		}
		for _, dir := range sec.watch(s) {
			fi, err := os.Stat(dir)
			if err != nil {
				continue
			}
			m := fi.ModTime().UnixNano()
			s.mu.Lock()
			old, seen := s.wmtime[dir]
			s.wmtime[dir] = m
			if seen && old != m {
				s.due[sec.name] = s.now().Add(2 * time.Second)
			}
			s.mu.Unlock()
		}
	}
}

// CollectNow runs one section synchronously (used by Refresh requests and tests).
func (s *Scanner) CollectNow(ctx context.Context, name string) error {
	sec := s.byKey[name]
	if sec == nil {
		return ErrUnknownSection
	}
	s.collectAndStore(ctx, sec)
	return nil
}

// Refresh queues a collection of name; the dashboard polls the section afterwards.
func (s *Scanner) Refresh(ctx context.Context, name string) error {
	if s.byKey[name] == nil {
		return ErrUnknownSection
	}
	s.mu.Lock()
	if t, ok := s.lastReq[name]; ok && s.now().Sub(t) < time.Minute {
		s.mu.Unlock()
		return ErrTooSoon
	}
	s.lastReq[name] = s.now()
	s.mu.Unlock()
	select {
	case s.reqs <- name:
	default:
	}
	return nil
}

func (s *Scanner) collectAndStore(ctx context.Context, sec *section) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, sec.timeout)
	defer cancel()
	start := s.now()
	v, err := sec.collect(cctx, s)
	s.mu.Lock()
	s.lastRun[sec.name] = start
	delete(s.due, sec.name)
	s.mu.Unlock()
	items := []item{}
	status, missing := "ok", ""
	if err != nil {
		var ue *unavailableErr
		switch {
		case errors.As(err, &ue):
			status, missing = "unavailable", ue.reason
		case errors.Is(err, context.DeadlineExceeded) || cctx.Err() == context.DeadlineExceeded:
			status, missing = "unavailable", "timed out: permission prompt may be pending"
		case ctx.Err() != nil:
			return
		default:
			status, missing = "unavailable", err.Error()
		}
	} else if v != nil {
		items, err = toItems(v)
		if err != nil {
			status, missing = "unavailable", "internal: "+err.Error()
		}
	}
	if sec.name == "leftovers" { // stored in its own table
		return
	}
	if err := s.store(ctx, sec, items, status, missing, start); err != nil && ctx.Err() == nil {
		s.log.Warn("inventory store", "section", sec.name, "err", err)
	}
}

// store writes the snapshot and the change rows for one collection (IV-01, IV-02).
func (s *Scanner) store(ctx context.Context, sec *section, items []item, status, missing string, at time.Time) error {
	nowMs := at.UnixMilli()
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var prevID, prevTS int64
	var prevStatus string
	haveRow := true
	err = tx.QueryRowContext(ctx, `SELECT id, ts, status FROM inventory_snapshots WHERE section=? ORDER BY ts DESC LIMIT 1`, sec.name).Scan(&prevID, &prevTS, &prevStatus)
	if errors.Is(err, sql.ErrNoRows) {
		haveRow = false
	} else if err != nil {
		return err
	}
	if nowMs <= prevTS {
		nowMs = prevTS + 1
	}

	if status != "ok" {
		h := sha256Sum("unavailable:" + missing)
		if haveRow && prevStatus == "unavailable" {
			var pm string
			_ = tx.QueryRowContext(ctx, `SELECT COALESCE(missing,'') FROM inventory_snapshots WHERE id=?`, prevID).Scan(&pm)
			if pm == missing && nowMs-prevTS < 24*3600*1000 {
				return nil
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO inventory_snapshots(section,ts,hash,status,missing,heartbeat,body) VALUES(?,?,?,?,?,0,NULL)`,
			sec.name, nowMs, h[:], status, missing); err != nil {
			return err
		}
		return tx.Commit()
	}

	body, hash, err := canonical(items, sec.rules.volatile)
	if err != nil {
		return err
	}
	// The newest snapshot that carries a body is the comparison baseline.
	var bID int64
	var bHash []byte
	var bBody sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT id, hash, body FROM inventory_snapshots WHERE section=? AND body IS NOT NULL ORDER BY ts DESC LIMIT 1`, sec.name).Scan(&bID, &bHash, &bBody)
	haveBody := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if haveBody && string(bHash) == string(hash[:]) {
		// Unchanged: refresh the volatile fields in place, keep one heartbeat row per day.
		if _, err := tx.ExecContext(ctx, `UPDATE inventory_snapshots SET body=? WHERE id=?`, string(body), bID); err != nil {
			return err
		}
		if prevStatus != "ok" || nowMs-prevTS >= 24*3600*1000 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO inventory_snapshots(section,ts,hash,status,heartbeat,body) VALUES(?,?,?,'ok',1,NULL)`,
				sec.name, nowMs, hash[:]); err != nil {
				return err
			}
		}
		return tx.Commit()
	}

	res, err := tx.ExecContext(ctx, `INSERT INTO inventory_snapshots(section,ts,hash,status,heartbeat,body) VALUES(?,?,?,'ok',0,?)`,
		sec.name, nowMs, hash[:], string(body))
	if err != nil {
		return err
	}
	snapID, _ := res.LastInsertId()
	var evs []change
	if haveBody && !sec.noEvents { // the first snapshot is the baseline and raises nothing (IV-02)
		var prev struct {
			Items []item `json:"items"`
		}
		if json.Unmarshal([]byte(bBody.String), &prev) == nil {
			evs = diffItems(prev.Items, items, sec.rules)
		}
	}
	for _, c := range evs {
		var before, after, fields any
		if c.Before != nil {
			b, _ := json.Marshal(c.Before)
			before = string(b)
		}
		if c.After != nil {
			b, _ := json.Marshal(c.After)
			after = string(b)
		}
		if c.Fields != nil {
			b, _ := json.Marshal(c.Fields)
			fields = string(b)
		}
		sec1 := 0
		if c.Security {
			sec1 = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO inventory_changes(section,ts,kind,key,before_json,after_json,fields_json,security,snapshot_id) VALUES(?,?,?,?,?,?,?,?,?)`,
			sec.name, nowMs, c.Kind, c.Key, before, after, fields, sec1, snapID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, c := range evs {
		s.d.Bus.Publish("inventory.change", map[string]any{
			"section": sec.name, "kind": c.Kind, "key": c.Key, "security": c.Security,
			"severity": severityOf(sec.name, c.Kind, c.Security), "summary": summary(sec.name, c.Kind, c.Key),
		})
	}
	return nil
}

func severityOf(section, kind string, security bool) string {
	switch {
	case security:
		return "crit"
	case section == "startup" && (kind == "added" || kind == "changed"):
		return "warn"
	}
	return "info"
}

func summary(section, kind, key string) string {
	noun := map[string]string{"startup": "startup item", "apps": "app", "ports": "listening port", "brew": "Homebrew package",
		"network": "network setting", "security": "security setting", "hardware": "hardware", "os": "OS", "extensions": "system extension",
		"leftovers": "leftover"}[section]
	if noun == "" {
		noun = section
	}
	verb := map[string]string{"added": "new", "removed": "removed", "changed": "changed"}[kind]
	if kind == "added" {
		return fmt.Sprintf("%s %s: %s", verb, noun, key)
	}
	return fmt.Sprintf("%s %s: %s", noun, verb, key)
}

// ---- reading ----

type sectionDoc struct {
	Section     string          `json:"section"`
	CollectedAt string          `json:"collected_at"`
	StaleAfter  string          `json:"stale_after"`
	Status      string          `json:"status"`
	Unavailable *unavailNeeds   `json:"unavailable,omitempty"`
	Items       json.RawMessage `json:"items"`
	Next        *string         `json:"next"`
}

type unavailNeeds struct {
	Needs string `json:"needs"`
}

// Section returns GET /api/inventory/{name} (dashboard.md §11.3).
func (s *Scanner) Section(ctx context.Context, name string) (json.RawMessage, error) {
	sec := s.byKey[name]
	if sec == nil {
		return nil, ErrUnknownSection
	}
	if name == "leftovers" {
		return s.leftoversDoc(ctx)
	}
	doc := sectionDoc{Section: name, Status: "unavailable", Items: json.RawMessage("[]"),
		Unavailable: &unavailNeeds{Needs: "not collected yet"}}
	var ts int64
	var status string
	var missing sql.NullString
	err := s.d.DB.R.QueryRowContext(ctx, `SELECT ts, status, missing FROM inventory_snapshots WHERE section=? ORDER BY ts DESC LIMIT 1`, name).Scan(&ts, &status, &missing)
	if errors.Is(err, sql.ErrNoRows) {
		return json.Marshal(doc)
	} else if err != nil {
		return nil, err
	}
	var body sql.NullString
	_ = s.d.DB.R.QueryRowContext(ctx, `SELECT body FROM inventory_snapshots WHERE section=? AND body IS NOT NULL ORDER BY ts DESC LIMIT 1`, name).Scan(&body)
	if body.Valid {
		var b struct {
			Items json.RawMessage `json:"items"`
		}
		if json.Unmarshal([]byte(body.String), &b) == nil && b.Items != nil {
			doc.Items = b.Items
		}
	}
	// A refresh that changed nothing only bumps the in-memory clock; show the later time.
	at := time.UnixMilli(ts)
	s.mu.Lock()
	if lr := s.lastRun[name]; lr.After(at) {
		at = lr
	}
	s.mu.Unlock()
	doc.CollectedAt = at.UTC().Format(time.RFC3339)
	doc.StaleAfter = at.Add(2 * sec.every).UTC().Format(time.RFC3339)
	doc.Status, doc.Unavailable = status, nil
	if status == "unavailable" {
		doc.Unavailable = &unavailNeeds{Needs: missing.String}
	} else if s.now().After(at.Add(2 * sec.every)) {
		doc.Status = "stale"
	}
	return json.Marshal(doc)
}

// Changes returns GET /api/inventory/changes: newest first, ts >= sinceMs.
func (s *Scanner) Changes(ctx context.Context, sinceMs int64, limit int) (json.RawMessage, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.d.DB.R.QueryContext(ctx, `SELECT id, section, ts, kind, key, security FROM inventory_changes WHERE ts >= ? ORDER BY ts DESC, id DESC LIMIT ?`, sinceMs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type row struct {
		ID       string `json:"id"`
		TS       string `json:"ts"`
		Type     string `json:"type"`
		Section  string `json:"section"`
		Summary  string `json:"summary"`
		Severity string `json:"severity"`
	}
	out := struct {
		Items []row   `json:"items"`
		Next  *string `json:"next"`
	}{Items: []row{}}
	for rows.Next() {
		var id, ts, sec1 int64
		var sec, kind, key string
		if err := rows.Scan(&id, &sec, &ts, &kind, &key, &sec1); err != nil {
			return nil, err
		}
		noun := map[string]string{"startup": "startup_item", "apps": "app", "ports": "listening_port", "brew": "brew_package"}[sec]
		if noun == "" {
			noun = sec
		}
		out.Items = append(out.Items, row{ID: fmt.Sprintf("ic_%d", id), TS: time.UnixMilli(ts).UTC().Format(time.RFC3339),
			Type: noun + "_" + kind, Section: sec, Summary: summary(sec, kind, key), Severity: severityOf(sec, kind, sec1 == 1)})
	}
	return json.Marshal(out)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
