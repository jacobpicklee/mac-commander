package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"maccommander/internal/sysutil"
)

// runLeftovers builds the owner universe, runs the detector and stores the result (OR-03).
func (s *Scanner) runLeftovers(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	home := s.d.Paths.Home
	ix := s.index(ctx)
	startup, _ := s.collectStartup(ctx)
	brewNames, _ := s.brewSnapshot(ctx)
	env := &loEnv{
		Home: home, SysLibrary: "/Library", SharedDirs: []string{"/Users/Shared"},
		AppFolders: []string{filepath.Join(home, "Applications"), "/Applications"},
		Now:        s.now(), Index: ix, Startup: startup,
		Binaries:     pathBinaries(home, brewNames),
		Receipts:     s.receipts(ctx),
		ProjectNames: projectNames(home),
	}
	_, err := os.Stat("/Applications/Xcode.app")
	env.XcodePresent = err == nil
	procs := runningExes(ctx)
	env.Running = func(dir string) bool {
		for _, p := range procs {
			if strings.HasPrefix(p, dir+"/") {
				return true
			}
		}
		return false
	}
	var found []Leftover
	sysutil.InBackground(func() {
		walk := func(p string) (int64, time.Time) {
			r, _ := sysutil.DirSize(ctx, p, sysutil.WalkOpt{Deadline: time.Now().Add(30 * time.Second), Skip: sensitiveSkips(home)})
			return r.Bytes, r.Newest
		}
		found = env.detect(ctx, walk)
	})
	if ctx.Err() != nil && len(found) == 0 {
		return ctx.Err()
	}
	for _, sk := range env.Skipped {
		s.d.Log.Debug("leftover vetoed", "why", sk)
	}
	return s.storeLeftovers(ctx, found)
}

// sensitiveSkips lists folders that are never descended into (SPEC §10.1).
func sensitiveSkips(home string) []string {
	lib := filepath.Join(home, "Library")
	return []string{filepath.Join(lib, "Mail"), filepath.Join(lib, "Messages"), filepath.Join(lib, "Safari"), filepath.Join(lib, "Keychains"),
		filepath.Join(lib, "Mobile Documents"), filepath.Join(lib, "CloudStorage"), filepath.Join(home, ".ssh"), filepath.Join(home, ".gnupg"),
		filepath.Join(lib, "Application Support", "1Password"), filepath.Join(lib, "Application Support", "Bitwarden"),
		filepath.Join(lib, "Group Containers", "2BUA8C4S2C.com.1password"), filepath.Join(lib, "Application Support", "Google", "Chrome"),
		filepath.Join(lib, "Application Support", "Firefox", "Profiles"), filepath.Join(lib, "Application Support", "BraveSoftware")}
}

func pathBinaries(home string, brewNames map[string]bool) map[string]bool {
	out := map[string]bool{}
	dirs := []string{"/opt/homebrew/bin", "/usr/local/bin", filepath.Join(home, ".local", "bin"), filepath.Join(home, ".cargo", "bin"),
		filepath.Join(home, ".bun", "bin"), filepath.Join(home, "go", "bin")}
	if g, err := filepath.Glob(filepath.Join(home, ".local", "share", "uv", "tools", "*", "bin")); err == nil {
		dirs = append(dirs, g...)
	}
	for _, d := range dirs {
		if ents, err := os.ReadDir(d); err == nil {
			for _, e := range ents {
				out[normalize(e.Name())] = true
			}
		}
	}
	for n := range brewNames {
		out[normalize(n)] = true
	}
	return out
}

func projectNames(home string) map[string]bool {
	out := map[string]bool{}
	for _, d := range []string{filepath.Join(home, ".t3", "projects")} {
		if ents, err := os.ReadDir(d); err == nil {
			for _, e := range ents {
				out[normalize(e.Name())] = true
			}
		}
	}
	return out
}

func runningExes(ctx context.Context) []string {
	r := run(ctx, 5*time.Second, "/bin/ps", "-axww", "-o", "comm=")
	var out []string
	for _, ln := range strings.Split(string(r.Out), "\n") {
		if ln = strings.TrimSpace(ln); strings.HasPrefix(ln, "/") {
			out = append(out, ln)
		}
	}
	return out
}

// receipts reads non-Apple package receipts and whether the apps they list still exist (§4.1).
func (s *Scanner) receipts(ctx context.Context) []receipt {
	r := run(ctx, 10*time.Second, "/usr/sbin/pkgutil", "--pkgs")
	var out []receipt
	n := 0
	for _, id := range strings.Fields(string(r.Out)) {
		if strings.HasPrefix(id, "com.apple.") || strings.HasPrefix(id, "com.microsoft.") && false {
			continue
		}
		if n++; n > 40 || ctx.Err() != nil {
			break
		}
		f := run(ctx, 10*time.Second, "/usr/sbin/pkgutil", "--files", id)
		rc := receipt{ID: id}
		any, missing := false, true
		for _, ln := range strings.Split(string(f.Out), "\n") {
			ln = strings.TrimSpace(ln)
			if !strings.HasSuffix(ln, ".app") || strings.Count(ln, "/") > 2 {
				continue
			}
			any = true
			rc.Apps = append(rc.Apps, "/"+ln)
			if fileExists("/" + ln) {
				missing = false
			}
		}
		if any {
			rc.AppsMissing = missing
			out = append(out, rc)
		}
	}
	return out
}

// ---- storage in the leftovers table ----

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Scanner) storeLeftovers(ctx context.Context, found []Leftover) error {
	nowMs := s.now().UnixMilli()
	tx, err := s.d.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	type old struct {
		state, conf string
	}
	prev := map[string]old{}
	rows, err := tx.QueryContext(ctx, `SELECT id, state, confidence FROM leftovers`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		var o old
		if err := rows.Scan(&id, &o.state, &o.conf); err != nil {
			rows.Close()
			return err
		}
		prev[id] = o
	}
	rows.Close()
	baseline := len(prev) == 0
	seen := map[string]bool{}
	var events []Leftover
	for _, l := range found {
		seen[l.ID] = true
		pj, _ := json.Marshal(l.Paths)
		ej, _ := json.Marshal(l.Evidence)
		o, existed := prev[l.ID]
		state := "active"
		if existed && o.state == "dismissed" {
			state = "dismissed"
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO leftovers(id,kind,owner,owner_name,paths_json,bytes,confidence,score,evidence_json,regenerable,user_data,privileged,state,first_seen_at,last_seen_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, owner=excluded.owner, owner_name=excluded.owner_name, paths_json=excluded.paths_json,
			bytes=excluded.bytes, confidence=excluded.confidence, score=excluded.score, evidence_json=excluded.evidence_json, regenerable=excluded.regenerable,
			user_data=excluded.user_data, privileged=excluded.privileged, state=?, last_seen_at=excluded.last_seen_at`,
			l.ID, l.Kind, l.Owner, l.OwnerName, string(pj), l.Bytes, l.Confidence, l.Score, string(ej), b2i(l.Regenerable), b2i(l.UserData), b2i(l.Privileged),
			state, nowMs, nowMs, state); err != nil {
			return err
		}
		if l.Confidence == "HIGH" && (!existed || o.conf != "HIGH") && !baseline {
			events = append(events, l)
		}
	}
	for id, o := range prev {
		if !seen[id] && o.state == "active" {
			if _, err := tx.ExecContext(ctx, `UPDATE leftovers SET state='gone', last_seen_at=? WHERE id=?`, nowMs, id); err != nil {
				return err
			}
		}
	}
	for _, l := range events {
		b, _ := json.Marshal(map[string]any{"owner": l.Owner, "kind": l.Kind, "bytes": l.Bytes, "score": l.Score})
		if _, err := tx.ExecContext(ctx, `INSERT INTO inventory_changes(section,ts,kind,key,after_json,security) VALUES('leftovers',?,'added',?,?,0)`, nowMs, l.ID, string(b)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, l := range events {
		s.d.Bus.Publish("inventory.change", map[string]any{"section": "leftovers", "kind": "added", "key": l.ID, "security": false, "severity": "info",
			"summary": "new leftover (HIGH): " + l.OwnerName})
	}
	return nil
}

// Leftovers returns the active results, HIGH first then by size.
func (s *Scanner) Leftovers(ctx context.Context, includeLow bool) ([]Leftover, error) {
	q := `SELECT id,kind,owner,owner_name,paths_json,bytes,confidence,score,evidence_json,regenerable,user_data,privileged FROM leftovers WHERE state='active'`
	if !includeLow {
		q += ` AND confidence IN ('HIGH','MEDIUM')`
	}
	rows, err := s.d.DB.R.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Leftover
	for rows.Next() {
		var l Leftover
		var pj, ej string
		var rg, ud, pv int
		var on sql.NullString
		if err := rows.Scan(&l.ID, &l.Kind, &l.Owner, &on, &pj, &l.Bytes, &l.Confidence, &l.Score, &ej, &rg, &ud, &pv); err != nil {
			return nil, err
		}
		l.OwnerName = on.String
		l.Regenerable, l.UserData, l.Privileged = rg == 1, ud == 1, pv == 1
		_ = json.Unmarshal([]byte(pj), &l.Paths)
		_ = json.Unmarshal([]byte(ej), &l.Evidence)
		(&loEnv{}).finish(&l)
		out = append(out, l)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return confRank(out[i].Confidence) > confRank(out[j].Confidence)
		}
		return out[i].Bytes > out[j].Bytes
	})
	return out, rows.Err()
}

func (s *Scanner) leftoversDoc(ctx context.Context) (json.RawMessage, error) {
	doc := sectionDoc{Section: "leftovers", Status: "ok", Items: json.RawMessage("[]")}
	var last sql.NullInt64
	_ = s.d.DB.R.QueryRowContext(ctx, `SELECT MAX(last_seen_at) FROM leftovers`).Scan(&last)
	ls, err := s.Leftovers(ctx, true)
	if err != nil {
		return nil, err
	}
	if !last.Valid {
		s.mu.Lock()
		lr, ran := s.lastRun["leftovers"]
		s.mu.Unlock()
		if !ran {
			doc.Status, doc.Unavailable = "unavailable", &unavailNeeds{Needs: "not collected yet"}
		} else {
			doc.CollectedAt = lr.UTC().Format(time.RFC3339)
		}
	} else {
		at := time.UnixMilli(last.Int64)
		s.mu.Lock()
		if lr := s.lastRun["leftovers"]; lr.After(at) {
			at = lr
		}
		s.mu.Unlock()
		doc.CollectedAt = at.UTC().Format(time.RFC3339)
		doc.StaleAfter = at.Add(14 * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	if ls == nil {
		ls = []Leftover{}
	}
	b, _ := json.Marshal(ls)
	doc.Items = b
	return json.Marshal(doc)
}
