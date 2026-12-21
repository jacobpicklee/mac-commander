// Package storage is the storage analysis: volumes, reclaimable categories and scans
// (docs/spec/observe.md §7). It implements app.StorageSource. It only measures and reports;
// cleaning is done elsewhere, inside the policy engine.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/sysutil"
)

// ErrUnknownCategory is returned by Reclaimable for an id that is not in observe.md §7.1.
var ErrUnknownCategory = errors.New("unknown category")

// Analyzer measures reclaimable space and serves the Storage page.
type Analyzer struct {
	d app.Deps

	// StartDelay is how long Run waits before the first scan. Interval is the rescan period.
	StartDelay, Interval time.Duration
	// SkipProtectedFolders skips probes that can raise a TCC prompt (Downloads).
	SkipProtectedFolders bool
	// Only, when set, limits a scan to these category ids (tests and on-demand scans).
	Only []string

	mu       sync.Mutex
	running  bool
	lastReq  time.Time
	req      chan bool // true = force fresh measurements
	volCache struct {
		at   time.Time
		vols []volume
		snap []snapshot
	}
}

// New builds the analyzer. It does no I/O.
func New(d app.Deps) (*Analyzer, error) {
	return &Analyzer{d: d, StartDelay: 90 * time.Second, Interval: 6 * time.Hour, req: make(chan bool, 1)}, nil
}

func (a *Analyzer) now() time.Time {
	if a.d.Now != nil {
		return a.d.Now()
	}
	return time.Now()
}

func (a *Analyzer) underPressure() bool {
	if a.d.State == nil {
		return false
	}
	m := a.d.State.Metrics()
	if m == nil {
		return false
	}
	return m.Thermal == "serious" || m.Thermal == "critical" || m.Mem.Pressure == "warn" || m.Mem.Pressure == "critical"
}

// Run scans at most every Interval (6 h), or when RequestScan is called.
func (a *Analyzer) Run(ctx context.Context) error {
	var last time.Time
	var ms sql.NullInt64
	if err := a.d.DB.R.QueryRowContext(ctx, `SELECT MAX(started_at) FROM storage_scans WHERE kind='reclaimable' AND state='complete'`).Scan(&ms); err == nil && ms.Valid {
		last = time.UnixMilli(ms.Int64)
	}
	first := a.StartDelay
	if due := last.Add(a.Interval).Sub(a.now()); due > first {
		first = due
	}
	timer := time.NewTimer(first)
	defer timer.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			return nil
		case force = <-a.req:
		case <-timer.C:
		}
		if _, err := a.Scan(ctx, force); err != nil && ctx.Err() == nil {
			a.d.Log.Warn("storage scan", "err", err)
		}
		timer.Reset(a.Interval)
	}
}

// RequestScan asks Run for a fresh scan now. It returns false when one is queued or the last
// request was under a minute ago.
func (a *Analyzer) RequestScan() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running || a.now().Sub(a.lastReq) < time.Minute {
		return false
	}
	a.lastReq = a.now()
	select {
	case a.req <- true:
		return true
	default:
		return false
	}
}

// Scan runs one reclaimable scan and returns its scan id. force bypasses the size cache.
func (a *Analyzer) Scan(ctx context.Context, force bool) (int64, error) {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return 0, errors.New("a scan is already running")
	}
	a.running = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.running = false; a.mu.Unlock() }()

	start := a.now()
	var free sql.NullInt64
	var st syscall.Statfs_t
	if syscall.Statfs("/System/Volumes/Data", &st) == nil {
		free = sql.NullInt64{Int64: int64(st.Bavail) * int64(st.Bsize), Valid: true}
	}
	res, err := a.d.DB.W.ExecContext(ctx, `INSERT INTO storage_scans(kind,state,started_at,budget_s,free_before_bytes) VALUES('reclaimable','running',?,?,?)`,
		start.UnixMilli(), int(scanBudget.Seconds()), free)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	sctx, cancel := context.WithTimeout(ctx, scanBudget+10*time.Second)
	defer cancel()
	sc := &scan{a: a, ctx: sctx, id: id, home: a.d.Paths.Home, force: force, deadline: time.Now().Add(scanBudget),
		skip: skips(a.d.Paths.Home), measured: map[string]bool{}}
	sysutil.InBackground(sc.run) // background QoS thread, STO-05
	state := "complete"
	switch {
	case ctx.Err() != nil:
		state = "cancelled"
	case sc.paused:
		state = "paused"
	}
	_, err = a.d.DB.W.ExecContext(context.WithoutCancel(ctx), `UPDATE storage_scans SET state=?, finished_at=? WHERE id=?`, state, a.now().UnixMilli(), id)
	if err == nil {
		keep := a.d.Cfg.Retention.StorageScansKeep
		if keep < 3 {
			keep = 10
		}
		_, _ = a.d.DB.W.ExecContext(context.WithoutCancel(ctx), `DELETE FROM storage_scans WHERE kind='reclaimable' AND id NOT IN
			(SELECT id FROM storage_scans WHERE kind='reclaimable' ORDER BY started_at DESC LIMIT ?)`, keep)
	}
	return id, err
}

// ---- reading ----

type volume struct {
	Name      string   `json:"name"`
	Container string   `json:"container"`
	Total     int64    `json:"total"`
	Free      int64    `json:"free"`
	UsedPct   int      `json:"used_pct"`
	Trend7d   *string  `json:"trend_7d"`
	Volumes   []subvol `json:"volumes,omitempty"`
}

type subvol struct {
	Name  string   `json:"name"`
	Roles []string `json:"roles,omitempty"`
	Used  int64    `json:"used"`
}

type snapshot struct {
	Date  string `json:"date"`
	Bytes int64  `json:"bytes"`
}

// volumesAndSnapshots reads `diskutil apfs list -plist` and `tmutil listlocalsnapshots /`,
// cached for a minute (§3.2 storage section).
func (a *Analyzer) volumesAndSnapshots(ctx context.Context) ([]volume, []snapshot) {
	a.mu.Lock()
	if a.now().Sub(a.volCache.at) < time.Minute && a.volCache.vols != nil {
		v, s := a.volCache.vols, a.volCache.snap
		a.mu.Unlock()
		return v, s
	}
	a.mu.Unlock()
	vols := parseAPFS(sysutil.Run(ctx, sysutil.Cmd{Name: "/usr/sbin/diskutil", Args: []string{"apfs", "list", "-plist"}, Timeout: 10 * time.Second, Normal: true}).Out)
	if len(vols) == 0 { // fall back to statfs on the Data volume
		var st syscall.Statfs_t
		if syscall.Statfs("/System/Volumes/Data", &st) == nil {
			total := int64(st.Blocks) * int64(st.Bsize)
			free := int64(st.Bavail) * int64(st.Bsize)
			vols = []volume{{Name: "Data", Total: total, Free: free, UsedPct: pct(total, free)}}
		}
	}
	var snaps []snapshot
	r := sysutil.Run(ctx, sysutil.Cmd{Name: "/usr/bin/tmutil", Args: []string{"listlocalsnapshots", "/"}, Timeout: 10 * time.Second})
	for _, ln := range strings.Split(string(r.Out), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "com.apple.TimeMachine.") {
			d := strings.TrimSuffix(strings.TrimPrefix(ln, "com.apple.TimeMachine."), ".local")
			if len(d) >= 10 {
				d = d[:10]
			}
			snaps = append(snaps, snapshot{Date: d}) // sizes need root
		}
	}
	sort.SliceStable(vols, func(i, j int) bool { return vols[i].Total > vols[j].Total }) // the main container first
	a.mu.Lock()
	a.volCache.at, a.volCache.vols, a.volCache.snap = a.now(), vols, snaps
	a.mu.Unlock()
	return vols, snaps
}

func pct(total, free int64) int {
	if total <= 0 {
		return 0
	}
	return int((total-free)*100/total + 0)
}

func parseAPFS(b []byte) []volume {
	m, err := sysutil.ParsePlistDict(b)
	if err != nil {
		return nil
	}
	var out []volume
	for _, c := range sysutil.Arr(m, "Containers") {
		cm, _ := c.(map[string]any)
		if cm == nil {
			continue
		}
		v := volume{Container: sysutil.Str(cm, "ContainerReference"), Total: sysutil.Int(cm, "CapacityCeiling"), Free: sysutil.Int(cm, "CapacityFree")}
		for _, x := range sysutil.Arr(cm, "Volumes") {
			vm, _ := x.(map[string]any)
			if vm == nil {
				continue
			}
			sv := subvol{Name: sysutil.Str(vm, "Name"), Used: sysutil.Int(vm, "CapacityInUse")}
			for _, r := range sysutil.Arr(vm, "Roles") {
				if s, ok := r.(string); ok {
					sv.Roles = append(sv.Roles, s)
				}
			}
			v.Volumes = append(v.Volumes, sv)
			if v.Name == "" || hasRole(sv.Roles, "Data") {
				v.Name = sv.Name
			}
		}
		v.UsedPct = pct(v.Total, v.Free)
		out = append(out, v)
	}
	return out
}

func hasRole(roles []string, r string) bool {
	for _, x := range roles {
		if x == r {
			return true
		}
	}
	return false
}

type scanRef struct {
	ID       int64
	State    string
	Started  int64
	Finished sql.NullInt64
}

func (a *Analyzer) latestScan(ctx context.Context) (scanRef, bool) {
	var s scanRef
	err := a.d.DB.R.QueryRowContext(ctx, `SELECT id, state, started_at, finished_at FROM storage_scans WHERE kind='reclaimable' AND state IN ('complete','paused') ORDER BY started_at DESC LIMIT 1`).
		Scan(&s.ID, &s.State, &s.Started, &s.Finished)
	return s, err == nil
}

type reclaimEntry struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Bytes       int64    `json:"bytes"`
	Items       int      `json:"items"`
	Tier        *string  `json:"tier"`
	Sample      []string `json:"sample"`
	Regenerates bool     `json:"regenerates"`
	Blocked     *string  `json:"blocked"`
	Gated       bool     `json:"gated"`
	Unavailable string   `json:"unavailable,omitempty"`
	Partial     bool     `json:"partial,omitempty"`
}

// Overview returns GET /api/storage (dashboard.md §11.3).
func (a *Analyzer) Overview(ctx context.Context) (json.RawMessage, error) {
	vols, snaps := a.volumesAndSnapshots(ctx)
	if vols == nil {
		vols = []volume{}
	}
	if snaps == nil {
		snaps = []snapshot{}
	}
	out := struct {
		Volumes     []volume       `json:"volumes"`
		Reclaimable []reclaimEntry `json:"reclaimable"`
		Quarantine  map[string]any `json:"quarantine"`
		Snapshots   []snapshot     `json:"snapshots"`
		SystemData  map[string]any `json:"system_data"`
		Scan        map[string]any `json:"scan"`
	}{Volumes: vols, Reclaimable: []reclaimEntry{}, Snapshots: snaps,
		Quarantine: map[string]any{"bytes": 0, "batches": 0, "notice": false},
		SystemData: map[string]any{"bytes": 0, "explained": []any{}}, Scan: map[string]any{}}
	a.mu.Lock()
	out.Scan["running"] = a.running
	a.mu.Unlock()
	sref, ok := a.latestScan(ctx)
	if !ok {
		out.Scan["last"] = nil
		return json.Marshal(out)
	}
	out.Scan["last"] = time.UnixMilli(sref.Started).UTC().Format(time.RFC3339)
	out.Scan["state"] = sref.State
	rows, err := a.d.DB.R.QueryContext(ctx, `SELECT category, path, bytes, COALESCE(denied,'') FROM storage_items WHERE scan_id=? ORDER BY category, bytes DESC`, sref.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byCat := map[string]*reclaimEntry{}
	var sysExplained []map[string]any
	var sysSum int64
	home := a.d.Paths.Home
	for rows.Next() {
		var cat, path, denied string
		var b int64
		if err := rows.Scan(&cat, &path, &b, &denied); err != nil {
			return nil, err
		}
		if cat == "system_data" {
			sysExplained = append(sysExplained, map[string]any{"name": strings.Replace(path, home, "~", 1), "bytes": b})
			sysSum += b
			continue
		}
		c := catByID[cat]
		if c == nil {
			continue
		}
		e := byCat[cat]
		if e == nil {
			e = &reclaimEntry{ID: cat, Name: c.Name, Regenerates: c.Regenerates, Gated: c.Gate, Sample: []string{}}
			if c.Tier != "" {
				t := c.Tier
				e.Tier = &t
			}
			byCat[cat] = e
		}
		if denied != "" {
			if e.Bytes == 0 {
				e.Unavailable = denied
			}
			continue
		}
		e.Bytes += b
		e.Items++
		if len(e.Sample) < 3 && b > 0 {
			e.Sample = append(e.Sample, strings.Replace(path, home, "~", 1))
		}
	}
	for _, c := range categories {
		if e := byCat[c.ID]; e != nil {
			out.Reclaimable = append(out.Reclaimable, *e)
		}
	}
	sort.SliceStable(out.Reclaimable, func(i, j int) bool { return out.Reclaimable[i].Bytes > out.Reclaimable[j].Bytes })
	if len(vols) > 0 {
		var dataUsed int64
		for _, v := range vols {
			for _, s := range v.Volumes {
				if hasRole(s.Roles, "Data") {
					dataUsed += s.Used
				}
			}
		}
		if dataUsed == 0 {
			dataUsed = vols[0].Total - vols[0].Free
		}
		sort.Slice(sysExplained, func(i, j int) bool { return sysExplained[i]["bytes"].(int64) > sysExplained[j]["bytes"].(int64) })
		if other := dataUsed - sysSum; other > 0 {
			sysExplained = append(sysExplained, map[string]any{"name": "Other (not measured without root)", "bytes": other})
		}
		out.SystemData = map[string]any{"bytes": dataUsed, "explained": sysExplained}
	}
	return json.Marshal(out)
}

// Reclaimable returns GET /api/storage/reclaimable/{id}.
func (a *Analyzer) Reclaimable(ctx context.Context, id string) (json.RawMessage, error) {
	c := catByID[id]
	if c == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnknownCategory, id)
	}
	type item struct {
		Path   string  `json:"path"`
		Bytes  int64   `json:"bytes"`
		Files  int64   `json:"files,omitempty"`
		MTime  *string `json:"mtime"`
		Tier   *string `json:"clean_tier"`
		Denied string  `json:"denied,omitempty"`
	}
	out := struct {
		Items []item  `json:"items"`
		Next  *string `json:"next"`
	}{Items: []item{}}
	sref, ok := a.latestScan(ctx)
	if !ok {
		return json.Marshal(out)
	}
	rows, err := a.d.DB.R.QueryContext(ctx, `SELECT path, bytes, files, mtime_ms, clean_tier, COALESCE(denied,'') FROM storage_items WHERE scan_id=? AND category=? ORDER BY bytes DESC LIMIT 500`, sref.ID, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var it item
		var mt sql.NullInt64
		var tier sql.NullString
		if err := rows.Scan(&it.Path, &it.Bytes, &it.Files, &mt, &tier, &it.Denied); err != nil {
			return nil, err
		}
		if mt.Valid {
			s := time.UnixMilli(mt.Int64).UTC().Format(time.RFC3339)
			it.MTime = &s
		}
		if tier.Valid {
			it.Tier = &tier.String
		}
		out.Items = append(out.Items, it)
	}
	return json.Marshal(out)
}

var _ = os.Getenv
