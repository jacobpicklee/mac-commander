package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"

	"maccommander/internal/app"
	"maccommander/internal/state"
)

// builtins lists the M2 tools (T0 only).
func builtins(r *Registry) []*Tool {
	ts := []*Tool{
		r.systemSnapshot(), r.metricsHistory(), r.processesTop(), r.processInspect(),
		r.inventoryGet(), r.storageOverview(), r.storageReclaimable(), r.networkStatus(),
		r.memoryRead(), r.memoryWrite(), r.notifyUser(), r.approvalStatus(), r.protectedCheck(),
		r.approvalCancel(), r.ruleProposeTool(),
	}
	return append(ts, r.actTools()...)
}

// ---- system_snapshot -------------------------------------------------------------

func (r *Registry) systemSnapshot() *Tool {
	return &Tool{
		Name: "system_snapshot", Title: "System snapshot", Tier: "T0",
		Description: "Current health: CPU, memory and pressure, disk, network, thermal, open incidents, pending approvals, autonomy mode, plan usage. Call this first in any conversation about the Mac's state. For history use metrics_history.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{
  "sections":{"type":"array","uniqueItems":true,"maxItems":10,
    "items":{"enum":["host","cpu","memory","disk","network","incidents","approvals","dialogs","brain","mode"]},
    "description":"Default: all."}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			want := map[string]bool{}
			for _, s := range argStrings(a, "sections") {
				want[s] = true
			}
			all := len(want) == 0
			on := func(s string) bool { return all || want[s] }
			now := r.d.Now()
			mode := r.d.State.Mode()
			data := M{"taken_at": isoUTC(now)}
			if on("mode") {
				m := mode.Mode
				if m == "paused" && mode.Previous != "" {
					m = mode.Previous
				}
				data["mode"] = m
				data["paused"] = mode.Mode == "paused"
			}
			met := r.d.State.Metrics()
			if met == nil && (on("host") || on("cpu") || on("memory") || on("disk") || on("network")) {
				data["metrics"] = "warming_up"
			}
			if met != nil {
				if on("host") {
					data["host"] = M{"uptime_s": int64(met.Uptime), "thermal": met.Thermal}
				}
				if on("cpu") {
					data["cpu"] = M{"total_pct": round1(met.CPU.Total), "load_1m": round2(met.CPU.Load1), "cores": len(met.CPU.Cores)}
				}
				if on("memory") {
					data["memory"] = M{"total_bytes": met.Mem.Total, "used_bytes": met.Mem.Used, "compressed_bytes": met.Mem.Compressed,
						"swap_used_bytes": met.Swap.Used, "pressure": met.Mem.Pressure}
				}
				if on("disk") {
					pct := 0.0
					if met.Disk.Total > 0 {
						pct = round1(float64(met.Disk.Free) * 100 / float64(met.Disk.Total))
					}
					data["disk"] = []any{M{"mount": "/System/Volumes/Data", "total_bytes": met.Disk.Total, "free_bytes": met.Disk.Free, "free_pct": pct}}
				}
				if on("network") {
					data["network"] = M{"rx_bytes_per_s": int64(met.Net.DownBps), "tx_bytes_per_s": int64(met.Net.UpBps)}
				}
			}
			if on("incidents") {
				data["incidents"] = r.openIncidents(ctx)
			}
			if on("approvals") {
				data["approvals"] = r.pendingApprovals(ctx)
			}
			if on("dialogs") {
				data["dialogs"] = M{"open": 0}
			}
			if on("brain") {
				b := r.d.State.Brain()
				br := M{"state": b.State}
				if w := b.Windows.FiveHour; w != nil {
					br["five_hour_pct"] = math.Round(w.Pct)
				}
				if w := b.Windows.Weekly; w != nil {
					br["weekly_pct"] = math.Round(w.Pct)
				}
				data["brain"] = br
			}
			if all {
				// The owner's pinned notebook entries, verbatim (brain.md §7.2).
				if prefs := r.pinnedPreferences(ctx); len(prefs) > 0 {
					data["preferences"] = prefs
				}
			}
			return &Result{Data: data, Summary: snapshotSummary(met)}, nil
		},
	}
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func snapshotSummary(m *state.Metrics) string {
	if m == nil {
		return "metrics warming up"
	}
	return fmt.Sprintf("CPU %.0f%%, memory %s, %s free", m.CPU.Total, m.Mem.Pressure, humanBytes(m.Disk.Free))
}

func humanBytes(b uint64) string {
	switch {
	case b >= 1e12:
		return fmt.Sprintf("%.1f TB", float64(b)/1e12)
	case b >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(b)/1e9)
	case b >= 1e6:
		return fmt.Sprintf("%.0f MB", float64(b)/1e6)
	}
	return fmt.Sprintf("%d bytes", b)
}

func (r *Registry) openIncidents(ctx context.Context) []any {
	out := []any{}
	rows, err := r.d.DB.R.QueryContext(ctx, `SELECT id, kind, severity, state, title, opened_at FROM incidents
		WHERE state NOT IN ('resolved','dismissed') ORDER BY updated_at DESC LIMIT 10`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, kind, sev, st, title string
		var opened int64
		if rows.Scan(&id, &kind, &sev, &st, &title, &opened) == nil {
			out = append(out, M{"id": id, "kind": kind, "severity": sev, "state": st, "title": title, "opened_at": isoUTC(time.UnixMilli(opened))})
		}
	}
	return out
}

func (r *Registry) pendingApprovals(ctx context.Context) []any {
	out := []any{}
	rows, err := r.d.DB.R.QueryContext(ctx, `SELECT id, kind, state, title, created_at FROM approvals
		WHERE state = 'pending' ORDER BY created_at DESC LIMIT 10`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, kind, st, title string
		var created int64
		if rows.Scan(&id, &kind, &st, &title, &created) == nil {
			out = append(out, M{"id": id, "kind": kind, "state": st, "title": title, "opened_at": isoUTC(time.UnixMilli(created))})
		}
	}
	return out
}

// ---- metrics_history -------------------------------------------------------------

var seriesMap = map[string]struct{ id, unit string }{
	"cpu_total_pct":          {"cpu", "pct"},
	"load_1m":                {"load1", "load"},
	"mem_used_bytes":         {"mem_used", "bytes"},
	"mem_compressed_bytes":   {"mem_compressed", "bytes"},
	"mem_pressure":           {"mem_pressure", "level"},
	"swap_used_bytes":        {"swap_used", "bytes"},
	"disk_free_bytes":        {"disk_free", "bytes"},
	"disk_read_bytes_per_s":  {"disk_read", "bytes_per_s"},
	"disk_write_bytes_per_s": {"disk_write", "bytes_per_s"},
	"net_rx_bytes_per_s":     {"net_down", "bytes_per_s"},
	"net_tx_bytes_per_s":     {"net_up", "bytes_per_s"},
	"gpu_util_pct":           {"gpu", "pct"},
	"thermal":                {"thermal", "level"},
	"commander_rss_bytes":    {"self_rss", "bytes"},
}

func parseLookback(s string) (time.Duration, bool) {
	if len(s) < 2 {
		return 0, false
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil || n < 0 {
		return 0, false
	}
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]
	if unit == 0 {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

func (r *Registry) metricsHistory() *Tool {
	return &Tool{
		Name: "metrics_history", Title: "Metric history", Tier: "T0",
		Description: "Time series from the ring buffer or SQLite rollups: one to four series over a look-back range. Use to see when something started or whether it is trending. Not for current values (system_snapshot).",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["series","range"],"properties":{
  "series":{"type":"array","minItems":1,"maxItems":4,"uniqueItems":true,"items":{"enum":[
    "cpu_total_pct","load_1m","mem_used_bytes","mem_compressed_bytes","mem_pressure","swap_used_bytes",
    "disk_free_bytes","disk_read_bytes_per_s","disk_write_bytes_per_s","net_rx_bytes_per_s","net_tx_bytes_per_s",
    "gpu_util_pct","thermal","commander_rss_bytes"]}},
  "range":{"type":"string","pattern":"^[0-9]{1,3}(s|m|h|d)$","description":"Look-back from now. 1m to 90d."},
  "step":{"enum":["auto","15s","1m","5m","15m","1h"],"default":"auto"},
  "max_points":{"type":"integer","minimum":10,"maximum":240,"default":120}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			if r.d.Metrics == nil {
				return nil, Errorf("unavailable", "busy", true, "Try again in a minute.", M{"retry_after_s": 60}, "Metric history is not ready yet.")
			}
			rng, ok := parseLookback(argString(a, "range"))
			if !ok || rng < time.Minute || rng > 90*24*time.Hour {
				return nil, Errorf("invalid", "invalid_argument", true, "Use a range from 1m to 90d.", M{"pointer": "/range", "expected": "duration 1m..90d"}, "range must be from 1m to 90d.")
			}
			series := argStrings(a, "series")
			maxPts := argIntDef(a, "max_points", 120)
			// Each [time,value] point is about 36 bytes; keep the whole answer within budget.
			fit := (DefaultCap - metaReserve - 400*len(series)) / (36 * len(series))
			truncated := false
			if fit < maxPts {
				maxPts, truncated = max(fit, 2), true
			}
			var step time.Duration
			if s := argString(a, "step"); s != "" && s != "auto" {
				step, _ = parseLookback(s)
			} else {
				step = rng / time.Duration(maxPts)
			}
			now := r.d.Now()
			out := M{}
			omitted := 0
			for _, name := range series {
				m := seriesMap[name]
				s, err := r.d.Metrics.Series(ctx, m.id, rng, step)
				if err != nil {
					out[name] = M{"unit": m.unit, "available": false}
					continue
				}
				entry, om := summarizeSeries(s, m.unit, maxPts)
				omitted += om
				if om > 0 {
					truncated = true
				}
				out[name] = entry
			}
			return &Result{Data: M{"from": isoUTC(now.Add(-rng)), "to": isoUTC(now), "series": out},
				Truncated: truncated, Omitted: omitted,
				Summary: fmt.Sprintf("%d series over %s", len(series), argString(a, "range"))}, nil
		},
	}
}

// summarizeSeries computes min/max/avg/last over the whole range and downsamples the
// points (bucket averages) to at most maxPts.
func summarizeSeries(s app.Series, unit string, maxPts int) (M, int) {
	var (
		n           int
		sum, mn, mx float64
		last        *float64
		pts         = make([]any, 0, min(len(s.V), maxPts))
		bucket      = 1
	)
	if len(s.V) > maxPts {
		bucket = (len(s.V) + maxPts - 1) / maxPts
	}
	for i, v := range s.V {
		if v == nil {
			continue
		}
		x := *v
		if n == 0 || x < mn {
			mn = x
		}
		if n == 0 || x > mx {
			mx = x
		}
		sum += x
		n++
		last = v
		_ = i
	}
	for i := 0; i < len(s.V); i += bucket {
		var bs float64
		bn := 0
		for j := i; j < i+bucket && j < len(s.V); j++ {
			if s.V[j] != nil {
				bs += *s.V[j]
				bn++
			}
		}
		if bn == 0 {
			continue // a gap stays a gap
		}
		t := time.Unix(0, int64((s.T0+float64(i)*s.Step)*1e9))
		pts = append(pts, []any{isoUTC(t), numOut(bs/float64(bn), unit)})
	}
	e := M{"unit": unit, "step_s": int64(s.Step * float64(bucket)), "count": n, "points": pts}
	if n > 0 {
		e["min"], e["max"], e["avg"], e["last"] = numOut(mn, unit), numOut(mx, unit), numOut(sum/float64(n), unit), numOut(*last, unit)
	}
	omitted := 0
	if bucket > 1 {
		omitted = len(s.V) - len(pts)
	}
	return e, omitted
}

// numOut keeps bytes and rates as integers and percents with one decimal.
func numOut(f float64, unit string) any {
	switch unit {
	case "bytes", "bytes_per_s":
		return int64(math.Round(f))
	case "load":
		return round2(f)
	}
	return round1(f)
}
