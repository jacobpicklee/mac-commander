package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"maccommander/internal/state"
)

func procOwner(uid int) string {
	switch {
	case uid == os.Getuid():
		return "user"
	case uid == 0:
		return "root"
	}
	return "system"
}

func protectedOf(p *state.Proc) (M, string) {
	if p.Protected == nil {
		return M{"is": false}, ""
	}
	return M{"is": true, "reason_code": "PROTECTED"}, *p.Protected
}

func startTime(p *state.Proc) (string, int64) {
	if p.StartUS > 0 {
		return isoUTCms(time.UnixMicro(p.StartUS)), p.StartUS
	}
	if t, err := time.Parse(time.RFC3339Nano, p.Start); err == nil {
		return isoUTCms(t), t.UnixMicro()
	}
	return p.Start, 0
}

func (r *Registry) processesTop() *Tool {
	return &Tool{
		Name: "processes_top", Title: "Top processes", Tier: "T0",
		Description: "Top processes by CPU, memory footprint, disk I/O or energy, with a protected flag. Use to find what is using resources. For one process in detail use process_inspect.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{
  "sort":{"enum":["cpu","memory","disk_io","energy"],"default":"memory"},
  "limit":{"type":"integer","minimum":1,"maximum":50,"default":10},
  "group_by_app":{"type":"boolean","default":false,"description":"Sum helpers into their app."},
  "include_system":{"type":"boolean","default":true},
  "cursor":{"type":"string","pattern":"^c_[A-Za-z0-9_-]{8,200}$"}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			rows, at := r.d.State.Procs()
			if at.IsZero() {
				return nil, Errorf("unavailable", "busy", true, "Try again in a few seconds.", M{"retry_after_s": 5}, "The process list has not been sampled yet.")
			}
			sortBy := argString(a, "sort")
			limit := argIntDef(a, "limit", 10)
			incSys := true
			if v, ok := a["include_system"].(bool); ok {
				incSys = v
			}
			ps := make([]*state.Proc, 0, len(rows))
			for i := range rows {
				if !incSys && rows[i].UID != os.Getuid() {
					continue
				}
				ps = append(ps, &rows[i])
			}
			key := func(p *state.Proc) float64 {
				switch sortBy {
				case "cpu":
					return p.CPU
				case "disk_io":
					return p.DiskR + p.DiskW
				case "energy":
					return p.EnergyMW
				}
				return float64(p.Mem)
			}
			var list []any
			if argBool(a, "group_by_app") {
				list = groupByApp(ps, key, limit, r.home)
			} else {
				sort.SliceStable(ps, func(i, j int) bool { return key(ps[i]) > key(ps[j]) })
				if len(ps) > limit {
					ps = ps[:limit]
				}
				list = make([]any, 0, len(ps))
				for _, p := range ps {
					st, us := startTime(p)
					prot, why := protectedOf(p)
					un := M{"name": p.Name}
					if why != "" {
						un["protected_reason"] = why
					}
					e := M{"pid": p.PID, "start_time": st, "start_us": us, "owner": procOwner(p.UID),
						"cpu_pct": round1(p.CPU), "footprint_bytes": p.Mem,
						"disk_read_bytes_per_s": int64(p.DiskR), "disk_write_bytes_per_s": int64(p.DiskW),
						"energy": p.Energy, "protected": prot, "untrusted": un}
					if p.Threads > 0 {
						e["threads"] = p.Threads
					}
					if p.Denied {
						e["denied"] = true
					}
					list = append(list, e)
				}
			}
			if sortBy == "" {
				sortBy = "memory"
			}
			return &Result{Data: M{"sort": sortBy, "sampled_at": isoUTC(at), "processes": list},
				ListPath: []string{"processes"},
				Summary:  fmt.Sprintf("top %d by %s", len(list), sortBy)}, nil
		},
	}
}

// groupByApp sums processes that run from the same .app bundle.
func groupByApp(ps []*state.Proc, key func(*state.Proc) float64, limit int, home string) []any {
	type group struct {
		name, app string
		pids      []any
		cpu, keyv float64
		mem       uint64
		dr, dw    float64
		prot      bool
	}
	groups := map[string]*group{}
	order := []string{}
	for _, p := range ps {
		k, app := p.Name, ""
		if i := strings.Index(p.Path, ".app/"); i >= 0 {
			app = p.Path[:i+4]
			k = app
		}
		g, ok := groups[k]
		if !ok {
			name := p.Name
			if app != "" {
				name = strings.TrimSuffix(app[strings.LastIndex(app, "/")+1:], ".app")
			}
			g = &group{name: name, app: app}
			groups[k] = g
			order = append(order, k)
		}
		g.pids = append(g.pids, p.PID)
		g.cpu += p.CPU
		g.mem += p.Mem
		g.dr += p.DiskR
		g.dw += p.DiskW
		g.keyv += key(p)
		g.prot = g.prot || p.Protected != nil
	}
	sort.SliceStable(order, func(i, j int) bool { return groups[order[i]].keyv > groups[order[j]].keyv })
	if len(order) > limit {
		order = order[:limit]
	}
	out := make([]any, 0, len(order))
	for _, k := range order {
		g := groups[k]
		un := M{"name": g.name}
		if g.app != "" {
			un["app_path"] = g.app
		}
		out = append(out, M{"pids": g.pids, "cpu_pct": round1(g.cpu), "footprint_bytes": g.mem,
			"disk_read_bytes_per_s": int64(g.dr), "disk_write_bytes_per_s": int64(g.dw),
			"protected": M{"is": g.prot}, "untrusted": un})
	}
	return out
}

func (r *Registry) processInspect() *Tool {
	return &Tool{
		Name: "process_inspect", Title: "Inspect a process", Tier: "T0",
		Description: "Detail for one process: executable path, parent chain, start time, footprint, threads, protected status. Use before proposing to quit or signal a process.",
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["pid"],"properties":{
  "pid":{"type":"integer","minimum":2,"maximum":99999},
  "start_time":{"type":"string","format":"date-time","description":"Fail with pid_reused if it differs."}}}`),
		Run: func(ctx context.Context, cc *RunState, a M) (*Result, error) {
			pid, _ := argInt(a, "pid")
			rows, _ := r.d.State.Procs()
			byPID := make(map[int]*state.Proc, len(rows))
			for i := range rows {
				byPID[rows[i].PID] = &rows[i]
			}
			p := byPID[pid]
			exe := pidPath(pid)
			if p == nil && exe == "" {
				return nil, Errorf("invalid", "not_found", false, "Check processes_top for a current pid.", M{"what": "pid"}, "No process with pid %d.", pid)
			}
			data := M{"pid": pid}
			un := M{}
			if exe != "" {
				un["exe"] = exe
			}
			if p != nil {
				st, us := startTime(p)
				if want := argString(a, "start_time"); want != "" {
					if wt, err := time.Parse(time.RFC3339Nano, want); err == nil && us != 0 && wt.UnixMilli() != us/1000 {
						return nil, Errorf("invalid", "pid_reused", false, "The process you meant has exited; look again with processes_top.",
							M{"current_start_time": st}, "pid %d now belongs to a different process.", pid)
					}
				}
				prot, why := protectedOf(p)
				data["start_time"], data["start_us"] = st, us
				data["owner"], data["uid"] = procOwner(p.UID), p.UID
				data["footprint_bytes"], data["cpu_pct"] = p.Mem, round1(p.CPU)
				if p.Threads > 0 {
					data["threads"] = p.Threads
				}
				data["protected"] = prot
				data["ppid"] = p.PPID
				un["name"] = p.Name
				if why != "" {
					un["protected_reason"] = why
				}
				// Parent chain from the sampled table (pid 1 ends it).
				parents := []any{}
				seen := map[int]bool{pid: true}
				for cur := p.PPID; cur > 0 && !seen[cur] && len(parents) < 12; {
					seen[cur] = true
					pp := byPID[cur]
					if pp == nil {
						name := ""
						if cur == 1 {
							name = "launchd"
						}
						parents = append(parents, M{"pid": cur, "name": name})
						break
					}
					parents = append(parents, M{"pid": cur, "name": pp.Name})
					cur = pp.PPID
				}
				un["parents"] = parents
			}
			data["untrusted"] = un
			data["not_available"] = []any{"signature", "ports", "launchd_label", "argv"}
			return &Result{Data: data, Summary: fmt.Sprintf("pid %d", pid)}, nil
		},
	}
}
