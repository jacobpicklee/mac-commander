package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (s *server) registerMore(mux *http.ServeMux) {
	// ---- storage
	s.api(mux, "GET /api/storage", func(w http.ResponseWriter, r *http.Request) {
		trend := make([]float64, 168)
		for i := range trend {
			trend[i] = 100e9 + float64(i%24)*0.4e9 - float64(i)*0.05e9
		}
		rec := func(id, name string, b int64, tier string, regen bool, blocked any) M {
			return M{"id": id, "name": name, "bytes": b, "items": 40, "tier": tier, "sample": []string{"~/Library/Developer/Xcode/DerivedData/…"}, "regenerates": regen, "blocked": blocked}
		}
		writeJSON(w, 200, M{"volumes": []M{{"name": "Data", "total": 460e9, "free": 100e9, "used_pct": 78, "trend_7d": M{"t0": float64(time.Now().Unix() - 7*86400), "step": 3600, "v": trend}}},
			"reclaimable": []M{rec("dev.xcode.derived", "Xcode DerivedData", 11200000000, "T1", true, nil), rec("brew", "Homebrew cache (brew cleanup)", 1300000000, "T1", false, nil),
				rec("dev.pkg", "npm / pnpm / bun / cargo / Go caches", 2800000000, "T2", false, "a protected build is running (bun)"), rec("app_leftovers", "App leftovers (uninstalled)", 9400000000, "T2", false, nil),
				rec("docker", "Docker / OrbStack images", 6000000000, "T2", false, nil), rec("installers", "Old installers (Downloads)", 1200000000, "T2", false, nil)},
			"quarantine": M{"bytes": 3200000000, "batches": 14, "notice": false}, "snapshots": []M{{"date": "2026-12-20", "bytes": 2000000000}},
			"system_data": M{"bytes": 41000000000, "explained": []M{{"name": "Caches", "bytes": 18000000000}}}, "scan": M{"running": false, "last": iso(now().Add(-30 * time.Minute))}})
	})
	s.api(mux, "GET /api/storage/reclaimable/{id}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, M{"items": []M{{"path": "~/Library/Developer/Xcode/DerivedData/App-abc", "bytes": 4100000000, "mtime": iso(now().Add(-72 * time.Hour))}, {"path": "~/Library/Developer/Xcode/DerivedData/Other-def", "bytes": 2300000000, "mtime": iso(now().Add(-9 * 24 * time.Hour))}}, "next": nil})
	})
	s.api(mux, "POST /api/storage/scan", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if p, _ := b["path"].(string); strings.Contains(p, ".ssh") {
			apiErr(w, 422, "validation", "that path is on the sensitive list", nil)
			return
		}
		s.mu.Lock()
		s.seq++
		id := fmt.Sprintf("job_%d", s.seq)
		s.scans[id] = 0
		s.mu.Unlock()
		writeJSON(w, 202, M{"job": id})
	})
	s.api(mux, "GET /api/storage/scan/{job}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.scans[r.PathValue("job")] += 25
		p := s.scans[r.PathValue("job")]
		s.mu.Unlock()
		st := "running"
		if p >= 100 {
			st = "done"
		}
		writeJSON(w, 200, M{"state": st, "progress": float64(min(p, 100)) / 100, "items": []M{{"path": "~/Library/Caches", "bytes": 8200000000}, {"path": "~/Downloads", "bytes": 3100000000}, {"path": "~/Movies", "bytes": 1200000000}}, "next": nil})
	})
	s.api(mux, "DELETE /api/storage/scan/{job}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.scans[r.PathValue("job")] = 100
		s.mu.Unlock()
		w.WriteHeader(204)
	})
	s.api(mux, "POST /api/storage/clean", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if b["dry_run"] == true {
			writeJSON(w, 200, M{"preview": M{"groups": []M{{"id": "dev.xcode.derived", "bytes": 11200000000, "paths": []string{"~/Library/Developer/Xcode/DerivedData"}, "tier": "T1"}, {"id": "brew", "bytes": 1300000000, "paths": []string{"~/Library/Caches/Homebrew"}, "tier": "T1"}}, "total_bytes": 12500000000, "refused": []string{}}})
			return
		}
		writeJSON(w, 200, M{"status": "executed", "action": M{"id": "act_x"}})
	})

	// ---- inventory
	s.api(mux, "GET /api/inventory/changes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, M{"items": []M{{"id": "c1", "ts": iso(now().Add(-2 * time.Hour)), "type": "port_opened", "section": "network", "summary": "new listening port 0.0.0.0:3001 (node)", "severity": "info"}, {"id": "c2", "ts": iso(now().Add(-30 * time.Hour)), "type": "startup_item_added", "section": "startup", "summary": "new daemon com.nordvpn.helper", "severity": "warn"}}, "next": nil})
	})
	s.api(mux, "GET /api/inventory/{section}", func(w http.ResponseWriter, r *http.Request) {
		sec := r.PathValue("section")
		var items any
		switch sec {
		case "overview":
			items = []M{{"label": "macOS", "value": "27.3"}, {"label": "Model", "value": "Mac mini (M2 Pro)"}, {"label": "Memory", "value": "16 GB"}, {"label": "Uptime", "value": "3 days"}}
		case "apps":
			items = []M{{"name": "Spotify", "bundle_id": "com.spotify.client", "version": "1.2.5", "size": 1100000000, "last_used": iso(now().Add(-5 * time.Hour))}, {"name": "Slack", "bundle_id": "com.tinyspeck.slackmacgap", "version": "4.40", "size": 800000000, "last_used": iso(now().Add(-30 * time.Minute))}}
		case "startup":
			items = []M{{"label": "com.nordvpn.helper", "kind": "Daemon", "owner": "root", "first_seen": "2024-03-02T10:00:00-08:00", "state": "orphaned"}, {"label": "com.compainy.server", "kind": "Agent", "owner": "you", "first_seen": "2026-11-02T10:00:00-08:00", "state": "running"}}
		case "extensions":
			items = []M{{"name": "Little Snitch", "kind": "System extension", "state": "enabled"}}
		case "network":
			items = []M{{"interface": "en0", "address": "192.168.1.20", "state": "up", "down_bps": 1200000}}
		case "hardware":
			items = []M{{"name": "CPU", "value": "Apple M2 Pro, 10 cores"}, {"name": "GPU", "value": "16 cores"}, {"name": "Disk", "value": "460 GB SSD"}}
		case "security":
			items = []M{{"name": "SIP", "status": "on"}, {"name": "FileVault", "status": "on"}, {"name": "Gatekeeper", "status": "on"}, {"name": "Firewall", "status": "off"}}
		default:
			apiErr(w, 404, "not_found", "Unknown section.", nil)
			return
		}
		out := M{"section": sec, "collected_at": iso(now().Add(-3 * time.Hour)), "stale_after": iso(now().Add(21 * time.Hour)), "status": "ok", "items": items, "next": nil}
		if sec == "extensions" {
			out["status"] = "unavailable"
			out["unavailable"] = M{"needs": "full_disk_access"}
		}
		writeJSON(w, 200, out)
	})
	s.api(mux, "POST /api/inventory/{section}/refresh", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(202) })

	// ---- approvals, actions
	s.api(mux, "GET /api/approvals", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		items := []M{}
		for _, id := range s.apOrder {
			if r.URL.Query().Get("status") == "all" || s.approvals[id]["status"] == "pending" {
				items = append(items, s.approvals[id])
			}
		}
		writeJSON(w, 200, M{"items": items, "next": nil})
	})
	s.api(mux, "GET /api/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		a := s.approvals[r.PathValue("id")]
		s.mu.Unlock()
		if a == nil {
			apiErr(w, 404, "not_found", "No such approval.", nil)
			return
		}
		writeJSON(w, 200, a)
	})
	s.api(mux, "POST /api/approvals/{id}", s.decide)
	s.api(mux, "POST /api/actions", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if b["tool"] == "app_force_quit" {
			s.mu.Lock()
			s.seq++
			id := fmt.Sprintf("apr_%d", 100+s.seq)
			a := s.sampleApproval(id)
			a["title"] = "Force quit " + fmt.Sprint(b["params"].(M)["name"])
			a["source"] = "you"
			a["items"] = a["items"].([]M)[:1]
			s.approvals[id] = a
			s.apOrder = append(s.apOrder, id)
			s.mu.Unlock()
			s.publish("approval", true, M{"kind": "created", "approval_id": id, "approval": a})
			writeJSON(w, 200, M{"status": "pending_approval", "approval": a})
			return
		}
		s.mu.Lock()
		s.addActivity(M{"kind": "action", "actor": "you", "title": fmt.Sprint(b["tool"]), "summary": "from Processes", "status": "ok", "tier": "T1", "has_detail": false}, now())
		it := s.activity[0]
		s.mu.Unlock()
		s.publish("activity", true, M{"item": it})
		writeJSON(w, 200, M{"status": "executed", "action": M{"id": it["id"]}})
	})
	mux.HandleFunc("POST /dev/approval", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seq++
		id := fmt.Sprintf("apr_%d", 100+s.seq)
		a := s.sampleApproval(id)
		if r.URL.Query().Get("privileged") == "1" {
			a["title"] = "Remove orphaned daemon \"com.nordvpn.helper\""
			a["privileged"] = true
			a["tier"] = "T2"
			a["items"] = []M{{"id": "it_1", "label": "com.nordvpn.helper", "identity": "launchd system", "detail": "orphaned daemon", "est_bytes": 12000000, "argv": []string{"launchctl", "bootout", "system/com.nordvpn.helper"}, "status": "pending"}}
			a["privileged_ops"] = [][]string{{"launchctl", "bootout", "system/com.nordvpn.helper"}, {"mv", "/Library/LaunchDaemons/com.nordvpn.helper.plist", "~/quarantine/"}}
			a["always_allow"] = M{"offered": false}
		}
		s.approvals[id] = a
		s.apOrder = append(s.apOrder, id)
		s.mu.Unlock()
		s.publish("approval", true, M{"kind": "created", "approval_id": id, "approval": a})
		writeJSON(w, 200, a)
	})
	mux.HandleFunc("POST /dev/toast", func(w http.ResponseWriter, r *http.Request) {
		s.publish("toast", true, M{"id": "t_1", "level": r.URL.Query().Get("level"), "text": "Hello from the mock server", "action": nil})
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /dev/brain", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.brain = r.URL.Query().Get("state")
		b := s.brainObj()
		s.mu.Unlock()
		s.publish("brain", true, b)
		w.WriteHeader(204)
	})

	// ---- chat & brain
	s.api(mux, "GET /api/chat", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON(w, 200, M{"items": s.chat, "next": nil})
	})
	s.api(mux, "POST /api/chat", s.postChat)
	s.api(mux, "POST /api/chat/new", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.chat = nil
		s.mu.Unlock()
		writeJSON(w, 200, M{"session": "sess_new"})
	})
	s.api(mux, "POST /api/brain/stop", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		c, id := s.cancel, s.runID
		s.mu.Unlock()
		if c == nil {
			writeJSON(w, 200, M{"run_id": nil})
			return
		}
		c()
		writeJSON(w, 202, M{"run_id": id})
	})
	s.api(mux, "GET /api/brain", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, M{"state": s.brain, "backend": M{"interactive": "cli", "autonomous": "off"}, "login": M{"valid": true, "expires": "2027-01-01", "days_left": 11, "kind": "oauth"},
			"windows": M{"five_hour": M{"pct": 34, "resets_at": iso(now().Add(2 * time.Hour))}, "weekly": M{"pct": 18, "resets_at": iso(now().Add(60 * time.Hour))}, "fable_weekly": nil}, "thresholds": M{"five_hour": 70, "weekly": 85},
			"unattended": M{"per_hour": M{"used": 0, "cap": 2}, "per_day": M{"used": 0, "cap": 6}}, "last_rate_limit": iso(now().Add(-72 * time.Hour)), "proc": M{"running": false, "rss_mb": 0}, "idle_timeout": "3m"})
	})
	s.api(mux, "GET /api/brain/usage", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, M{"today": M{"runs": 7, "input_tokens": 412000, "output_tokens": 38000, "cost_usd_est": 3.12}, "days": []M{}})
	})
	s.api(mux, "GET /api/mode", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, M{"mode": s.mode, "paused_by": nil}) })
	s.api(mux, "POST /api/mode", func(w http.ResponseWriter, r *http.Request) {
		m, _ := body(r)["mode"].(string)
		if m == "autopilot" && !s.stepupOK(r) {
			apiErr(w, 403, "stepup_required", "Enter your passphrase.", nil)
			return
		}
		s.mu.Lock()
		prev := s.mode
		s.mode = m
		if m == "paused" {
			s.prevMode = prev
		}
		s.mu.Unlock()
		s.publish("mode", true, M{"mode": m, "previous": prev, "by": "web", "paused_by": nil})
		writeJSON(w, 200, M{"mode": m, "previous": prev})
	})

	// ---- activity, audit
	s.api(mux, "GET /api/activity/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, a := range s.activity {
			if a["id"] == r.PathValue("id") {
				writeJSON(w, 200, M{"item": a, "params": M{"category_ids": []string{"dev.xcode.derived"}}, "result": M{"freed_bytes": 11200000000, "note": "<img src=x onerror=alert(1)> stays inert text"}, "truncated": false})
				return
			}
		}
		apiErr(w, 404, "not_found", "No such item.", nil)
	})
	s.api(mux, "GET /api/activity", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON(w, 200, M{"items": s.activity, "next": nil})
	})
	s.api(mux, "GET /api/audit/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, a := range s.audit {
			if a["id"] == r.PathValue("id") {
				writeJSON(w, 200, a)
				return
			}
		}
		apiErr(w, 404, "not_found", "No such row.", nil)
	})
	s.api(mux, "GET /api/audit", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		dec, q := r.URL.Query().Get("decision"), strings.ToLower(r.URL.Query().Get("q"))
		out := []M{}
		for _, a := range s.audit {
			if (dec == "" || a["decision"] == dec) && (q == "" || strings.Contains(strings.ToLower(fmt.Sprint(a["tool"], a["target"])), q)) {
				out = append(out, a)
			}
		}
		writeJSON(w, 200, M{"items": out, "next": nil})
	})
	s.api(mux, "POST /api/audit/{id}/undo", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, a := range s.audit {
			if a["id"] == r.PathValue("id") {
				u := a["undo"].(M)
				if u["undone_at"] != nil {
					apiErr(w, 409, "already_undone", "Already undone.", nil)
					return
				}
				u["undone_at"], u["available"] = iso(now()), false
				writeJSON(w, 200, M{"action": M{"id": "act_u"}, "undo_of": a["id"]})
				return
			}
		}
		apiErr(w, 404, "not_found", "No such row.", nil)
	})

	// ---- incidents
	s.api(mux, "GET /api/incidents", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, M{"items": s.incidents(), "next": nil})
	})
	s.api(mux, "GET /api/incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		prop := s.approvals["apr_88"]
		s.mu.Unlock()
		writeJSON(w, 200, M{"id": r.PathValue("id"), "display_id": "INC-0041", "detector": "memory_pressure", "severity": "warn", "title": "Memory pressure", "state": "awaiting_approval", "opened": iso(now().Add(-50 * time.Minute)), "updated": iso(now()),
			"events":   []M{{"ts": iso(now().Add(-50 * time.Minute)), "state": "open", "text": "pressure warn for 2 min (DET: memory)"}, {"ts": iso(now().Add(-48 * time.Minute)), "state": "proposed", "text": "ranked 11 idle apps; proposed quitting 3"}},
			"proposal": prop, "diagnosis": M{"run_id": "run_9f2", "text": "Memory is **mostly** held by three idle apps.\n\n- Spotify\n- Slack", "status": "done"}, "evidence": M{"series": []string{"mem_used"}, "top_at_detection": []M{{"name": "bun", "mem": 2100000000}}},
			"verification": M{"ok": nil, "checked_at": nil}, "approvals": []string{"apr_88"}})
	})
	for _, a := range []string{"diagnose", "snooze", "dismiss", "reopen"} {
		a := a
		s.api(mux, "POST /api/incidents/{id}/"+a, func(w http.ResponseWriter, r *http.Request) {
			if a == "diagnose" {
				writeJSON(w, 202, M{"run_id": "run_d1", "queued": false, "position": 0})
				return
			}
			writeJSON(w, 200, M{"id": r.PathValue("id")})
		})
	}

	// ---- rules, notebook, protected
	s.api(mux, "GET /api/rules", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"r1"`)
		prop := M{"id": "rule_p1", "tool": "app_quit", "match": M{"bundle_id": "com.tinyspeck.slackmacgap", "idle_hours": 3}, "status": "proposed", "basis": "approved 4 times", "proposed_at": iso(now())}
		writeJSON(w, 200, M{"rules": []M{{"id": "rule_1", "tool": "app_quit", "match": M{"bundle_id": "com.spotify.client", "idle_hours": 2}, "mode": "auto", "expires": nil, "enabled": true, "status": "active", "hits": 12, "last_hit": iso(now()), "source": "discord"}},
			"dialog_rules": []M{{"id": "rule_9", "app": "com.docker.docker", "title_re": "Update available", "buttons": []string{"Later"}, "press": "Later", "mode": "ask", "enabled": true}}, "proposals": []M{prop}})
	})
	s.api(mux, "POST /api/rules/{id}/accept", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, M{"id": r.PathValue("id")}) })
	s.api(mux, "POST /api/rules/{id}/reject", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	s.api(mux, "GET /api/notebook", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		writeJSON(w, 200, M{"items": s.notes})
	})
	s.api(mux, "POST /api/notebook", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.seq++
		n := M{"id": fmt.Sprintf("mem_%d", 10+s.seq), "text": body(r)["text"], "author": "you", "updated": iso(now()), "reviewed": true}
		s.notes = append(s.notes, n)
		writeJSON(w, 201, n)
	})
	s.api(mux, "DELETE /api/notebook/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for i, n := range s.notes {
			if n["id"] == r.PathValue("id") {
				s.notes = append(s.notes[:i], s.notes[i+1:]...)
				break
			}
		}
		w.WriteHeader(204)
	})
	s.api(mux, "GET /api/protected", func(w http.ResponseWriter, r *http.Request) {
		e := func(id, src, name, reason string, rm bool) M {
			return M{"id": id, "source": src, "name": name, "kind": "path", "ref": "~/.t3/projects/" + name, "reason": reason, "confirmed": true, "removable": rm}
		}
		writeJSON(w, 200, M{"rev": 42, "computed_at": iso(now().Add(-18 * time.Second)), "count": 5, "entries": []M{e("pe_1", "t3_project", "mac-commander", "~/.t3/projects/mac-commander", false), e("pe_2", "running_from_project", "bun (pid 400)", "cwd in compainy", false),
			e("pe_3", "always", "Finder, Dock, WindowServer", "fixed", false), e("pe_4", "manual", "com.apple.Safari", "added by you", true)},
			"suggestions": []M{{"id": "ps_3", "name": "AddOns → wow-addons", "reason": "~/Library/…/AddOns looks like a project dependency"}},
			"refusals":    []M{{"ts": iso(now().Add(-20 * time.Minute)), "tool": "app_quit", "target": "bun (pid 4121)", "reason": "protected (compAIny server)", "approval_id": "apr_77", "overridable": true}}})
	})
	s.api(mux, "POST /api/protected/links/{id}", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, M{}) })
	s.api(mux, "POST /api/protected/manual", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 201, M{}) })
	s.api(mux, "DELETE /api/protected/manual/{id}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })

	// ---- settings & misc
	s.api(mux, "GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("ETag", fmt.Sprintf(`"s%d"`, s.settingsV))
		writeJSON(w, 200, M{"general": M{"autonomy": "assist", "quiet_hours": "23:00-08:00"}, "thresholds": M{"disk_warn_pct": 15, "swap_warn_gb": 4}, "policy": M{"idle_quit_hours": 4, "protect_t3_projects": true}, "ui": M{"theme": s.theme}})
	})
	s.api(mux, "PUT /api/settings", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if ui, ok := body(r)["ui"].(map[string]any); ok {
			if t, ok := ui["theme"].(string); ok {
				s.theme = t
			}
		}
		s.settingsV++
		w.Header().Set("ETag", fmt.Sprintf(`"s%d"`, s.settingsV))
		writeJSON(w, 200, M{"ui": M{"theme": s.theme}})
	})
	s.api(mux, "GET /api/permissions", func(w http.ResponseWriter, r *http.Request) {
		p := func(id, name, holder, need, st string, opt bool) M {
			return M{"id": id, "name": name, "holder": holder, "needed_for": need, "status": st, "optional": opt, "checked_at": iso(now())}
		}
		writeJSON(w, 200, M{"items": []M{p("accessibility", "Accessibility", "Commander.app", "dialogs, UI control", "granted", false), p("screen_recording", "Screen Recording", "Commander.app", "screenshots (on request only)", "missing", false),
			p("full_disk_access", "Full Disk Access", "commanderd", "scanning protected folders", "missing", false), p("automation", "Automation (System Events)", "Commander.app", "unknown until first use", "unknown", false), p("location", "Location", "Commander.app", "Wi-Fi name", "not_needed", true)}})
	})
	s.api(mux, "POST /api/permissions/{id}/open", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	s.api(mux, "POST /api/permissions/{id}/check", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, M{}) })
	s.api(mux, "GET /api/discord", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, M{"state": "connected", "fatal": nil, "channel": "mac-commander", "owner": "jacobpickle", "last_reconnect": iso(now().Add(-6 * time.Hour)), "sent_this_hour": 2, "max_per_hour": 6})
	})
	s.api(mux, "GET /api/setup/checks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, M{"items": []M{{"id": "claude_login", "status": "ok", "text": "valid, 11 days left"}, {"id": "discord", "status": "ok", "text": "connected"}, {"id": "tailscale", "status": "off", "text": "Serve is off"}, {"id": "helper", "status": "warn", "text": "Commander.app is not running"}, {"id": "protected_set", "status": "ok", "text": "47 entries"}}})
	})
}

func (s *server) stepupOK(r *http.Request) bool { return now().Before(s.stepUntil) }

var _ = context.Background
