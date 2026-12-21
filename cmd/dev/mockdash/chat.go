package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (s *server) postChat(w http.ResponseWriter, r *http.Request) {
	b := body(r)
	text, _ := b["text"].(string)
	s.mu.Lock()
	if s.mode == "paused" {
		s.mu.Unlock()
		apiErr(w, 409, "paused", "Paused.", nil)
		return
	}
	s.nextMsg++
	uid := fmt.Sprintf("msg_%d", s.nextMsg)
	s.nextMsg++
	aid := fmt.Sprintf("msg_%d", s.nextMsg)
	s.seq++
	run := fmt.Sprintf("run_%d", 300+s.seq)
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.runID, s.brain = cancel, run, "thinking"
	user := M{"id": uid, "role": "user", "source": "web", "text": text, "ts": iso(now()), "status": "done", "run_id": nil}
	s.chat = append(s.chat, user)
	br := s.brainObj()
	s.mu.Unlock()
	s.publish("chat.message", true, user)
	s.publish("brain", true, br)
	writeJSON(w, 202, M{"id": uid, "run_id": run})
	go s.reply(ctx, run, aid, text)
}

func (s *server) sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (s *server) setBrain(st, run string) {
	s.mu.Lock()
	s.brain = st
	if st == "idle" {
		s.runID, s.cancel = "", nil
	}
	b := s.brainObj()
	s.mu.Unlock()
	s.publish("brain", true, b)
}

func (s *server) reply(ctx context.Context, run, aid, q string) {
	finish := func(status string, full string) {
		s.mu.Lock()
		for _, m := range s.chat {
			if m["id"] == aid {
				m["text"], m["status"] = full, status
			}
		}
		s.mu.Unlock()
		s.publish("chat.done", true, M{"id": aid, "status": status, "error": nil, "usage": M{"in": 1200, "out": 310}})
		s.setBrain("idle", run)
	}
	if !s.sleep(ctx, 700*time.Millisecond) {
		s.mu.Lock()
		s.chat = append(s.chat, M{"id": aid, "role": "assistant", "source": "web", "text": "", "ts": iso(now()), "status": "stopped", "run_id": run})
		s.mu.Unlock()
		s.publish("chat.message", true, M{"id": aid, "role": "assistant", "source": "web", "text": "", "ts": iso(now()), "run_id": run})
		finish("stopped", "")
		return
	}
	s.setBrain("acting", run)
	s.mu.Lock()
	it := s.addActivity(M{"kind": "tool_call", "actor": "claude", "title": "storage_reclaimable", "summary": "", "status": "running", "tier": "T0", "run_id": run, "has_detail": true}, now())
	s.mu.Unlock()
	s.publish("activity", true, M{"item": it})
	s.sleep(ctx, 900*time.Millisecond)
	s.mu.Lock()
	it["status"], it["summary"], it["duration_ms"] = "ok", "23.4 GB across 7 categories", 812
	s.mu.Unlock()
	s.publish("activity", true, M{"item": it})
	msg := M{"id": aid, "role": "assistant", "source": "web", "text": "", "ts": iso(now()), "status": "streaming", "run_id": run}
	s.mu.Lock()
	s.chat = append(s.chat, msg)
	s.mu.Unlock()
	s.publish("chat.message", true, M{"id": aid, "role": "assistant", "source": "web", "text": "", "ts": iso(now()), "run_id": run})
	full := "You asked: **" + strings.ReplaceAll(q, "<", "&lt;") + "**\n\nHere is what I found:\n\n- Your Data volume is 78% full\n- DerivedData holds 11.2 GB, `brew cleanup` frees 1.3 GB\n- Nothing looks unusual in memory\n\n```\n$ du -sh ~/Library/Caches\n8.2G\n```\n\nSee [the docs](https://example.com/docs) or <script>alert(1)</script> and javascript:alert(1) stay inert."
	words := strings.SplitAfter(full, " ")
	got := ""
	for i, wd := range words {
		if !s.sleep(ctx, 50*time.Millisecond) {
			finish("stopped", got)
			return
		}
		got += wd
		s.publish("chat.delta", true, M{"id": aid, "seq": i + 1, "text": wd})
	}
	finish("done", got)
}

func (s *server) decide(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	b := body(r)
	s.mu.Lock()
	a := s.approvals[id]
	if a == nil {
		s.mu.Unlock()
		apiErr(w, 404, "not_found", "No such approval.", nil)
		return
	}
	if a["status"] != "pending" && b["override"] != true {
		s.mu.Unlock()
		writeJSON(w, 409, M{"error": M{"code": "already_answered", "message": "Already answered.", "detail": M{}}, "approval": a})
		return
	}
	dec, _ := b["decision"].(string)
	if dec == "approve" && s.mode == "paused" {
		s.mu.Unlock()
		apiErr(w, 409, "paused", "Paused.", nil)
		return
	}
	if dec == "approve" && a["privileged"] == true {
		if now().Before(s.lockUntil) {
			s.mu.Unlock()
			apiErr(w, 423, "privileged_locked", "Locked.", M{"until": iso(s.lockUntil)})
			return
		}
		if b["password"] != "pw" {
			s.pwFails++
			left := 3 - s.pwFails
			if left <= 0 {
				s.pwFails = 0
				s.lockUntil = now().Add(15 * time.Minute)
				s.mu.Unlock()
				apiErr(w, 423, "privileged_locked", "Locked.", M{"until": iso(s.lockUntil)})
				return
			}
			s.mu.Unlock()
			apiErr(w, 401, "wrong_password", "Wrong password.", M{"attempts_left": left})
			return
		}
		s.pwFails = 0
	}
	if dec == "deny" {
		a["status"] = "denied"
		a["channels"] = M{"discord": "sent", "answered_via": "web", "answered_by": "you", "answered_at": iso(now())}
		s.mu.Unlock()
		s.publish("approval", true, M{"kind": "updated", "approval_id": id, "approval": a})
		writeJSON(w, 200, a)
		return
	}
	chosen := map[string]bool{}
	if arr, ok := b["items"].([]any); ok {
		for _, x := range arr {
			chosen[fmt.Sprint(x)] = true
		}
	}
	for _, it := range a["items"].([]M) {
		if len(chosen) == 0 || chosen[fmt.Sprint(it["id"])] {
			it["status"] = "running"
		} else {
			it["status"] = "denied"
		}
	}
	a["status"] = "running"
	a["channels"] = M{"discord": "sent", "answered_via": "web", "answered_by": "you", "answered_at": iso(now())}
	s.mu.Unlock()
	s.publish("approval", true, M{"kind": "updated", "approval_id": id, "approval": a})
	writeJSON(w, 200, a)
	go func() {
		time.Sleep(1500 * time.Millisecond)
		s.mu.Lock()
		for _, it := range a["items"].([]M) {
			if it["status"] == "running" {
				it["status"] = "done"
			}
		}
		a["status"] = "done"
		s.mu.Unlock()
		s.publish("approval", true, M{"kind": "updated", "approval_id": id, "approval": a})
	}()
}
