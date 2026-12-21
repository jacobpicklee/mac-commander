package protected

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"maccommander/internal/app"
	"maccommander/internal/policy"
)

var brewNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._+-]{0,127}$`)

// Check answers protected_check (tools.md §2). The data object is
//
//	{"ready":true,"results":[{"index":0,"protected":true,"reason_code":"PROTECTED","why":"…",
//	  "reason":"…","entry":"…","overridable":"dashboard_only"}, {"index":1,"protected":false}]}
//
// A suggested link is {"protected":false,"suggested":true,"why":…,"reason":…,"entry":…}. A
// target that could not be resolved is {"protected":false,"unresolved":"<code>"} (no_such_process,
// bad_pid, relative_path, bad_package).
func (s *Set) Check(ctx context.Context, qs []app.ProtectedQuery) (json.RawMessage, error) {
	v := s.view()
	type result struct {
		Index       int    `json:"index"`
		Protected   bool   `json:"protected"`
		ReasonCode  string `json:"reason_code,omitempty"`
		Why         string `json:"why,omitempty"`
		Reason      string `json:"reason,omitempty"`
		Entry       string `json:"entry,omitempty"`
		Overridable string `json:"overridable,omitempty"`
		Suggested   bool   `json:"suggested,omitempty"`
		Unresolved  string `json:"unresolved,omitempty"`
	}
	out := make([]result, 0, len(qs))
	for i, q := range qs {
		r := result{Index: i}
		var m *member
		var sug *member
		switch q.Kind {
		case "pid":
			pid, err := strconv.Atoi(strings.TrimSpace(q.Value))
			if err != nil || pid < 0 || pid > 1<<22 {
				r.Unresolved = "bad_pid"
				break
			}
			t := policy.Target{Kind: policy.TargetProcess, PID: int32(pid)}
			if pid > 1 {
				p, ok := s.procs.One(int32(pid))
				if !ok {
					r.Unresolved = "no_such_process"
					break
				}
				t.StartUS = p.StartUS
				if p.UID == s.uid {
					t.Exe = s.procs.Exe(int32(pid))
				}
			}
			m = v.matchOne(t)
		case "bundle_id":
			m = v.matchOne(policy.Target{Kind: policy.TargetApp, BundleID: q.Value})
			if m == nil {
				sug = v.suggestedFor("bundle", q.Value)
			}
		case "label":
			m = v.matchOne(policy.Target{Kind: policy.TargetLaunchItem, Label: q.Value})
		case "path":
			p := s.expand(strings.TrimSpace(q.Value))
			if !filepath.IsAbs(p) {
				r.Unresolved = "relative_path"
				break
			}
			p = filepath.Clean(p)
			m = v.matchOne(policy.Target{Kind: policy.TargetPath, Path: p})
			if m == nil {
				sug = v.suggestedFor("path", realOrSame(p))
			}
		case "brew_package":
			if !brewNameRe.MatchString(q.Value) {
				r.Unresolved = "bad_package"
				break
			}
			m = v.brewHit(q.Value)
		default:
			r.Unresolved = "bad_kind"
		}
		switch {
		case m != nil:
			r.Protected, r.ReasonCode, r.Why = true, "PROTECTED", m.Why
			r.Reason, r.Entry, r.Overridable = upperFirst(m.Reason), m.Name, "dashboard_only"
		case sug != nil:
			r.Suggested, r.Why, r.Reason, r.Entry = true, sug.Why, upperFirst(sug.Reason)+" (waiting for your confirmation)", sug.Name
		}
		out = append(out, r)
	}
	return json.Marshal(map[string]any{"ready": s.Ready(), "results": out})
}

// suggestedFor finds a waiting suggestion by key.
func (v *view) suggestedFor(kind, key string) *member {
	kind2 := map[string]string{"bundle": "bundle", "path": "path"}[kind]
	for _, m := range v.snap.suggested {
		if (m.Kind == kind2 || (kind == "path" && m.Kind == "path")) && strings.EqualFold(m.Ref, key) {
			return m
		}
	}
	return nil
}

// brewHit says whether a protected process runs from a Homebrew package's folders.
func (v *view) brewHit(name string) *member {
	n := strings.ToLower(name)
	pats := []string{"/cellar/" + n + "/", "/caskroom/" + n + "/", "/opt/homebrew/opt/" + n + "/", "/usr/local/opt/" + n + "/"}
	for k, m := range v.snap.paths {
		if m.Why != WhyToolchain && m.Why != WhyDependency && m.Why != WhyAncestor {
			continue
		}
		for _, p := range pats {
			if strings.Contains(k+"/", p) {
				return m
			}
		}
	}
	return nil
}

func upperFirst(s string) string {
	if strings.HasPrefix(s, "macOS") {
		return s
	}
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+len(string(r)):]
	}
	return s
}

// ---------------------------------------------------------------------------- List

// maxListProcs caps the process rows of GET /api/protected; the counts still cover them all.
const maxListProcs = 300

type listEntry struct {
	ID        int64  `json:"id,omitempty"` // protected_entries row, when the entry is stored
	Source    string `json:"source"`       // t3_project | t3_worktree | t3_tree | running_from_project | installed_build | descendant | ancestor | runtime_dependency | toolchain | always | manual
	Why       string `json:"why"`          // the protected_check code
	Name      string `json:"name"`
	Kind      string `json:"kind"` // path | process | bundle | launch_label
	Ref       string `json:"ref"`
	Reason    string `json:"reason"`
	Strength  string `json:"strength"` // rule | strong | dependency | suggested | manual
	Confirmed bool   `json:"confirmed"`
	Removable bool   `json:"removable"`
	PID       int32  `json:"pid,omitempty"`
	Start     int64  `json:"start,omitempty"` // µs since the epoch
}

type listSuggestion struct {
	ID       int64    `json:"id,omitempty"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Ref      string   `json:"ref"`
	Reason   string   `json:"reason"`
	Evidence []string `json:"evidence,omitempty"`
}

func (s *Set) entryJSON(sn *snapshot, m *member) listEntry {
	ref := m.Ref
	if m.Kind == "path" {
		ref = clean(ref, s.home, 256)
	}
	return listEntry{ID: m.ID, Source: m.Source, Why: m.Why, Name: m.Name, Kind: m.Kind, Ref: ref, Reason: upperFirst(m.Reason),
		Strength: m.Strength, Confirmed: m.Confirmed || (m.Strength != "suggested"), Removable: m.Removable, PID: m.PID, Start: m.Start}
}

// List is GET /api/protected (dashboard.md §11.8):
//
//	{"ready":true,"rev":42,"computed_at":"…","updated":"…","count":47,
//	 "by_why":{"t3_tree":33,…},
//	 "entries":[{"id":1,"source":"t3_project","why":"t3_tree","name":"…","kind":"path","ref":"~/.t3/projects/…","reason":"…",
//	   "strength":"rule","confirmed":true,"removable":false}],
//	 "suggestions":[{"id":7,"name":"…","kind":"binary","ref":"…","reason":"…"}],
//	 "refusals":[]}
//
// Every member that protects is an entry, processes included (capped, with "truncated":true).
// "refusals" is always empty here: the dashboard fills it from the audit log. Before the first
// pass finishes, "ready" is false and the entries are the last known set.
func (s *Set) List(ctx context.Context) (json.RawMessage, error) {
	sn := s.snap.Load()
	entries := make([]listEntry, 0, len(sn.members))
	byWhy := map[string]int{}
	procs := 0
	truncated := false
	for _, m := range sn.members {
		byWhy[m.Why]++
		if m.Kind == "process" {
			if procs++; procs > maxListProcs {
				truncated = true
				continue
			}
		}
		entries = append(entries, s.entryJSON(sn, m))
	}
	sugg := make([]listSuggestion, 0, len(sn.suggested))
	for _, m := range sn.suggested {
		sugg = append(sugg, listSuggestion{ID: m.ID, Name: m.Name, Kind: m.Kind, Ref: clean(m.Ref, s.home, 256), Reason: upperFirst(m.Reason), Evidence: m.Evidence})
	}
	at := sn.at.UTC().Format("2006-01-02T15:04:05Z")
	return json.Marshal(map[string]any{
		"ready": s.Ready(), "rev": sn.rev, "computed_at": at, "updated": at, "count": len(sn.members), "truncated": truncated,
		"by_why": byWhy, "entries": entries, "suggestions": sugg, "refusals": []any{},
	})
}

// Counts returns the number of protected members by why code, for tests and diagnostics.
func (s *Set) Counts() map[string]int {
	out := map[string]int{}
	for _, m := range s.snap.Load().members {
		out[m.Why]++
	}
	return out
}

// Processes lists every protected process except the macOS essentials and Commander, as
// policy hits, for cards that stop things (power restart, shutdown, logout: DB-23). The list
// is the snapshot's, so it is at most 15 s old.
func (s *Set) Processes() []policy.ProtectedHit {
	sn := s.snap.Load()
	var out []policy.ProtectedHit
	for _, m := range sn.members {
		if m.Kind != "process" || m.Why == WhyAlways {
			continue
		}
		out = append(out, policy.ProtectedHit{
			Target: policy.Target{Kind: policy.TargetProcess, PID: m.PID, StartUS: m.Start},
			Why:    m.Why, Entry: m.entry()})
	}
	return out
}
