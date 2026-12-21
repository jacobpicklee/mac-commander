package tools

import (
	"crypto/rand"
	"encoding/base64"
	"time"
)

// Cursors page through a frozen copy of a result held in RAM (tools.md §1.7): bound to
// the run, the tool and the other arguments, valid 15 minutes, at most 1 MB per run.
const (
	cursorTTL      = 15 * time.Minute
	cursorRunBytes = 1 << 20
)

type cursorEntry struct {
	tool     string
	argsKey  string
	rest     []any
	template *Result // Data without the list, AsOf and ListPath of the first page
	bytes    int
	expires  time.Time
}

// argsKey is the canonical text of the arguments other than cursor.
func argsKey(args M) string {
	c := make(M, len(args))
	for k, v := range args {
		if k != "cursor" {
			c[k] = v
		}
	}
	b, _ := marshal(c)
	return string(b)
}

func (r *Registry) saveCursor(cc *RunState, t *Tool, args M, res *Result, rest []any) any {
	b, _ := marshal(rest)
	size := len(b)
	now := r.d.Now()
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.cursors == nil {
		cc.cursors = map[string]*cursorEntry{}
	}
	for k, e := range cc.cursors { // drop expired
		if now.After(e.expires) {
			cc.curBytes -= e.bytes
			delete(cc.cursors, k)
		}
	}
	if cc.curBytes+size > cursorRunBytes {
		return nil // no room: the page is still truncated, just not resumable
	}
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	id := "c_" + base64.RawURLEncoding.EncodeToString(raw[:])
	// Copy the data skeleton without the list so later pages reuse it.
	skel := copyWithout(res.Data, res.ListPath)
	cc.cursors[id] = &cursorEntry{tool: t.Name, argsKey: argsKey(args), rest: rest,
		template: &Result{Data: skel, AsOf: res.AsOf, ListPath: res.ListPath, Summary: res.Summary},
		bytes:    size, expires: now.Add(cursorTTL)}
	cc.curBytes += size
	return id
}

func (r *Registry) cursorPage(cc *RunState, t *Tool, args M, id string) (*Result, *Error) {
	cc.mu.Lock()
	e, ok := cc.cursors[id]
	if ok {
		delete(cc.cursors, id)
		cc.curBytes -= e.bytes
	}
	cc.mu.Unlock()
	bad := func(why string) *Error {
		return Errorf("invalid", "cursor_invalid", true, "Call the tool again without a cursor.", nil, "%s", why)
	}
	if !ok || r.d.Now().After(e.expires) {
		return nil, bad("The cursor has expired or is unknown.")
	}
	if e.tool != t.Name || e.argsKey != argsKey(args) {
		return nil, bad("The cursor belongs to another tool or other arguments.")
	}
	data := copyWithout(e.template.Data, nil)
	setAt(data, e.template.ListPath, e.rest)
	return &Result{Data: data, AsOf: e.template.AsOf, ListPath: e.template.ListPath, Summary: e.template.Summary}, nil
}

// copyWithout makes a shallow-per-level copy of data along path, with the list at path
// removed. Other values are shared (they are not modified afterwards).
func copyWithout(data M, path []string) M {
	out := make(M, len(data))
	for k, v := range data {
		out[k] = v
	}
	if len(path) == 0 {
		return out
	}
	if len(path) == 1 {
		delete(out, path[0])
		return out
	}
	if sub, ok := out[path[0]].(M); ok {
		out[path[0]] = copyWithout(sub, path[1:])
	}
	return out
}

func setAt(data M, path []string, v []any) {
	if len(path) == 0 {
		return
	}
	cur := data
	for _, p := range path[:len(path)-1] {
		next, ok := cur[p].(M)
		if !ok {
			next = M{}
			cur[p] = next
		} else {
			cp := make(M, len(next))
			for k, x := range next {
				cp[k] = x
			}
			next = cp
			cur[p] = next
		}
		cur = next
	}
	cur[path[len(path)-1]] = v
}
