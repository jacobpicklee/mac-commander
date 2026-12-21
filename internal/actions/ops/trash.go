package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"maccommander/internal/actions"
	"maccommander/internal/app"
	"maccommander/internal/policy"
	"maccommander/internal/storage"
)

// files_trash (tools.md §3) moves paths under the home folder to the Trash with NSFileManager
// (U37). Its undo is Put Back: the internal action files_put_back moves each recorded Trash
// path back, refusing if the original path is taken or the Trash copy's inode changed (§7).

// tooBroad are the home's top-level folders that are never trashed whole.
var tooBroad = []string{"Desktop", "Documents", "Downloads", "Library", "Movies", "Music", "Pictures", "Public", "Applications"}

type trashParams struct {
	Paths []string `json:"paths"`
}

type trashOp struct{ s *Set }

// homeCanon is the home folder's canonical path.
func (s *Set) homeCanon() string {
	if c, err := canonDir(s.o.Home); err == nil {
		return c
	}
	return filepath.Clean(s.o.Home)
}

func (s *Set) expand(p string) string {
	if p == "~" {
		return s.o.Home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(s.o.Home, p[2:])
	}
	return p
}

// homeItem resolves a path that must be a removable item under the home folder (tools.md
// files_trash path rules). It returns the canonical path.
func (s *Set) homeItem(raw string) (string, *app.Refusal) {
	p := s.expand(raw)
	if !filepath.IsAbs(p) || strings.ContainsRune(p, 0) {
		return "", invalid("Paths must be absolute.")
	}
	c, err := canonPath(p)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return "", refuse("not_found", "", "That path does not exist.", map[string]any{"what": "path"})
		}
		return "", refuse("not_found", "", "That path can't be read.", map[string]any{"what": "path"})
	}
	home := s.homeCanon()
	if !within(c, home) {
		return "", refuse("t3_forbidden", "T3_PATH_SCOPE", "That path is outside the folders Commander may clean or move.", map[string]any{"reason_code": "T3_PATH_SCOPE"})
	}
	if c == home {
		return "", refuse("not_allowed", "", "Commander won't move the whole home folder.", map[string]any{"reason_code": "path.too_broad"})
	}
	rel := c[len(home)+1:]
	first, _, nested := strings.Cut(rel, "/")
	if !nested {
		for _, b := range tooBroad {
			if strings.EqualFold(first, b) {
				return "", refuse("not_allowed", "", "That folder is too broad to move to the Trash.", map[string]any{"reason_code": "path.too_broad"})
			}
		}
	}
	if strings.EqualFold(first, ".Trash") {
		return "", refuse("not_allowed", "", "That is already in the Trash.", map[string]any{"reason_code": "path.in_trash"})
	}
	if storage.Sensitive(c) {
		return "", refuse("t3_forbidden", "T3_SECRETS", "Commander never touches the Keychain, password managers or keys.", map[string]any{"reason_code": "T3_SECRETS"})
	}
	if s.userRootHit(c) {
		return "", refuse("t3_forbidden", "T3_SELF", "Commander never changes its own data.", map[string]any{"reason_code": "T3_SELF"})
	}
	return c, nil
}

// userRootHit reports whether c is Commander's data folder, inside it or holds it, compared
// case-insensitively (a name that differs only in case is the same folder on APFS).
func (s *Set) userRootHit(c string) bool {
	if s.o.UserRoot == "" {
		return false
	}
	roots := []string{filepath.Clean(s.o.UserRoot)}
	if cr, err := canonDir(s.o.UserRoot); err == nil {
		roots = append(roots, cr)
	}
	for _, ur := range roots {
		if withinFold(c, ur) || withinFold(ur, c) {
			return true
		}
	}
	return false
}

func (o *trashOp) Resolve(ctx context.Context, a *policy.Action) (actions.Display, *app.Refusal) {
	var p trashParams
	if r := decode(a.Params, &p); r != nil {
		return actions.Display{}, r
	}
	if len(p.Paths) == 0 || len(p.Paths) > 50 {
		return actions.Display{}, invalid("paths must hold 1 to 50 paths.")
	}
	a.Targets, a.Preconds, a.Impact = nil, nil, policy.Impact{}
	d := actions.Display{Label: "Move to Trash", Argv: []string{"files_trash"}, Untrusted: map[string]string{},
		Impact: "moved to the Trash; Put Back restores it until the Trash is emptied. Frees no space until the Trash is emptied."}
	seen := map[string]bool{}
	unknown := 0
	for i, raw := range p.Paths {
		c, r := o.s.homeItem(raw)
		if r != nil {
			return actions.Display{}, r
		}
		if seen[c] {
			return actions.Display{}, invalid("The same item is listed twice.")
		}
		seen[c] = true
		id, err := lstatID(c)
		if err != nil {
			return actions.Display{}, refuse("not_found", "", "That path does not exist.", map[string]any{"what": "path"})
		}
		measure(ctx, &id, 10*time.Second)
		if id.SizeUnknown {
			unknown++
		}
		kind := "file"
		if id.Type == "dir" {
			kind = "dir"
		}
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetPath, Path: c})
		a.Preconds = append(a.Preconds, precond(kind, c, id))
		a.Impact.Bytes += id.Bytes
		d.Argv = append(d.Argv, c)
		key := fmt.Sprintf("path%d", i)
		d.Untrusted[key] = sanitize(o.s.tildePath(c), 300)
		if id.Type == "symlink" {
			d.Untrusted[key+"_link_target"] = sanitize(id.LinkTarget, 300)
		}
	}
	if len(p.Paths) == 1 {
		d.Identity = o.s.tildePath(a.Targets[0].Path)
	} else {
		d.Identity = fmt.Sprintf("%d items", len(p.Paths))
	}
	d.Detail = fmtBytes(a.Impact.Bytes)
	if unknown > 0 {
		d.Detail += fmt.Sprintf(" · size unknown for %d", unknown)
	}
	return d, nil
}

// trashPres returns the file and dir preconditions in order.
func trashPres(a *policy.Action) ([]fileID, error) {
	var out []fileID
	for _, p := range a.Preconds {
		if p.Kind != "file" && p.Kind != "dir" {
			continue
		}
		var id fileID
		if err := json.Unmarshal(p.Data, &id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func (o *trashOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	ids, err := trashPres(a)
	if err != nil || len(ids) == 0 {
		return "STALE_FILE", "no recorded file"
	}
	for _, id := range ids {
		if why := checkFile(ctx, id); why != "" {
			return "STALE_FILE", o.s.tildePath(id.Path) + ": " + why
		}
	}
	return "", ""
}

func (o *trashOp) Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error) {
	ids, err := trashPres(a)
	if err != nil {
		return nil, err
	}
	var items []map[string]any
	var total int64
	for _, id := range ids {
		items = append(items, map[string]any{"path": id.Path, "bytes": id.Bytes, "type": id.Type, "action": "trash"})
		total += id.Bytes
	}
	return mustJSON(map[string]any{"action": "files_trash", "method": "NSFileManager trashItemAtURL", "items": items, "estimated_bytes": total}), nil
}

// trashed is one item moved to the Trash; it is what Put Back needs.
type trashed struct {
	Original  string `json:"original"`
	TrashPath string `json:"trash_path"`
	Dev       uint64 `json:"dev"`
	Ino       uint64 `json:"ino"`
	Bytes     int64  `json:"bytes"`
}

// moveToTrash trashes one captured item and verifies the Trash copy is the same object.
func (s *Set) moveToTrash(id fileID) (trashed, error) {
	if symlinkComponent(id.Path) != "" {
		return trashed{}, errors.New("STALE_FILE: a folder on its path became a symlink")
	}
	cur, err := lstatID(id.Path)
	if err != nil || !sameObject(id, cur) {
		return trashed{}, errors.New("STALE_FILE: it changed before the move")
	}
	tp, err := s.trash(id.Path)
	if err != nil {
		return trashed{}, err
	}
	t := trashed{Original: id.Path, TrashPath: tp, Dev: id.Dev, Ino: id.Ino, Bytes: id.Bytes}
	if tp == "" {
		return t, errors.New("trash: no resulting path")
	}
	moved, err := lstatID(tp)
	if err != nil || !sameObject(id, moved) {
		return t, errors.New("trash: the Trash copy is not the same file")
	}
	return t, nil
}

func (o *trashOp) Run(ctx context.Context, a *policy.Action, rc actions.RunContext) (actions.Outcome, error) {
	ids, err := trashPres(a)
	if err != nil || len(ids) == 0 {
		return actions.Outcome{}, fmt.Errorf("files_trash: no recorded files")
	}
	now := o.s.now
	if rc.Now != nil {
		now = rc.Now
	}
	type itemRes struct {
		Bytes     int64             `json:"bytes"`
		Trashed   bool              `json:"trashed"`
		Inode     uint64            `json:"inode,omitempty"`
		Error     string            `json:"error,omitempty"`
		Untrusted map[string]string `json:"untrusted"`
	}
	var items []itemRes
	var done []trashed
	var moved int64
	for _, id := range ids {
		ir := itemRes{Bytes: id.Bytes, Untrusted: map[string]string{"path": sanitize(o.s.tildePath(id.Path), 300)}}
		t, err := o.s.moveToTrash(id)
		if t.TrashPath != "" {
			ir.Trashed, ir.Inode = true, t.Ino
			ir.Untrusted["trash_path"] = sanitize(o.s.tildePath(t.TrashPath), 300)
			done = append(done, t)
			moved += id.Bytes
		}
		if err != nil {
			ir.Error = clip(err.Error(), 160)
		}
		items = append(items, ir)
	}
	out := actions.Outcome{
		Result: mustJSON(map[string]any{"items": items, "moved_bytes": moved, "space_reclaimed_bytes": 0,
			"note": "Space is reclaimed only after trash_empty."}),
		Partial: len(done) > 0 && len(done) < len(ids),
	}
	if len(done) > 0 {
		out.Undo = putBackUndo(done, now())
	}
	if len(done) == 0 {
		return out, fmt.Errorf("files_trash: nothing was moved: %s", items[0].Error)
	}
	return out, nil
}

func putBackUndo(done []trashed, now time.Time) *policy.UndoRecipe {
	var items []map[string]any
	for _, t := range done {
		items = append(items, map[string]any{"original": t.Original, "trash_path": t.TrashPath, "dev": t.Dev, "ino": t.Ino})
	}
	return &policy.UndoRecipe{Kind: policy.UndoPutBack, ValidUntil: now.Add(90 * 24 * time.Hour),
		Inverse: inverse("files_put_back", map[string]any{"items": items, "reason": "Undo: put back from the Trash."}),
		Note:    "Put Back from the Trash, until the Trash is emptied. Refused if the original path is taken."}
}

// Probe (§4.6): done when every original is gone and its Trash copy has the same inode.
func (o *trashOp) Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) actions.ProbeResult {
	ids, err := trashPres(a)
	if err != nil || len(ids) == 0 {
		return actions.ProbeUnknown
	}
	gone, present := 0, 0
	for _, id := range ids {
		if cur, err := lstatID(id.Path); err == nil && sameObject(id, cur) {
			present++
			continue
		}
		tp := o.s.findInTrash(id)
		if tp == "" {
			return actions.ProbeUnknown
		}
		if cur, err := lstatID(tp); err != nil || !sameObject(id, cur) {
			return actions.ProbeUnknown
		}
		gone++
	}
	switch {
	case gone == len(ids):
		return actions.ProbeDone
	case present == len(ids):
		return actions.ProbeNotDone
	}
	return actions.ProbeUnknown
}

// findInTrash looks for an object with id's inode among the Trash's top-level entries.
func (s *Set) findInTrash(id fileID) string {
	dir := filepath.Join(s.o.Home, ".Trash")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for i, e := range ents {
		if i > 5000 {
			break
		}
		p := filepath.Join(dir, e.Name())
		if cur, err := lstatID(p); err == nil && sameObject(id, cur) {
			return p
		}
	}
	return ""
}

// ---------------------------------------------------------------------------- put back

type putBackParams struct {
	Items []trashed `json:"items"`
}

type putBackOp struct{ s *Set }

func (o *putBackOp) Resolve(ctx context.Context, a *policy.Action) (actions.Display, *app.Refusal) {
	var p putBackParams
	if r := decode(a.Params, &p); r != nil {
		return actions.Display{}, r
	}
	if len(p.Items) == 0 || len(p.Items) > 50 {
		return actions.Display{}, invalid("items must hold 1 to 50 entries.")
	}
	a.Targets, a.Preconds, a.Impact = nil, nil, policy.Impact{}
	d := actions.Display{Label: "Put Back from the Trash", Argv: []string{"files_put_back"}, Untrusted: map[string]string{},
		Impact: "moves each item back to where it was"}
	home := o.s.homeCanon()
	for i, it := range p.Items {
		if !filepath.IsAbs(it.Original) || !filepath.IsAbs(it.TrashPath) {
			return d, invalid("Put Back needs absolute paths.")
		}
		orig, err := canonPath(it.Original)
		if err != nil || !within(orig, home) || orig == home {
			return d, refuse("t3_forbidden", "T3_PATH_SCOPE", "That path is outside the folders Commander may clean or move.", nil)
		}
		tp, err := canonPath(it.TrashPath)
		if err != nil || !within(tp, filepath.Join(home, ".Trash")) {
			return d, refuse("not_found", "", "The item is no longer in the Trash.", map[string]any{"what": "trash_path"})
		}
		if r := o.check(it, orig, tp); r != "" {
			return d, refuse("not_allowed", "", r, map[string]any{"reason_code": "undo.put_back"})
		}
		cur, _ := lstatID(tp)
		it.Original, it.TrashPath, it.Bytes = orig, tp, cur.Bytes
		a.Targets = append(a.Targets, policy.Target{Kind: policy.TargetPath, Path: orig})
		a.Preconds = append(a.Preconds, precond("file", orig, it))
		d.Argv = append(d.Argv, orig)
		d.Untrusted[fmt.Sprintf("path%d", i)] = sanitize(o.s.tildePath(orig), 300)
	}
	d.Identity = o.s.tildePath(a.Targets[0].Path)
	if len(p.Items) > 1 {
		d.Identity = fmt.Sprintf("%d items", len(p.Items))
	}
	return d, nil
}

// check is the Put Back rule: the Trash copy is the same inode and the original path is free.
func (o *putBackOp) check(it trashed, orig, tp string) string {
	cur, err := lstatID(tp)
	if err != nil {
		return "The item is no longer in the Trash."
	}
	if cur.Ino != it.Ino || cur.Dev != it.Dev {
		return "The item in the Trash is not the one Commander moved."
	}
	if _, err := os.Lstat(orig); err == nil {
		return "Something else is at the original location now."
	}
	if fi, err := os.Stat(filepath.Dir(orig)); err != nil || !fi.IsDir() {
		return "The original folder no longer exists."
	}
	return ""
}

func (o *putBackOp) Check(ctx context.Context, a *policy.Action) (policy.ReasonCode, string) {
	its, err := preconds[trashed](a, "file")
	if err != nil || len(its) == 0 {
		return "STALE_FILE", "no recorded item"
	}
	for _, it := range its {
		if why := o.check(it, it.Original, it.TrashPath); why != "" {
			return "STALE_FILE", why
		}
	}
	return "", ""
}

func (o *putBackOp) Plan(ctx context.Context, a *policy.Action) (json.RawMessage, error) {
	its, err := preconds[trashed](a, "file")
	if err != nil {
		return nil, err
	}
	return mustJSON(map[string]any{"action": "files_put_back", "method": "rename (no overwrite)", "items": its}), nil
}

func (o *putBackOp) Run(ctx context.Context, a *policy.Action, rc actions.RunContext) (actions.Outcome, error) {
	its, err := preconds[trashed](a, "file")
	if err != nil || len(its) == 0 {
		return actions.Outcome{}, fmt.Errorf("files_put_back: no recorded items")
	}
	type res struct {
		Restored  bool              `json:"restored"`
		Error     string            `json:"error,omitempty"`
		Untrusted map[string]string `json:"untrusted"`
	}
	var out []res
	n := 0
	for _, it := range its {
		r := res{Untrusted: map[string]string{"path": sanitize(o.s.tildePath(it.Original), 300)}}
		if why := o.check(it, it.Original, it.TrashPath); why != "" {
			r.Error = why
		} else if err := unix.RenamexNp(it.TrashPath, it.Original, unix.RENAME_EXCL); err != nil {
			r.Error = "move failed: " + err.Error()
		} else {
			r.Restored = true
			n++
		}
		out = append(out, r)
	}
	o2 := actions.Outcome{Result: mustJSON(map[string]any{"items": out, "restored": n}), Partial: n > 0 && n < len(its)}
	if n == 0 {
		return o2, fmt.Errorf("files_put_back: nothing was restored")
	}
	return o2, nil
}

func (o *putBackOp) Probe(ctx context.Context, a *policy.Action, partial json.RawMessage) actions.ProbeResult {
	its, err := preconds[trashed](a, "file")
	if err != nil || len(its) == 0 {
		return actions.ProbeUnknown
	}
	back, inTrash := 0, 0
	for _, it := range its {
		if cur, err := lstatID(it.Original); err == nil && cur.Ino == it.Ino && cur.Dev == it.Dev {
			back++
		} else if cur, err := lstatID(it.TrashPath); err == nil && cur.Ino == it.Ino {
			inTrash++
		}
	}
	switch {
	case back == len(its):
		return actions.ProbeDone
	case inTrash == len(its):
		return actions.ProbeNotDone
	}
	return actions.ProbeUnknown
}
