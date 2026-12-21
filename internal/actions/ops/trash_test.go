package ops

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"maccommander/internal/actions"
	"maccommander/internal/policy"
)

func TestFilesTrashAndPutBack(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	f := filepath.Join(e.home, "Old Stuff", "notes.txt")
	writeFile(t, f, "hello")
	dir := filepath.Join(e.home, "Games", "Sims Packs")
	writeFile(t, filepath.Join(dir, "a.pack"), strings.Repeat("a", 9000))
	fIno, dIno := ino(t, f), ino(t, dir)

	op := e.op("files_trash")
	a := act("files_trash", `{"paths":["~/Old Stuff/notes.txt",`+jsonStr(dir)+`]}`)
	d := mustResolve(t, op, a)
	if len(a.Targets) != 2 || a.Targets[0].Path != f || a.Impact.Bytes <= 0 || d.Untrusted["path0"] != "~/Old Stuff/notes.txt" {
		t.Fatalf("resolve: %+v %+v %+v", a.Targets, a.Impact, d)
	}
	a = roundTrip(t, a)
	if code, det := op.Check(ctx, a); code != "" {
		t.Fatalf("check: %s %s", code, det)
	}
	if op.Probe(ctx, a, nil) != actions.ProbeNotDone {
		t.Fatal("probe before run")
	}
	out, err := op.Run(ctx, a, e.rc(nil))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if exists(f) || exists(dir) || len(e.trash) != 2 || ino(t, e.trash[0]) != fIno || ino(t, e.trash[1]) != dIno {
		t.Fatal("not trashed with the same inodes")
	}
	if !strings.Contains(string(out.Result), `"space_reclaimed_bytes":0`) || strings.Contains(string(out.Result), e.home) {
		t.Fatalf("result leaks raw paths or misses fields: %s", out.Result)
	}
	if op.Probe(ctx, a, out.Result) != actions.ProbeDone {
		t.Fatal("probe after run")
	}
	u := out.Undo
	if u == nil || u.Kind != policy.UndoPutBack || u.Inverse == nil || u.Inverse.Name != "files_put_back" {
		t.Fatalf("undo %+v", u)
	}

	// Put Back refuses when the original path is taken.
	writeFile(t, f, "squatter")
	pb := e.op("files_put_back")
	if r := refusal(t, pb, act(u.Inverse.Name, string(u.Inverse.Params))); r.Code != "not_allowed" {
		t.Fatalf("taken: %+v", r)
	}
	_ = os.Remove(f)
	pa := act(u.Inverse.Name, string(u.Inverse.Params))
	mustResolve(t, pb, pa)
	pa = roundTrip(t, pa)
	if _, err := pb.Run(ctx, pa, e.rc(nil)); err != nil {
		t.Fatalf("put back: %v", err)
	}
	if ino(t, f) != fIno || ino(t, dir) != dIno {
		t.Fatal("put back moved different files")
	}
	if pb.Probe(ctx, pa, nil) != actions.ProbeDone {
		t.Fatal("put back probe")
	}

	// Put Back refuses when the Trash copy's inode changed.
	a = act("files_trash", `{"paths":[`+jsonStr(f)+`]}`)
	mustResolve(t, op, a)
	out, err = op.Run(ctx, roundTrip(t, a), e.rc(nil))
	if err != nil {
		t.Fatal(err)
	}
	tp := e.trash[len(e.trash)-1]
	_ = os.Remove(tp)
	writeFile(t, tp, "replaced")
	if r := refusal(t, pb, act("files_put_back", string(out.Undo.Inverse.Params))); r.Code != "not_allowed" {
		t.Fatalf("inode changed: %+v", r)
	}
}

func TestFilesTrashPathRules(t *testing.T) {
	e := newEnv(t)
	op := e.op("files_trash")
	writeFile(t, filepath.Join(e.home, ".ssh", "id_ed25519"), "k")
	writeFile(t, filepath.Join(e.home, ".Trash", "old"), "k")
	outside := filepath.Join(e.dir, "outside.txt")
	writeFile(t, outside, "x")
	if err := os.Symlink(e.dir, filepath.Join(e.home, "escape")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, code string }{
		{outside, "t3_forbidden"},
		{"~/escape/outside.txt", "t3_forbidden"}, // resolves outside the home folder
		{"~", "not_allowed"},
		{"~/Library", "not_allowed"},
		{"~/library", "not_allowed"},
		{"~/.Trash/old", "not_allowed"},
		{"~/.ssh/id_ed25519", "t3_forbidden"},
		{"~/missing", "not_found"},
		{"relative/path", "invalid_argument"},
		{e.root, "t3_forbidden"},
	} {
		if r := refusal(t, op, act("files_trash", `{"paths":[`+jsonStr(c.path)+`]}`)); r.Code != c.code {
			t.Fatalf("%s: got %s (%s)", c.path, r.Code, r.Message)
		}
	}
	// A symlink item moves the link, not its target; the card shows both.
	link := filepath.Join(e.home, "link-to-outside")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	a := act("files_trash", `{"paths":["~/link-to-outside"]}`)
	d := mustResolve(t, op, a)
	if a.Targets[0].Path != link || d.Untrusted["path0_link_target"] != outside {
		t.Fatalf("symlink item: %+v %+v", a.Targets, d.Untrusted)
	}
	if _, err := op.Run(context.Background(), roundTrip(t, a), e.rc(nil)); err != nil {
		t.Fatal(err)
	}
	if !exists(outside) {
		t.Fatal("the link's target was moved")
	}
}

// A path written in another case names the same item on a case-insensitive volume: the
// resolver takes the last component's on-disk case too, so the denylists see the real name
// and the execution-time check agrees with the captured path.
func TestFilesTrashCaseVariants(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	op := e.op("files_trash")
	f := filepath.Join(e.home, "Old Stuff", "Notes.txt")
	writeFile(t, f, "hello")
	if _, err := os.Lstat(filepath.Join(e.home, "old stuff", "NOTES.TXT")); err != nil {
		t.Skip("the temporary folder is on a case-sensitive volume")
	}
	writeFile(t, filepath.Join(e.home, "Library", "Keychains", "login.keychain-db"), "k")
	writeFile(t, filepath.Join(e.home, "proj", ".Env.local"), "k")

	c, err := canonPath(filepath.Join(e.home, "old stuff", "NOTES.TXT"))
	if err != nil || c != f {
		t.Fatalf("canonPath = %q, %v; want %q", c, err, f)
	}
	missing := filepath.Join(e.home, "Old Stuff", "Not-There")
	if c, err := canonPath(filepath.Join(e.home, "old stuff", "Not-There")); err != nil || c != missing {
		t.Fatalf("canonPath of a missing leaf = %q, %v", c, err)
	}

	a := act("files_trash", `{"paths":["~/old stuff/NOTES.TXT"]}`)
	mustResolve(t, op, a)
	if a.Targets[0].Path != f {
		t.Fatalf("target %q, want the on-disk case %q", a.Targets[0].Path, f)
	}
	if code, det := op.Check(ctx, roundTrip(t, a)); code != "" {
		t.Fatalf("check after a case-variant resolve: %s %s", code, det)
	}
	for _, p := range []string{"~/Library/keychains", "~/library/KEYCHAINS/login.keychain-db", "~/proj/.ENV.local"} {
		if r := refusal(t, op, act("files_trash", `{"paths":[`+jsonStr(p)+`]}`)); r.Code != "t3_forbidden" || r.Reason != "T3_SECRETS" {
			t.Fatalf("%s: got %s %s (%s)", p, r.Code, r.Reason, r.Message)
		}
	}
}

func TestFilePreconditionsStale(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	op := e.op("files_trash")
	parent := filepath.Join(e.home, "Projects", "old")
	f := filepath.Join(parent, "big.iso")
	writeFile(t, f, "v1")
	resolve := func(p string) *policy.Action {
		a := act("files_trash", `{"paths":[`+jsonStr(p)+`]}`)
		mustResolve(t, op, a)
		return roundTrip(t, a)
	}

	// Changed inode: the file was replaced by another with the same name and size.
	a := resolve(f)
	_ = os.Remove(f)
	writeFile(t, f, "v1")
	if code, _ := op.Check(ctx, a); code != "STALE_FILE" {
		t.Fatalf("inode: %q", code)
	}
	// Modified in place.
	a = resolve(f)
	if err := os.WriteFile(f, []byte("v2 longer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _ := op.Check(ctx, a); code != "STALE_FILE" {
		t.Fatalf("modified: %q", code)
	}
	// A symlink swapped in for a parent folder (same final inode reachable through it).
	a = resolve(f)
	moved := filepath.Join(e.home, "Projects", "old-real")
	if err := os.Rename(parent, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, parent); err != nil {
		t.Fatal(err)
	}
	if code, det := op.Check(ctx, a); code != "STALE_FILE" || !strings.Contains(det, "symlink") {
		t.Fatalf("symlink swap: %q %q", code, det)
	}
	if _, err := op.Run(ctx, a, e.rc(nil)); err == nil && !exists(filepath.Join(moved, "big.iso")) {
		t.Fatal("ran through a swapped symlink")
	}
	_ = os.Remove(parent)
	_ = os.Rename(moved, parent)

	// A folder that grew by more than 5%.
	dir := filepath.Join(e.home, "Projects", "grow")
	writeFile(t, filepath.Join(dir, "a"), strings.Repeat("a", 64<<10))
	a = resolve(dir)
	writeFile(t, filepath.Join(dir, "sub", "b"), strings.Repeat("b", 256<<10))
	if code, _ := op.Check(ctx, a); code != "STALE_FILE" {
		t.Fatalf("growth: %q", code)
	}
	// Gone.
	a = resolve(f)
	_ = os.Remove(f)
	if code, _ := op.Check(ctx, a); code != "STALE_FILE" {
		t.Fatalf("gone: %q", code)
	}
}
