package ops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"maccommander/internal/sysutil"
)

// fileID is a file or folder identity (policy.md §4.5 File / Directory).
type fileID struct {
	Path    string `json:"path"` // canonical path; a symlink's own path when the item is a link
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	Size    int64  `json:"size"` // st_size (files, links)
	MtimeNS int64  `json:"mtime_ns"`
	UID     int    `json:"uid"`
	Mode    uint32 `json:"mode"` // st_mode, type bits included
	Type    string `json:"type"` // file | dir | symlink | other
	// Folders: recursive allocated bytes and entry count from the walker. SizeUnknown when the
	// walk did not finish within its budget.
	Bytes       int64  `json:"bytes,omitempty"`
	Entries     int64  `json:"entries,omitempty"`
	SizeUnknown bool   `json:"size_unknown,omitempty"`
	LinkTarget  string `json:"link_target,omitempty"`
}

func typeOf(m uint32) string {
	switch m & syscall.S_IFMT {
	case syscall.S_IFREG:
		return "file"
	case syscall.S_IFDIR:
		return "dir"
	case syscall.S_IFLNK:
		return "symlink"
	}
	return "other"
}

// lstatID reads the identity of path without following a final symlink.
func lstatID(path string) (fileID, error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return fileID{}, err
	}
	id := fileID{Path: path, Dev: uint64(st.Dev), Ino: st.Ino, Size: st.Size,
		MtimeNS: st.Mtimespec.Sec*1e9 + st.Mtimespec.Nsec, UID: int(st.Uid), Mode: uint32(st.Mode), Type: typeOf(uint32(st.Mode))}
	if id.Type == "symlink" {
		id.LinkTarget, _ = os.Readlink(path)
	}
	if id.Type == "file" || id.Type == "symlink" {
		id.Bytes = st.Blocks * 512
	}
	return id, nil
}

// measure fills a folder's recursive size and entry count within budget.
func measure(ctx context.Context, id *fileID, budget time.Duration) {
	if id.Type != "dir" {
		return
	}
	r, err := sysutil.DirSize(ctx, id.Path, sysutil.WalkOpt{Deadline: time.Now().Add(budget)})
	if err != nil || r.Partial {
		id.SizeUnknown = true
		if err == nil {
			id.Bytes = r.Bytes
		}
		return
	}
	id.Bytes, id.Entries = r.Bytes, r.Files+r.Dirs
}

// sameObject compares the parts of an identity that a rename keeps.
func sameObject(a, b fileID) bool { return a.Dev == b.Dev && a.Ino == b.Ino && a.Type == b.Type }

// compareID reports how cur differs from the captured identity; "" when it matches. Folders
// are re-measured within 2 s and fail on growth over 5% (§4.5, tools.md files_trash).
func compareID(ctx context.Context, was, cur fileID) string {
	switch {
	case cur.Dev != was.Dev || cur.Ino != was.Ino:
		return "a different file is at that path now"
	case cur.Type != was.Type:
		return "the type changed"
	case cur.UID != was.UID:
		return "the owner changed"
	case cur.Mode != was.Mode:
		return "the permissions changed"
	case cur.MtimeNS != was.MtimeNS:
		return "it was modified"
	case cur.Type != "dir" && cur.Size != was.Size:
		return "the size changed"
	case cur.Type == "symlink" && cur.LinkTarget != was.LinkTarget:
		return "the link points somewhere else"
	}
	if cur.Type == "dir" && !was.SizeUnknown {
		measure(ctx, &cur, 2*time.Second)
		if !cur.SizeUnknown {
			if grew(was.Bytes, cur.Bytes, 0.05) {
				return fmt.Sprintf("it grew from %s to %s", fmtBytes(was.Bytes), fmtBytes(cur.Bytes))
			}
			if grew(was.Entries, cur.Entries, 0.05) {
				return "it has more entries"
			}
		}
	}
	return ""
}

func grew(was, now int64, frac float64) bool {
	return float64(now) > float64(was)*(1+frac)+4096
}

// canonDir returns the canonical path of an existing directory: symlinks resolved and the
// on-disk case (STO-09). It uses realpath(3), which never opens the directory (see
// mc_realpath), so it can't block on a privacy-protected folder.
func canonDir(dir string) (string, error) {
	c, err := realPath(dir)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(c)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", unix.ENOTDIR
	}
	return c, nil
}

// canonPath resolves every component but the last (a final symlink is the item itself) and
// gives the last one its on-disk case too, so "~/Library/keychains" comes back as
// ".../Keychains" on a case-insensitive volume. A last component that does not exist keeps
// the case it was given; the policy's lists compare case-insensitively for that reason.
func canonPath(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", errors.New("not absolute")
	}
	p = filepath.Clean(p)
	if p == "/" {
		return "/", nil
	}
	dir, err := canonDir(filepath.Dir(p))
	if err != nil {
		return "", err
	}
	base := filepath.Base(p)
	if n, err := leafName(filepath.Join(dir, base)); err == nil && n != base && strings.EqualFold(n, base) {
		// Only a case difference is taken over. A volume root reports its volume name,
		// which may differ from the mount folder's name.
		base = n
	}
	return filepath.Join(dir, base), nil
}

// symlinkComponent returns the first component of p's parents that is a symlink now, or "".
// Canonical paths had none when they were captured, so any is a swap (§4.5).
func symlinkComponent(p string) string {
	cur := "/"
	parts := strings.Split(strings.TrimPrefix(filepath.Dir(p), "/"), "/")
	for _, c := range parts {
		if c == "" {
			continue
		}
		cur = filepath.Join(cur, c)
		fi, err := os.Lstat(cur)
		if err != nil {
			return ""
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return cur
		}
	}
	return ""
}

// within reports whether p equals root or is inside it.
func within(p, root string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

// withinFold is within, ignoring case: for refusals, where a name that differs only in case
// is the same folder on a case-insensitive volume.
func withinFold(p, root string) bool { return within(strings.ToLower(p), strings.ToLower(root)) }

// checkFile re-checks a captured identity: realpath, no new symlink, same object (§4.5).
func checkFile(ctx context.Context, was fileID) string {
	if l := symlinkComponent(was.Path); l != "" {
		return "a folder on its path became a symlink"
	}
	if c, err := canonPath(was.Path); err != nil || c != was.Path {
		return "its path now resolves somewhere else"
	}
	cur, err := lstatID(was.Path)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return "it is gone"
		}
		return "it can't be read"
	}
	return compareID(ctx, was, cur)
}
