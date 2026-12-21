package protected

import (
	"errors"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

var errProcTable = errors.New("protected: cannot read the process table")

// Why codes (SPEC §6.7, tools.md protected_check).
const (
	WhyT3Tree     = "t3_tree"
	WhyRunning    = "running_from_project"
	WhyInstalled  = "installed_build"
	WhyDescendant = "descendant"
	WhyAncestor   = "ancestor"
	WhyDependency = "runtime_dependency"
	WhyToolchain  = "toolchain"
	WhyManual     = "manual"
	WhyAlways     = "always"
)

// whyRank orders reasons when one thing has several: the first is shown.
var whyRank = map[string]int{
	WhyAlways: 0, WhyT3Tree: 1, WhyInstalled: 2, WhyManual: 3, WhyRunning: 4,
	WhyDescendant: 5, WhyAncestor: 6, WhyDependency: 7, WhyToolchain: 8,
}

func rank(why string) int {
	if r, ok := whyRank[why]; ok {
		return r
	}
	return 99
}

// seedLike reports whether a process with this reason protects its descendants.
func seedLike(why string) bool {
	switch why {
	case WhyT3Tree, WhyRunning, WhyInstalled, WhyDescendant:
		return true
	}
	return false
}

// norm is the comparison form of a path: cleaned and case-folded (APFS is case-insensitive,
// PS-03).
func norm(p string) string {
	if p == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean(p))
}

// underNorm reports p == root or p inside root; both are already norm()ed.
func underNorm(p, root string) bool {
	if root == "" || p == "" {
		return false
	}
	if root == "/" {
		return strings.HasPrefix(p, "/")
	}
	return p == root || strings.HasPrefix(p, root+"/")
}

// clean makes an untrusted display string safe: control and bidi characters go, the length is
// cut, and the home folder is written as "~".
func clean(s, home string, max int) string {
	if home != "" && home != "/" {
		if s == home {
			s = "~"
		} else if strings.HasPrefix(s, home+"/") {
			s = "~" + s[len(home):]
		}
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) || r == 0xFEFF {
			continue
		}
		if n++; n > max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// enclosingApp returns the outermost "X.app" folder of p, or "".
func enclosingApp(p string) string {
	i := strings.Index(p, ".app/")
	if i < 0 {
		if strings.HasSuffix(p, ".app") {
			return p
		}
		return ""
	}
	return p[:i+4]
}

// systemExe reports executables that belong to macOS: they are never toolchains of a project.
func systemExe(p string) bool {
	for _, pre := range []string{"/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/",
		"/Library/Apple/", "/private/var/db/", "/usr/lib/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// truncComm cuts a name to the 16 characters p_comm can hold.
func truncComm(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}
