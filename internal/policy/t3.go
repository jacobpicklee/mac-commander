package policy

import (
	"path"
	"strings"
)

// T3 checks (policy.md §10.1), the parts that apply to the M4 catalog, in the spec's order:
// T3_SELF, T3_SECRETS, T3_PATH_SCOPE, T3_SYSTEM_PATH. (T3_PASSWORD_ENTRY, T3_SECURITY,
// T3_DISCARD, T3_SUDO, T3_INTERPRETER and T3_EGRESS need dialogs, system_set or shell_exec,
// which M4 does not have. Privileged ops are an allowlist by construction: an op that is not
// in the catalog is E_UNKNOWN_ACTION, and the tools layer reports it as T3_SUDO.)

// Reason codes (§2.2), plus the execution-time and answer codes.
const (
	OK_READ      ReasonCode = "OK_READ"
	OK_T1_READ   ReasonCode = "OK_T1_READ"
	OK_OWNER     ReasonCode = "OK_OWNER"
	OK_RULE      ReasonCode = "OK_RULE"
	OK_AUTOPILOT ReasonCode = "OK_AUTOPILOT"
	OK_RECHECK   ReasonCode = "OK_RECHECK" // Recheck: the execution-time checks passed

	E_UNKNOWN_ACTION  ReasonCode = "E_UNKNOWN_ACTION"
	E_INVALID_PARAMS  ReasonCode = "E_INVALID_PARAMS"
	E_BATCH_TOO_LARGE ReasonCode = "E_BATCH_TOO_LARGE"
	PAUSED            ReasonCode = "PAUSED"

	T3_SECURITY       ReasonCode = "T3_SECURITY"
	T3_SECRETS        ReasonCode = "T3_SECRETS"
	T3_PASSWORD_ENTRY ReasonCode = "T3_PASSWORD_ENTRY"
	T3_PATH_SCOPE     ReasonCode = "T3_PATH_SCOPE"
	T3_SYSTEM_PATH    ReasonCode = "T3_SYSTEM_PATH"
	T3_SUDO           ReasonCode = "T3_SUDO"
	T3_EGRESS         ReasonCode = "T3_EGRESS"
	T3_INTERPRETER    ReasonCode = "T3_INTERPRETER"
	T3_SELF           ReasonCode = "T3_SELF"
	T3_DISCARD        ReasonCode = "T3_DISCARD"

	PROTECTED           ReasonCode = "PROTECTED"
	PROTECTED_BUILD     ReasonCode = "PROTECTED_BUILD"
	SUDO_LOCKED         ReasonCode = "SUDO_LOCKED"
	RULE_PRIVILEGED     ReasonCode = "RULE_PRIVILEGED"
	RULE_DENY           ReasonCode = "RULE_DENY"
	SCREENSHOTS_OFF     ReasonCode = "SCREENSHOTS_OFF"
	ASK_TIER            ReasonCode = "ASK_TIER"
	ASK_OBSERVE         ReasonCode = "ASK_OBSERVE"
	ASK_RULE            ReasonCode = "ASK_RULE"
	ASK_LOCAL_ONLY      ReasonCode = "ASK_LOCAL_ONLY"
	ASK_PRIVILEGED      ReasonCode = "ASK_PRIVILEGED"
	ASK_T1_READ         ReasonCode = "ASK_T1_READ"
	OBSERVE_NO_RULES    ReasonCode = "OBSERVE_NO_RULES"
	ASK_SLEEP_PROTECTED ReasonCode = "ASK_SLEEP_PROTECTED"
	ASK_STOPS_PROTECTED ReasonCode = "ASK_STOPS_PROTECTED"
	RATE_RUN_ACTIONS    ReasonCode = "RATE_RUN_ACTIONS"
	RATE_RUN_PENDING    ReasonCode = "RATE_RUN_PENDING"
	RATE_DAY_AUTO       ReasonCode = "RATE_DAY_AUTO"
	RATE_RULE           ReasonCode = "RATE_RULE"
	RATE_HOUR_KILLS     ReasonCode = "RATE_HOUR_KILLS"
	LOCAL_BYTES         ReasonCode = "LOCAL_BYTES"
	BUSY_PRIVILEGED     ReasonCode = "BUSY_PRIVILEGED"

	// Execution-time and answer codes (§2.2 after the table, §4.3, §4.5, §5.5).
	STALE_PROCESS     ReasonCode = "STALE_PROCESS"
	STALE_FILE        ReasonCode = "STALE_FILE"
	STALE_DIALOG      ReasonCode = "STALE_DIALOG"
	STALE_LAUNCH      ReasonCode = "STALE_LAUNCH"
	STALE_SNAPSHOT    ReasonCode = "STALE_SNAPSHOT"
	STALE_SETTING     ReasonCode = "STALE_SETTING"
	STALE_PROTECTED   ReasonCode = "STALE_PROTECTED"
	EXPIRED           ReasonCode = "EXPIRED"
	STALE_CARD        ReasonCode = "STALE_CARD"
	WRONG_CHANNEL     ReasonCode = "WRONG_CHANNEL"
	PAUSED_NO_APPROVE ReasonCode = "PAUSED_NO_APPROVE"
	MODE_CHANNEL      ReasonCode = "MODE_CHANNEL"
	SUDO_BAD_PASSWORD ReasonCode = "SUDO_BAD_PASSWORD"
	SUDO_NOT_ADMIN    ReasonCode = "SUDO_NOT_ADMIN"
	SUDO_TIMEOUT      ReasonCode = "SUDO_TIMEOUT"
	SUDO_ERROR        ReasonCode = "SUDO_ERROR"
	SCREEN_LOCKED     ReasonCode = "SCREEN_LOCKED"
	INTERRUPTED       ReasonCode = "INTERRUPTED"
	// Answer codes this package adds (CheckAnswer).
	SUDO_PASSWORD_REQUIRED ReasonCode = "SUDO_PASSWORD_REQUIRED" // privileged approve without a verified password
	ALREADY_ANSWERED       ReasonCode = "ALREADY_ANSWERED"       // the approval is no longer pending
	BAD_ITEM               ReasonCode = "BAD_ITEM"               // an item index that the card does not have
	ALWAYS_ALLOW_REFUSED   ReasonCode = "ALWAYS_ALLOW_REFUSED"   // "Always allow" on an item no automatic rule may cover
)

// ---------------------------------------------------------------------------- paths

// ExpandHome turns "~/x" into home+"/x". Other paths are returned unchanged.
func ExpandHome(p, home string) string {
	if strings.HasPrefix(p, "~/") && home != "" {
		return strings.TrimRight(home, "/") + p[1:]
	}
	return p
}

// under reports whether p is root or inside it (component-wise).
func under(p, root string) bool {
	if root == "" || p == "" {
		return false
	}
	if root == "/" {
		return strings.HasPrefix(p, "/")
	}
	root = strings.TrimRight(root, "/")
	return p == root || strings.HasPrefix(p, root+"/")
}

// strictAncestor reports whether p is a proper ancestor of q.
func strictAncestor(p, q string) bool { return p != q && under(q, p) && p != "" }

// underFold and strictAncestorFold ignore case. The T3 lists use them: APFS and HFS+ volumes
// are normally case-insensitive, so "~/Library/keychains" is the Keychains folder, and a path
// that does not exist yet must be refused whatever case it is written in.
func underFold(p, root string) bool { return under(strings.ToLower(p), strings.ToLower(root)) }

func strictAncestorFold(p, q string) bool {
	return strictAncestor(strings.ToLower(p), strings.ToLower(q))
}

// BuiltinSensitivePaths is the code-defined denylist (SPEC §10.1, tools.md §1.11), "~"
// expanded. policy.sensitive_paths_extra can only add to it. t3Check always applies it, even
// when Env.SensitivePaths leaves it out.
func BuiltinSensitivePaths(home string) []string {
	h := strings.TrimRight(home, "/")
	l := h + "/Library"
	as := l + "/Application Support"
	return []string{
		h + "/.ssh", h + "/.gnupg", h + "/.aws", h + "/.netrc", h + "/.claude*", h + "/.docker/config.json", h + "/.config/gh",
		l + "/Keychains", "/Library/Keychains", l + "/Cookies", l + "/Safari", l + "/Mail", l + "/Messages",
		h + "/Pictures/Photos Library.photoslibrary",
		l + "/Group Containers/*1password*", l + "/Group Containers/*1Password*", l + "/Group Containers/*bitwarden*",
		l + "/Group Containers/*.com.lastpass.*", l + "/Group Containers/*dashlane*", l + "/Group Containers/*keepassxc*",
		as + "/1Password", as + "/Bitwarden", as + "/KeePassXC", as + "/LastPass", as + "/Dashlane",
		l + "/Containers/com.bitwarden.desktop", l + "/Containers/com.1password.1password",
		as + "/Google/Chrome", as + "/Firefox/Profiles", as + "/BraveSoftware", as + "/Arc", as + "/Microsoft Edge",
		as + "/MacCommander",
	}
}

func sensitiveList(e *Env) []string {
	out := BuiltinSensitivePaths(e.Home)
	if e.Home == "" {
		out = out[:0]
	}
	out = append(out, "/Library/Keychains")
	for _, s := range e.SensitivePaths {
		out = append(out, ExpandHome(s, e.Home))
	}
	return out
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// patMatch compares path p with a denylist pattern. A pattern is an absolute path whose
// components may hold glob characters (path.Match: one "*" component, or "*" inside a
// component such as ".claude*"), optionally ending in "/*" (only what is inside). inside:
// p is the entry or within it; ancestor: p is a folder that holds a match. The comparison
// ignores case (see underFold).
func patMatch(pat, p string) (inside, ancestor bool) {
	onlyChildren := strings.HasSuffix(pat, "/*")
	if onlyChildren {
		pat = strings.TrimSuffix(pat, "/*")
	}
	pc, xc := splitPath(strings.ToLower(pat)), splitPath(strings.ToLower(p))
	n := len(pc)
	if len(xc) < n {
		n = len(xc)
	}
	for i := 0; i < n; i++ {
		ok, err := path.Match(pc[i], xc[i])
		if err != nil || !ok {
			return false, false
		}
	}
	switch {
	case len(xc) < len(pc):
		return false, true
	case len(xc) == len(pc):
		if onlyChildren {
			return false, true // the folder that holds every sensitive child
		}
		return true, false
	default:
		return true, false
	}
}

// envFile: any component that starts with ".env", in any case, is sensitive (SPEC §10.1
// ".env*").
func envFile(p string) bool {
	for _, c := range splitPath(p) {
		if strings.HasPrefix(strings.ToLower(c), ".env") {
			return true
		}
	}
	return false
}

// systemPath is T3_SYSTEM_PATH's list.
func systemPath(p string) bool {
	if underFold(p, "/usr/local") {
		return false
	}
	for _, r := range []string{"/System", "/usr", "/bin", "/sbin", "/Library/Apple"} {
		if underFold(p, r) {
			return true
		}
	}
	return false
}

// selfLabel and selfBundle: Commander's own identities. The prefix is a backstop for an Env
// that forgot one.
func selfID(id string, list []string) bool {
	if id == "" {
		return false
	}
	if strings.HasPrefix(strings.ToLower(id), "com.maccommander.") {
		return true
	}
	for _, x := range list {
		if strings.EqualFold(x, id) {
			return true
		}
	}
	return false
}

// selfPath reports whether p is Commander's own data or binaries, ignoring case.
func selfPath(p string, e *Env) bool {
	for _, c := range e.CommanderPaths {
		if underFold(p, c) {
			return true
		}
	}
	if e.Home != "" && underFold(p, strings.TrimRight(e.Home, "/")+"/Library/Application Support/MacCommander") {
		return true
	}
	return underFold(p, "/Library/Application Support/MacCommander") // the root quarantine (§5.2)
}

// moveKind says how an action treats its path targets.
type moveKind uint8

const (
	noPaths     moveKind = iota
	homeScoped           // files_trash, storage_clean: deletes or moves inside home
	libScoped            // leftovers_quarantine: allowed /Library roots
	daemonPaths          // daemon_remove: the plist and the program
)

func pathKind(name string) moveKind {
	switch name {
	case "files_trash", "storage_clean", "files_put_back":
		return homeScoped
	case "privileged_run.leftovers_quarantine":
		return libScoped
	case "privileged_run.daemon_remove":
		return daemonPaths
	}
	return noPaths
}

// allTargets is the resolver's targets plus the ones the parameters name.
func allTargets(spec *ActionSpec, a *Action, e *Env) []Target {
	if spec == nil || spec.ParamTargets == nil {
		return a.Targets
	}
	pt := spec.ParamTargets(a.Params, e)
	out := make([]Target, 0, len(a.Targets)+len(pt))
	out = append(out, a.Targets...)
	return append(out, pt...)
}

// pathT3 checks one path for a delete or move. It is also used by rule validation on path
// constraints.
func pathT3(p string, kind moveKind, e *Env, prot ProtectedView) ReasonCode {
	if selfPath(p, e) {
		return T3_SELF
	}
	sens := sensitiveList(e)
	for _, s := range sens {
		if in, _ := patMatch(s, p); in {
			return T3_SECRETS
		}
	}
	if envFile(p) {
		return T3_SECRETS
	}
	home := strings.TrimRight(e.Home, "/")
	switch kind {
	case homeScoped:
		if home == "" || p == home || !under(p, home) {
			return T3_PATH_SCOPE
		}
	case libScoped:
		if leftoversPathRule("", p) != nil {
			for _, f := range leftoversForbidden {
				if under(p, f) {
					return T3_SYSTEM_PATH
				}
			}
			return T3_PATH_SCOPE
		}
	case daemonPaths:
		if !strings.HasPrefix(p, "/Library/LaunchDaemons/") && !strings.HasPrefix(p, "/Library/PrivilegedHelperTools/") {
			return T3_PATH_SCOPE
		}
	}
	// Equal to or an ancestor of home, a sensitive path, a protected path or Commander's own.
	if home != "" && underFold(home, p) {
		return T3_PATH_SCOPE
	}
	for _, s := range sens {
		if _, anc := patMatch(s, p); anc {
			return T3_PATH_SCOPE
		}
	}
	for _, c := range e.CommanderPaths {
		if strictAncestorFold(p, c) {
			return T3_PATH_SCOPE
		}
	}
	if l, ok := prot.(ProtectedPathLister); ok && l != nil {
		for _, pp := range l.ProtectedPaths() {
			if strictAncestorFold(p, pp) {
				return T3_PATH_SCOPE
			}
		}
	}
	if systemPath(p) {
		return T3_SYSTEM_PATH
	}
	return ""
}

// t3Check returns the first T3 code that applies, or "".
func t3Check(spec *ActionSpec, a *Action, e *Env, prot ProtectedView) ReasonCode {
	targets := allTargets(spec, a, e)
	// T3_SELF: Commander's labels, bundle ids and executables, whatever the action.
	for _, t := range targets {
		if selfID(t.BundleID, e.CommanderBundleIDs) || selfID(t.Label, e.CommanderLabels) {
			return T3_SELF
		}
		if t.Exe != "" && selfPath(t.Exe, e) {
			return T3_SELF
		}
	}
	kind := pathKind(a.Name)
	if kind == noPaths {
		return ""
	}
	// Paths: every path target, the resolver's realpaths and the expanded parameters alike.
	var worst ReasonCode
	for _, t := range targets {
		if t.Kind != TargetPath || t.Path == "" {
			continue
		}
		if c := pathT3(t.Path, kind, e, prot); c != "" && t3Rank(c) < t3Rank(worst) {
			worst = c
		}
	}
	return worst
}

// t3Rank orders codes as §10.1 lists them, so the result does not depend on target order.
func t3Rank(c ReasonCode) int {
	switch c {
	case T3_SELF:
		return 0
	case T3_SECRETS:
		return 1
	case T3_PATH_SCOPE:
		return 2
	case T3_SYSTEM_PATH:
		return 3
	case "":
		return 99
	}
	return 50
}
