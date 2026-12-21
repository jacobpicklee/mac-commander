package policy

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// messages holds one user-facing message per code (§2.2 and the execution-time codes after
// it). Placeholders in braces are filled by message() from typed values, escaped.
var messages = map[ReasonCode]string{
	OK_READ:      "Read-only.",
	OK_T1_READ:   "You started this session, so Commander may read the screen.",
	OK_OWNER:     "You started this from the dashboard.",
	OK_RULE:      `Allowed by your rule "{rule}".`,
	OK_AUTOPILOT: "Autopilot runs safe actions automatically. Undo is in the dashboard.",
	OK_RECHECK:   "The checks passed again just before running.",

	E_UNKNOWN_ACTION:  `Commander has no action called "{name}".`,
	E_INVALID_PARAMS:  "The parameters are not valid: {detail}.",
	E_BATCH_TOO_LARGE: "A proposal can hold at most {n} items.",
	PAUSED:            "Commander is paused. Resume from the dashboard or Discord.",

	T3_SECURITY:       "Commander never turns off SIP, FileVault, Gatekeeper or the firewall.",
	T3_SECRETS:        "Commander never touches the Keychain, password managers or keys.",
	T3_PASSWORD_ENTRY: "Commander never types into password fields or answers password or privacy prompts. Please handle this one yourself.",
	T3_PATH_SCOPE:     "That path is outside the folders Commander may clean or move.",
	T3_SYSTEM_PATH:    "That is part of macOS. Commander leaves it alone.",
	T3_SUDO:           "Admin rights are only used for the actions on the privileged list.",
	T3_EGRESS:         "Commander never sends files or data off this Mac.",
	T3_INTERPRETER:    "Commander never runs shells or script interpreters.",
	T3_SELF:           "Commander never changes its own policy, code, data or permissions. Use Settings.",
	T3_DISCARD:        "Commander never discards unsaved work.",

	PROTECTED:           "{target} is protected ({reason}). You can override this once in the dashboard.",
	PROTECTED_BUILD:     "A protected build is using {cache} right now. Try again when it finishes.",
	SUDO_LOCKED:         "Admin actions are locked until {time} after 3 wrong passwords.",
	RULE_PRIVILEGED:     "Rules can't run admin actions.",
	RULE_DENY:           `Your rule "{rule}" says never to do this.`,
	SCREENSHOTS_OFF:     "Screenshots are turned off in Settings.",
	ASK_TIER:            "This needs your approval.",
	ASK_OBSERVE:         "Commander is in Observe mode, so it only proposes.",
	ASK_RULE:            `Your rule "{rule}" asks you first.`,
	ASK_LOCAL_ONLY:      "This can only be approved in the dashboard.",
	ASK_PRIVILEGED:      "This needs your admin password, in the dashboard.",
	ASK_T1_READ:         "This session wasn't started by you, so reading the screen needs your approval.",
	OBSERVE_NO_RULES:    "Commander is in Observe mode, so rules don't run.",
	ASK_SLEEP_PROTECTED: "Protected processes are running, so no rule may put the Mac to sleep.",
	ASK_STOPS_PROTECTED: "This stops protected processes ({list}). Approving it in the dashboard is your one-time override.",
	RATE_RUN_ACTIONS:    "This Claude run has reached its limit of {n} actions.",
	RATE_RUN_PENDING:    "This run already has {n} open proposals waiting for you.",
	RATE_DAY_AUTO:       "Automatic actions are over today's limit of {n}, so this one needs you.",
	RATE_RULE:           `Rule "{rule}" already ran {n} times today.`,
	RATE_HOUR_KILLS:     "Too many force quits this hour; approve this one yourself.",
	LOCAL_BYTES:         "That would delete more than 20 GB today, so it needs the dashboard.",
	BUSY_PRIVILEGED:     "Another admin action is running.",

	STALE_PROCESS:     "The process restarted or exited since you approved, so nothing was done.",
	STALE_FILE:        "The file changed since you approved, so it was left alone.",
	STALE_DIALOG:      "The dialog changed or closed.",
	STALE_LAUNCH:      "The startup item changed since you approved, so it was left alone.",
	STALE_SNAPSHOT:    "The snapshot is no longer there, so nothing was deleted.",
	STALE_SETTING:     "The setting changed since you approved, so it was left alone.",
	STALE_PROTECTED:   "It became protected since you approved.",
	EXPIRED:           "The approval expired.",
	STALE_CARD:        "This card is out of date.",
	WRONG_CHANNEL:     "Approve in the dashboard.",
	PAUSED_NO_APPROVE: "Commander is paused; resume to approve. Deny still works.",
	MODE_CHANNEL:      "Autopilot can only be turned on in the dashboard.",
	SUDO_BAD_PASSWORD: "Wrong password ({n}/3).",
	SUDO_NOT_ADMIN:    "This account can't use admin rights, so admin actions are turned off.",
	SUDO_TIMEOUT:      "The admin command took too long and was stopped.",
	SUDO_ERROR:        "The admin command failed: {detail}.",
	SCREEN_LOCKED:     "The screen is locked; queued until you unlock.",
	INTERRUPTED:       "Commander restarted during this action. Check the result and re-approve if needed.",

	SUDO_PASSWORD_REQUIRED: "This needs your admin password, in the dashboard.",
	ALREADY_ANSWERED:       "This card was already {state}.",
	BAD_ITEM:               "This card has no item {n}.",
	ALWAYS_ALLOW_REFUSED:   `"{name}" can't be allowed automatically; approve it each time.`,
}

// wrongChannelLoopback is WRONG_CHANNEL's text with policy.local_only_loopback on.
const wrongChannelLoopback = "Approve in the dashboard on this Mac."

// askLocalOnlyLoopback is ASK_LOCAL_ONLY's text for a tailnet click with
// policy.local_only_loopback on.
const askLocalOnlyLoopback = "This can only be approved in the dashboard on this Mac (127.0.0.1)."

// placeholderDefaults fill a placeholder the caller left out.
var placeholderDefaults = map[string]string{
	"rule": "unnamed", "name": "unknown", "detail": "see the dashboard", "n": "?", "target": "That item",
	"reason": "protected", "cache": "this cache", "time": "later", "list": "see the card", "state": "answered",
}

// MaxMessageArg is the cut length of one untrusted value inside a message (tools.md §1.6).
const MaxMessageArg = 80

var (
	placeholderRe = regexp.MustCompile(`\{([a-z_]+)\}`)
	// Reserved tags (PL-24, U2): "<", an HTML entity for it or a lookalike, optional
	// whitespace and "/", then the tag name.
	reservedTagRe = regexp.MustCompile(`(?i)(?:<|&lt;?|&#0*60;?|&#x0*3c;?|\x{FF1C}|\x{FE64}|\x{2039}|\x{3008}|\x{2329}|\x{276E}|\x{02C2})(\s*/?\s*)(commander_event|owner_message)`)
)

// Sanitize cleans one untrusted string for display: bidi, control, zero-width and other
// format characters are removed, reserved tags are escaped, and the result is cut to max
// characters (with "…").
func Sanitize(s string, max int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if _, bad := badRune(r, false); bad && r != utf8.RuneError {
			continue
		}
		b.WriteRune(r)
	}
	s = reservedTagRe.ReplaceAllString(b.String(), "&lt;$1$2")
	if max > 0 && utf8.RuneCountInString(s) > max {
		s = truncRunes(s, max-1) + "…"
	}
	return s
}

func message(code ReasonCode, args map[string]string) string {
	tpl, ok := messages[code]
	if !ok {
		return "Refused (" + Sanitize(string(code), 40) + ")."
	}
	if code == WRONG_CHANNEL && args["loopback"] == "true" {
		tpl = wrongChannelLoopback
	}
	if code == ASK_LOCAL_ONLY && args["loopback"] == "true" {
		tpl = askLocalOnlyLoopback
	}
	return placeholderRe.ReplaceAllStringFunc(tpl, func(m string) string {
		k := m[1 : len(m)-1]
		v, ok := args[k]
		if !ok || v == "" {
			v = placeholderDefaults[k]
		}
		return Sanitize(v, MaxMessageArg)
	})
}

// refusalCode maps a reason to the tools.md §1.4 error code.
func refusalCode(code ReasonCode) string {
	c := string(code)
	switch {
	case strings.HasPrefix(c, "T3_"):
		return "t3_forbidden"
	case code == PROTECTED || code == PROTECTED_BUILD:
		return "protected"
	case code == PAUSED || code == PAUSED_NO_APPROVE:
		return "paused"
	case strings.HasPrefix(c, "RATE_"):
		return "rate_limited"
	case code == SUDO_LOCKED:
		return "privileged_locked"
	case code == BUSY_PRIVILEGED:
		return "busy"
	case code == E_INVALID_PARAMS || code == E_UNKNOWN_ACTION || code == E_BATCH_TOO_LARGE || code == BAD_ITEM:
		return "invalid_argument"
	case code == SCREENSHOTS_OFF:
		return "screenshots_disabled"
	case strings.HasPrefix(c, "STALE_") && code != STALE_CARD, code == EXPIRED:
		return "stale"
	case code == STALE_CARD || code == ALREADY_ANSWERED:
		return "invalid_state"
	}
	return "not_allowed" // RULE_DENY, RULE_PRIVILEGED, OBSERVE_NO_RULES, WRONG_CHANNEL, MODE_CHANNEL, …
}
