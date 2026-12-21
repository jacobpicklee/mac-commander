package tools

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxUntrustedChars is the cut length of one untrusted string (tools.md §1.3, §1.7).
const MaxUntrustedChars = 512

var (
	ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]`)
	// Applied to the serialized result. Whitespace may sit after "<", including JSON
	// escapes of whitespace inside a string ("\n", "\t", "\r"). The "<" may also be a
	// lookalike (fullwidth, small, angle quotation marks and brackets) or a numeric entity
	// (PL-24, PI-37); "&lt;" needs no handling: it is already the escape.
	reservedRe = regexp.MustCompile(`(?i)(?:<|＜|﹤|‹|〈|⟨|❮|˂|&#0*60;|&#x0*3c;)((?:\s|\\[nrt])*/?(?:\s|\\[nrt])*(?:owner_message|commander_event))`)
	// Redactor for sensitive tools (tools.md §1.3).
	sensitiveRe = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|authorization|bearer)\s*[=:]\s*\S+`),
		regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`),
	}
)

// EscapeReserved writes &lt; for the "<" of every reserved tag (BRN-11, U2, PL-24). It runs
// on the serialized result, so trusted and untrusted fields alike are covered.
func EscapeReserved(b []byte) []byte {
	if !reservedRe.Match(b) {
		return b
	}
	return reservedRe.ReplaceAll(b, []byte("&lt;$1"))
}

// EscapeReservedString is EscapeReserved for a string.
func EscapeReservedString(s string) string { return string(EscapeReserved([]byte(s))) }

// SanitizeString cleans one untrusted string: control characters other than \n and \t,
// ANSI escapes, bidi overrides and zero-width characters are removed, the home folder is
// written as "~", and the result is cut to max characters with a "…[+N]" marker.
func SanitizeString(s, home string, max int) string {
	if max <= 0 {
		max = MaxUntrustedChars
	}
	if strings.IndexByte(s, 0x1b) >= 0 {
		s = ansiRe.ReplaceAllString(s, "")
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	clean := true
	for _, r := range s {
		if dropRune(r) {
			clean = false
			break
		}
	}
	if !clean {
		var b strings.Builder
		b.Grow(len(s))
		for _, r := range s {
			if !dropRune(r) {
				b.WriteRune(r)
			}
		}
		s = b.String()
	}
	if home != "" && len(home) > 1 && strings.Contains(s, home) {
		s = strings.ReplaceAll(s, home, "~")
	}
	if n := utf8.RuneCountInString(s); n > max && !(n <= max+24 && cutMarkRe.MatchString(s)) {
		cut := 0
		for i := range s {
			if cut == max {
				s = s[:i] + "…[+" + strconv.Itoa(n-max) + "]"
				break
			}
			cut++
		}
	}
	return s
}

func dropRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0x200b && r <= 0x200f, r == 0x2060, r == 0xfeff, r == 0x061c:
		return true
	}
	return unicode.Is(unicode.Cf, r) && r != 0xad
}

// RedactSensitive applies the redactor used by sensitive tools.
func RedactSensitive(s string) string {
	for _, re := range sensitiveRe {
		s = re.ReplaceAllString(s, "[redacted]")
	}
	return s
}

// sanitizeTree sanitizes every string in v (maps, slices, strings) in place.
func sanitizeTree(v any, home string, sensitive bool) any {
	switch t := v.(type) {
	case string:
		s := SanitizeString(t, home, MaxUntrustedChars)
		if sensitive {
			s = RedactSensitive(s)
		}
		return s
	case []any:
		for i := range t {
			t[i] = sanitizeTree(t[i], home, sensitive)
		}
		return t
	case []string:
		out := make([]any, len(t))
		for i, s := range t {
			out[i] = sanitizeTree(s, home, sensitive)
		}
		return out
	case map[string]any:
		for k, x := range t {
			t[k] = sanitizeTree(x, home, sensitive)
		}
		return t
	}
	return v
}

var cutMarkRe = regexp.MustCompile(`…\[\+\d+\]$`)

var identRe = regexp.MustCompile(`^[A-Za-z0-9_.:+-]{0,64}$`)

// trustedKey names keys whose short identifier values are daemon-produced (enums, ids,
// timestamps). Everything else that is a string came from outside (tools.md §1.3).
func trustedKey(k string) bool {
	switch k {
	case "id", "kind", "state", "status", "tier", "action", "scope", "confidence", "unit", "severity",
		"type", "proto", "energy", "pressure", "thermal", "source", "section", "category_id", "item_id",
		"clean_tier", "confirm", "owner", "as_of", "ts", "t", "start", "level", "reason_code", "why",
		"display_id", "mount", "denied", "format", "health", "overridable":
		return true
	case "bundle_id":
		return false
	}
	return strings.HasSuffix(k, "_at") || strings.HasSuffix(k, "_id") || strings.HasSuffix(k, "_code") ||
		strings.HasSuffix(k, "_state") || strings.HasSuffix(k, "_kind")
}

// SplitUntrusted reshapes a provider document (inventory, storage) into the untrusted
// convention: in every object, strings that are not short daemon identifiers under a
// trusted key move into that object's "untrusted" member, sanitized. Numbers, booleans
// and nulls stay where they are.
func SplitUntrusted(v any, home string) any {
	switch t := v.(type) {
	case []any:
		for i := range t {
			t[i] = splitValue(t[i], home)
		}
		return t
	case map[string]any:
		var un map[string]any
		if u, ok := t["untrusted"].(map[string]any); ok {
			un = u
			sanitizeTree(un, home, false)
		}
		for k, x := range t {
			if k == "untrusted" {
				continue
			}
			if isUntrustedLeaf(k, x) {
				if un == nil {
					un = map[string]any{}
				}
				un[k] = sanitizeTree(x, home, false)
				delete(t, k)
				continue
			}
			t[k] = SplitUntrusted(x, home)
		}
		if un != nil {
			t["untrusted"] = un
		}
		return t
	}
	return v
}

func splitValue(v any, home string) any {
	switch v.(type) {
	case string:
		// A bare string inside a list has no key; it is outside text.
		return map[string]any{"untrusted": map[string]any{"value": sanitizeTree(v, home, false)}}
	}
	return SplitUntrusted(v, home)
}

// isUntrustedLeaf reports whether x (under key k) must move into "untrusted".
func isUntrustedLeaf(k string, x any) bool {
	switch t := x.(type) {
	case string:
		return !(trustedKey(k) && identRe.MatchString(t))
	case []any:
		if len(t) == 0 {
			return false
		}
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return false // a list of objects: recurse instead
			}
			if !(trustedKey(strings.TrimSuffix(k, "s")) && identRe.MatchString(s)) && !(k == "reason_codes" && identRe.MatchString(s)) {
				return true
			}
		}
		return false
	}
	return false
}

// hasUntrusted reports whether v contains an "untrusted" member anywhere.
func hasUntrusted(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["untrusted"]; ok {
			return true
		}
		for _, x := range t {
			if hasUntrusted(x) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if hasUntrusted(x) {
				return true
			}
		}
	}
	return false
}
