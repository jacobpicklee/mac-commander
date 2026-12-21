package audit

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// Canonical re-encodes JSON compactly with object keys sorted and no HTML escaping.
// Numbers keep their exact text. The result is stable: Canonical(Canonical(x)) == Canonical(x).
func Canonical(raw []byte) ([]byte, error) {
	v, err := decode(raw)
	if err != nil {
		return nil, err
	}
	return encode(v)
}

// CanonicalRedacted is Canonical with every string redacted (Redact).
func CanonicalRedacted(raw []byte, home string) ([]byte, error) {
	v, err := decode(raw)
	if err != nil {
		return nil, err
	}
	return encode(redactValue(v, home))
}

func decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func redactValue(v any, home string) any {
	switch t := v.(type) {
	case string:
		return Redact(t, home)
	case []any:
		for i := range t {
			t[i] = redactValue(t[i], home)
		}
		return t
	case map[string]any:
		for k, x := range t {
			t[k] = redactValue(x, home)
		}
		return t
	}
	return v
}

// Known token shapes and secret-looking assignments (policy.md §9.3).
var redactPatterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`xox[abpr]-[A-Za-z0-9-]{8,}`),
	regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`\b[MN][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}`), // Discord bot token
	regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|bearer)(\s*[=:]\s*|\s+)("[^"]*"|\S+)`),
}

// Redact replaces secret-looking substrings with [redacted] and writes home as "~".
func Redact(s, home string) string {
	if home != "" && len(home) > 1 && strings.Contains(s, home) {
		s = strings.ReplaceAll(s, home, "~")
	}
	for i, re := range redactPatterns {
		if !re.MatchString(s) {
			continue
		}
		if i == len(redactPatterns)-1 {
			s = re.ReplaceAllString(s, "${1}${2}[redacted]")
		} else {
			s = re.ReplaceAllString(s, "[redacted]")
		}
	}
	return s
}
