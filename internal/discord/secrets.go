package discord

import (
	"math"
	"regexp"
	"strings"
	"unicode"
)

// Secret detection for owner text (discord.md §6.5, DC-51). A match means the text is not
// forwarded, stored or logged; only the pattern name is kept.

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"anthropic_key", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`)},
	{"openai_key", regexp.MustCompile(`sk-[A-Za-z0-9]{32,}`)},
	{"github_token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}`)},
	{"github_pat", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{40,}`)},
	{"aws_key_id", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"slack_token", regexp.MustCompile(`xox[abprs]-[A-Za-z0-9-]{10,}`)},
	{"discord_token", regexp.MustCompile(`[MNO][A-Za-z\d_-]{23,27}\.[\w-]{6}\.[\w-]{27,}`)},
	{"pem_private_key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}`)},
	{"spoken_password", regexp.MustCompile(`(?i)(password|passwd|passphrase|pwd|sudo password|admin password)\s*(is|:|=)\s*\S{4,}`)},
}

// ScanSecret returns the name of the first pattern the text trips, or "".
func ScanSecret(s string) string {
	for _, p := range secretPatterns {
		if p.re.MatchString(s) {
			return p.name
		}
	}
	if looksLikeBareSecret(s) {
		return "bare_token"
	}
	return ""
}

// looksLikeBareSecret: a message of at most 3 words where one word is >= 24 characters,
// mixes three character classes, and has Shannon entropy >= 3.8 bits per char.
func looksLikeBareSecret(s string) bool {
	words := strings.Fields(s)
	if len(words) == 0 || len(words) > 3 {
		return false
	}
	for _, w := range words {
		if len(w) < 24 || strings.HasPrefix(w, "/") || strings.HasPrefix(w, "~") || strings.Contains(w, "://") {
			continue
		}
		var lower, upper, digit, other bool
		for _, r := range w {
			switch {
			case unicode.IsLower(r):
				lower = true
			case unicode.IsUpper(r):
				upper = true
			case unicode.IsDigit(r):
				digit = true
			default:
				other = true
			}
		}
		classes := 0
		for _, b := range []bool{lower, upper, digit, other} {
			if b {
				classes++
			}
		}
		if classes >= 3 && shannon(w) >= 3.8 {
			return true
		}
	}
	return false
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	n := 0
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
		n++
	}
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}
