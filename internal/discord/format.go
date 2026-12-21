package discord

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	pieceMax     = 1900 // target per message; Discord's hard limit is 2000 (DC-56)
	replyMaxRune = 9000 // longer replies are cut with a pointer to the dashboard (DC-58)
	cursor       = "▍"
)

var (
	reHeading456 = regexp.MustCompile(`^#{4,6}\s+(.*\S)\s*$`)
	reTaskOpen   = regexp.MustCompile(`^(\s*[-*]\s+)\[ \]\s`)
	reTaskDone   = regexp.MustCompile(`^(\s*[-*]\s+)\[[xX]\]\s`)
	reTableSep   = regexp.MustCompile(`^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$`)
	reEnvelope   = regexp.MustCompile(`(?i)<(/?)(owner_message|commander_event)`)
)

// toDiscord converts Markdown to what Discord renders: tables become code blocks, headings of
// level 4-6 become bold, task items use check boxes, and very long replies are cut (DC-58).
func toDiscord(md string) string {
	if utf8.RuneCountInString(md) > replyMaxRune {
		cut := 0
		for i := range md {
			if cut == replyMaxRune {
				md = md[:i]
				break
			}
			cut++
		}
		md = strings.TrimRight(md, "\n ") + "\n\n-# More on the dashboard."
	}
	lines := strings.Split(md, "\n")
	out := make([]string, 0, len(lines)+4)
	inFence := false
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		if strings.HasPrefix(strings.TrimLeft(ln, " "), "```") {
			inFence = !inFence
			out = append(out, ln)
			continue
		}
		if inFence {
			out = append(out, ln)
			continue
		}
		// table: a header row, then a separator row, then body rows
		if strings.Contains(ln, "|") && i+1 < len(lines) && reTableSep.MatchString(lines[i+1]) && strings.Contains(lines[i+1], "-") {
			j := i
			for j < len(lines) && strings.Contains(lines[j], "|") && strings.TrimSpace(lines[j]) != "" {
				j++
			}
			out = append(out, "```")
			out = append(out, lines[i:j]...)
			out = append(out, "```")
			i = j - 1
			continue
		}
		if m := reHeading456.FindStringSubmatch(ln); m != nil {
			out = append(out, "**"+m[1]+"**")
			continue
		}
		if reTaskOpen.MatchString(ln) {
			ln = reTaskOpen.ReplaceAllString(ln, "${1}☐ ")
		} else if reTaskDone.MatchString(ln) {
			ln = reTaskDone.ReplaceAllString(ln, "${1}☑ ")
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// fenceState scans s for code fences starting from (open, lang) and returns the state at the end.
func fenceState(s string, open bool, lang string) (bool, string) {
	for _, ln := range strings.Split(s, "\n") {
		t := strings.TrimLeft(ln, " ")
		if !strings.HasPrefix(t, "```") {
			continue
		}
		if open {
			open, lang = false, ""
		} else {
			open, lang = true, strings.TrimSpace(strings.TrimLeft(t, "`"))
		}
	}
	return open, lang
}

// splitDiscord cuts s into pieces of at most max characters. It splits at a blank line, then
// a newline, then a space, then a hard cut past the first third of the window. A piece never
// ends inside a code fence: the fence is closed there and reopened, with its language tag, at
// the start of the next piece (DC-56).
func splitDiscord(s string, max int) []string {
	var out []string
	open, lang := false, ""
	for {
		prefix := ""
		if open {
			prefix = "```" + lang + "\n"
		}
		budget := max - len(prefix) - 4 // room to close a fence: "\n```"
		if len(s) <= budget {
			piece := prefix + s
			if o, _ := fenceState(piece, false, ""); o {
				piece += "\n```"
			}
			return append(out, piece)
		}
		cut := cutPoint(s, budget)
		body := strings.TrimRight(s[:cut], "\n ")
		if body == "" {
			body = s[:cut]
		}
		piece := prefix + body
		nOpen, nLang := fenceState(piece, false, "")
		if nOpen {
			piece += "\n```"
		}
		out = append(out, piece)
		open, lang = nOpen, nLang
		s = strings.TrimLeft(s[cut:], "\n")
		if s == "" {
			return out
		}
	}
}

// cutPoint picks where to cut s so the head is at most budget bytes.
func cutPoint(s string, budget int) int {
	w := s[:budget]
	floor := budget / 3
	for _, sep := range []string{"\n\n", "\n", " "} {
		if i := strings.LastIndex(w, sep); i > floor {
			return i
		}
	}
	for budget > 0 && !utf8.RuneStart(s[budget]) { // hard cut on a rune boundary
		budget--
	}
	return budget
}

// closeFence appends a closing fence when s ends inside one (an edit shown mid-stream, DC-57).
func closeFence(s string) string {
	if o, _ := fenceState(s, false, ""); o {
		return s + "\n```"
	}
	return s
}

var mdEscaper = strings.NewReplacer(
	"\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "~", "\\~", "|", "\\|",
	"<@", "<\u200b@", "<#", "<\u200b#", "@everyone", "@\u200beveryone", "@here", "@\u200bhere",
)

// escapeMD escapes untrusted text for use in running Markdown (DC-26).
func escapeMD(s string) string {
	s = mdEscaper.Replace(s)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, ">") {
			lines[i] = "\\" + l
		}
	}
	return strings.Join(lines, "\n")
}

// codeSafe makes s safe inside a code block or inline code.
func codeSafe(s string) string {
	s = strings.ReplaceAll(s, "`", "'")
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}, s)
}

// truncate cuts s to n runes with a trailing ellipsis.
func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for j := range s {
		if i == n-1 {
			return s[:j] + "…"
		}
		i++
	}
	return s
}

// escapeEnvelope defuses the tags that wrap owner text and daemon events (DC-30a), so the
// owner's text cannot forge one.
func escapeEnvelope(s string) string { return reEnvelope.ReplaceAllString(s, "&lt;$1$2") }

// redactOutbound replaces anything that looks like a credential in outgoing text (DC-27).
func redactOutbound(s string) string {
	for _, p := range secretPatterns {
		if p.name == "spoken_password" {
			continue // too broad for outgoing prose
		}
		s = p.re.ReplaceAllString(s, "[redacted]")
	}
	return s
}
