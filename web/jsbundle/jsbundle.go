// Package jsbundle joins web/src/*.js into web/app.js (see web/gen).
//
// Besides concatenating, it does one safe kind of minification: it drops comments and the
// whitespace between tokens, keeping every line break (so automatic semicolon insertion sees
// the same program) and one space wherever two tokens would otherwise fuse ("return x",
// "a - -b"). String, template and regular-expression literals are copied byte for byte. It
// never renames or reorders anything, so the output is the same program token for token.
package jsbundle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Build concatenates every .js file in dir in name order and minifies the result.
func Build(dir string) ([]byte, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.js"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var src strings.Builder
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		src.Write(b)
		if len(b) > 0 && b[len(b)-1] != '\n' {
			src.WriteByte('\n')
		}
	}
	out, err := Minify(src.String())
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

// keywords after which a '/' starts a regular expression, not a division.
var regexAfter = map[string]bool{
	"return": true, "typeof": true, "case": true, "do": true, "else": true, "in": true, "of": true,
	"new": true, "delete": true, "void": true, "throw": true, "instanceof": true, "yield": true, "await": true,
}

func isWord(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Minify removes comments and insignificant whitespace from JavaScript source (see the
// package comment). It fails on an unterminated string, template, regex or comment.
func Minify(src string) (string, error) {
	var out strings.Builder
	out.Grow(len(src))
	var (
		last     byte   // last byte written
		lastWord string // the last token, when it was a word
		space    bool   // whitespace seen since the last token
		nl       bool   // a line break seen since the last token
		line     = 1
	)
	// put writes a token, first resolving the whitespace before it.
	put := func(tok string) {
		c := tok[0]
		switch {
		case nl:
			if out.Len() > 0 {
				out.WriteByte('\n')
			}
		case space:
			if isWord(last) && isWord(c) || last == '+' && c == '+' || last == '-' && c == '-' ||
				last == '/' && (c == '/' || c == '*') || last >= '0' && last <= '9' && c == '.' {
				out.WriteByte(' ')
			}
		}
		space, nl = false, false
		out.WriteString(tok)
		last = tok[len(tok)-1]
	}
	errAt := func(what string) error { return fmt.Errorf("jsbundle: line %d: unterminated %s", line, what) }
	n := len(src)
	for i := 0; i < n; {
		c := src[i]
		switch {
		case c == '\n':
			nl = true
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			space = true
			i++
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return "", errAt("comment")
			}
			body := src[i : i+2+end+2]
			if k := strings.Count(body, "\n"); k > 0 {
				nl = true
				line += k
			} else {
				space = true
			}
			i += len(body)
		case c == '"' || c == '\'':
			j := i + 1
			for ; j < n && src[j] != c; j++ {
				if src[j] == '\\' {
					j++
				} else if src[j] == '\n' {
					return "", errAt("string")
				}
			}
			if j >= n {
				return "", errAt("string")
			}
			put(src[i : j+1])
			lastWord = ""
			i = j + 1
		case c == '`':
			j, err := skipTemplate(src, i)
			if err != nil {
				return "", errAt("template")
			}
			line += strings.Count(src[i:j], "\n")
			put(src[i:j])
			lastWord = ""
			i = j
		case c == '/' && regexOK(last, lastWord, out.Len() == 0):
			j, ok := skipRegex(src, i)
			if !ok { // no closing '/' on this line: it was a division after all
				put("/")
				lastWord = ""
				i++
				continue
			}
			put(src[i:j])
			lastWord = ""
			i = j
		case isWord(c):
			j := i + 1
			for j < n && isWord(src[j]) {
				j++
			}
			put(src[i:j])
			lastWord = src[i:j]
			i = j
		default:
			put(src[i : i+1])
			lastWord = ""
			i++
		}
	}
	if out.Len() > 0 {
		out.WriteByte('\n')
	}
	return out.String(), nil
}

// regexOK reports whether a '/' after the token ending in last starts a regex literal.
func regexOK(last byte, lastWord string, start bool) bool {
	if start {
		return true
	}
	if lastWord != "" {
		return regexAfter[lastWord]
	}
	if isWord(last) || last == ')' || last == ']' || last == '}' {
		return false
	}
	return true
}

// skipRegex returns the end of the regex literal starting at src[i] ('/'), flags included.
func skipRegex(src string, i int) (int, bool) {
	n := len(src)
	inClass := false
	j := i + 1
	for ; j < n; j++ {
		switch src[j] {
		case '\\':
			j++
		case '\n':
			return 0, false
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				j++
				for j < n && isWord(src[j]) {
					j++
				}
				return j, true
			}
		}
	}
	return 0, false
}

var errTemplate = errors.New("template")

// skipTemplate returns the end of the template literal starting at src[i] ('`'). Inside
// ${…} it tracks braces and skips quoted strings; nested templates are not supported.
func skipTemplate(src string, i int) (int, error) {
	n := len(src)
	j := i + 1
	for j < n {
		switch src[j] {
		case '\\':
			j += 2
			continue
		case '`':
			return j + 1, nil
		case '$':
			if j+1 < n && src[j+1] == '{' {
				depth := 1
				j += 2
				for j < n && depth > 0 {
					switch src[j] {
					case '{':
						depth++
					case '}':
						depth--
					case '`':
						return 0, errTemplate
					case '"', '\'':
						q := src[j]
						for j++; j < n && src[j] != q; j++ {
							if src[j] == '\\' {
								j++
							}
						}
					}
					j++
				}
				continue
			}
		}
		j++
	}
	return 0, errTemplate
}
