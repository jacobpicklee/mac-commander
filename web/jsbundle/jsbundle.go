// Package jsbundle joins web/src/*.js into web/app.js (see web/gen).
package jsbundle

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var blankRuns = regexp.MustCompile(`\n{3,}`)

// Build concatenates every .js file in dir in name order and strips leading spaces
// (two or more) and trailing whitespace from each line.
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
	}
	lines := strings.Split(src.String(), "\n")
	for i, ln := range lines {
		n := len(ln) - len(strings.TrimLeft(ln, " "))
		if n >= 2 {
			ln = ln[n:]
		}
		lines[i] = strings.TrimRight(ln, " \t\r")
	}
	return []byte(blankRuns.ReplaceAllString(strings.Join(lines, "\n"), "\n\n")), nil
}
