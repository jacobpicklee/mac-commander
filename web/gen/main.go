// Command gen builds web/app.js from the readable sources in web/src (run `go generate ./web`).
// It concatenates src/*.js in name order and strips leading indentation, so the embedded
// file stays under the WEB-01 budget (150 KB raw) without a JavaScript toolchain.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"maccommander/web/jsbundle"
)

func main() {
	dir := "."
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	out, err := jsbundle.Build(filepath.Join(dir, "src"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
	fmt.Printf("app.js: %d bytes\n", len(out))
}
