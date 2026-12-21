// Package assets holds the dashboard's static files (no build step). internal/web serves FS.
package assets

import "embed"

//go:generate go run ./gen

//go:embed index.html app.css app.js
var FS embed.FS
