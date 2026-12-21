package assets

import (
	"bytes"
	"compress/gzip"
	"os"
	"testing"

	"maccommander/web/jsbundle"
)

// app.js is generated from src/; this fails when someone edits one without the other.
func TestAppJSUpToDate(t *testing.T) {
	want, err := jsbundle.Build("src")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("web/app.js is stale: run `go generate ./web`")
	}
}

// WEB-01: ≤ 150 KB raw and ≤ 60 KB gzipped for everything the page loads.
func TestAssetBudget(t *testing.T) {
	var raw int
	var z bytes.Buffer
	gw := gzip.NewWriter(&z)
	for _, f := range []string{"index.html", "app.css", "app.js"} {
		b, err := FS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raw += len(b)
		gw.Write(b)
	}
	gw.Close()
	if raw > 150_000 || z.Len() > 60_000 {
		t.Fatalf("assets are %d B raw / %d B gzipped; budget is 150000 / 60000", raw, z.Len())
	}
}
