package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Static files (dashboard.md §10.2, PERF-05). Everything embedded is read and gzipped once
// at start. The build hash is the first 10 hex characters of SHA-256 over all files; the
// shell (index.html) has "{{v}}" replaced by it, so asset URLs are /a/<hash>/<file> and a
// new build is a new cache namespace.

type asset struct {
	raw, gz []byte
	ctype   string
}

type assetSet struct {
	hash  string
	files map[string]*asset // by slash path, e.g. "app.js", "views/chat.js"
	index *asset
}

func contentType(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json", ".webmanifest":
		return "application/json; charset=utf-8"
	case ".png":
		return "image/png"
	case ".txt":
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

func gz(b []byte) []byte {
	if len(b) < 256 {
		return nil
	}
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = w.Write(b)
	_ = w.Close()
	if buf.Len() >= len(b) {
		return nil
	}
	return buf.Bytes()
}

func loadAssets(fsys fs.FS) (*assetSet, error) {
	var names []string
	err := fs.WalkDir(fsys, ".", func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !de.IsDir() {
			names = append(names, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	as := &assetSet{files: make(map[string]*asset, len(names))}
	h := sha256.New()
	raws := make(map[string][]byte, len(names))
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		raws[n] = b
		h.Write([]byte(n))
		h.Write([]byte{0})
		h.Write(b)
	}
	as.hash = hex.EncodeToString(h.Sum(nil))[:10]
	for _, n := range names {
		b := raws[n]
		if n == "index.html" {
			b = bytes.ReplaceAll(b, []byte("{{v}}"), []byte(as.hash))
		}
		a := &asset{raw: b, gz: gz(b), ctype: contentType(n)}
		as.files[n] = a
	}
	as.index = as.files["index.html"]
	if as.index == nil {
		return nil, errors.New("web: index.html is not embedded")
	}
	return as, nil
}

func acceptsGzip(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
}

const (
	ccImmutable = "public, max-age=31536000, immutable"
	ccNoCache   = "no-cache"
)

func (s *Server) serveAsset(w http.ResponseWriter, r *http.Request, a *asset, cc string, etag bool) {
	h := w.Header()
	h.Set("Content-Type", a.ctype)
	h.Set("Cache-Control", cc)
	h.Set("Vary", "Accept-Encoding")
	if etag {
		tag := `"` + s.assets.hash + `"`
		h.Set("ETag", tag)
		if inm := r.Header.Get("If-None-Match"); inm != "" && (inm == "*" || strings.Contains(inm, tag)) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	body := a.raw
	if a.gz != nil && acceptsGzip(r) {
		h.Set("Content-Encoding", "gzip")
		body = a.gz
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *Server) handleShell(w http.ResponseWriter, r *http.Request) {
	s.serveAsset(w, r, s.assets.index, ccNoCache, true)
}

// handleAsset serves /a/<hash>/<path>.
func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("hash") != s.assets.hash {
		http.NotFound(w, r)
		return
	}
	p := r.PathValue("path")
	if p == "index.html" {
		http.NotFound(w, r)
		return
	}
	a := s.assets.files[p]
	if a == nil {
		http.NotFound(w, r)
		return
	}
	s.serveAsset(w, r, a, ccImmutable, false)
}

// handleRoot is the catch-all: unversioned static files (revalidated), a short-cached
// favicon, and JSON 404s under /api/.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeErr(w, 404, "not_found", "No such endpoint.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, 405, "method_not_allowed", "Method not allowed.")
		return
	}
	p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if a := s.assets.files[p]; a != nil && p != "index.html" {
		if p == "favicon.svg" {
			w.Header().Set("Cache-Control", "max-age=86400")
			s.serveAsset(w, r, a, "max-age=86400", false)
			return
		}
		s.serveAsset(w, r, a, ccNoCache, true)
		return
	}
	http.NotFound(w, r)
}
