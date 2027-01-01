package web

import (
	"bytes"
	"compress/gzip"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
)

// gzipStatic serves the text files of the static folder (scripts, styles,
// the Argon2id module) gzip-compressed to browsers that accept it,
// compressing each file once. The WebAssembly module is ~2 MB raw and
// ~0.6 MB compressed.
func gzipStatic(files fs.FS, next http.Handler) http.Handler {
	// (only files that exist are kept)
	var cache sync.Map // name → []byte (nil: not worth it)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		ext := path.Ext(name)
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") || !compressible[ext] {
			next.ServeHTTP(w, r)
			return
		}
		v, ok := cache.Load(name)
		if !ok {
			z, exists := gzipFile(files, name)
			if !exists {
				next.ServeHTTP(w, r)
				return
			}
			v = z
			cache.Store(name, v)
		}
		b, _ := v.([]byte)
		if b == nil {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", mime.TypeByExtension(ext))
		h.Set("Content-Encoding", "gzip")
		h.Add("Vary", "Accept-Encoding")
		_, _ = w.Write(b) // #nosec G705 -- the compressed bytes of an embedded static file, not user input
	})
}

var compressible = map[string]bool{".js": true, ".css": true, ".svg": true, ".json": true, ".html": true, ".txt": true, ".wasm": true}

// gzipFile compresses a file; nil: it is served as it is.
func gzipFile(files fs.FS, name string) (z []byte, exists bool) {
	raw, err := fs.ReadFile(files, name)
	if err != nil {
		return nil, false
	}
	if len(raw) < 1024 {
		return nil, true
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(raw); err != nil {
		return nil, true
	}
	if err := zw.Close(); err != nil {
		return nil, true
	}
	return buf.Bytes(), true
}
