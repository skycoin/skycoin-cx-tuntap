package webui

import (
	"embed"
	"net/http"
	"strconv"
)

// embeddedAssets holds only the four production files of the web GUI.
// mock.js and README.md stay next to index.html for the standalone design
// preview and are deliberately not embedded (rule B4, M5).
//
//go:embed index.html style.css app.js favicon.svg
var embeddedAssets embed.FS

type asset struct {
	file        string
	contentType string
}

// assetRoutes is the fixed allow-list of static files served by tuntap-gui.
var assetRoutes = map[string]asset{
	"/":            {file: "index.html", contentType: "text/html; charset=utf-8"},
	"/index.html":  {file: "index.html", contentType: "text/html; charset=utf-8"},
	"/style.css":   {file: "style.css", contentType: "text/css; charset=utf-8"},
	"/app.js":      {file: "app.js", contentType: "text/javascript; charset=utf-8"},
	"/favicon.svg": {file: "favicon.svg", contentType: "image/svg+xml"},
}

func (s *Server) serveAsset(w http.ResponseWriter, r *http.Request) {
	a, ok := assetRoutes[r.URL.Path]
	if !ok {
		s.writePlainError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.writePlainError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	data, err := embeddedAssets.ReadFile(a.file)
	if err != nil {
		// All entries in assetRoutes are verified by go:embed at compile time.
		s.logf("webui: reading embedded %q: %v", a.file, err)
		s.writePlainError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", a.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := w.Write(data); err != nil {
		s.logf("webui: writing %q: %v", r.URL.Path, err)
	}
}
