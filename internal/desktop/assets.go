package desktop

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
)

// The page of the window: plain HTML, CSS and JavaScript, in the program
// itself (rule B4: no package manager, and no step that builds the page).
// Nothing is loaded from anywhere else, and the policy below says so to
// the web engine.
//
//go:embed assets
var assets embed.FS

// tokenPlace is where the word of this run goes in index.html.
const tokenPlace = "__TUNTAP_TOKEN__"

// contentSecurityPolicy is what the page may do: run its own scripts and
// nothing written in the page itself, take its own styles, show its own
// images, and ask its own address (the web engine serves the page there,
// and the page reaches Go through it). No other origin is named, so
// nothing else is loaded, no frame is put in the page, and no form is
// sent anywhere.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; " +
	"style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// pageFiles are the files of the page that are served, and nothing else.
var pageFiles = map[string]string{
	"index.html": "text/html; charset=utf-8",
	"app.js":     "text/javascript; charset=utf-8",
	"app.css":    "text/css; charset=utf-8",
	"main.js":    "text/javascript; charset=utf-8",
}

// page serves the page from files, with token in index.html for the page
// to call the bridge with. Every answer says the policy, and is not kept
// by the web engine: what is served is what the program has now.
func page(files fs.FS, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "the page is read with GET", http.StatusMethodNotAllowed)
			return
		}
		// The path is made clean, and cannot lead out of the files: what
		// is served is one of pageFiles, by its name.
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" || name == "." {
			name = "index.html"
		}
		kind, known := pageFiles[name]
		if !known {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(files, "assets/"+name)
		if err != nil {
			http.Error(w, "the page cannot be read", http.StatusInternalServerError)
			return
		}
		if name == "index.html" {
			data = []byte(strings.ReplaceAll(string(data), tokenPlace, token))
		}
		h.Set("Content-Type", kind)
		h.Set("Content-Length", strconv.Itoa(len(data)))
		if r.Method == http.MethodHead {
			return
		}
		// The error of the write is that of the web engine asking no
		// longer: nothing to say.
		_, _ = w.Write(data)
	})
}
