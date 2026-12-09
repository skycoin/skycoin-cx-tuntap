package desktop

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
)

// The policy of the page is on every answer of the asset server of Wails,
// and the built-in calls of Wails are cut down to the bridge (S5).
//
// Wails serves a runtime to the page (/wails/runtime.js) and answers its
// calls at /wails/runtime. That runtime has a method for every thing Wails
// can do in a window: opening an address with the program's token, the
// clipboard, dialogs, the window and the screens. This program needs one
// of them, Call, which reaches pageBridge.Call. The rest are refused here,
// before the transport of Wails reads them: a page in the window cannot
// ask Wails for something the bridge does not offer.
//
// The call object is the one Wails uses for a bound method (Call=0), and
// CancelCall ends one (CancelCall=10). They are the numbers of Wails v3.1.0
// (messageprocessor.go, "objectNames"); a new version of Wails is read for
// what they are before it is used.
const (
	runtimePath   = "/wails/runtime"
	runtimeCall   = 0
	runtimeCancel = 10
	// maxRuntimeRequest is the largest call of the page that is read to
	// see what it asks. The page's calls are small (a command, a text to
	// copy); a copy of a log can be a few MiB. Anything larger is refused
	// rather than read into memory.
	maxRuntimeRequest = 16 << 20
)

// policy puts the content security policy on every answer of the asset
// server of Wails, before what the page itself serves (page), and keeps
// the built-in runtime of Wails to the bridge.
func policy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
		if r.URL.Path == runtimePath && !runtimeRequestAllowed(r) {
			http.Error(w, "this program does not answer that", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// runtimeRequestAllowed says whether a request to /wails/runtime asks for
// the bridge, and only that: a call of a bound method, or the ending of
// one. It reads the object of the request. A request whose object cannot
// be read is refused: the page does not send one (S5).
func runtimeRequestAllowed(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	if r.Header.Get("x-wails-chunk-id") != "" {
		// A large call is sent in pieces; the object is in the assembled
		// body, which is read after this check. The page's calls are not
		// sent so, and a page must not be able to get around the check
		// with pieces.
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRuntimeRequest+1))
	if err != nil || len(body) > maxRuntimeRequest {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	object, ok := runtimeObject(body, r)
	return ok && (object == runtimeCall || object == runtimeCancel)
}

// runtimeObject is the object of the call: in the body, or in the query
// where a web engine sends the call so (the fallback of the transport of
// Wails, for WebKitGTK).
func runtimeObject(body []byte, r *http.Request) (int, bool) {
	if len(body) != 0 {
		var req struct {
			Object *int `json:"object"`
		}
		if err := json.Unmarshal(body, &req); err != nil || req.Object == nil {
			return 0, false
		}
		return *req.Object, true
	}
	value := r.URL.Query().Get("object")
	if value == "" {
		return 0, false
	}
	object, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}
	return object, true
}
