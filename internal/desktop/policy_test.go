package desktop

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestThePageRuntimeAnswersOnlyTheBridge (S5): the built-in runtime of Wails
// can open an address with the token of the program, and do more in the
// window. The page needs one call of it, Call (and CancelCall); every other
// object is refused before the transport of Wails reads it. The policy is
// on every answer, refused or not.
func TestThePageRuntimeAnswersOnlyTheBridge(t *testing.T) {
	cases := []struct {
		name   string
		method string
		target string
		body   string
		header map[string]string
		want   int
	}{
		{name: "the bridge", method: http.MethodPost, target: runtimePath,
			body: `{"object":0,"method":1,"args":{}}`, want: http.StatusOK},
		{name: "the end of a call", method: http.MethodPost, target: runtimePath,
			body: `{"object":10,"method":1,"args":{}}`, want: http.StatusOK},
		{name: "opening an address", method: http.MethodPost, target: runtimePath,
			body: `{"object":9,"method":0,"args":{"url":"http://127.0.0.1/"}}`, want: http.StatusForbidden},
		{name: "the clipboard", method: http.MethodPost, target: runtimePath,
			body: `{"object":1,"method":0,"args":{}}`, want: http.StatusForbidden},
		{name: "the window", method: http.MethodPost, target: runtimePath,
			body: `{"object":6,"method":0,"args":{}}`, want: http.StatusForbidden},
		{name: "no object", method: http.MethodPost, target: runtimePath,
			body: `{"method":0,"args":{}}`, want: http.StatusForbidden},
		{name: "not JSON", method: http.MethodPost, target: runtimePath,
			body: `object=0`, want: http.StatusForbidden},
		{name: "no body", method: http.MethodPost, target: runtimePath,
			body: "", want: http.StatusForbidden},
		{name: "in pieces", method: http.MethodPost, target: runtimePath,
			body: `{"object":0}`, header: map[string]string{"x-wails-chunk-id": "a"}, want: http.StatusForbidden},
		{name: "a GET", method: http.MethodGet, target: runtimePath + "?object=0", want: http.StatusForbidden},
		{name: "the query of a web engine", method: http.MethodPost, target: runtimePath + "?object=0", want: http.StatusOK},
		{name: "a page file", method: http.MethodGet, target: "/app.js", want: http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			nextCalled := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				if r.URL.Path == runtimePath {
					// What the transport of Wails reads must still be
					// there after the policy looked at it.
					body, err := io.ReadAll(r.Body)
					if err != nil || string(body) != c.body {
						t.Errorf("the policy changed the body of the call: %q, %v", body, err)
					}
				}
				w.WriteHeader(http.StatusOK)
			})
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
			for k, v := range c.header {
				req.Header.Set(k, v)
			}
			policy(next).ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Errorf("answered %d, want %d", rec.Code, c.want)
			}
			if got := rec.Header().Get("Content-Security-Policy"); got != contentSecurityPolicy {
				t.Errorf("the policy of the page is %q, want %q", got, contentSecurityPolicy)
			}
			if c.want == http.StatusOK && !nextCalled {
				t.Error("the answer was passed on, but the next handler was not called")
			}
			if c.want == http.StatusForbidden && nextCalled {
				t.Error("the answer was refused, but the next handler was called")
			}
		})
	}
}

// TestALargeRuntimeCallIsRefused: the policy reads at most 16 MiB to see
// what a call asks. A larger one is refused, not read into memory.
func TestALargeRuntimeCallIsRefused(t *testing.T) {
	nextCalled := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true })
	body := strings.Repeat("x", maxRuntimeRequest+1)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, runtimePath, strings.NewReader(body))
	policy(next).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || nextCalled {
		t.Errorf("a call of %d bytes answered %d, next called %v; want 403 and not called",
			len(body), rec.Code, nextCalled)
	}
}
