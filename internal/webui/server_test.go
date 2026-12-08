package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
)

type fakeClient struct {
	mu     sync.Mutex
	calls  []string
	status api.Status
	conns  []api.Conn
	cx     []api.CXStatus
	logs   []string
	err    error
	block  chan struct{}
}

func (f *fakeClient) record(call string) error {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	block := f.block
	err := f.err
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	return err
}

func (f *fakeClient) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeClient) Status(ctx context.Context) (api.Status, error) {
	if err := f.record("status"); err != nil {
		return api.Status{}, err
	}
	return f.status, nil
}

func (f *fakeClient) Conns(ctx context.Context) ([]api.Conn, error) {
	if err := f.record("conns"); err != nil {
		return nil, err
	}
	return f.conns, nil
}

func (f *fakeClient) CXList(ctx context.Context) ([]api.CXStatus, error) {
	if err := f.record("cx list"); err != nil {
		return nil, err
	}
	return f.cx, nil
}

func (f *fakeClient) CXLogs(ctx context.Context, name string, lines int) ([]string, error) {
	if err := f.record(fmt.Sprintf("cx logs %s %d", name, lines)); err != nil {
		return nil, err
	}
	return f.logs, nil
}

func (f *fakeClient) CXStart(ctx context.Context, name string) (api.CXStatus, error) {
	if err := f.record("cx start " + name); err != nil {
		return api.CXStatus{}, err
	}
	return api.CXStatus{Name: name, State: api.CXStateRunning, PID: 1234}, nil
}

func (f *fakeClient) CXStop(ctx context.Context, name string) (api.CXStatus, error) {
	if err := f.record("cx stop " + name); err != nil {
		return api.CXStatus{}, err
	}
	return api.CXStatus{Name: name, State: api.CXStateStopped}, nil
}

func (f *fakeClient) CXRestart(ctx context.Context, name string) (api.CXStatus, error) {
	if err := f.record("cx restart " + name); err != nil {
		return api.CXStatus{}, err
	}
	return api.CXStatus{Name: name, State: api.CXStateRunning, PID: 5678}, nil
}

type testGUI struct {
	srv     *Server
	ln      net.Listener
	baseURL string
	authURL string
	host    string
	cancel  context.CancelFunc
	done    chan error

	logMu sync.Mutex
	logs  []string
}

func startTestGUI(t *testing.T, client Client) *testGUI {
	t.Helper()
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	g := &testGUI{ln: ln, done: make(chan error, 1)}
	srv, err := NewServer(client, func(format string, args ...any) {
		g.logMu.Lock()
		g.logs = append(g.logs, fmt.Sprintf(format, args...))
		g.logMu.Unlock()
	})
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	g.srv = srv
	g.baseURL, err = srv.BaseURL(ln)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	g.authURL, err = srv.AuthURL(ln)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	u, _ := url.Parse(g.baseURL)
	g.host = u.Host

	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	go func() { g.done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-g.done:
			if err != nil {
				t.Errorf("Serve returned error on cleanup: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not stop within 5s")
		}
	})
	return g
}

func (g *testGUI) loginClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, err := c.Get(g.authURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login GET %s returned %d, want 200", g.baseURL, resp.StatusCode)
	}
	if resp.Request.URL.RawQuery != "" {
		t.Fatalf("token remained in final URL query after redirect")
	}
	return c
}

func assertSecurityHeaders(t *testing.T, resp *http.Response) {
	t.Helper()
	checks := map[string]string{
		"Content-Security-Policy": contentSecurityPolicy,
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
		"X-Frame-Options":         "DENY",
	}
	for k, want := range checks {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
}

func TestListenBindsOnlyIPv4Loopback(t *testing.T) {
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address is %T, want *net.TCPAddr", ln.Addr())
	}
	if !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.IP.To4() == nil {
		t.Fatalf("listener IP is %v, want 127.0.0.1", addr.IP)
	}
	if addr.Port <= 0 {
		t.Fatalf("listener port is %d, want > 0", addr.Port)
	}
}

func TestServeRefusesNonLoopbackListener(t *testing.T) {
	srv, err := NewServer(&fakeClient{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skipf("could not bind 0.0.0.0: %v", err)
	}
	defer ln.Close()
	if err := srv.Serve(context.Background(), ln); err == nil {
		t.Fatal("Serve accepted a 0.0.0.0 listener, want error")
	}
}

func TestEmbeddedAssetsExcludeMockAndExternalLinks(t *testing.T) {
	var found []string
	err := fs.WalkDir(embeddedAssets, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		found = append(found, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(found)
	want := []string{"app.js", "favicon.svg", "index.html", "style.css"}
	if !slices.Equal(found, want) {
		t.Fatalf("embedded files = %v, want %v", found, want)
	}

	// Verify no external http(s) URLs (other than the SVG XML namespace) and
	// no unsafe HTML sinks exist in the embedded assets (rule B4 and S5).
	urlRe := regexp.MustCompile(`https?://[^\s"'` + "`" + `<>)]+`)
	unsafeSinks := []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"}
	for _, name := range want {
		data, err := embeddedAssets.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, match := range urlRe.FindAllString(text, -1) {
			if match != "http://www.w3.org/2000/svg" {
				t.Errorf("%s contains external URL %q (violates rule B4)", name, match)
			}
		}
		if name == "app.js" || name == "index.html" {
			for _, sink := range unsafeSinks {
				if strings.Contains(text, sink) {
					t.Errorf("%s contains unsafe HTML sink %q (violates S5)", name, sink)
				}
			}
		}
	}
}

func TestTokenHandshakeSetsStrictCookieAndRedirects(t *testing.T) {
	g := startTestGUI(t, &fakeClient{})
	noRedirect := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Wrong token: 403 and no cookie.
	resp, err := noRedirect.Get(g.baseURL + "?token=deadbeef")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong token returned %d, want 403", resp.StatusCode)
	}
	assertSecurityHeaders(t, resp)
	if len(resp.Cookies()) != 0 {
		t.Fatalf("wrong token set cookies: %v", resp.Cookies())
	}

	// Extra query param alongside valid token: 403 and no cookie.
	resp, err = noRedirect.Get(g.authURL + "&demo=hub")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("valid token with extra param returned %d, want 403", resp.StatusCode)
	}

	// Cross-site token login attempt: 403.
	req, _ := http.NewRequest(http.MethodGet, g.authURL, nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site token login returned %d, want 403", resp.StatusCode)
	}

	// Valid token: 303 to "/" with HttpOnly SameSite=Strict Path=/ cookie.
	resp, err = noRedirect.Get(g.authURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("valid token returned %d, want 303", resp.StatusCode)
	}
	assertSecurityHeaders(t, resp)
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("Location = %q, want \"/\"", loc)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != tokenCookieName || c.Value != g.srv.token || c.Path != "/" ||
		!c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie = %+v, want HttpOnly SameSite=Strict Path=/ with token", c)
	}

	// Token in query string on /v1/status without cookie must still get 403.
	resp, err = noRedirect.Get(g.baseURL + "v1/status?token=" + g.srv.token)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("query token on /v1/status returned %d, want 403", resp.StatusCode)
	}
}

func TestRequestsWithoutTokenGet403(t *testing.T) {
	fc := &fakeClient{}
	g := startTestGUI(t, fc)
	raw := &http.Client{Timeout: 5 * time.Second}

	cases := []struct {
		method string
		path   string
		json   bool
	}{
		{http.MethodGet, "/", false},
		{http.MethodGet, "/index.html", false},
		{http.MethodGet, "/style.css", false},
		{http.MethodGet, "/app.js", false},
		{http.MethodGet, "/favicon.svg", false},
		{http.MethodGet, "/v1/status", true},
		{http.MethodGet, "/v1/conns", true},
		{http.MethodGet, "/v1/cx", true},
		{http.MethodGet, "/v1/cx/worker/logs", true},
		{http.MethodPost, "/v1/cx/worker/start", true},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(tc.method, g.baseURL+strings.TrimPrefix(tc.path, "/"), nil)
		if tc.method == http.MethodPost {
			req.Header.Set("Origin", "http://"+g.host)
		}
		resp, err := raw.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s without token returned %d, want 403", tc.method, tc.path, resp.StatusCode)
		}
		assertSecurityHeaders(t, resp)
		if tc.json {
			var e api.Error
			if err := json.Unmarshal(body, &e); err != nil || e.Message == "" {
				t.Errorf("%s %s body = %q, want JSON error", tc.method, tc.path, string(body))
			}
		}
	}
	if calls := fc.called(); len(calls) != 0 {
		t.Errorf("unauthenticated requests reached backend: %v", calls)
	}
}

func TestHostHeaderValidation(t *testing.T) {
	fc := &fakeClient{status: api.Status{State: api.StateUp}}
	g := startTestGUI(t, fc)
	raw := &http.Client{Timeout: 5 * time.Second}

	_, portStr, _ := net.SplitHostPort(g.host)
	cookie := &http.Cookie{Name: tokenCookieName, Value: g.srv.token}

	// Valid hosts: 127.0.0.1:<port>, localhost:<port>, LOCALHOST:<port>.
	for _, host := range []string{"127.0.0.1:" + portStr, "localhost:" + portStr, "LOCALHOST:" + portStr} {
		req, _ := http.NewRequest(http.MethodGet, g.baseURL+"v1/status", nil)
		req.Host = host
		req.AddCookie(cookie)
		resp, err := raw.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("Host %q returned %d, want 200", host, resp.StatusCode)
		}
	}

	// Bad hosts: DNS rebinding, wrong port, missing port, IPv6, leading zero.
	badHosts := []string{
		"evil.example:" + portStr,
		"127.0.0.1.evil.example:" + portStr,
		"localhost.evil.example:" + portStr,
		"127.0.0.1:9999",
		"localhost:9999",
		"127.0.0.1",
		"localhost",
		"0.0.0.0:" + portStr,
		"[::1]:" + portStr,
		"127.0.0.1:0" + portStr,
		"127.0.0.1:" + portStr + ".",
	}
	for _, host := range badHosts {
		req, _ := http.NewRequest(http.MethodGet, g.baseURL+"v1/status", nil)
		req.Host = host
		req.AddCookie(cookie)
		resp, err := raw.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("bad Host %q returned %d, want 403", host, resp.StatusCode)
		}
		assertSecurityHeaders(t, resp)

		// Even the token login URL must reject a bad Host.
		req2, _ := http.NewRequest(http.MethodGet, g.authURL, nil)
		req2.Host = host
		resp2, err := raw.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusForbidden {
			t.Errorf("login with bad Host %q returned %d, want 403", host, resp2.StatusCode)
		}
	}
}

func TestOriginAndSecFetchSiteValidationOnMutations(t *testing.T) {
	fc := &fakeClient{}
	g := startTestGUI(t, fc)
	raw := &http.Client{Timeout: 5 * time.Second}
	_, portStr, _ := net.SplitHostPort(g.host)
	cookie := &http.Cookie{Name: tokenCookieName, Value: g.srv.token}

	badCases := []struct {
		name   string
		host   string
		origin string
		sfs    string
	}{
		{"missing origin", g.host, "", ""},
		{"null origin (sandboxed iframe / file)", g.host, "null", ""},
		{"external https origin", g.host, "https://evil.example", ""},
		{"external http origin with same port", g.host, "http://evil.example:" + portStr, ""},
		{"https loopback origin", g.host, "https://" + g.host, ""},
		{"wrong port origin", g.host, "http://127.0.0.1:9999", ""},
		{"origin with path", g.host, "http://" + g.host + "/x", ""},
		{"localhost origin against 127.0.0.1 host", g.host, "http://localhost:" + portStr, ""},
		{"cross-site sec-fetch-site", g.host, "http://" + g.host, "cross-site"},
		{"none sec-fetch-site on POST", g.host, "http://" + g.host, "none"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, g.baseURL+"v1/cx/worker/stop", nil)
			req.Host = tc.host
			req.AddCookie(cookie)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.sfs != "" {
				req.Header.Set("Sec-Fetch-Site", tc.sfs)
			}
			resp, err := raw.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s: returned %d, want 403", tc.name, resp.StatusCode)
			}
			assertSecurityHeaders(t, resp)
		})
	}
	if calls := fc.called(); len(calls) != 0 {
		t.Fatalf("rejected POSTs reached backend: %v", calls)
	}

	// Valid same-origin POST succeeds.
	req, _ := http.NewRequest(http.MethodPost, g.baseURL+"v1/cx/worker/stop", nil)
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://"+g.host)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := raw.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid same-origin POST returned %d, want 200", resp.StatusCode)
	}
	if calls := fc.called(); !slices.Equal(calls, []string{"cx stop worker"}) {
		t.Errorf("backend calls = %v, want [cx stop worker]", calls)
	}
}

func TestAssetsServedAndUnlistedFilesRefused(t *testing.T) {
	g := startTestGUI(t, &fakeClient{})
	c := g.loginClient(t)

	good := []struct {
		path string
		ct   string
	}{
		{"/", "text/html; charset=utf-8"},
		{"/index.html", "text/html; charset=utf-8"},
		{"/style.css", "text/css; charset=utf-8"},
		{"/app.js", "text/javascript; charset=utf-8"},
		{"/favicon.svg", "image/svg+xml"},
	}
	for _, tc := range good {
		resp, err := c.Get(g.baseURL + strings.TrimPrefix(tc.path, "/"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", tc.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != tc.ct {
			t.Errorf("GET %s Content-Type = %q, want %q", tc.path, got, tc.ct)
		}
		if len(body) == 0 {
			t.Errorf("GET %s returned empty body", tc.path)
		}
		assertSecurityHeaders(t, resp)

		headResp, err := c.Head(g.baseURL + strings.TrimPrefix(tc.path, "/"))
		if err != nil {
			t.Fatal(err)
		}
		headResp.Body.Close()
		if headResp.StatusCode != http.StatusOK {
			t.Errorf("HEAD %s = %d, want 200", tc.path, headResp.StatusCode)
		}
	}

	// mock.js, README.md, Go source files, and unknown paths must 404.
	for _, p := range []string{"/mock.js", "/README.md", "/doc.go", "/server.go", "/missing"} {
		resp, err := c.Get(g.baseURL + strings.TrimPrefix(p, "/"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, resp.StatusCode)
		}
		assertSecurityHeaders(t, resp)
	}
}

func TestAllowListedAPIRoutesAndCLIOnlyRefusal(t *testing.T) {
	fc := &fakeClient{
		status: api.Status{
			Version: "dev", State: api.StateUp, Adapter: "tuntap", Address: "10.10.0.2",
			Filter: api.FilterStatus{Default: api.VerdictDeny, Allow: []string{"10.10.0.0/24"}},
		},
		conns: []api.Conn{{Verdict: api.VerdictAllow, Direction: api.DirectionOut, Protocol: "tcp", Src: "10.10.0.2", Dst: "10.10.0.1"}},
		cx:    []api.CXStatus{{Name: "worker", File: "worker.cx", State: api.CXStateRunning, PID: 42}},
		logs:  []string{"hello", "world"},
	}
	g := startTestGUI(t, fc)
	c := g.loginClient(t)

	// Allowed GETs.
	for _, path := range []string{"/v1/status", "/v1/conns", "/v1/cx", "/v1/cx/worker/logs", "/v1/cx/worker/logs?lines=200"} {
		resp, err := c.Get(g.baseURL + strings.TrimPrefix(path, "/"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, resp.StatusCode)
		}
		assertSecurityHeaders(t, resp)
	}

	// Allowed POSTs (CX start/stop/restart).
	for _, action := range []string{"start", "stop", "restart"} {
		req, _ := http.NewRequest(http.MethodPost, g.baseURL+"v1/cx/worker/"+action, nil)
		req.Header.Set("Origin", "http://"+g.host)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("POST /v1/cx/worker/%s = %d, want 200", action, resp.StatusCode)
		}
	}

	wantCalls := []string{
		"status", "conns", "cx list", "cx logs worker 0", "cx logs worker 200",
		"cx start worker", "cx stop worker", "cx restart worker",
	}
	if got := fc.called(); !slices.Equal(got, wantCalls) {
		t.Fatalf("allowed calls = %v, want %v", got, wantCalls)
	}

	// CLI-only paths and disallowed methods must be refused and never touch backend.
	before := len(fc.called())
	refused := []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/v1/up", "", http.StatusNotFound},
		{http.MethodPost, "/v1/down", "", http.StatusNotFound},
		{http.MethodGet, "/v1/peers", "", http.StatusNotFound},
		{http.MethodPost, "/v1/peers", `{}`, http.StatusNotFound},
		{http.MethodDelete, "/v1/peers/abc", "", http.StatusNotFound},
		{http.MethodGet, "/v1/allow", "", http.StatusNotFound},
		{http.MethodPost, "/v1/allow", `{"rule":"10.0.0.1"}`, http.StatusNotFound},
		{http.MethodDelete, "/v1/allow/10.0.0.1", "", http.StatusNotFound},
		{http.MethodGet, "/v1/deny", "", http.StatusNotFound},
		{http.MethodPost, "/v1/deny", `{"rule":"10.0.0.1"}`, http.StatusNotFound},
		{http.MethodPost, "/v1/cx", `{"name":"a","file":"a.cx"}`, http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cx/run", `{"file":"a.cx"}`, http.StatusNotFound},
		{http.MethodDelete, "/v1/cx/worker", "", http.StatusNotFound},
		{http.MethodPost, "/v1/status", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/v1/cx/worker/start", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cx/worker/logs", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/v1/cx/worker/start", `{"extra":1}`, http.StatusBadRequest},
		{http.MethodGet, "/v1/cx/worker/logs?lines=0", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/cx/worker/logs?lines=1001", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/cx/worker/logs?lines=abc", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/cx/worker/logs?lines=10&lines=20", "", http.StatusBadRequest},
		{http.MethodPost, "/v1/cx/..%2Fup/start", "", http.StatusNotFound},
		{http.MethodPost, "/v1/cx/worker/start/extra", "", http.StatusNotFound},
	}
	for _, tc := range refused {
		var body io.Reader
		if tc.body != "" {
			body = strings.NewReader(tc.body)
		}
		req, _ := http.NewRequest(tc.method, g.baseURL+strings.TrimPrefix(tc.path, "/"), body)
		if tc.method != http.MethodGet {
			req.Header.Set("Origin", "http://"+g.host)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, resp.StatusCode, tc.want)
		}
		assertSecurityHeaders(t, resp)
	}
	if after := fc.called(); len(after) != before {
		t.Errorf("refused requests reached backend: %v", after[before:])
	}
}

func TestBackendErrorMapping(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantSub  string
	}{
		{
			"service not running",
			ipc.ErrNotRunning,
			http.StatusServiceUnavailable,
			`The tuntap service is not running. Start it with "net start tuntap".`,
		},
		{
			"access denied to pipe (must not be 403)",
			ipc.ErrDenied,
			http.StatusServiceUnavailable,
			`Access is denied.`,
		},
		{
			"unsupported OS",
			ipc.ErrUnsupported,
			http.StatusServiceUnavailable,
			`macOS comes with M7 and Linux with M9`,
		},
		{
			"backend timeout",
			context.DeadlineExceeded,
			http.StatusGatewayTimeout,
			`did not answer in time`,
		},
		{
			"api 404",
			&api.Error{Code: http.StatusNotFound, Message: `there is no instance "nope"`},
			http.StatusNotFound,
			`there is no instance "nope"`,
		},
		{
			"api 409",
			&api.Error{Code: http.StatusConflict, Message: "already running"},
			http.StatusConflict,
			"already running",
		},
		{
			"unexpected backend 403 mapped to 502",
			&api.Error{Code: http.StatusForbidden, Message: "weird"},
			http.StatusBadGateway,
			"weird",
		},
		{
			"generic dial error",
			errors.New("pipe broken"),
			http.StatusServiceUnavailable,
			"could not be reached",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := startTestGUI(t, &fakeClient{err: tc.err})
			c := g.loginClient(t)
			resp, err := c.Get(g.baseURL + "v1/status")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			assertSecurityHeaders(t, resp)
			if resp.StatusCode != tc.wantCode {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantCode)
			}
			var e api.Error
			if err := json.NewDecoder(resp.Body).Decode(&e); err != nil {
				t.Fatalf("decoding error JSON: %v", err)
			}
			if !strings.Contains(e.Message, tc.wantSub) {
				t.Errorf("error message = %q, want substring %q", e.Message, tc.wantSub)
			}
		})
	}
}

func TestEndToEndWithRealAPIServerAndNoTokenInLogs(t *testing.T) {
	// Stand up a real api.Server behind a local TCP listener and wire webui
	// to it via api.NewClient, just as tuntap-gui wires to ipc.DialContext.
	apiLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	apiSrv := api.NewServer(&stubAPIBackend{}, t.Logf)
	apiCtx, apiCancel := context.WithCancel(context.Background())
	apiDone := make(chan error, 1)
	go func() { apiDone <- apiSrv.Serve(apiCtx, apiLn) }()
	t.Cleanup(func() {
		apiCancel()
		<-apiDone
	})

	apiClient := api.NewClient(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", apiLn.Addr().String())
	})
	t.Cleanup(apiClient.Close)

	g := startTestGUI(t, apiClient)
	c := g.loginClient(t)

	// GET /v1/status round-trips through real api.Server.
	resp, err := c.Get(g.baseURL + "v1/status")
	if err != nil {
		t.Fatal(err)
	}
	var st api.Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if st.State != api.StateUp || st.Address != "10.10.0.2" {
		t.Fatalf("status = %+v, want up at 10.10.0.2", st)
	}

	// POST /v1/cx/worker/start round-trips through real api.Server.
	req, _ := http.NewRequest(http.MethodPost, g.baseURL+"v1/cx/worker/start", nil)
	req.Header.Set("Origin", "http://"+g.host)
	resp, err = c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var cxSt api.CXStatus
	if err := json.NewDecoder(resp.Body).Decode(&cxSt); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if cxSt.Name != "worker" || cxSt.State != api.CXStateRunning {
		t.Fatalf("cx start = %+v, want running worker", cxSt)
	}

	// Verify the random session token never appeared in any server log (rule C5 / S5).
	g.logMu.Lock()
	defer g.logMu.Unlock()
	for _, line := range g.logs {
		if strings.Contains(line, g.srv.token) {
			t.Errorf("session token leaked into server log: %q", line)
		}
	}
}

func TestServeStopsPromptlyWithIdleStateNewConnection(t *testing.T) {
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(&fakeClient{}, t.Logf)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	// Open a silent TCP connection (simulating a browser speculative
	// preconnect in StateNew with no bytes sent).
	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer conn.Close()

	// Cancel context; Serve must exit promptly rather than blocking 5s on StateNew.
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve blocked waiting on a silent StateNew connection")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Serve took %v to stop with a StateNew connection, want < 1s", elapsed)
	}
}

type blockingClient struct {
	fakeClient
	started  chan struct{}
	canceled chan struct{}
	release  chan struct{}
}

func (b *blockingClient) Status(ctx context.Context) (api.Status, error) {
	close(b.started)
	<-ctx.Done()
	close(b.canceled)
	<-b.release
	return api.Status{}, ctx.Err()
}

func TestServeCancelsAndWaitsForInFlightHandler(t *testing.T) {
	bc := &blockingClient{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
		release:  make(chan struct{}),
	}
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(bc, t.Logf)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	authURL, err := srv.AuthURL(ln)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	baseURL, err := srv.BaseURL(ln)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, err := c.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		r, err := c.Get(baseURL + "v1/status")
		if err == nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
	}()

	<-bc.started
	cancel()

	select {
	case <-bc.canceled:
	case <-time.After(2 * time.Second):
		close(bc.release)
		t.Fatal("in-flight request context was not canceled when Serve stopped")
	}

	// Serve must not return while the handler is still unwinding (rule C3).
	select {
	case <-done:
		close(bc.release)
		t.Fatal("Serve returned before the in-flight handler finished")
	case <-time.After(50 * time.Millisecond):
	}

	close(bc.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after the in-flight handler finished")
	}
	<-reqDone
}

type stubAPIBackend struct{}

func (*stubAPIBackend) Status() api.Status {
	return api.Status{
		Version: "test", State: api.StateUp, Adapter: "tuntap", Address: "10.10.0.2",
		Role: "client", Filter: api.FilterStatus{Default: api.VerdictDeny},
	}
}
func (*stubAPIBackend) Up(context.Context) error                        { return nil }
func (*stubAPIBackend) Down(context.Context) error                      { return nil }
func (*stubAPIBackend) AddPeer(context.Context, api.PeerConfig) error   { return nil }
func (*stubAPIBackend) RemovePeer(context.Context, string) error        { return nil }
func (*stubAPIBackend) Rules(api.List) []string                         { return nil }
func (*stubAPIBackend) AddRule(context.Context, api.List, string) error { return nil }
func (*stubAPIBackend) RemoveRule(context.Context, api.List, string) error {
	return nil
}
func (*stubAPIBackend) Conns() []api.Conn { return nil }
func (*stubAPIBackend) CXList() []api.CXStatus {
	return []api.CXStatus{{Name: "worker", File: "worker.cx", State: api.CXStateStopped}}
}
func (*stubAPIBackend) CXAdd(context.Context, api.CXConfig) (api.CXStatus, error) {
	return api.CXStatus{}, nil
}
func (*stubAPIBackend) CXRun(context.Context, api.CXRun) (api.CXStatus, error) {
	return api.CXStatus{}, nil
}
func (*stubAPIBackend) CXStart(name string) (api.CXStatus, error) {
	return api.CXStatus{Name: name, File: "worker.cx", State: api.CXStateRunning, PID: 777}, nil
}
func (*stubAPIBackend) CXStop(name string) (api.CXStatus, error) {
	return api.CXStatus{Name: name, File: "worker.cx", State: api.CXStateStopped}, nil
}
func (*stubAPIBackend) CXRestart(name string) (api.CXStatus, error) {
	return api.CXStatus{Name: name, File: "worker.cx", State: api.CXStateRunning, PID: 888}, nil
}
func (*stubAPIBackend) CXLogs(string, int) ([]string, error) { return []string{"ok"}, nil }
func (*stubAPIBackend) CXRemove(string) error                { return nil }
