package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/version"
)

func TestVersionAndHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("version exited %d, stderr=%q", code, errOut.String())
	}
	if want := "tuntap-gui " + version.Version + "\n"; out.String() != want {
		t.Errorf("version stdout = %q, want %q", out.String(), want)
	}

	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"help"}, &out, &errOut); code != 0 {
		t.Fatalf("help exited %d, stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "127.0.0.1") {
		t.Errorf("help stdout = %q, expected 127.0.0.1 mention", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"extra"}, &out, &errOut); code != 2 {
		t.Fatalf("unexpected arg exited %d, want 2", code)
	}
}

func TestRunOpensBrowserHidesTokenAndServesUntilCanceled(t *testing.T) {
	// Stand up a minimal real api.Server so tuntap-gui proxies end-to-end.
	apiLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	apiSrv := api.NewServer(&fakeBackend{}, t.Logf)
	apiCtx, apiCancel := context.WithCancel(context.Background())
	apiDone := make(chan error, 1)
	go func() { apiDone <- apiSrv.Serve(apiCtx, apiLn) }()
	t.Cleanup(func() {
		apiCancel()
		<-apiDone
	})

	prevDial, prevOpen := dial, openBrowser
	t.Cleanup(func() {
		dial = prevDial
		openBrowser = prevOpen
	})
	dial = func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", apiLn.Addr().String())
	}

	openedCh := make(chan string, 1)
	openBrowser = func(rawURL string) error {
		openedCh <- rawURL
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	var outBuf, errBuf safeBuffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, &outBuf, &errBuf) }()

	var authURL string
	select {
	case authURL = <-openedCh:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("openBrowser was not called")
	}

	// Authenticate via the opened URL and query /v1/status.
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 3 * time.Second}
	resp, err := client.Get(authURL)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("GET authURL = %d, want 200", resp.StatusCode)
	}
	baseURL := strings.Split(authURL, "?")[0]
	resp, err = client.Get(baseURL + "v1/status")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"state":"up"`) {
		cancel()
		t.Fatalf("GET /v1/status = %d %q", resp.StatusCode, string(body))
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run exited %d, stderr=%q", code, errBuf.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not stop after cancel")
	}

	// Token must never appear in stdout or stderr when browser opened cleanly.
	_, tok, _ := strings.Cut(authURL, "token=")
	if tok == "" {
		t.Fatalf("authURL had no token: %q", authURL)
	}
	if strings.Contains(outBuf.String(), tok) || strings.Contains(errBuf.String(), tok) {
		t.Errorf("token leaked to console output when browser opened cleanly")
	}
}

func TestNoOpenAndBrowserErrorPrintAuthURL(t *testing.T) {
	prevOpen := openBrowser
	t.Cleanup(func() { openBrowser = prevOpen })

	// -no-open prints auth URL to stdout and does not invoke openBrowser.
	called := false
	openBrowser = func(string) error {
		called = true
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	var outBuf, errBuf safeBuffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"-no-open"}, &outBuf, &errBuf) }()

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(outBuf.String(), "?token=") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("-no-open exited %d, stderr=%q", code, errBuf.String())
	}
	if called {
		t.Error("-no-open still called openBrowser")
	}
	if !strings.Contains(outBuf.String(), "http://127.0.0.1:") || !strings.Contains(outBuf.String(), "/?token=") {
		t.Errorf("-no-open stdout = %q, want loopback auth URL", outBuf.String())
	}
	if strings.Contains(errBuf.String(), "token=") {
		t.Errorf("-no-open stderr leaked token: %q", errBuf.String())
	}

	// Browser launch failure falls back to printing the auth URL on stdout.
	openBrowser = func(string) error { return errors.New("no browser installed") }
	ctx2, cancel2 := context.WithCancel(context.Background())
	var outBuf2, errBuf2 safeBuffer
	done2 := make(chan int, 1)
	go func() { done2 <- run(ctx2, nil, &outBuf2, &errBuf2) }()
	deadline = time.Now().Add(3 * time.Second)
	for !strings.Contains(outBuf2.String(), "?token=") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel2()
	if code := <-done2; code != 0 {
		t.Fatalf("browser fallback exited %d, stderr=%q", code, errBuf2.String())
	}
	if !strings.Contains(errBuf2.String(), "no browser installed") {
		t.Errorf("stderr = %q, want browser error", errBuf2.String())
	}
	if strings.Contains(errBuf2.String(), "token=") {
		t.Errorf("stderr leaked token: %q", errBuf2.String())
	}
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fakeBackend struct{}

func (*fakeBackend) Status() api.Status {
	return api.Status{Version: "test", State: api.StateUp, Adapter: "tuntap", Address: "10.10.0.2"}
}
func (*fakeBackend) Up(context.Context) error                        { return nil }
func (*fakeBackend) Down(context.Context) error                      { return nil }
func (*fakeBackend) AddPeer(context.Context, api.PeerConfig) error   { return nil }
func (*fakeBackend) RemovePeer(context.Context, string) error        { return nil }
func (*fakeBackend) Rules(api.List) []string                         { return nil }
func (*fakeBackend) AddRule(context.Context, api.List, string) error { return nil }
func (*fakeBackend) RemoveRule(context.Context, api.List, string) error {
	return nil
}
func (*fakeBackend) Conns() []api.Conn      { return nil }
func (*fakeBackend) CXList() []api.CXStatus { return nil }
func (*fakeBackend) CXAdd(context.Context, api.CXConfig) (api.CXStatus, error) {
	return api.CXStatus{}, nil
}
func (*fakeBackend) CXRun(context.Context, api.CXRun) (api.CXStatus, error) {
	return api.CXStatus{}, nil
}
func (*fakeBackend) CXStart(string) (api.CXStatus, error)   { return api.CXStatus{}, nil }
func (*fakeBackend) CXStop(string) (api.CXStatus, error)    { return api.CXStatus{}, nil }
func (*fakeBackend) CXRestart(string) (api.CXStatus, error) { return api.CXStatus{}, nil }
func (*fakeBackend) CXLogs(string, int) ([]string, error)   { return nil, nil }
func (*fakeBackend) CXRemove(string) error                  { return nil }
