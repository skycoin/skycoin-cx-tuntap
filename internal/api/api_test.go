package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBackend is the backend of the tests. It returns what the test says.
type fakeBackend struct {
	mu      sync.Mutex
	status  Status
	upErr   error
	downErr error
	calls   []string
	block   chan struct{} // when not nil, Up waits until it is closed
}

func (b *fakeBackend) Status() Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "status")
	return b.status
}

func (b *fakeBackend) Up(context.Context) error {
	b.mu.Lock()
	b.calls = append(b.calls, "up")
	block := b.block
	err := b.upErr
	b.mu.Unlock()
	if block != nil {
		<-block
	}
	return err
}

func (b *fakeBackend) Down(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "down")
	return b.downErr
}

func (b *fakeBackend) called() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.calls...)
}

func (b *fakeBackend) setUp(err error, block chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.upErr, b.block = err, block
}

// upStatus is a status with every field set.
var upStatus = Status{
	Version: "1.2.3",
	State:   StateUp,
	Adapter: "tuntap",
	Address: "10.10.0.2",
	Routes:  []string{"10.10.0.0/24"},
	MTU:     1420,
}

// sameStatus reports whether a and b say the same.
func sameStatus(a, b Status) bool {
	same := a.Version == b.Version && a.State == b.State && a.Busy == b.Busy && a.Adapter == b.Adapter &&
		a.Address == b.Address && a.MTU == b.MTU && a.Error == b.Error
	return same && strings.Join(a.Routes, " ") == strings.Join(b.Routes, " ")
}

// serve answers one request of the server and returns what was sent.
func serve(t *testing.T, s *Server, method, path, body string, chunked bool) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://tuntap"+path, rd)
	if chunked {
		req.ContentLength = -1
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func decodeError(t *testing.T, rec *httptest.ResponseRecorder) Error {
	t.Helper()
	var e Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("the answer is not JSON: %v (%q)", err, rec.Body.String())
	}
	return e
}

func TestStatusAnswer(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodGet, StatusPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("status answered %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type is %q", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options is %q", got)
	}
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !sameStatus(st, upStatus) {
		t.Errorf(" got %+v\nwant %+v", st, upStatus)
	}
	if calls := b.called(); len(calls) != 1 || calls[0] != "status" {
		t.Errorf("the backend got %v", calls)
	}
}

func TestStatusJSONIsWhatTheDocumentSays(t *testing.T) {
	// The JSON is the interface with the CLI, the GUI and curl.
	data, err := json.Marshal(upStatus)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"version":"1.2.3","state":"up","busy":false,"adapter":"tuntap","address":"10.10.0.2","routes":["10.10.0.0/24"],"mtu":1420,"error":""}`
	if string(data) != want {
		t.Fatalf("the status is sent as:\n%s\nwant:\n%s", data, want)
	}
}

func TestUpAndDownAnswerWithTheStatusThatFollows(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodPost, UpPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("up answered %d: %s", rec.Code, rec.Body.String())
	}
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !sameStatus(st, upStatus) {
		t.Errorf("after up the status is %+v", st)
	}

	rec = serve(t, s, http.MethodPost, DownPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("down answered %d: %s", rec.Code, rec.Body.String())
	}
	if calls := b.called(); strings.Join(calls, " ") != "up status down status" {
		t.Errorf("the backend got %v", calls)
	}
}

func TestErrorOfTheBackendIsSentInOneForm(t *testing.T) {
	b := &fakeBackend{}
	b.setUp(errors.New("creating the adapter: the driver is missing"), nil)
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodPost, UpPath, "", false)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("up answered %d, want 500", rec.Code)
	}
	if got := rec.Body.String(); got != `{"error":"creating the adapter: the driver is missing"}`+"\n" {
		t.Fatalf("the answer is %q", got)
	}
}

func TestEveryErrorHasTheOneForm(t *testing.T) {
	b := &fakeBackend{}
	b.downErr = errors.New("taking the adapter down failed")
	s := NewServer(b, t.Logf)

	paths := []struct{ method, path string }{
		{http.MethodGet, "/v1/nothing"},
		{http.MethodGet, "/"},
		{http.MethodGet, "/status"},
		{http.MethodPut, StatusPath},
		{http.MethodGet, UpPath},
		{http.MethodDelete, DownPath},
		{http.MethodPost, DownPath}, // fails in the backend
	}
	for _, p := range paths {
		rec := serve(t, s, p.method, p.path, "", false)
		if rec.Code < 400 {
			t.Errorf("%s %s answered %d, want an error", p.method, p.path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Errorf("%s %s: Content-Type of the error is %q", p.method, p.path, got)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Errorf("%s %s: the error is not JSON: %v (%q)", p.method, p.path, err, rec.Body.String())
			continue
		}
		if len(raw) != 1 || raw["error"] == nil {
			t.Errorf("%s %s: the error has the fields %v, want only \"error\"", p.method, p.path, raw)
		}
		if e := decodeError(t, rec); e.Message == "" {
			t.Errorf("%s %s: the error has no message", p.method, p.path)
		}
	}
}

func TestMethodNotAllowedSaysWhatIsAllowed(t *testing.T) {
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)

	rec := serve(t, s, http.MethodGet, UpPath, "", false)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET %s answered %d", UpPath, rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != http.MethodPost {
		t.Errorf("Allow is %q, want POST", got)
	}
	if e := decodeError(t, rec); !strings.Contains(e.Message, "POST") {
		t.Errorf("the error is %q; it must say which method is allowed", e.Message)
	}

	rec = serve(t, s, http.MethodPost, StatusPath, "", false)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Errorf("POST %s answered %d with Allow %q", StatusPath, rec.Code, rec.Header().Get("Allow"))
	}
}

func TestUpAndDownTakeNoBody(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	// A body of which the length is known, and one of which it is not.
	for _, chunked := range []bool{false, true} {
		rec := serve(t, s, http.MethodPost, UpPath, `{"mtu": 9000}`, chunked)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("up with a body (chunked %v) answered %d: %s", chunked, rec.Code, rec.Body.String())
		}
	}
	rec := serve(t, s, http.MethodPost, UpPath, "", true) // no body, length not known
	if rec.Code != http.StatusOK {
		t.Errorf("up without a body (length not known) answered %d: %s", rec.Code, rec.Body.String())
	}
	if calls := b.called(); strings.Join(calls, " ") != "up status" {
		t.Errorf("the backend got %v: a request with a body must not come to it", calls)
	}
}

func TestRequestBodiesHaveALimit(t *testing.T) {
	// The handler of "status" does not read the body, so after the
	// request the test can read it and find the limit.
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)
	req := httptest.NewRequest(http.MethodGet, "http://tuntap"+StatusPath, nil)
	req = withBody(req, make([]byte, MaxRequestBytes+10))
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status answered %d", rec.Code)
	}

	_, err := io.ReadAll(req.Body) // ServeHTTP replaced it with the limited body
	var tooLarge *http.MaxBytesError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("reading a body of more than %d bytes gave %v, want an error that says that the body is too large", MaxRequestBytes, err)
	}
}

// withBody gives req a body of which the length is not known, as a client
// sends it when it does not say how large it is.
func withBody(req *http.Request, body []byte) *http.Request {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = -1
	return req
}

func TestMaxRequestBytesIsWhatTheDocumentationSays(t *testing.T) {
	if MaxRequestBytes != 1<<20 {
		t.Fatalf("MaxRequestBytes is %d, the documentation says 1 MiB", MaxRequestBytes)
	}
}

func TestServeStopsWhenTheContextEnds(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	c := NewClient(tcpDialer(ln.Addr().String()))
	st, err := c.Status(context.Background())
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("status over the connection: %+v, %v", st, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve gave %v after the context ended", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return when the context ended")
	}
	// The listener is closed.
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), 50*time.Millisecond); err == nil {
		t.Fatal("the listener is still open after Serve returned")
	}
}

func TestServeWaitsForARequestThatRuns(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	release := make(chan struct{})
	b.setUp(nil, release)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(b, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	c := NewClient(tcpDialer(ln.Addr().String()))
	answered := make(chan error, 1)
	go func() {
		_, err := c.Up(context.Background())
		answered <- err
	}()

	// The request runs; the server stops; the request must still get its
	// answer.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		t.Fatalf("Serve returned (%v) while a request was still running", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("Serve gave %v", err)
	}
	if err := <-answered; err != nil {
		t.Fatalf("the request that ran when the server stopped got %v", err)
	}
}

func TestServeEndsARequestThatDoesNotStop(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	release := make(chan struct{})
	b.setUp(nil, release)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(b, t.Logf)
	s.shutdownTimeout = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	c := NewClient(tcpDialer(ln.Addr().String()))
	answered := make(chan error, 1)
	go func() {
		_, err := c.Up(context.Background())
		answered <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve gave %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve waited for a request that does not stop")
	}
	close(release)
	select {
	case err := <-answered:
		if err == nil {
			t.Fatal("the request got an answer although the server stopped")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request was left hanging")
	}
}

func TestServeReportsAFailedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(&fakeBackend{}, t.Logf)
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background(), ln) }()

	// The listener goes away, as when the pipe is taken away from the
	// server.
	ln.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Serve returned nil although the listener stopped")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return when the listener stopped")
	}
}

// tcpDialer is a dial function that reaches addr, whatever the request
// says. The API over a real connection is tested with it.
func tcpDialer(addr string) func(context.Context) (net.Conn, error) {
	d := &net.Dialer{}
	return func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", addr)
	}
}

// clientServer starts the API of backend on a local connection and returns
// a client for it. The server stops when the test ends.
func clientServer(t *testing.T, backend Backend) *Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(backend, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.Serve(ctx, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	c := NewClient(tcpDialer(ln.Addr().String()))
	t.Cleanup(func() {
		cancel()
		<-done
		c.Close()
	})
	return c
}

func TestClientThroughTheAPI(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	c := clientServer(t, b)
	ctx := context.Background()

	st, err := c.Status(ctx)
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("status: %+v, %v", st, err)
	}
	st, err = c.Up(ctx)
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("up: %+v, %v", st, err)
	}
	st, err = c.Down(ctx)
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("down: %+v, %v", st, err)
	}
	if calls := b.called(); strings.Join(calls, " ") != "status up status down status" {
		t.Errorf("the backend got %v", calls)
	}
}

func TestClientGivesTheErrorOfTheAPI(t *testing.T) {
	b := &fakeBackend{status: Status{State: StateDown}}
	b.setUp(errors.New("creating the adapter: not found"), nil)
	c := clientServer(t, b)

	_, err := c.Up(context.Background())
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("up gave %v (%T), want an *api.Error", err, err)
	}
	if e.Code != http.StatusInternalServerError || e.Message != "creating the adapter: not found" {
		t.Errorf("got %+v", *e)
	}
}

func TestClientKeepsTheErrorOfTheSocket(t *testing.T) {
	// The CLI tells "no server" from "no right" by the error of ipc.
	refused := errors.New("refused")
	c := NewClient(func(context.Context) (net.Conn, error) { return nil, refused })
	defer c.Close()
	_, err := c.Status(context.Background())
	if !errors.Is(err, refused) {
		t.Fatalf("status gave %v, want it to wrap %v", err, refused)
	}
}

func TestClientEndsWithTheContext(t *testing.T) {
	c := clientServer(t, &fakeBackend{status: upStatus})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Status(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("status gave %v, want %v", err, context.Canceled)
	}
}

func TestClientRefusesAnAnswerThatIsNotOfTheAPI(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, "<html>bad gateway</html>")
	}))
	defer other.Close()

	c := NewClient(tcpDialer(strings.TrimPrefix(other.URL, "http://")))
	defer c.Close()
	_, err := c.Status(context.Background())
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("status gave %v, want an *api.Error", err)
	}
	if e.Code != http.StatusBadGateway || !strings.Contains(e.Message, "not an answer of the API") {
		t.Errorf("got %+v", *e)
	}
}

func TestClientDoesNotFollowARedirect(t *testing.T) {
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the client followed a redirect")
	}))
	defer away.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, away.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirect.Close()

	c := NewClient(tcpDialer(strings.TrimPrefix(redirect.URL, "http://")))
	defer c.Close()
	_, err := c.Status(context.Background())
	var e *Error
	if !errors.As(err, &e) || e.Code != http.StatusFound {
		t.Fatalf("status gave %v, want the error 302", err)
	}
}

func TestClientIgnoresTheProxyOfTheEnvironment(t *testing.T) {
	// A proxy setting must not send the request anywhere else: there is
	// nothing to reach at this address, so the request would fail.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("http_proxy", "http://127.0.0.1:9")
	b := &fakeBackend{status: upStatus}
	c := clientServer(t, b)
	st, err := c.Status(context.Background())
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("status with a proxy in the environment: %+v, %v", st, err)
	}
}

func TestNewServerLogsToTheStandardLoggerByDefault(t *testing.T) {
	var buf strings.Builder
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	b := &fakeBackend{}
	b.setUp(errors.New("logged failure"), nil)
	serve(t, NewServer(b, nil), http.MethodPost, UpPath, "", false)
	if !strings.Contains(buf.String(), "logged failure") {
		t.Fatalf("the failure was not logged; the log has %q", buf.String())
	}
}
