package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
)

const (
	// tokenBytes is 256 bits of cryptographic randomness, hex-encoded to 64
	// characters.
	tokenBytes = 32

	// tokenCookieName holds the session token after the initial redirect.
	tokenCookieName = "tuntap_token"

	// contentSecurityPolicy matches the policy verified with the embedded
	// pages: no outside scripts, styles, fonts or images, no inline styles
	// or scripts, no framing (rule B4 and S5).
	contentSecurityPolicy = "default-src 'none'; script-src 'self'; " +
		"style-src 'self'; img-src 'self'; connect-src 'self'; " +
		"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

	// HTTP timeouts and limits for the localhost listener.
	headerTimeout   = 10 * time.Second
	readTimeout     = 30 * time.Second
	writeTimeout    = 60 * time.Second
	idleTimeout     = 65 * time.Second
	shutdownTimeout = 5 * time.Second
	maxHeaderBytes  = 16 << 10
	maxRequestBytes = 64 << 10

	// Backend call timeouts. CX stop/restart wait up to 5 s for graceful
	// process exit plus cleanup, so mutations get more room than polls.
	readCallTimeout  = 15 * time.Second
	writeCallTimeout = 30 * time.Second
)

// Client is the subset of *api.Client that tuntap-gui forwards to
// tuntap-server. Filter lists, peers, adapter up/down and CX add/run/remove
// stay CLI-only (playbook, M5).
type Client interface {
	Status(ctx context.Context) (api.Status, error)
	Conns(ctx context.Context) ([]api.Conn, error)
	CXList(ctx context.Context) ([]api.CXStatus, error)
	CXLogs(ctx context.Context, name string, lines int) ([]string, error)
	CXStart(ctx context.Context, name string) (api.CXStatus, error)
	CXStop(ctx context.Context, name string) (api.CXStatus, error)
	CXRestart(ctx context.Context, name string) (api.CXStatus, error)
}

// LogFunc logs one line, as log.Printf does. Tokens, cookies and raw query
// strings are never passed to it (rule C5 and S5).
type LogFunc func(format string, args ...any)

// Server serves the embedded web GUI and forwards its allow-listed API
// requests to tuntap-server.
type Server struct {
	client Client
	logf   LogFunc
	token  string
	port   atomic.Int32
	http   *http.Server
	conns  *connTracker

	mu       sync.RWMutex
	stopping context.Context
	inFlight sync.WaitGroup
}

// Listen opens a TCP listener on 127.0.0.1 with an ephemeral port chosen by
// the system. It explicitly uses tcp4 so it never binds 0.0.0.0 or IPv6
// (playbook, M5 and S5).
func Listen() (net.Listener, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listening on 127.0.0.1: %w", err)
	}
	return ln, nil
}

// NewServer creates a GUI server with a fresh 256-bit random token.
// client must be non-nil. If logf is nil, errors go to log.Printf.
func NewServer(client Client, logf LogFunc) (*Server, error) {
	if client == nil {
		return nil, errors.New("webui: client is nil")
	}
	if logf == nil {
		logf = log.Printf
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	s := &Server{
		client:   client,
		logf:     logf,
		token:    token,
		conns:    newConnTracker(),
		stopping: context.Background(),
	}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: headerTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ConnState:         s.conns.state,
		ErrorLog:          log.New(logWriter{logf: logf}, "", 0),
	}
	return s, nil
}

// BaseURL returns the token-free loopback URL for ln, suitable for printing
// without exposing the session token.
func (s *Server) BaseURL(ln net.Listener) (string, error) {
	port, err := loopbackPort(ln)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("http://127.0.0.1:%d/", port), nil
}

// AuthURL returns the first-load loopback URL carrying the random token that
// sets the HttpOnly cookie and redirects to "/". Never write this URL to logs.
func (s *Server) AuthURL(ln net.Listener) (string, error) {
	base, err := s.BaseURL(ln)
	if err != nil {
		return "", err
	}
	return base + "?token=" + s.token, nil
}

// Serve serves HTTP on ln until ctx is canceled or ln fails. ln must listen
// on 127.0.0.1 only. Serve waits for all active handlers and connections to
// finish before returning (rule C3).
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	port, err := loopbackPort(ln)
	if err != nil {
		return err
	}
	s.port.Store(int32(port))

	stopping, stopRequests := context.WithCancel(context.Background())
	s.mu.Lock()
	s.stopping = stopping
	s.mu.Unlock()
	defer stopRequests()

	listenerClosed := make(chan struct{})
	var closeOnce sync.Once
	s.http.RegisterOnShutdown(func() {
		closeOnce.Do(func() { close(listenerClosed) })
	})

	serveErr := make(chan error, 1)
	go func() { serveErr <- s.http.Serve(ln) }()

	gotServeErr := false
	select {
	case err = <-serveErr:
		gotServeErr = true
	case <-ctx.Done():
	}
	stopRequests()

	// net/http.Server.Shutdown waits 5 seconds before closing StateNew
	// connections that have sent no bytes (browser speculative preconnects).
	// Cancel Shutdown once the listener is closed and every in-flight handler
	// has returned, then Close immediately reaps idle and StateNew sockets.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		select {
		case <-listenerClosed:
		case <-shutdownCtx.Done():
			return
		}
		s.inFlight.Wait()
		cancel()
	}()

	if serr := s.http.Shutdown(shutdownCtx); serr != nil && !errors.Is(serr, context.Canceled) {
		s.logf("webui: shutting down HTTP server: %v", serr)
		if err == nil && !errors.Is(serr, context.DeadlineExceeded) {
			err = serr
		}
	}
	cancel()
	if !gotServeErr {
		if lerr := <-serveErr; !errors.Is(lerr, http.ErrServerClosed) && err == nil {
			err = fmt.Errorf("the GUI listener stopped: %w", lerr)
		}
	} else if errors.Is(err, http.ErrServerClosed) {
		err = nil
	} else if err != nil {
		err = fmt.Errorf("the GUI listener stopped: %w", err)
	}
	if cerr := s.http.Close(); cerr != nil {
		s.logf("webui: closing HTTP server: %v", cerr)
	}
	s.conns.wait()
	<-drainDone
	return err
}

// ServeHTTP enforces Host, Origin, token cookie and security headers before
// dispatching to the embedded assets or the allow-listed local API endpoints.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.inFlight.Add(1)
	defer s.inFlight.Done()
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	r, end := s.withStop(r)
	defer end()

	setSecurityHeaders(w.Header())

	// 1. Host header check on every request (prevents DNS rebinding).
	if !s.validHost(r.Host) {
		s.writeForbidden(w, r, "access denied: invalid host")
		return
	}

	// 2. First-load token handshake on GET "/" or "/index.html" with ?token=.
	//    Sets the HttpOnly SameSite=Strict cookie and redirects to "/" so the
	//    token leaves the address bar immediately.
	if r.Method == http.MethodGet &&
		(r.URL.Path == "/" || r.URL.Path == "/index.html") &&
		r.URL.Query().Has("token") {
		s.handleTokenLogin(w, r)
		return
	}

	// 3. Origin check on every state-changing request (blocks cross-origin
	//    POSTs from other web pages, sandboxed iframes, and file:// pages).
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !s.validOrigin(r.Header.Get("Origin"), r.Host) {
			s.writeForbidden(w, r, "access denied: invalid origin")
			return
		}
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
			s.writeForbidden(w, r, "access denied: cross-site request")
			return
		}
	} else if isAPIPath(r.URL.Path) {
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			s.writeForbidden(w, r, "access denied: cross-site request")
			return
		}
	}

	// 4. Token cookie check on every request.
	if !s.hasValidCookie(r) {
		s.writeForbidden(w, r, "access denied: missing or invalid token")
		return
	}

	// 5. Authenticated dispatch: allow-listed API routes or embedded assets.
	if isAPIPath(r.URL.Path) {
		s.serveAPI(w, r)
		return
	}
	s.serveAsset(w, r)
}

func (s *Server) handleTokenLogin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		s.writeForbidden(w, r, "access denied: cross-site request")
		return
	}
	q := r.URL.Query()
	vals := q["token"]
	if len(q) != 1 || len(vals) != 1 || !validToken(vals[0], s.token) {
		s.writeForbidden(w, r, "access denied: missing or invalid token")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     tokenCookieName,
		Value:    s.token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// serveAPI forwards only the endpoints that the web GUI uses:
//
//	GET  /v1/status
//	GET  /v1/conns
//	GET  /v1/cx
//	GET  /v1/cx/{name}/logs?lines=N
//	POST /v1/cx/{name}/start | stop | restart
//
// All other /v1 paths (lists, peers, up, down, cx add/run/remove) are refused.
func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == api.StatusPath:
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), readCallTimeout)
		defer cancel()
		st, err := s.client.Status(ctx)
		if err != nil {
			s.writeBackendError(w, r, err)
			return
		}
		s.writeJSON(w, r, st)

	case r.URL.Path == api.ConnsPath:
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), readCallTimeout)
		defer cancel()
		conns, err := s.client.Conns(ctx)
		if err != nil {
			s.writeBackendError(w, r, err)
			return
		}
		if conns == nil {
			conns = []api.Conn{}
		}
		s.writeJSON(w, r, conns)

	case r.URL.Path == api.CXPath:
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), readCallTimeout)
		defer cancel()
		list, err := s.client.CXList(ctx)
		if err != nil {
			s.writeBackendError(w, r, err)
			return
		}
		if list == nil {
			list = []api.CXStatus{}
		}
		s.writeJSON(w, r, list)

	case strings.HasPrefix(r.URL.Path, api.CXNamePath):
		s.serveCXNamed(w, r)

	default:
		s.writeJSONError(w, http.StatusNotFound,
			fmt.Sprintf("there is no GUI API path %s", r.URL.Path))
	}
}

func (s *Server) serveCXNamed(w http.ResponseWriter, r *http.Request) {
	// Parse from EscapedPath so an encoded slash (%2F) inside the name cannot
	// be confused with a path separator.
	escapedRest, ok := strings.CutPrefix(r.URL.EscapedPath(), api.CXNamePath)
	if !ok {
		s.writeJSONError(w, http.StatusNotFound,
			fmt.Sprintf("there is no GUI API path %s", r.URL.Path))
		return
	}
	escapedName, action, hasSlash := strings.Cut(escapedRest, "/")
	if !hasSlash || escapedName == "" || action == "" || strings.Contains(action, "/") {
		s.writeJSONError(w, http.StatusNotFound,
			fmt.Sprintf("there is no GUI API path %s", r.URL.Path))
		return
	}
	name, err := url.PathUnescape(escapedName)
	if err != nil || name == "" || strings.ContainsAny(name, "/\\\x00") {
		s.writeJSONError(w, http.StatusNotFound,
			fmt.Sprintf("there is no GUI API path %s", r.URL.Path))
		return
	}

	switch action {
	case "logs":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		lines := 0
		if vals := r.URL.Query()["lines"]; len(vals) > 0 {
			if len(vals) != 1 {
				s.writeJSONError(w, http.StatusBadRequest, `"lines" may appear only once`)
				return
			}
			asked := vals[0]
			n, err := strconv.Atoi(asked)
			if err != nil || n < 1 || n > api.CXMaxLines {
				s.writeJSONError(w, http.StatusBadRequest,
					fmt.Sprintf(`"lines" is %q, and it is a number from 1 to %d`,
						asked, api.CXMaxLines))
				return
			}
			lines = n
		}
		ctx, cancel := context.WithTimeout(r.Context(), readCallTimeout)
		defer cancel()
		out, err := s.client.CXLogs(ctx, name, lines)
		if err != nil {
			s.writeBackendError(w, r, err)
			return
		}
		if out == nil {
			out = []string{}
		}
		s.writeJSON(w, r, out)

	case "start", "stop", "restart":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		if err := requireNoBody(r); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), writeCallTimeout)
		defer cancel()
		var st api.CXStatus
		switch action {
		case "start":
			st, err = s.client.CXStart(ctx, name)
		case "stop":
			st, err = s.client.CXStop(ctx, name)
		case "restart":
			st, err = s.client.CXRestart(ctx, name)
		}
		if err != nil {
			s.writeBackendError(w, r, err)
			return
		}
		s.writeJSON(w, r, st)

	default:
		s.writeJSONError(w, http.StatusNotFound,
			fmt.Sprintf("there is no GUI API path %s", r.URL.Path))
	}
}

func (s *Server) validHost(hostHeader string) bool {
	if hostHeader == "" {
		return false
	}
	bound := int(s.port.Load())
	host, portStr, err := net.SplitHostPort(hostHeader)
	if err != nil {
		// Only allow a bare host without port when listening on port 80 or
		// in direct ServeHTTP unit tests where no port was bound.
		if bound != 0 && bound != 80 {
			return false
		}
		return isLoopbackHost(hostHeader)
	}
	if !isLoopbackHost(host) {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return false
	}
	if bound != 0 && port != bound {
		return false
	}
	return true
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || strings.EqualFold(host, "localhost")
}

func (s *Server) validOrigin(origin, reqHost string) bool {
	if origin == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !s.validHost(u.Host) {
		return false
	}
	return strings.EqualFold(u.Host, reqHost)
}

func (s *Server) hasValidCookie(r *http.Request) bool {
	cookies := r.CookiesNamed(tokenCookieName)
	if len(cookies) == 0 {
		return false
	}
	ok := false
	for _, c := range cookies {
		if validToken(c.Value, s.token) {
			ok = true
		}
	}
	return ok
}

func validToken(got, want string) bool {
	if len(got) == 0 || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func newToken() (string, error) {
	var b [tokenBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating the GUI token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func loopbackPort(ln net.Listener) (int, error) {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.IP == nil || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.Port <= 0 {
		return 0, fmt.Errorf("webui listener must bind 127.0.0.1, got %v", ln.Addr())
	}
	return addr.Port, nil
}

func setSecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
}

func isAPIPath(p string) bool {
	return p == "/v1" || strings.HasPrefix(p, "/v1/")
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeJSONErrorResponse(w, http.StatusMethodNotAllowed,
		fmt.Sprintf("%s takes %s, not %s", r.URL.Path, method, r.Method))
	return false
}

func requireNoBody(r *http.Request) error {
	hasBody := r.ContentLength > 0
	if r.ContentLength < 0 {
		var one [1]byte
		n, err := io.ReadFull(r.Body, one[:])
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("the body of %s cannot be read: %w", r.URL.Path, err)
		}
		hasBody = n > 0
	}
	if hasBody {
		return fmt.Errorf("%s takes no body", r.URL.Path)
	}
	return nil
}

func (s *Server) writeForbidden(w http.ResponseWriter, r *http.Request, msg string) {
	if isAPIPath(r.URL.Path) || strings.Contains(r.Header.Get("Accept"), "application/json") {
		s.writeJSONError(w, http.StatusForbidden, msg)
		return
	}
	s.writePlainError(w, http.StatusForbidden,
		"No access. Start tuntap-gui again: it opens a page that has access.")
}

func (s *Server) writeBackendError(w http.ResponseWriter, r *http.Request, err error) {
	var apiErr *api.Error
	switch {
	case errors.Is(err, ipc.ErrNotRunning):
		// Exact wording of tuntap-cli (gui/README.md).
		s.writeJSONError(w, http.StatusServiceUnavailable,
			`The tuntap service is not running. Start it with "net start tuntap".`)
	case errors.Is(err, ipc.ErrDenied):
		// Use 503 rather than 403 so the UI does not confuse missing admin
		// pipe access with a missing browser session token.
		s.writeJSONError(w, http.StatusServiceUnavailable,
			`Access is denied. Only an administrator can control tuntap: `+
				`start tuntap-gui with "Run as administrator".`)
	case errors.Is(err, ipc.ErrUnsupported):
		s.writeJSONError(w, http.StatusServiceUnavailable,
			"tuntap does not run on this system yet: "+
				"macOS comes with M7 and Linux with M9.")
	case errors.Is(err, context.DeadlineExceeded):
		s.writeJSONError(w, http.StatusGatewayTimeout,
			"The server did not answer in time.")
	case errors.As(err, &apiErr):
		code := apiErr.Code
		if code < 400 || code > 599 || code == http.StatusForbidden {
			code = http.StatusBadGateway
		}
		s.writeJSONError(w, code, apiErr.Message)
	default:
		s.logf("webui: %s %q: backend error: %v", r.Method, r.URL.Path, err)
		s.writeJSONError(w, http.StatusServiceUnavailable,
			"The tuntap server could not be reached.")
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, r *http.Request, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		s.logf("webui: %s %q: marshaling answer: %v", r.Method, r.URL.Path, err)
		s.writeJSONError(w, http.StatusInternalServerError, "making the answer failed")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(append(data, '\n')); err != nil {
		s.logf("webui: %s %q: writing answer: %v", r.Method, r.URL.Path, err)
	}
}

func (s *Server) writeJSONError(w http.ResponseWriter, code int, msg string) {
	if err := writeJSONErrorResponse(w, code, msg); err != nil {
		s.logf("webui: writing JSON error %d: %v", code, err)
	}
}

func writeJSONErrorResponse(w http.ResponseWriter, code int, msg string) error {
	data, err := json.Marshal(api.Error{Message: msg})
	if err != nil {
		data = []byte(`{"error":"the error message could not be sent"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, err = w.Write(append(data, '\n'))
	return err
}

func (s *Server) writePlainError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	if _, err := io.WriteString(w, msg+"\n"); err != nil {
		s.logf("webui: writing error %d: %v", code, err)
	}
}

func (s *Server) withStop(r *http.Request) (*http.Request, func()) {
	s.mu.RLock()
	stopping := s.stopping
	s.mu.RUnlock()
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(stopping, cancel)
	return r.WithContext(ctx), func() {
		stop()
		cancel()
	}
}

type logWriter struct{ logf LogFunc }

func (w logWriter) Write(p []byte) (int, error) {
	w.logf("webui: %s", strings.TrimSpace(string(p)))
	return len(p), nil
}

// connTracker tracks active HTTP connections so Serve returns only after
// every handler has finished (rule C3).
type connTracker struct {
	mu    sync.Mutex
	live  map[net.Conn]struct{}
	empty chan struct{}
}

func newConnTracker() *connTracker {
	empty := make(chan struct{})
	close(empty)
	return &connTracker{empty: empty}
}

func (c *connTracker) state(conn net.Conn, st http.ConnState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch st {
	case http.StateNew:
		if len(c.live) == 0 {
			c.empty = make(chan struct{})
		}
		if c.live == nil {
			c.live = make(map[net.Conn]struct{})
		}
		c.live[conn] = struct{}{}
	case http.StateClosed, http.StateHijacked:
		if _, ok := c.live[conn]; !ok {
			return
		}
		delete(c.live, conn)
		if len(c.live) == 0 {
			close(c.empty)
		}
	}
}

func (c *connTracker) wait() {
	for {
		c.mu.Lock()
		live, empty := len(c.live), c.empty
		c.mu.Unlock()
		if live == 0 {
			return
		}
		<-empty
	}
}
