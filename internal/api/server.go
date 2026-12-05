package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

// A slow client cannot keep a connection long. Only administrators reach
// the socket, so the limits are there to end what is broken.
const (
	headerTimeout  = 10 * time.Second
	readTimeout    = 30 * time.Second
	idleTimeout    = 65 * time.Second
	maxHeaderBytes = 16 << 10
)

// Server answers the requests of the API on a listener that the caller
// makes: the local socket of package ipc. It has no listener of its own, so
// nothing can reach the API over the network (playbook, section 5.4).
type Server struct {
	backend Backend
	logf    LogFunc
	http    *http.Server
	// conns are the connections of the API. Serve waits until they have
	// ended when the server stops.
	conns *conns
	// stopping ends when the server stops. Every request gets its
	// context from it, so the work that a request started ends too.
	// ServeHTTP reads it; Serve sets it before a request can come.
	stopping context.Context
	// shutdownTimeout is how long Serve gives the requests that run when
	// the server stops: so long to end by themselves, and so long again
	// to return after they were cut off.
	shutdownTimeout time.Duration
}

// NewServer returns the server of the backend. logf is where it logs the
// errors of requests; nil means the standard logger.
// LogFunc logs one line, as log.Printf does.
type LogFunc func(format string, args ...any)

func NewServer(backend Backend, logf LogFunc) *Server {
	if logf == nil {
		logf = log.Printf
	}
	s := &Server{
		backend:         backend,
		logf:            logf,
		conns:           newConns(),
		stopping:        context.Background(), // never ends, until Serve says so
		shutdownTimeout: ShutdownTimeout,
	}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: headerTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ConnState:         s.conns.state,
		// No WriteTimeout: a handler may take minutes (see
		// ShutdownTimeout).
	}
	return s
}

// Serve answers requests on ln until ctx ends, or until the listener fails.
//
// Before it returns, every request has returned: the context of the
// requests that run is ended, they get ShutdownTimeout to end by
// themselves, and then their connections are closed. A request that
// still does not return is said in the error that Serve gives. So no
// work of the backend outlives Serve (rule C3).
//
// Serve returns nil when ctx ended, and the error of the listener
// otherwise.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	stopping, stopRequests := context.WithCancel(context.Background())
	s.stopping = stopping // before a request can come
	defer stopRequests()

	serveErr := make(chan error, 1)
	go func() { serveErr <- s.http.Serve(ln) }()

	var err error
	select {
	case err = <-serveErr:
		// The listener failed for good. The requests that run now are
		// ended as when the server stops.
	case <-ctx.Done():
	}
	stopRequests()

	shutdownCtx, cancel := context.WithTimeout(context.Background(),
		s.shutdownTimeout)
	defer cancel()
	if serr := s.http.Shutdown(shutdownCtx); serr != nil {
		// A request did not end in time. Its connection is closed.
		s.logf("api: a request did not end in %v when the server stopped: %v",
			s.shutdownTimeout, serr)
		if cerr := s.http.Close(); cerr != nil {
			s.logf("api: closing the connections of the API: %v", cerr)
		}
	}
	if err == nil {
		// Shutdown closed the listener, so Serve has returned.
		err = listenerError(<-serveErr)
	}
	// The loop of Serve has ended, so no connection can come any more.
	// One that it took in its last moment is closed now too.
	if cerr := s.http.Close(); cerr != nil {
		s.logf("api: closing the API: %v", cerr)
	}

	// What was cut off may still be returning. Wait for it.
	waitCtx, cancelWait := context.WithTimeout(context.Background(),
		s.shutdownTimeout)
	defer cancelWait()
	live, werr := s.conns.wait(waitCtx)
	if werr != nil {
		err = errors.Join(err, fmt.Errorf(
			"%d connection(s) of the API did not end in %v",
			live, s.shutdownTimeout))
	}
	return err
}

// withStop ends the context of the request when the server stops. The
// returned function ends it in any case, when the request is over.
func (s *Server) withStop(r *http.Request) (*http.Request, func()) {
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(s.stopping, cancel)
	return r.WithContext(ctx), func() {
		stop()
		cancel()
	}
}

// conns are the connections of the API. net/http reports a connection as
// closed only after its request is answered, so when no connection is
// left, no handler runs.
type conns struct {
	mu    sync.Mutex
	live  map[net.Conn]struct{}
	empty chan struct{} // closed while no connection is live
}

func newConns() *conns {
	empty := make(chan struct{})
	close(empty)
	return &conns{empty: empty}
}

// state is ConnState of the http.Server.
func (c *conns) state(conn net.Conn, st http.ConnState) {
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

// wait waits until no connection is live, at most until ctx ends. It
// returns how many connections are still live.
func (c *conns) wait(ctx context.Context) (live int, err error) {
	for {
		c.mu.Lock()
		live, empty := len(c.live), c.empty
		c.mu.Unlock()
		if live == 0 {
			return 0, nil
		}
		select {
		case <-empty:
		case <-ctx.Done():
			c.mu.Lock()
			defer c.mu.Unlock()
			return len(c.live), ctx.Err()
		}
	}
}

// listenerError returns nil for the error that only says that the server
// was closed.
func listenerError(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("the API listener stopped: %w", err)
}

// ServeHTTP answers one request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Every body has a limit, also where no handler reads it.
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	// The request ends when the server stops, also when its connection
	// stays open.
	r, end := s.withStop(r)
	defer end()

	w.Header().Set("X-Content-Type-Options", "nosniff")

	var err error
	switch r.URL.Path {
	case StatusPath:
		err = s.route(w, r, http.MethodGet, s.status)
	case UpPath:
		err = s.route(w, r, http.MethodPost, s.up)
	case DownPath:
		err = s.route(w, r, http.MethodPost, s.down)
	default:
		err = fail(http.StatusNotFound, "there is no API path %s", r.URL.Path)
	}

	if err == nil {
		return
	}
	var se *serverError
	if !errors.As(err, &se) {
		se = &serverError{code: http.StatusInternalServerError, err: err}
	}
	if se.code >= http.StatusInternalServerError {
		s.logf("api: %s %s: %v", r.Method, r.URL.Path, se.err)
	}
	if werr := s.writeError(w, se.code, se.err.Error()); werr != nil {
		// The client is gone, as a rule. Said, and not dropped (rule C4).
		s.logf("api: %s %s: sending the error answer: %v", r.Method,
			r.URL.Path, werr)
	}
}

// writeError sends the one error form of the API, {"error": "..."}. It
// returns the error of sending, when there is one.
func (s *Server) writeError(w http.ResponseWriter, code int,
	message string) error {
	data, err := json.Marshal(Error{Code: code, Message: message})
	if err != nil {
		// Error holds a number and a string, so this does not happen.
		data = []byte(`{"error":"the error message could not be sent"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, err = w.Write(append(data, '\n'))
	return err
}

// route runs handle when the request has the method. Any other method is
// "method not allowed", with the one that is allowed in the answer.
// httpHandler answers one request, or returns the error that is sent.
type httpHandler func(http.ResponseWriter, *http.Request) error

func (s *Server) route(w http.ResponseWriter, r *http.Request, method string,
	handle httpHandler) error {
	if r.Method != method {
		w.Header().Set("Allow", method)
		return fail(http.StatusMethodNotAllowed,
			"%s takes %s, not %s", r.URL.Path, method, r.Method)
	}
	return handle(w, r)
}

// status answers with the status of the backend.
func (s *Server) status(w http.ResponseWriter, _ *http.Request) error {
	return s.writeJSON(w, s.backend.Status())
}

func (s *Server) up(w http.ResponseWriter, r *http.Request) error {
	return s.change(w, r, s.backend.Up)
}

func (s *Server) down(w http.ResponseWriter, r *http.Request) error {
	return s.change(w, r, s.backend.Down)
}

// change refuses a body, runs op, and answers with the status that
// follows.
// apiOp is one of the two operations of the API: Up or Down.
type apiOp func(context.Context) error

func (s *Server) change(w http.ResponseWriter, r *http.Request,
	op apiOp) error {
	if err := noBody(r); err != nil {
		return err
	}
	if err := op(r.Context()); err != nil {
		// The message is what the administrator needs, for example why
		// the adapter could not be made.
		return fail(http.StatusInternalServerError, "%v", err)
	}
	return s.writeJSON(w, s.backend.Status())
}

// noBody returns an error when the request has a body, or when the body
// cannot be read to find out. "up" and "down" take none, and a body that
// is not known to be empty is not taken for one: the request is refused
// before anything is done.
func noBody(r *http.Request) error {
	hasBody := r.ContentLength > 0
	if r.ContentLength < 0 {
		// The length is not known (chunked): read one byte to find
		// out whether there is anything.
		var one [1]byte
		n, err := io.ReadFull(r.Body, one[:])
		if err != nil && !errors.Is(err, io.EOF) {
			return fail(http.StatusBadRequest,
				"the body of %s cannot be read: %v", r.URL.Path, err)
		}
		hasBody = n > 0
	}
	if hasBody {
		return fail(http.StatusBadRequest, "%s takes no body", r.URL.Path)
	}
	return nil
}

// writeJSON sends value with status 200. What goes wrong after the status
// is sent can only be logged.
func (s *Server) writeJSON(w http.ResponseWriter, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return fail(http.StatusInternalServerError, "making the answer: %v", err)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(append(data, '\n')); err != nil {
		s.logf("api: sending the answer: %v", err)
	}
	return nil
}
