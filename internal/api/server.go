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
	// shutdownTimeout is how long Serve waits for the requests that run
	// when the server stops.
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
	s := &Server{backend: backend, logf: logf, shutdownTimeout: ShutdownTimeout}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: headerTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		// No WriteTimeout: a handler may take minutes (see
		// ShutdownTimeout).
	}
	return s
}

// Serve answers requests on ln until ctx ends, or until the listener fails.
// When ctx ends, Serve waits for the requests that run (at most
// ShutdownTimeout) and then closes the listener. It returns nil when ctx
// ended, and the error of the listener otherwise. No goroutine of Serve is
// left when it returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.http.Serve(ln) }()

	select {
	case err := <-serveErr:
		return listenerError(err)
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(),
		s.shutdownTimeout)
	defer cancel()
	if err := s.http.Shutdown(shutdownCtx); err != nil {
		// A request did not end in time. Close ends it.
		s.logf("api: a request did not end in %v when the server stopped: %v",
			s.shutdownTimeout, err)
		if cerr := s.http.Close(); cerr != nil {
			s.logf("api: closing the API: %v", cerr)
		}
	}
	// Serve has returned, so nothing of the API runs any more.
	return listenerError(<-serveErr)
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
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Every body has a limit, also where no handler reads it.
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)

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
	s.writeError(w, se.code, se.err.Error())
}

// writeError sends the one error form of the API, {"error": "..."}.
func (s *Server) writeError(w http.ResponseWriter, code int, message string) {
	data, err := json.Marshal(Error{Code: code, Message: message})
	if err != nil {
		// Error holds a number and a string, so this does not happen.
		data = []byte(`{"error":"the error message could not be sent"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(append(data, '\n'))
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

// noBody returns an error when the request has a body. "up" and "down"
// take none.
func noBody(r *http.Request) error {
	hasBody := r.ContentLength > 0
	if r.ContentLength < 0 {
		// The length is not known (chunked): read one byte to find
		// out whether there is anything.
		var one [1]byte
		n, _ := io.ReadFull(r.Body, one[:])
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
