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
	"net/url"
	"slices"
	"strconv"
	"strings"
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
	// the server stops to end by themselves. After that their connections
	// are closed, and Serve waits until they have returned.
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
// Serve returns only when every request has returned, so no work of the
// backend outlives it (rule C3). When the server stops, the context of the
// requests that run is ended, and they get shutdownTimeout to end by
// themselves. A request that is still running then is cut off from its
// client: its connection is closed, so the client is not left waiting. The
// request itself runs on. It can be inside a call into the adapter, and
// that call cannot be ended from here: Serve waits until the request has
// returned, however long that takes. Serve says in its error that a
// request had to be cut off.
//
// So how long the stop of Serve takes is not bounded here. The service
// gives the server a time to stop, and ends when it has not stopped by
// then (stopGrace, in package svc).
//
// Serve returns nil when ctx ended and every request ended by itself. It
// returns an error when the listener failed, or when a request had to be
// cut off.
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
	serr := s.http.Shutdown(shutdownCtx)
	// Shutdown gives the error of its context when a request did not end
	// in time. Any other error is from closing the listener.
	cutOff := errors.Is(serr, context.DeadlineExceeded)
	switch {
	case cutOff:
		s.logf("api: a request did not end in %v when the server stopped. "+
			"Its connection is closed; Serve waits until the request returns",
			s.shutdownTimeout)
	case serr != nil:
		s.logf("api: closing the listener of the API: %v", serr)
	}
	if err == nil {
		// Shutdown closed the listener, so Serve has returned.
		err = listenerError(<-serveErr)
	}
	// The loop of Serve has ended, so no connection can come any more.
	// This closes every connection that is left, also one with a request
	// that runs: its client is not left waiting. The request runs on.
	if cerr := s.http.Close(); cerr != nil {
		s.logf("api: closing the API: %v", cerr)
	}

	// net/http reports a connection as closed only after the request in
	// it returned. So this ends when every request has returned.
	s.conns.wait()
	if cutOff {
		err = errors.Join(err, fmt.Errorf(
			"a request of the API did not end in %v when the server stopped; "+
				"its connection was closed", s.shutdownTimeout))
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

// wait ends when no connection is live, so when no request runs. It ends
// only then, and has no time limit: a request that pays no attention to
// its context ends when it returns.
func (c *conns) wait() {
	for {
		c.mu.Lock()
		live, empty := len(c.live), c.empty
		c.mu.Unlock()
		if live == 0 {
			return
		}
		// A connection that comes in meanwhile makes a new channel.
		<-empty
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
	switch {
	case r.URL.Path == StatusPath:
		err = s.route(w, r, s.status, http.MethodGet)
	case r.URL.Path == UpPath:
		err = s.route(w, r, s.up, http.MethodPost)
	case r.URL.Path == DownPath:
		err = s.route(w, r, s.down, http.MethodPost)
	case r.URL.Path == KillSwitchPath:
		err = s.route(w, r, s.killSwitch, http.MethodPut)
	case r.URL.Path == PeersPath:
		err = s.route(w, r, s.peers, http.MethodGet, http.MethodPost)
	case strings.HasPrefix(r.URL.Path, PeerPath):
		err = s.route(w, r, s.removePeer, http.MethodDelete)
	case r.URL.Path == AllowPath, r.URL.Path == DenyPath:
		err = s.route(w, r, s.rules, http.MethodGet, http.MethodPost)
	// A rule is a network, "10.10.0.0/24", so it has a "/" of its own in
	// the path, and a space when it says a protocol and a port: both are
	// escaped by the client. Everything after the path of the list is the
	// rule, decoded.
	case strings.HasPrefix(r.URL.Path, AllowPath+"/"),
		strings.HasPrefix(r.URL.Path, DenyPath+"/"):
		err = s.route(w, r, s.removeRule, http.MethodDelete)
	case r.URL.Path == ConnsPath:
		err = s.route(w, r, s.connTable, http.MethodGet)
	case r.URL.Path == CXPath:
		err = s.route(w, r, s.cxInstances, http.MethodGet, http.MethodPost)
	case r.URL.Path == CXFilesPath:
		err = s.route(w, r, s.cxFiles, http.MethodGet)
	case r.URL.Path == CXRunPath:
		err = s.route(w, r, s.cxRun, http.MethodPost)
	case r.URL.Path == CXRemotePath:
		err = s.route(w, r, s.cxRemote, http.MethodPost)
	case strings.HasPrefix(r.URL.Path, CXNamePath):
		err = s.cxNamed(w, r)
	default:
		err = fail(http.StatusNotFound, "there is no API path %s", r.URL.Path)
	}

	if err == nil {
		return
	}
	var e *Error
	if !errors.As(err, &e) {
		e = &Error{Code: http.StatusInternalServerError, Message: err.Error()}
	}
	if e.Code >= http.StatusInternalServerError {
		s.logf("api: %s %q: %v", r.Method, r.URL.Path, err)
	}
	// The message is the whole error, also when a backend error was
	// wrapped on its way.
	if werr := s.writeError(w, e.Code, err.Error()); werr != nil {
		// The client is gone, as a rule. Said, and not dropped (rule C4).
		s.logf("api: %s %q: sending the error answer: %v", r.Method,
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

// httpHandler answers one request, or returns the error that is sent.
type httpHandler func(http.ResponseWriter, *http.Request) error

// route runs handle when the request has one of methods. Any other method
// is "method not allowed", with the ones that are allowed in the answer.
func (s *Server) route(w http.ResponseWriter, r *http.Request,
	handle httpHandler, methods ...string) error {
	if !slices.Contains(methods, r.Method) {
		w.Header().Set("Allow", strings.Join(methods, ", "))
		return fail(http.StatusMethodNotAllowed, "%s takes %s, not %s",
			r.URL.Path, strings.Join(methods, " or "), r.Method)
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

// killSwitch turns the kill switch as the body says, and answers with the
// status of after.
func (s *Server) killSwitch(w http.ResponseWriter, r *http.Request) error {
	var sw Switch
	if err := decodeBody(r, &sw, "the kill switch"); err != nil {
		return err
	}
	// The body is read: it is apply, and not change, which would refuse
	// a body that is still counted by the request.
	return s.apply(w, r, func(ctx context.Context) error {
		return s.backend.SetKillSwitch(ctx, sw.On)
	})
}

func (s *Server) down(w http.ResponseWriter, r *http.Request) error {
	return s.change(w, r, s.backend.Down)
}

// peers answers with the list of the peers, or adds the one in the body:
// the method says which.
func (s *Server) peers(w http.ResponseWriter, r *http.Request) error {
	if r.Method == http.MethodPost {
		return s.addPeer(w, r)
	}
	peers := s.backend.Status().Peers
	if peers == nil {
		peers = []PeerStatus{} // a list, and not null, when there is none
	}
	return s.writeJSON(w, peers)
}

// addPeer reads the peer of the body and gives it to the backend. It
// answers with the status that follows.
func (s *Server) addPeer(w http.ResponseWriter, r *http.Request) error {
	var peer PeerConfig
	if err := decodeBody(r, &peer, "a peer"); err != nil {
		return err
	}
	// The body was read: it was one peer, and nothing after it.
	return s.apply(w, r, func(ctx context.Context) error {
		return s.backend.AddPeer(ctx, peer)
	})
}

// removePeer takes the public key from the path, as /v1/peers/<key>, and
// gives it to the backend. It answers with the status that follows.
//
// The key is taken from the path as it was sent. A public key of 44
// characters of base64, as "wg" writes one, has a slash in it about once
// in two, and the client sends that as %2F. In the path as the server
// decodes it, it would be a slash that makes two parts of the path, and
// the request was refused as no path of the API (R2-09). A slash that is
// not escaped is one.
func (s *Server) removePeer(w http.ResponseWriter, r *http.Request) error {
	escaped := strings.TrimPrefix(r.URL.EscapedPath(), PeerPath)
	if escaped == "" || strings.Contains(escaped, "/") {
		return fail(http.StatusNotFound, "there is no API path %s", r.URL.Path)
	}
	publicKey, err := url.PathUnescape(escaped)
	if err != nil {
		return fail(http.StatusBadRequest, "the public key in the path of %s "+
			"cannot be read: %v", PeerPath, err)
	}
	return s.change(w, r, func(ctx context.Context) error {
		return s.backend.RemovePeer(ctx, publicKey)
	})
}

// listAt is the list that a path names: the path of a list, or a rule under
// it. ok is false for any other path.
func listAt(path string) (list List, ok bool) {
	for _, l := range []List{ListAllow, ListDeny} {
		if path == l.path() || strings.HasPrefix(path, l.path()+"/") {
			return l, true
		}
	}
	return "", false
}

// rules answers with the list that the path names, or adds the rule in the
// body to it: the method says which.
func (s *Server) rules(w http.ResponseWriter, r *http.Request) error {
	// ServeHTTP sends here only the path of a list.
	list, _ := listAt(r.URL.Path)
	if r.Method == http.MethodPost {
		return s.addRule(w, r, list)
	}
	rules := s.backend.Rules(list)
	if rules == nil {
		rules = []string{} // a list, and not null, when there is none
	}
	return s.writeJSON(w, rules)
}

// addRule reads the rule of the body and gives it to the backend, for the
// list. It answers with the status that follows.
func (s *Server) addRule(w http.ResponseWriter, r *http.Request,
	list List) error {
	var rule RuleConfig
	if err := decodeBody(r, &rule, "a rule"); err != nil {
		return err
	}
	// The body was read: it was one rule, and nothing after it.
	return s.apply(w, r, func(ctx context.Context) error {
		return s.backend.AddRule(ctx, list, rule.Rule)
	})
}

// removeRule takes the rule from the path, as /v1/allow/<rule>, and takes
// it from the list of the backend. It answers with the status that follows.
func (s *Server) removeRule(w http.ResponseWriter, r *http.Request) error {
	list, _ := listAt(r.URL.Path)
	// The rule is as the path says it, decoded: the client escapes the
	// "/" of a network as %2F. What is not a rule, the backend says.
	rule := strings.TrimPrefix(r.URL.Path, list.path()+"/")
	if rule == "" {
		return fail(http.StatusNotFound, "there is no API path %s", r.URL.Path)
	}
	return s.change(w, r, func(ctx context.Context) error {
		return s.backend.RemoveRule(ctx, list, rule)
	})
}

// connTable answers with the connection table of the filter.
func (s *Server) connTable(w http.ResponseWriter, _ *http.Request) error {
	conns := s.backend.Conns()
	if conns == nil {
		conns = []Conn{} // a list, and not null, when there is none
	}
	return s.writeJSON(w, conns)
}

// cxInstances answers with the CX instances, or registers the one in the
// body: the method says which. The registration answers with the instance
// as it is after.
func (s *Server) cxInstances(w http.ResponseWriter, r *http.Request) error {
	if r.Method == http.MethodPost {
		var instance CXConfig
		if err := decodeBody(r, &instance, "a CX instance"); err != nil {
			return err
		}
		// The body was read: it was one instance, and nothing after it.
		st, err := s.backend.CXAdd(r.Context(), instance)
		if err != nil {
			return err
		}
		return s.writeJSON(w, st)
	}
	instances := s.backend.CXList()
	if instances == nil {
		instances = []CXStatus{} // a list, and not null, when there is none
	}
	return s.writeJSON(w, instances)
}

// cxFiles answers with the .cx files that an instance can run.
func (s *Server) cxFiles(w http.ResponseWriter, _ *http.Request) error {
	files, err := s.backend.CXFiles()
	if err != nil {
		return err
	}
	if files == nil {
		files = []string{} // a list, and not null, when there is none
	}
	return s.writeJSON(w, files)
}

// cxRun reads the program in the body, runs it once, and answers with the
// instance as it is after.
func (s *Server) cxRun(w http.ResponseWriter, r *http.Request) error {
	var run CXRun
	if err := decodeBody(r, &run, "a CX program to run"); err != nil {
		return err
	}
	// The body was read: it was one program, and nothing after it.
	st, err := s.backend.CXRun(r.Context(), run)
	if err != nil {
		return err
	}
	return s.writeJSON(w, st)
}

// cxRemote reads in the body what another machine is asked, has the
// backend ask it, and answers with what that machine said.
func (s *Server) cxRemote(w http.ResponseWriter, r *http.Request) error {
	var ask CXRemote
	if err := decodeBody(r, &ask, "what another machine is asked"); err != nil {
		return err
	}
	answer, err := s.backend.CXRemote(r.Context(), ask)
	if err != nil {
		return err
	}
	if answer.Instances == nil {
		answer.Instances = []CXRemoteInstance{} // lists, and not null
	}
	if answer.Lines == nil {
		answer.Lines = []string{}
	}
	return s.writeJSON(w, answer)
}

// cxNamed is the request on the instance that the path names, as
// /v1/cx/<name>/start: start, stop and restart, the log, and with DELETE
// and no action, taking the instance away. A change answers with the
// instance as it is after, and taking one away with the instances that
// follow.
//
// The name is taken from the path as the server decoded it. What is no
// name of an instance, the backend says.
func (s *Server) cxNamed(w http.ResponseWriter, r *http.Request) error {
	name, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, CXNamePath), "/")
	if name == "" {
		return fail(http.StatusNotFound, "there is no API path %s", r.URL.Path)
	}
	switch action {
	case "":
		// A change takes no body, as "up" does.
		return s.route(w, r, func(w http.ResponseWriter, r *http.Request) error {
			if err := noBody(r); err != nil {
				return err
			}
			if err := s.backend.CXRemove(name); err != nil {
				return err
			}
			instances := s.backend.CXList()
			if instances == nil {
				instances = []CXStatus{}
			}
			return s.writeJSON(w, instances)
		}, http.MethodDelete)
	case "start", "stop", "restart":
		ops := map[string]func(string) (CXStatus, error){
			"start": s.backend.CXStart, "stop": s.backend.CXStop,
			"restart": s.backend.CXRestart,
		}
		return s.route(w, r, func(w http.ResponseWriter, r *http.Request) error {
			if err := noBody(r); err != nil {
				return err
			}
			st, err := ops[action](name)
			if err != nil {
				return err
			}
			return s.writeJSON(w, st)
		}, http.MethodPost)
	case "logs":
		return s.route(w, r, func(w http.ResponseWriter, r *http.Request) error {
			return s.cxLogs(w, r, name)
		}, http.MethodGet)
	case "open", "close":
		// Who may start the instance from another machine: the body
		// names the peers.
		ops := map[string]func(context.Context, string, []string) (CXStatus, error){
			"open": s.backend.CXOpen, "close": s.backend.CXClose,
		}
		return s.route(w, r, func(w http.ResponseWriter, r *http.Request) error {
			var access CXAccess
			if err := decodeBody(r, &access, "the peers that the instance is opened or closed to"); err != nil {
				return err
			}
			st, err := ops[action](r.Context(), name, access.Addresses)
			if err != nil {
				return err
			}
			return s.writeJSON(w, st)
		}, http.MethodPost)
	}
	return fail(http.StatusNotFound, "there is no API path %s", r.URL.Path)
}

// cxLogs answers with the last lines of what the instance printed. How
// many is "lines" in the query, 50 when it names none and 1000 at most.
func (s *Server) cxLogs(w http.ResponseWriter, r *http.Request, name string) error {
	lines := CXLines
	if asked := r.URL.Query().Get("lines"); asked != "" {
		n, err := strconv.Atoi(asked)
		if err != nil || n < 1 || n > CXMaxLines {
			return fail(http.StatusBadRequest, `"lines" is %q, and it is a `+
				`number from 1 to %d`, asked, CXMaxLines)
		}
		lines = n
	}
	log, err := s.backend.CXLogs(name, lines)
	if err != nil {
		return err
	}
	if log == nil {
		log = []string{} // a list, and not null, when there is no line
	}
	return s.writeJSON(w, boundedLog(log, CXMaxAnswerBytes))
}

// boundedLog keeps the last lines of log whose JSON answer fits in maxBytes
// (with brackets, commas and trailing newline), so a flood of control
// characters, which JSON escapes as six bytes each, cannot make the server
// marshal tens of megabytes or exceed the client's response limit (S4-08).
func boundedLog(log []string, maxBytes int) []string {
	if len(log) == 0 {
		return log
	}
	total := 3 // "[]\n"
	start := len(log)
	for i := len(log) - 1; i >= 0; i-- {
		encoded, err := json.Marshal(log[i])
		if err != nil {
			// A string always marshals to JSON.
			break
		}
		need := len(encoded)
		if start < len(log) {
			need++ // comma before this line
		}
		if total+need > maxBytes {
			break
		}
		total += need
		start = i
	}
	return log[start:]
}

// change refuses a body, runs op, and answers with the status that
// follows. It is for the requests that take none: "up", "down", "peer
// remove" and "allow remove" and "deny remove". A request that takes a
// body reads it first, and calls apply.
// apiOp is what a request makes the backend do: Up, Down, SetKillSwitch,
// RemovePeer or RemoveRule.
type apiOp func(context.Context) error

func (s *Server) change(w http.ResponseWriter, r *http.Request,
	op apiOp) error {
	if err := noBody(r); err != nil {
		return err
	}
	return s.apply(w, r, op)
}

// apply runs op, and answers with the status that follows.
func (s *Server) apply(w http.ResponseWriter, r *http.Request,
	op apiOp) error {
	if err := op(r.Context()); err != nil {
		// What the request got wrong is sent as such: Invalid, Conflict
		// or NotFound. The rest is a fault of the server, and its message
		// is what the administrator needs, for example why the adapter
		// could not be made.
		code := http.StatusInternalServerError
		var e *Error
		if errors.As(err, &e) {
			code = e.Code
		}
		return fail(code, "%v", err)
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

// decodeBody reads the body of r into v. It must be one JSON value with
// the fields of v and no other: a field that is not known is an error, so
// that a misspelled one is seen and not passed over. what is what the body
// must be, for the error when it is empty: "a peer" or "a rule".
func decodeBody(r *http.Request, v any, what string) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	switch {
	case errors.Is(err, io.EOF):
		return fail(http.StatusBadRequest,
			"the body of %s is empty; it must be %s", r.URL.Path, what)
	case err != nil:
		// The error of encoding/json names a field or a character. It
		// quotes no value of the body.
		return fail(http.StatusBadRequest, "the body of %s is not what it "+
			"takes: %v", r.URL.Path, err)
	}
	// One value, and nothing after it.
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return fail(http.StatusBadRequest,
			"the body of %s has more than one value", r.URL.Path)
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
	if _, err = w.Write(append(data, '\n')); err != nil {
		s.logf("api: sending the answer: %v", err)
	}
	return nil
}
