package api

import (
	"context"
	"fmt"
	"time"
)

// The paths of the API (playbook, section 5.4). In M1: status, up, down.
const (
	StatusPath = "/v1/status"
	UpPath     = "/v1/up"
	DownPath   = "/v1/down"
)

// State is what Status.State says about the adapter.
const (
	StateUp   = "up"
	StateDown = "down"
)

// MaxRequestBytes is the largest body that a request may have. Every
// request body has a limit (playbook, section 5.4); a larger one ends the
// request with an error.
const MaxRequestBytes = 1 << 20

// Status is what "status" says: the state of the server and of the tunnel.
type Status struct {
	Version string `json:"version"`
	State   string `json:"state"`
	// Busy is true while the server brings the adapter up or down, for
	// example while it waits for Windows after a boot.
	Busy    bool     `json:"busy"`
	Adapter string   `json:"adapter"`
	Address string   `json:"address"`
	Routes  []string `json:"routes"`
	MTU     int      `json:"mtu"`
	// Error is the last error of "up" or "down", or the error that the
	// server retries while Busy. It is "" when there is none.
	Error string `json:"error"`
}

// Backend is what the handlers call. The engine is the backend.
type Backend interface {
	Status() Status
	Up(ctx context.Context) error
	Down(ctx context.Context) error
}

// Error is the error of a request, in the one form of the API:
// {"error": "..."}. The server sends it; the client gives it back.
type Error struct {
	// Code is the HTTP status code of the answer. It is not sent.
	Code    int    `json:"-"`
	Message string `json:"error"`
}

func (e *Error) Error() string { return e.Message }

// serverError is the error of the server for a request that failed.
type serverError struct {
	code int
	err  error
}

func (e *serverError) Error() string { return e.err.Error() }
func (e *serverError) Unwrap() error { return e.err }

// fail returns an error that writeJSON sends with the status code.
func fail(code int, format string, args ...any) error {
	return &serverError{code: code, err: fmt.Errorf(format, args...)}
}

// ShutdownTimeout is how long the server gives the requests that run when
// it stops to end by themselves. After that their connections are closed,
// and the server waits until they have returned (Server.Serve). While the
// server runs, a request has no time limit: "up" can take minutes after a
// boot.
const ShutdownTimeout = 10 * time.Second
