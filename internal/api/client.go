package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// clientHost names the server in the URL of a request. Nothing goes to that
// host: the transport sends every request over the local socket, whatever
// the URL says.
const clientHost = "http://tuntap"

// maxResponseBytes is the largest answer that the client reads. A status is
// a few hundred bytes.
const maxResponseBytes = 4 << 20

// Client calls the API of the server over the local socket.
type Client struct {
	http *http.Client
}

// NewClient returns a client that reaches the server through dial, which
// is ipc.DialContext.
func NewClient(dial func(context.Context) (net.Conn, error)) *Client {
	return &Client{
		http: &http.Client{
			Transport: &http.Transport{
				DialContext:        dialTransport(dial),
				MaxIdleConns:       2,
				IdleConnTimeout:    5 * time.Second,
				DisableCompression: true,
				// No Proxy: a proxy setting of the environment must
				// not send a request anywhere else.
			},
			// No redirect: the server sends none, and the client must
			// not follow one.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Status asks for the status of the server.
func (c *Client) Status(ctx context.Context) (Status, error) {
	return c.call(ctx, http.MethodGet, StatusPath)
}

// Up asks the server to bring the adapter up, and returns the status that
// follows. It can take minutes after a boot: ctx says how long to wait.
func (c *Client) Up(ctx context.Context) (Status, error) {
	return c.call(ctx, http.MethodPost, UpPath)
}

// Down asks the server to take the adapter down, and returns the status
// that follows.
func (c *Client) Down(ctx context.Context) (Status, error) {
	return c.call(ctx, http.MethodPost, DownPath)
}

// Close ends the connections that the client keeps open.
func (c *Client) Close() {
	c.http.CloseIdleConnections()
}

// call sends a request and reads the answer.
func (c *Client) call(ctx context.Context, method, path string) (Status,
	error) {
	req, err := http.NewRequestWithContext(ctx, method,
		clientHost+path, http.NoBody)
	if err != nil {
		return Status{}, fmt.Errorf("%s %s: %w", method, path, err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// The standard client wraps the error in the method and the
		// URL. The URL names no real host (see clientHost), so it is
		// left out of the message.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return Status{}, fmt.Errorf("%s: %w", path, err)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		// The error of the close is not dropped (rule C4).
		if cerr := resp.Body.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		return Status{}, fmt.Errorf(
			"reading the answer of %s %s: %w", method, path, err)
	}
	if err := resp.Body.Close(); err != nil {
		return Status{}, fmt.Errorf(
			"closing the answer of %s %s: %w", method, path, err)
	}
	if len(body) > maxResponseBytes {
		return Status{}, fmt.Errorf(
			"%s %s: the answer of the server is larger than %d bytes",
			method, path, maxResponseBytes)
	}

	if resp.StatusCode != http.StatusOK {
		return Status{}, answerError(resp.Status, resp.StatusCode, body)
	}
	var st Status
	if err := json.Unmarshal(body, &st); err != nil {
		return Status{}, fmt.Errorf(
			"%s %s: the answer of the server is not a status: %w",
			method, path, err)
	}
	return st, nil
}

// answerError returns the error of an answer that is not 200: the one form
// of the API when the server sent it, and a plain Error otherwise.
func answerError(status string, code int, body []byte) error {
	var e Error
	if err := json.Unmarshal(body, &e); err == nil && e.Message != "" {
		e.Code = code
		return &e
	}
	if len(body) > 200 {
		body = append(body[:200:200], "..."...)
	}
	return &Error{
		Code: code,
		Message: fmt.Sprintf(
			"the server answered %q, which is not an answer of the API: %q",
			status, body),
	}
}

// transportDial is the dial function of an http.Transport.
type transportDial func(ctx context.Context, network, addr string) (net.Conn, error)

// dialTransport makes the dial function of the API one for the HTTP
// transport. The transport names an address; it is ignored, because every
// request goes to the server over the local socket.
func dialTransport(dial func(context.Context) (net.Conn, error)) transportDial {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dial(ctx)
	}
}
