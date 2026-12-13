package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// clientHost names the server in the URL of a request. Nothing goes to that
// host: the transport sends every request over the local socket, whatever
// the URL says.
const clientHost = "http://tuntap"

// maxResponseBytes is the largest answer that the client reads. A status
// is a few hundred bytes.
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
	return c.status(ctx, http.MethodGet, StatusPath, nil)
}

// Up asks the server to bring the adapter up, and returns the status that
// follows. It can take minutes after a boot: ctx says how long to wait.
func (c *Client) Up(ctx context.Context) (Status, error) {
	return c.status(ctx, http.MethodPost, UpPath, nil)
}

// SetKillSwitch asks the server to turn the kill switch on or off, and
// answers with the status.
func (c *Client) SetKillSwitch(ctx context.Context, on bool) (Status, error) {
	body, err := json.Marshal(Switch{On: on})
	if err != nil {
		return Status{}, err
	}
	return c.status(ctx, http.MethodPut, KillSwitchPath, body)
}

// Down asks the server to take the adapter down, and returns the status
// that follows.
func (c *Client) Down(ctx context.Context) (Status, error) {
	return c.status(ctx, http.MethodPost, DownPath, nil)
}

// Peers asks for the peers of the server.
func (c *Client) Peers(ctx context.Context) ([]PeerStatus, error) {
	data, err := c.do(ctx, http.MethodGet, PeersPath, nil)
	if err != nil {
		return nil, err
	}
	var peers []PeerStatus
	if err := json.Unmarshal(data, &peers); err != nil {
		return nil, fmt.Errorf("GET %s: the answer of the server is not a "+
			"list of peers: %w", PeersPath, err)
	}
	return peers, nil
}

// AddPeer asks the server to add the peer, and returns the status that
// follows.
func (c *Client) AddPeer(ctx context.Context, peer PeerConfig) (
	Status, error) {
	body, err := json.Marshal(peer)
	if err != nil {
		return Status{}, fmt.Errorf("POST %s: making the body: %w",
			PeersPath, err)
	}
	return c.status(ctx, http.MethodPost, PeersPath, body)
}

// RemovePeer asks the server to remove the peer with the public key, and
// returns the status that follows.
func (c *Client) RemovePeer(ctx context.Context, publicKey string) (
	Status, error) {
	return c.status(ctx, http.MethodDelete,
		PeerPath+url.PathEscape(publicKey), nil)
}

// Rules asks for one list of the filter: the allow list or the deny list.
func (c *Client) Rules(ctx context.Context, list List) ([]string, error) {
	path, err := pathOf(list)
	if err != nil {
		return nil, err
	}
	data, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	var rules []string
	if err := json.Unmarshal(data, &rules); err != nil {
		return nil, fmt.Errorf("GET %s: the answer of the server is not a "+
			"list of rules: %w", path, err)
	}
	return rules, nil
}

// AddRule asks the server to add the rule to the list, and returns the
// status that follows.
func (c *Client) AddRule(ctx context.Context, list List, rule string) (
	Status, error) {
	path, err := pathOf(list)
	if err != nil {
		return Status{}, err
	}
	body, err := json.Marshal(RuleConfig{Rule: rule})
	if err != nil {
		return Status{}, fmt.Errorf("POST %s: making the body: %w", path, err)
	}
	return c.status(ctx, http.MethodPost, path, body)
}

// RemoveRule asks the server to take the rule from the list, and returns
// the status that follows.
func (c *Client) RemoveRule(ctx context.Context, list List, rule string) (
	Status, error) {
	path, err := pathOf(list)
	if err != nil {
		return Status{}, err
	}
	// A rule has a "/" in it when it is a network, and a space when it
	// says a protocol and a port: both are escaped, so that it is one
	// piece of the path.
	return c.status(ctx, http.MethodDelete,
		path+"/"+url.PathEscape(rule), nil)
}

// Conns asks for the connection table of the filter.
func (c *Client) Conns(ctx context.Context) ([]Conn, error) {
	data, err := c.do(ctx, http.MethodGet, ConnsPath, nil)
	if err != nil {
		return nil, err
	}
	var conns []Conn
	if err := json.Unmarshal(data, &conns); err != nil {
		return nil, fmt.Errorf("GET %s: the answer of the server is not a "+
			"list of connections: %w", ConnsPath, err)
	}
	return conns, nil
}

// CXList asks for the CX instances.
func (c *Client) CXList(ctx context.Context) ([]CXStatus, error) {
	data, err := c.do(ctx, http.MethodGet, CXPath, nil)
	if err != nil {
		return nil, err
	}
	var instances []CXStatus
	if err := json.Unmarshal(data, &instances); err != nil {
		return nil, fmt.Errorf("GET %s: the answer of the server is not a "+
			"list of CX instances: %w", CXPath, err)
	}
	return instances, nil
}

// CXFiles asks for the .cx files that an instance can run.
func (c *Client) CXFiles(ctx context.Context) ([]string, error) {
	data, err := c.do(ctx, http.MethodGet, CXFilesPath, nil)
	if err != nil {
		return nil, err
	}
	var files []string
	if err := json.Unmarshal(data, &files); err != nil {
		return nil, fmt.Errorf("GET %s: the answer of the server is not a "+
			"list of files: %w", CXFilesPath, err)
	}
	return files, nil
}

// CXAdd asks the server to register the instance, and returns it as it is
// after.
func (c *Client) CXAdd(ctx context.Context, instance CXConfig) (CXStatus, error) {
	body, err := json.Marshal(instance)
	if err != nil {
		return CXStatus{}, fmt.Errorf("POST %s: making the body: %w", CXPath, err)
	}
	return c.cx(ctx, http.MethodPost, CXPath, body)
}

// CXRun asks the server to run the program once, and returns the instance
// as it is after.
func (c *Client) CXRun(ctx context.Context, run CXRun) (CXStatus, error) {
	body, err := json.Marshal(run)
	if err != nil {
		return CXStatus{}, fmt.Errorf("POST %s: making the body: %w", CXRunPath, err)
	}
	return c.cx(ctx, http.MethodPost, CXRunPath, body)
}

// CXOpen opens the instance to the peers with the addresses, or to every
// peer with "any", and returns it as it is after.
func (c *Client) CXOpen(ctx context.Context, name string, addresses []string) (CXStatus, error) {
	return c.cxAccess(ctx, name, "open", addresses)
}

// CXClose closes the instance to the peers with the addresses, and to
// everybody with none, and returns it as it is after.
func (c *Client) CXClose(ctx context.Context, name string, addresses []string) (CXStatus, error) {
	return c.cxAccess(ctx, name, "close", addresses)
}

func (c *Client) cxAccess(ctx context.Context, name, action string,
	addresses []string) (CXStatus, error) {
	if addresses == nil {
		addresses = []string{}
	}
	path := cxNamePath(name) + action
	body, err := json.Marshal(CXAccess{Addresses: addresses})
	if err != nil {
		return CXStatus{}, fmt.Errorf("POST %s: making the body: %w", path, err)
	}
	return c.cx(ctx, http.MethodPost, path, body)
}

// CXRemote has the server ask another machine of the tunnel for one of
// its CX instances, and returns what that machine answered.
func (c *Client) CXRemote(ctx context.Context, ask CXRemote) (CXRemoteAnswer, error) {
	body, err := json.Marshal(ask)
	if err != nil {
		return CXRemoteAnswer{}, fmt.Errorf("POST %s: making the body: %w", CXRemotePath, err)
	}
	data, err := c.do(ctx, http.MethodPost, CXRemotePath, body)
	if err != nil {
		return CXRemoteAnswer{}, err
	}
	var answer CXRemoteAnswer
	if err := json.Unmarshal(data, &answer); err != nil {
		return CXRemoteAnswer{}, fmt.Errorf("POST %s: the answer of the server is not "+
			"what another machine answered: %w", CXRemotePath, err)
	}
	return answer, nil
}

// CXStart asks the server to start the instance, and returns it as it is
// after.
func (c *Client) CXStart(ctx context.Context, name string) (CXStatus, error) {
	return c.cx(ctx, http.MethodPost, cxNamePath(name)+"start", nil)
}

// CXStop asks the server to stop the instance, and returns it as it is
// after. It can take the time that the server gives a process to end.
func (c *Client) CXStop(ctx context.Context, name string) (CXStatus, error) {
	return c.cx(ctx, http.MethodPost, cxNamePath(name)+"stop", nil)
}

// CXRestart asks the server to stop the instance and to start it again,
// and returns it as it is after.
func (c *Client) CXRestart(ctx context.Context, name string) (CXStatus, error) {
	return c.cx(ctx, http.MethodPost, cxNamePath(name)+"restart", nil)
}

// CXLogs asks for the last lines of what the instance printed, the last
// line last.
func (c *Client) CXLogs(ctx context.Context, name string, lines int) ([]string, error) {
	path := cxNamePath(name) + "logs"
	if lines > 0 {
		path += "?lines=" + strconv.Itoa(lines)
	}
	data, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	var log []string
	if err := json.Unmarshal(data, &log); err != nil {
		return nil, fmt.Errorf("GET %s: the answer of the server is not a "+
			"list of lines: %w", cxNamePath(name)+"logs", err)
	}
	return log, nil
}

// CXRemove asks the server to take the instance out of config.json and
// away.
func (c *Client) CXRemove(ctx context.Context, name string) error {
	_, err := c.do(ctx, http.MethodDelete, CXNamePath+url.PathEscape(name), nil)
	return err
}

// cxNamePath is the path of the instance with the name.
func cxNamePath(name string) string {
	return CXNamePath + url.PathEscape(name) + "/"
}

// cx sends a request, with a body or without, and reads the instance that
// the server answers.
func (c *Client) cx(ctx context.Context, method, path string,
	body []byte) (CXStatus, error) {
	data, err := c.do(ctx, method, path, body)
	if err != nil {
		return CXStatus{}, err
	}
	var st CXStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return CXStatus{}, fmt.Errorf(
			"%s %s: the answer of the server is not a CX instance: %w",
			method, path, err)
	}
	return st, nil
}

// pathOf is the path of the list in the API. The name comes from whoever
// calls the client, so one that is no list is refused, and not taken for
// the allow list.
func pathOf(list List) (string, error) {
	if list != ListAllow && list != ListDeny {
		return "", fmt.Errorf("there is no list %q: it is %q or %q", list,
			ListAllow, ListDeny)
	}
	return list.path(), nil
}

// Close ends the connections that the client keeps open.
func (c *Client) Close() {
	c.http.CloseIdleConnections()
}

// status sends a request, and reads the status that the server answers.
func (c *Client) status(ctx context.Context, method, path string,
	body []byte) (Status, error) {
	data, err := c.do(ctx, method, path, body)
	if err != nil {
		return Status{}, err
	}
	var st Status
	if err := json.Unmarshal(data, &st); err != nil {
		return Status{}, fmt.Errorf(
			"%s %s: the answer of the server is not a status: %w",
			method, path, err)
	}
	return st, nil
}

// do sends a request, with a body or without, and returns what the server
// answered. The answer is an error when the server sent one: in the one
// form of the API when it did, and as a plain Error otherwise.
func (c *Client) do(ctx context.Context, method, path string,
	body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, clientHost+path, rd)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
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
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		// The error of the close is not dropped (rule C4).
		if cerr := resp.Body.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		return nil, fmt.Errorf(
			"reading the answer of %s %s: %w", method, path, err)
	}
	if err := resp.Body.Close(); err != nil {
		return nil, fmt.Errorf(
			"closing the answer of %s %s: %w", method, path, err)
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf(
			"%s %s: the answer of the server is larger than %d bytes",
			method, path, maxResponseBytes)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, answerError(resp.Status, resp.StatusCode, data)
	}
	return data, nil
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
