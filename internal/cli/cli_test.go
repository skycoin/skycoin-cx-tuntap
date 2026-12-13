package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
)

// fakeServer is the API of a server that does what the test says.
type fakeServer struct {
	status     api.Status
	peers      []api.PeerStatus
	rules      map[api.List][]string
	conns      []api.Conn
	cxList     []api.CXStatus
	cxFiles    []string
	cxStatus   api.CXStatus
	cxLogs     []string
	cxRemote   api.CXRemoteAnswer // what "cx remote" answers
	cxErr      error              // what a cx request answers, and with what code
	cxCode     int
	upErr      error
	addErr     error // what "peer add" and "allow add" answer, and with what code
	addCode    int
	removeErr  error // what "peer remove" and "allow remove" answer, and with what code
	removeCode int
	requests   []string // what came in: the method, the path (with query), and the body
	sleep      time.Duration
}

func (s *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	got := r.Method + " " + r.URL.EscapedPath() // as it is on the wire
	if r.URL.RawQuery != "" {
		got += "?" + r.URL.RawQuery
	}
	if r.Method == http.MethodPost || r.Method == http.MethodDelete {
		body, _ := io.ReadAll(r.Body)
		if len(body) > 0 {
			got += " " + string(body)
		}
	}
	s.requests = append(s.requests, got)
	if s.sleep != 0 {
		time.Sleep(s.sleep)
	}
	switch {
	case r.URL.Path == api.StatusPath && r.Method == http.MethodGet:
		writeJSON(w, s.status)
	case r.URL.Path == api.UpPath && r.Method == http.MethodPost:
		if s.upErr != nil {
			writeJSONError(w, http.StatusInternalServerError, s.upErr.Error())
			return
		}
		writeJSON(w, s.status)
	case r.URL.Path == api.DownPath && r.Method == http.MethodPost:
		writeJSON(w, api.Status{Version: s.status.Version, State: api.StateDown})
	case r.URL.Path == api.PeersPath && r.Method == http.MethodGet:
		writeJSON(w, s.peers)
	case r.URL.Path == api.ConnsPath && r.Method == http.MethodGet:
		writeJSON(w, s.conns)
	case (r.URL.Path == api.AllowPath || r.URL.Path == api.DenyPath) &&
		r.Method == http.MethodGet:
		writeJSON(w, s.rulesOf(r.URL.Path))
	case (r.URL.Path == api.AllowPath || r.URL.Path == api.DenyPath) &&
		r.Method == http.MethodPost:
		if s.addErr != nil {
			writeJSONError(w, s.addCode, s.addErr.Error())
			return
		}
		writeJSON(w, s.status)
	case (strings.HasPrefix(r.URL.Path, api.AllowPath+"/") ||
		strings.HasPrefix(r.URL.Path, api.DenyPath+"/")) &&
		r.Method == http.MethodDelete:
		if s.removeErr != nil {
			writeJSONError(w, s.removeCode, s.removeErr.Error())
			return
		}
		writeJSON(w, api.Status{Version: s.status.Version, State: s.status.State})
	case r.URL.Path == api.PeersPath && r.Method == http.MethodPost:
		if s.addErr != nil {
			writeJSONError(w, s.addCode, s.addErr.Error())
			return
		}
		writeJSON(w, s.status)
	case strings.HasPrefix(r.URL.Path, api.PeerPath) && r.Method == http.MethodDelete:
		if s.removeErr != nil {
			writeJSONError(w, s.removeCode, s.removeErr.Error())
			return
		}
		writeJSON(w, api.Status{Version: s.status.Version, State: s.status.State})
	case r.URL.Path == api.CXPath && r.Method == http.MethodGet:
		if s.cxErr != nil {
			writeJSONError(w, s.cxCode, s.cxErr.Error())
			return
		}
		writeJSON(w, s.cxList)
	case r.URL.Path == api.CXFilesPath && r.Method == http.MethodGet:
		if s.cxErr != nil {
			writeJSONError(w, s.cxCode, s.cxErr.Error())
			return
		}
		writeJSON(w, s.cxFiles)
	case r.URL.Path == api.CXRemotePath && r.Method == http.MethodPost:
		if s.cxErr != nil {
			writeJSONError(w, s.cxCode, s.cxErr.Error())
			return
		}
		writeJSON(w, s.cxRemote)
	case (r.URL.Path == api.CXPath || r.URL.Path == api.CXRunPath) &&
		r.Method == http.MethodPost:
		if s.cxErr != nil {
			writeJSONError(w, s.cxCode, s.cxErr.Error())
			return
		}
		writeJSON(w, s.cxStatus)
	case strings.HasPrefix(r.URL.Path, api.CXPath+"/") && r.Method == http.MethodGet &&
		strings.HasSuffix(r.URL.Path, "/logs"):
		if s.cxErr != nil {
			writeJSONError(w, s.cxCode, s.cxErr.Error())
			return
		}
		writeJSON(w, s.cxLogs)
	case strings.HasPrefix(r.URL.Path, api.CXPath+"/") && r.Method == http.MethodPost:
		if s.cxErr != nil {
			writeJSONError(w, s.cxCode, s.cxErr.Error())
			return
		}
		writeJSON(w, s.cxStatus)
	case strings.HasPrefix(r.URL.Path, api.CXPath+"/") && r.Method == http.MethodDelete:
		if s.cxErr != nil {
			writeJSONError(w, s.cxCode, s.cxErr.Error())
			return
		}
		writeJSON(w, api.Status{Version: s.status.Version, State: s.status.State})
	default:
		writeJSONError(w, http.StatusNotFound, "there is no API path "+r.URL.Path)
	}
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(value)
}

func writeJSONError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(api.Error{Code: code, Message: message})
}

// Two public keys, made up: 32 bytes of 0x11 (of this machine) and of
// 0x22 (of the hub).
var (
	ownKey = strings.Repeat("11", 32)
	hubKey = strings.Repeat("22", 32)
)

var upStatus = api.Status{
	Version:   "1.2.3",
	State:     api.StateUp,
	Adapter:   "tuntap",
	Address:   "10.10.0.2",
	Routes:    []string{"10.10.0.0/24", "fd00::/64"},
	MTU:       1420,
	Role:      "client",
	PublicKey: ownKey,
	Peers: []api.PeerStatus{{
		PublicKey: hubKey, Address: "10.10.0.1",
		Endpoint:      "192.0.2.1:51820",
		LastHandshake: "2026-01-02T03:04:05Z", // days ago: printed as it is
		TxBytes:       1500,
		RxBytes:       2500000,
	}},
	Filter: api.FilterStatus{
		Default: api.VerdictDeny,
		Allow:   []string{"10.10.0.0/24"},
		Deny:    []string{"10.20.0.1/32", "fd00::/8"},
	},
}

// hubPeer is the peer of upStatus, as "peer list" sends it.
var hubPeer = upStatus.Peers[0]

// startCLI makes the CLI talk to server, and undoes that when the test
// ends.
func startCLI(t *testing.T, server http.Handler) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(server)
	dialer := &net.Dialer{}
	oldDial, oldTimeout := dial, timeout
	dial = func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", strings.TrimPrefix(ts.URL, "http://"))
	}
	timeout = 10 * time.Second
	t.Cleanup(func() {
		dial, timeout = oldDial, oldTimeout
		ts.Close()
	})
	return ts
}

// runCLI runs the command line and returns its output and exit code.
func runCLI(t *testing.T, args ...string) (stdout string, stderr string, code int) {
	t.Helper()
	var out, errOut strings.Builder
	code = Command(args, &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestStatusAsText(t *testing.T) {
	startCLI(t, &fakeServer{status: upStatus})
	stdout, stderr, code := runCLI(t, "status")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	want := `State:    up
Adapter:  tuntap
Role:     client
Address:  10.10.0.2
Routes:   10.10.0.0/24, fd00::/64
MTU:      1420
Key:      ` + ownKey + `
UDP port: (none)
Peers:    1
Peer 10.10.0.1:
  Key:        ` + hubKey + `
  Endpoint:   192.0.2.1:51820
  Handshake:  2026-01-02T03:04:05Z
  Online:     no
  Sent:       1.5 kB
  Received:   2.4 MB
Filter:   default deny
Allow:    1
  10.10.0.0/24
Deny:     2
  10.20.0.1/32
  fd00::/8
Version:  1.2.3
`
	if stdout != want {
		t.Fatalf("the CLI printed:\n%s\nwant:\n%s", stdout, want)
	}
}

func TestStatusSaysEverythingThatIsWrong(t *testing.T) {
	startCLI(t, &fakeServer{status: api.Status{
		State:   api.StateDown,
		Busy:    true,
		Address: "10.10.0.9",
		Error:   "making the adapter: the driver is missing",
	}})
	stdout, _, code := runCLI(t, "status")
	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	want := `State:    down (the server is bringing the adapter up or down)
Adapter:  (none)
Role:     (none)
Address:  10.10.0.9
Routes:   (none)
MTU:      (none)
Key:      (none)
UDP port: (none)
Peers:    (none)
Filter:   (none)
Allow:    (none)
Deny:     (none)
Error:    making the adapter: the driver is missing
Version:  
`
	if stdout != want {
		t.Fatalf("the CLI printed:\n%s\nwant:\n%s", stdout, want)
	}
}

func TestStatusAsJSON(t *testing.T) {
	startCLI(t, &fakeServer{status: upStatus})
	stdout, _, code := runCLI(t, "status", "-json")
	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	var st api.Status
	dec := json.NewDecoder(strings.NewReader(stdout))
	if err := dec.Decode(&st); err != nil {
		t.Fatalf("the JSON cannot be read: %v\n%s", err, stdout)
	}
	if st.State != api.StateUp || st.Adapter != "tuntap" || len(st.Routes) != 2 ||
		st.MTU != 1420 || st.PublicKey != ownKey ||
		!samePeers(st.Peers, []api.PeerStatus{hubPeer}) ||
		st.Filter.Default != api.VerdictDeny ||
		!slices.Equal(st.Filter.Allow, []string{"10.10.0.0/24"}) ||
		!slices.Equal(st.Filter.Deny, []string{"10.20.0.1/32", "fd00::/8"}) {
		t.Errorf("got %+v", st)
	}
	// The two spellings of the flag are the same.
	if out2, _, code := runCLI(t, "status", "--json"); code != 0 || out2 != stdout {
		t.Errorf("--json gave exit code %d and other output", code)
	}
}

func TestUpAndDownSendTheRightRequests(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)

	stdout, stderr, code := runCLI(t, "up")
	if code != 0 || stderr != "" {
		t.Fatalf("up: exit code %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "State:    up\n") {
		t.Errorf("after up the CLI printed:\n%s", stdout)
	}
	stdout, stderr, code = runCLI(t, "down")
	if code != 0 || stderr != "" {
		t.Fatalf("down: exit code %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "State:    down\n") {
		t.Errorf("after down the CLI printed:\n%s", stdout)
	}
	if want := "POST /v1/up POST /v1/down"; strings.Join(server.requests, " ") != want {
		t.Errorf("the server got %v, want %v", server.requests, strings.Split(want, " "))
	}
}

func TestErrorOfTheServerIsSaidAsItIs(t *testing.T) {
	startCLI(t, &fakeServer{upErr: errors.New("making the adapter: the driver is missing")})
	_, stderr, code := runCLI(t, "up")
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	if want := "tuntap: making the adapter: the driver is missing\n"; stderr != want {
		t.Fatalf("stderr is %q, want %q", stderr, want)
	}
}

func TestWhatTheCLISaysWhenItCannotReachTheServer(t *testing.T) {
	oldDial := dial
	t.Cleanup(func() { dial = oldDial })
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"not running", ipc.ErrNotRunning, `tuntap: The tuntap service is not running. Start it with "net start tuntap".` + "\n"},
		{"no right", fmt.Errorf("%w: %w", ipc.ErrDenied, errors.New("Access is denied")), "tuntap: Access is denied. Only an administrator can control tuntap: start the command prompt with \"Run as administrator\".\n"},
		{"not this system", ipc.ErrUnsupported, "tuntap: tuntap does not run on this system yet: macOS comes with M7 and Linux with M9.\n"},
		{"too long", context.DeadlineExceeded, "tuntap: The server did not answer in 1m0s.\n"},
		{"other", errors.New("open: the pipe is broken"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dial = func(context.Context) (net.Conn, error) { return nil, tt.err }
			for _, command := range []string{"status", "up", "down", "key", "peer list",
				"allow list", "deny list", "conns"} {
				var out, errOut strings.Builder
				code := Command(strings.Fields(command), &out, &errOut)
				if code != 1 || out.Len() != 0 {
					t.Errorf("%s: exit code %d and output %q", command, code, out.String())
				}
				want := tt.want
				if want == "" {
					// An error that is not known says what
					// failed, and where: the URL names no
					// real host.
					want = fmt.Sprintf("tuntap: %s: open: the pipe is broken\n", map[string]string{
						"status": api.StatusPath, "up": api.UpPath, "down": api.DownPath,
						"key": api.StatusPath, "peer list": api.PeersPath,
						"allow list": api.AllowPath, "deny list": api.DenyPath,
						"conns": api.ConnsPath,
					}[command])
				}
				if errOut.String() != want {
					t.Errorf("%s: stderr is %q, want %q", command, errOut.String(), want)
				}
			}
		})
	}
}

func TestServerThatDoesNotAnswer(t *testing.T) {
	startCLI(t, &fakeServer{status: upStatus, sleep: 2 * time.Second})
	oldTimeout := timeout
	timeout = 20 * time.Millisecond
	t.Cleanup(func() { timeout = oldTimeout })
	_, stderr, code := runCLI(t, "status")
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	if !strings.Contains(stderr, "did not answer in 20ms") {
		t.Errorf("stderr is %q", stderr)
	}
}

func TestCommandsThatDoNotWork(t *testing.T) {
	startCLI(t, &fakeServer{status: upStatus})
	tests := []struct {
		args []string
		want string // is in stderr
	}{
		{nil, "Usage: tuntap <command>"},
		{[]string{"start"}, `"start" is not a command`},
		{[]string{"status", "now"}, `status takes no argument "now"`},
		{[]string{"up", "now"}, `up takes no argument "now"`},
		{[]string{"down", "fast"}, `down takes no argument "fast"`},
		{[]string{"status", "-yaml"}, "flag provided but not defined"},
		{[]string{"version", "more"}, `version takes no argument "more"`},
		{[]string{"key", "more"}, `key takes no argument "more"`},
		{[]string{"peer"}, "peer takes a command"},
		{[]string{"peer", "bogus"}, `"bogus" is not a command of "peer"`},
		{[]string{"peer", "list", "more"}, `takes no argument "more"`},
		{[]string{"peer", "list", "-yaml"}, "flag provided but not defined"},
		{[]string{"peer", "add"}, "peer add takes the public key"},
		{[]string{"peer", "add", hubKey}, "peer add takes the public key"},
		{[]string{"peer", "add", hubKey, "10.10.0.1", "x:1", "y"}, "peer add takes the public key"},
		{[]string{"peer", "remove"}, "peer remove takes the public key"},
		{[]string{"peer", "remove", hubKey, hubKey}, "peer remove takes the public key"},
		{[]string{"allow"}, "allow takes a command"},
		{[]string{"deny"}, "deny takes a command"},
		{[]string{"allow", "bogus"}, `"bogus" is not a command of "allow"`},
		{[]string{"deny", "Add", "10.10.0.1"}, `"Add" is not a command of "deny"`},
		{[]string{"allow", "list", "more"}, `takes no argument "more"`},
		{[]string{"deny", "list", "-yaml"}, "flag provided but not defined"},
		{[]string{"allow", "add"}, "allow add takes one rule"},
		{[]string{"deny", "add"}, "deny add takes one rule"},
		{[]string{"allow", "add", "10.0.0.0/8", "tcp", "443", "udp"}, "allow add takes one rule"},
		{[]string{"allow", "remove"}, "allow remove takes one rule"},
		{[]string{"deny", "remove", "0.0.0.0/0", "udp", "6881", "6999"}, "deny remove takes one rule"},
		{[]string{"conns", "more"}, `conns takes no argument "more"`},
		{[]string{"conns", "-yaml"}, "flag provided but not defined"},
	}
	for _, tt := range tests {
		var out, errOut strings.Builder
		code := Command(tt.args, &out, &errOut)
		if code != 2 {
			t.Errorf("%v: exit code %d, want 2", tt.args, code)
		}
		if out.Len() != 0 {
			t.Errorf("%v: something was written to stdout: %q", tt.args, out.String())
		}
		if !strings.Contains(errOut.String(), tt.want) {
			t.Errorf("%v: stderr is %q, it must say %q", tt.args, errOut.String(), tt.want)
		}
	}
}

func TestVersionAndHelp(t *testing.T) {
	var out strings.Builder
	if code := Command([]string{"version"}, &out, io.Discard); code != 0 {
		t.Errorf("version: exit code %d", code)
	}
	if !strings.HasPrefix(out.String(), "tuntap ") {
		t.Errorf("version printed %q", out.String())
	}

	out.Reset()
	if code := Command([]string{"help"}, &out, io.Discard); code != 0 {
		t.Errorf("help: exit code %d", code)
	}
	for _, command := range []string{"status", "up", "down", "version", "key",
		"peer list", "peer add", "peer remove",
		"allow list", "allow add", "allow remove",
		"deny list", "deny add", "deny remove", "conns"} {
		if !strings.Contains(out.String(), command) {
			t.Errorf("the help does not name %q:\n%s", command, out.String())
		}
	}
}

// aKeyCLI is a public key, made up: 32 bytes of n.
func aKeyCLI(n byte) string { return strings.Repeat(fmt.Sprintf("%02x", n), 32) }

// TestAHubIsShownAsAHub: the role, the port it listens on, each of its
// peers, and a warning where there is one.
func TestAHubIsShownAsAHub(t *testing.T) {
	startCLI(t, &fakeServer{status: api.Status{
		Version: "1.2.3", State: api.StateUp, Adapter: "tuntap",
		Role: "hub", Address: "10.10.0.1", Address6: "fd00::1", Routes: []string{"10.10.0.0/24"},
		MTU: 1420, PublicKey: ownKey, UDPPort: 51820,
		Peers: []api.PeerStatus{
			{PublicKey: aKeyCLI(3), Address: "10.10.0.3", Address6: "fd00::3"},
			{PublicKey: aKeyCLI(4), Endpoint: "192.0.2.9:51820"},
		},
		Warning: "the firewall rule for the UDP port 51820 of the hub could not be made: access is denied",
	}})
	stdout, stderr, code := runCLI(t, "status")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	want := `State:    up
Adapter:  tuntap
Role:     hub
Address:  10.10.0.1
Also:     fd00::1
Routes:   10.10.0.0/24
MTU:      1420
Key:      ` + ownKey + `
UDP port: 51820
Peers:    2
Peer 10.10.0.3, fd00::3:
  Key:        ` + aKeyCLI(3) + `
  Endpoint:   (none)
  Handshake:  (none)
  Online:     no
  Sent:       0 B
  Received:   0 B
Peer (unknown):
  Key:        ` + aKeyCLI(4) + `
  Endpoint:   192.0.2.9:51820
  Handshake:  (none)
  Online:     no
  Sent:       0 B
  Received:   0 B
Filter:   (none)
Allow:    (none)
Deny:     (none)
Warning:  the firewall rule for the UDP port 51820 of the hub could not be made: access is denied
Version:  1.2.3
`
	if stdout != want {
		t.Fatalf("the CLI printed:\n%s\nwant:\n%s", stdout, want)
	}
}

// TestAMachineOnSSHIsShownWithItsTransport: with the transport on SSH the
// status says so, and the port is the TCP port of a hub. A client listens
// nowhere and has none. No line of a UDP port: there is none.
func TestAMachineOnSSHIsShownWithItsTransport(t *testing.T) {
	for _, c := range []struct {
		role string
		port int
		want string
	}{
		{"hub", 51820, "Tunnel:   over SSH (TCP)\nTCP port: 51820\n"},
		{"client", 0, "Tunnel:   over SSH (TCP)\nTCP port: (none)\n"},
	} {
		startCLI(t, &fakeServer{status: api.Status{
			Version: "1.2.3", State: api.StateUp, Adapter: "tuntap",
			Role: c.role, Address: "10.10.0.1", Routes: []string{"10.10.0.0/24"},
			MTU: 1420, PublicKey: ownKey, Transport: "ssh", TCPPort: c.port,
		}})
		stdout, stderr, code := runCLI(t, "status")
		if code != 0 || stderr != "" {
			t.Fatalf("%s: exit code %d, stderr %q", c.role, code, stderr)
		}
		if !strings.Contains(stdout, "Key:      "+ownKey+"\n"+c.want+"Peers:    (none)\n") {
			t.Errorf("%s: the CLI printed:\n%s\nwant, after the key and before the peers:\n%s", c.role, stdout, c.want)
		}
		if strings.Contains(stdout, "UDP port") {
			t.Errorf("%s: the status of a machine on SSH names a UDP port:\n%s", c.role, stdout)
		}
	}
	// With WireGuard nothing of it is said: the status is as it was.
	startCLI(t, &fakeServer{status: api.Status{
		Version: "1.2.3", State: api.StateUp, Role: "hub", Transport: "wireguard", UDPPort: 51820,
	}})
	stdout, _, _ := runCLI(t, "status")
	if !strings.Contains(stdout, "UDP port: 51820\n") || strings.Contains(stdout, "TCP") || strings.Contains(stdout, "SSH") {
		t.Errorf("the status of a hub on WireGuard:\n%s", stdout)
	}
}

func TestAgo(t *testing.T) {
	now := time.Now().UTC()
	at := func(ago time.Duration) string {
		return now.Add(-ago).Format(time.RFC3339)
	}
	for _, tt := range []struct {
		name string
		at   string
		want string
	}{
		{"no handshake", "", "(none)"},
		{"just now", at(3 * time.Second), "3s ago"},
		{"under an hour", at(5 * time.Minute), "5m ago"},
		{"under a day", at(3 * time.Hour), "3h ago"},
		{"a day ago: printed as it is", "2026-01-02T03:04:05Z", "2026-01-02T03:04:05Z"},
		{"in the future", now.Add(time.Hour).Format(time.RFC3339), "0s ago"},
		{"not a time", "yesterday", "yesterday"},
	} {
		if got := ago(tt.at); got != tt.want {
			t.Errorf("%s: ago(%q) gives %q, want %q", tt.name, tt.at, got, tt.want)
		}
	}
}

func TestSize(t *testing.T) {
	for _, tt := range []struct {
		n    uint64
		want string
	}{
		{0, "0 B"},
		{1023, "1023 B"},
		{1024, "1.0 kB"},
		{1500, "1.5 kB"},
		{2500000, "2.4 MB"},
		{5 * 1024 * 1024 * 1024, "5.0 GB"},
	} {
		if got := size(tt.n); got != tt.want {
			t.Errorf("size(%d) gives %q, want %q", tt.n, got, tt.want)
		}
	}
}

// TestKeyPrintsThePublicKeyOfThisMachine: as hex, and as base64 with the
// tools of WireGuard. It asks the server, which read the key at its start.
func TestKeyPrintsThePublicKeyOfThisMachine(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)
	stdout, stderr, code := runCLI(t, "key")
	if code != 0 || stderr != "" || stdout != ownKey+"\n" {
		t.Fatalf("key: exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if want := "GET " + api.StatusPath; strings.Join(server.requests, " ") != want {
		t.Errorf("the server got %v, want %s", server.requests, want)
	}

	stdout, _, code = runCLI(t, "key", "-base64")
	b64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	if code != 0 || stdout != b64+"\n" {
		t.Fatalf("key -base64: exit code %d, stdout %q, want %q", code, stdout, b64)
	}
}

// TestAMachineWithoutTransportIsShownWithNone: the adapter of the machine
// ends in the program (M-Fixing, part 1). The status says so where a
// tunnel names its key and its port, and names neither.
func TestAMachineWithoutTransportIsShownWithNone(t *testing.T) {
	startCLI(t, &fakeServer{status: api.Status{
		Version: "1.2.3", State: api.StateUp, Adapter: "tuntap",
		Role: "client", Address: "10.10.0.2", Routes: []string{"10.10.0.0/24"},
		MTU: 1420, Transport: "none",
	}})
	stdout, stderr, code := runCLI(t, "status")
	if code != 0 || stderr != "" {
		t.Fatalf("status: exit code %d, stderr %q", code, stderr)
	}
	want := "MTU:      1420\nTunnel:   none (the adapter ends in this program)\nPeers:    (none)\n"
	if !strings.Contains(stdout, want) {
		t.Errorf("the CLI printed:\n%s\nwant, after the MTU and before the peers:\n%s", stdout, want)
	}
	for _, not := range []string{"Key:", "UDP port", "TCP port"} {
		if strings.Contains(stdout, not) {
			t.Errorf("the status of a machine without transport names %q:\n%s", not, stdout)
		}
	}
}

// TestKeyWithoutATunnel: "key" says that there is none, and why.
func TestKeyWithoutATunnel(t *testing.T) {
	startCLI(t, &fakeServer{status: api.Status{State: api.StateUp, Transport: "none"}})
	_, stderr, code := runCLI(t, "key")
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	want := "tuntap: this machine has no key: config.json says \"transport\": \"none\", " +
		"and there is no tunnel between machines\n"
	if stderr != want {
		t.Errorf("stderr is %q, want %q", stderr, want)
	}
}

// TestKeyWhenTheServerHasNone: the CLI says so, and why.
func TestKeyWhenTheServerHasNone(t *testing.T) {
	startCLI(t, &fakeServer{status: api.Status{
		State: api.StateDown, Error: "reading the private key: private.key is not a key"}})
	_, stderr, code := runCLI(t, "key")
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	want := "tuntap: the server has no public key. The server says: " +
		"reading the private key: private.key is not a key\n"
	if stderr != want {
		t.Errorf("stderr is %q, want %q", stderr, want)
	}
}

// TestPeerList: as a list, and as JSON. It asks the API at /v1/peers.
func TestPeerList(t *testing.T) {
	server := &fakeServer{status: upStatus, peers: []api.PeerStatus{hubPeer}}
	startCLI(t, server)
	stdout, stderr, code := runCLI(t, "peer", "list")
	if code != 0 || stderr != "" {
		t.Fatalf("peer list: exit code %d, stderr %q", code, stderr)
	}
	want := `Peer 10.10.0.1:
  Key:        ` + hubKey + `
  Endpoint:   192.0.2.1:51820
  Handshake:  2026-01-02T03:04:05Z
  Online:     no
  Sent:       1.5 kB
  Received:   2.4 MB
`
	if stdout != want {
		t.Fatalf("the CLI printed:\n%s\nwant:\n%s", stdout, want)
	}
	if want := "GET " + api.PeersPath; strings.Join(server.requests, " ") != want {
		t.Errorf("the server got %v, want %s", server.requests, want)
	}

	stdout, _, code = runCLI(t, "peer", "list", "-json")
	var peers []api.PeerStatus
	if code != 0 || json.Unmarshal([]byte(stdout), &peers) != nil ||
		!samePeers(peers, []api.PeerStatus{hubPeer}) {
		t.Errorf("peer list -json: exit code %d, stdout %q", code, stdout)
	}
}

// TestPeerAddSendsThePeer: with an endpoint, and without, as a hub gives
// a client. What is printed is the status that follows.
func TestPeerAddSendsThePeer(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)

	stdout, stderr, code := runCLI(t, "peer", "add", hubKey, "10.10.0.1", "192.0.2.1:51820")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "State:    up\n") {
		t.Fatalf("peer add: exit code %d, stderr %q", code, stderr)
	}
	want := "POST " + api.PeersPath +
		` {"public_key":"` + hubKey + `","address":"10.10.0.1","endpoint":"192.0.2.1:51820"}`
	if got := server.requests[0]; got != want {
		t.Errorf("the server got %q, want %q", got, want)
	}

	if _, _, code := runCLI(t, "peer", "add", hubKey, "10.10.0.1"); code != 0 {
		t.Errorf("peer add without an endpoint: exit code %d", code)
	}
	// The endpoint is left out, and not sent as an empty one.
	want = "POST " + api.PeersPath + ` {"public_key":"` + hubKey + `","address":"10.10.0.1"}`
	if got := server.requests[1]; got != want {
		t.Errorf("the server got %q, want %q", got, want)
	}

	// A machine with two addresses gives both, with a comma (R6-02). The
	// second goes under the key of its family, whichever is written first.
	for _, tc := range []struct{ given, body string }{
		{"10.10.0.3,fd00::3", `"address":"10.10.0.3","address6":"fd00::3"`},
		{"fd00::3,10.10.0.3", `"address":"fd00::3","address4":"10.10.0.3"`},
		{"10.10.0.3, fd00::3", `"address":"10.10.0.3","address6":"fd00::3"`},
	} {
		if _, stderr, code := runCLI(t, "peer", "add", hubKey, tc.given); code != 0 || stderr != "" {
			t.Errorf("peer add %s: exit code %d, stderr %q", tc.given, code, stderr)
		}
		want = "POST " + api.PeersPath + ` {"public_key":"` + hubKey + `",` + tc.body + `}`
		if got := server.requests[len(server.requests)-1]; got != want {
			t.Errorf("peer add %s: the server got %q, want %q", tc.given, got, want)
		}
	}
	// At most two.
	if _, stderr, code := runCLI(t, "peer", "add", hubKey, "10.10.0.3,fd00::3,10.10.0.4"); code != 2 ||
		!strings.Contains(stderr, "at most one more") {
		t.Errorf("peer add with three addresses: exit code %d, stderr %q", code, stderr)
	}
	if _, stderr, code := runCLI(t, "peer", "add", hubKey, "10.10.0.3,no"); code != 2 ||
		!strings.Contains(stderr, "is not an IP address") {
		t.Errorf("peer add with a second address that is none: exit code %d, stderr %q", code, stderr)
	}
}

// TestPeerRemoveSendsTheKeyInThePath
func TestPeerRemoveSendsTheKeyInThePath(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)
	stdout, stderr, code := runCLI(t, "peer", "remove", hubKey)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "State:    up\n") {
		t.Fatalf("peer remove: exit code %d, stderr %q", code, stderr)
	}
	if got := strings.Join(server.requests, " "); got != "DELETE "+api.PeerPath+hubKey {
		t.Errorf("the server got %q", got)
	}
}

// TestAPeerRequestThatTheServerRefuses: the message of the server is said
// as it is, and the exit code is 1.
func TestAPeerRequestThatTheServerRefuses(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)
	server.addErr = errors.New("there is a peer with the public key " + hubKey + " already, at 10.10.0.1")
	server.addCode = http.StatusConflict
	server.removeErr = errors.New("there is no peer with the public key abcd")
	server.removeCode = http.StatusNotFound

	_, stderr, code := runCLI(t, "peer", "add", hubKey, "10.10.0.1")
	if code != 1 || stderr != "tuntap: "+server.addErr.Error()+"\n" {
		t.Errorf("peer add: exit code %d, stderr %q", code, stderr)
	}
	_, stderr, code = runCLI(t, "peer", "remove", "abcd")
	if code != 1 || stderr != "tuntap: "+server.removeErr.Error()+"\n" {
		t.Errorf("peer remove: exit code %d, stderr %q", code, stderr)
	}
}

// samePeers says whether two lists of peers say the same. A peer has a
// list in it (Use), so the lists are not compared with ==.
func samePeers(a, b []api.PeerStatus) bool {
	return slices.EqualFunc(a, b, func(x, y api.PeerStatus) bool { return reflect.DeepEqual(x, y) })
}

// TestAParsedCommandRunsAsTheCommandLineDoes: Parse asks the server
// nothing, and Run of what it read asks and says what the command line
// does for the same words.
func TestAParsedCommandRunsAsTheCommandLineDoes(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)
	for _, args := range [][]string{{"up"}, {"status"}, {"deny", "add", "10.10.0.9"}} {
		server.requests = nil
		var out, errOut strings.Builder
		command, code := Parse(args, &out, &errOut)
		if command == nil || code != 0 {
			t.Fatalf("Parse of %q gave no command and the code %d: %s", args, code, errOut.String())
		}
		if len(server.requests) != 0 {
			t.Fatalf("Parse of %q asked the server %v; want nothing asked before Run", args, server.requests)
		}
		client := api.NewClient(dial)
		code = command.Run(context.Background(), client, timeout, &out, &errOut)
		client.Close()
		asked := strings.Join(server.requests, " | ")

		server.requests = nil
		wantOut, wantErr, wantCode := runCLI(t, args...)
		if code != wantCode || out.String() != wantOut || errOut.String() != wantErr {
			t.Errorf("%q, parsed and run, gave %d, %q and %q; the command line gives %d, %q and %q",
				args, code, out.String(), errOut.String(), wantCode, wantOut, wantErr)
		}
		if want := strings.Join(server.requests, " | "); asked != want || asked == "" {
			t.Errorf("%q, parsed and run, asked the server %q; the command line asks %q", args, asked, want)
		}
	}
}
