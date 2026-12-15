package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
)

// fakeServer is the API of a server that does what the test says.
type fakeServer struct {
	status     api.Status
	rules      map[api.List][]string
	conns      []api.Conn
	cxList     []api.CXStatus
	cxFiles    []string
	cxStatus   api.CXStatus
	cxLogs     []string
	cxErr      error // what a cx request answers, and with what code
	cxCode     int
	upErr      error
	addErr     error // what "allow add" answers, and with what code
	addCode    int
	removeErr  error // what "allow remove" and "deny remove" answer, and with what code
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

var upStatus = api.Status{
	Version: "1.2.3",
	State:   api.StateUp,
	Adapter: "tuntap",
	Address: "10.10.0.2",
	Routes:  []string{"10.10.0.0/24", "fd00::/64"},
	MTU:     1420,
	Filter: api.FilterStatus{
		Default: api.VerdictDeny,
		Allow:   []string{"10.10.0.0/24"},
		Deny:    []string{"10.20.0.1/32", "fd00::/8"},
	},
}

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
Address:  10.10.0.2
Routes:   10.10.0.0/24, fd00::/64
MTU:      1420
Filter:   default deny
Allow:    1
  10.10.0.0/24
Deny:     2
  10.20.0.1/32
  fd00::/8
Capture:  off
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
Address:  10.10.0.9
Routes:   (none)
MTU:      (none)
Filter:   (none)
Allow:    (none)
Deny:     (none)
Capture:  off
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
		st.MTU != 1420 ||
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
			for _, command := range []string{"status", "up", "down",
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
	for _, command := range []string{"status", "up", "down", "version",
		"allow list", "allow add", "allow remove",
		"deny list", "deny add", "deny remove", "conns"} {
		if !strings.Contains(out.String(), command) {
			t.Errorf("the help does not name %q:\n%s", command, out.String())
		}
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

func TestConnsShowsWhereForwardAndProcessWent(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	var out strings.Builder
	err := printConns(&out, []api.Conn{
		{
			Verdict: api.VerdictAllow, By: "fwd", To: "192.0.2.7:8443",
			Direction: api.DirectionOut, Protocol: "tcp",
			Src: "10.10.0.2", SrcPort: 50001, Dst: "10.10.0.9", DstPort: 80,
			FirstSeen: now, LastSeen: now, Packets: 4, Bytes: 320,
		},
		{
			Verdict: api.VerdictAllow, By: "proc", To: "127.0.0.1:7007",
			Direction: api.DirectionOut, Protocol: "tcp",
			Src: "10.10.0.2", SrcPort: 50002, Dst: "10.10.0.9", DstPort: 8080,
			FirstSeen: now, LastSeen: now, Packets: 6, Bytes: 512,
		},
		{
			Verdict: api.VerdictAllow, By: "allow",
			Direction: api.DirectionOut, Protocol: "tcp",
			Src: "10.10.0.2", SrcPort: 50003, Dst: "203.0.113.5", DstPort: 443,
			FirstSeen: now, LastSeen: now, Packets: 2, Bytes: 120,
		},
		{
			Verdict: api.VerdictDeny, By: "decide",
			Direction: api.DirectionOut, Protocol: "tcp",
			Src: "10.10.0.2", SrcPort: 50004, Dst: "203.0.113.6", DstPort: 25,
			FirstSeen: now, LastSeen: now, Packets: 1, Bytes: 60,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"allow (fwd)",
		"allow (proc)",
		"deny (decide)",
		"10.10.0.9:80 -> 192.0.2.7:8443",
		"10.10.0.9:8080 -> 127.0.0.1:7007",
		"203.0.113.5:443",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("conns output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "allow (allow)") {
		t.Errorf("conns output repeated the verdict where by says the same:\n%s", text)
	}
	if strings.Contains(text, "203.0.113.5:443 ->") {
		t.Errorf("plain accepted connection unexpectedly printed arrow:\n%s", text)
	}
}
