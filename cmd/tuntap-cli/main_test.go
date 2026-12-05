package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
)

// fakeServer is the API of a server that does what the test says.
type fakeServer struct {
	status   api.Status
	upErr    error
	requests []string
	sleep    time.Duration
}

func (s *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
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

// cli runs the CLI and returns its output and exit code.
func cli(t *testing.T, args ...string) (stdout string, stderr string, code int) {
	t.Helper()
	var out, errOut strings.Builder
	code = run(args, &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestStatusAsText(t *testing.T) {
	startCLI(t, &fakeServer{status: upStatus})
	stdout, stderr, code := cli(t, "status")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	want := `State:    up
Adapter:  tuntap
Address:  10.10.0.2
Routes:   10.10.0.0/24, fd00::/64
MTU:      1420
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
	stdout, _, code := cli(t, "status")
	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	want := `State:    down (the server is bringing the adapter up or down)
Adapter:  (none)
Address:  10.10.0.9
Routes:   (none)
MTU:      (none)
Error:    making the adapter: the driver is missing
Version:  
`
	if stdout != want {
		t.Fatalf("the CLI printed:\n%s\nwant:\n%s", stdout, want)
	}
}

func TestStatusAsJSON(t *testing.T) {
	startCLI(t, &fakeServer{status: upStatus})
	stdout, _, code := cli(t, "status", "-json")
	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	var st api.Status
	dec := json.NewDecoder(strings.NewReader(stdout))
	if err := dec.Decode(&st); err != nil {
		t.Fatalf("the JSON cannot be read: %v\n%s", err, stdout)
	}
	if st.State != api.StateUp || st.Adapter != "tuntap" || len(st.Routes) != 2 || st.MTU != 1420 {
		t.Errorf("got %+v", st)
	}
	// The two spellings of the flag are the same.
	if out2, _, code := cli(t, "status", "--json"); code != 0 || out2 != stdout {
		t.Errorf("--json gave exit code %d and other output", code)
	}
}

func TestUpAndDownSendTheRightRequests(t *testing.T) {
	server := &fakeServer{status: upStatus}
	startCLI(t, server)

	stdout, stderr, code := cli(t, "up")
	if code != 0 || stderr != "" {
		t.Fatalf("up: exit code %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "State:    up\n") {
		t.Errorf("after up the CLI printed:\n%s", stdout)
	}
	stdout, stderr, code = cli(t, "down")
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
	_, stderr, code := cli(t, "up")
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	if want := "tuntap-cli: making the adapter: the driver is missing\n"; stderr != want {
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
		{"not running", ipc.ErrNotRunning, `tuntap-cli: The tuntap service is not running. Start it with "net start tuntap".` + "\n"},
		{"no right", fmt.Errorf("%w: %w", ipc.ErrDenied, errors.New("Access is denied")), "tuntap-cli: Access is denied. Only an administrator can control tuntap: start the command prompt with \"Run as administrator\".\n"},
		{"not this system", ipc.ErrUnsupported, "tuntap-cli: tuntap does not run on this system yet: macOS comes with M7 and Linux with M9.\n"},
		{"too long", context.DeadlineExceeded, "tuntap-cli: The server did not answer in 1m0s.\n"},
		{"other", errors.New("open: the pipe is broken"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dial = func(context.Context) (net.Conn, error) { return nil, tt.err }
			for _, command := range []string{"status", "up", "down"} {
				var out, errOut strings.Builder
				code := run([]string{command}, &out, &errOut)
				if code != 1 || out.Len() != 0 {
					t.Errorf("%s: exit code %d and output %q", command, code, out.String())
				}
				want := tt.want
				if want == "" {
					// An error that is not known says what
					// failed, and where: the URL names no
					// real host.
					want = fmt.Sprintf("tuntap-cli: %s: open: the pipe is broken\n", map[string]string{
						"status": api.StatusPath, "up": api.UpPath, "down": api.DownPath,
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
	_, stderr, code := cli(t, "status")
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
		{nil, "Usage: tuntap-cli <command>"},
		{[]string{"start"}, `"start" is not a command`},
		{[]string{"status", "now"}, `status takes no argument "now"`},
		{[]string{"up", "now"}, `up takes no argument "now"`},
		{[]string{"down", "fast"}, `down takes no argument "fast"`},
		{[]string{"status", "-yaml"}, "flag provided but not defined"},
		{[]string{"version", "more"}, `version takes no argument "more"`},
	}
	for _, tt := range tests {
		var out, errOut strings.Builder
		code := run(tt.args, &out, &errOut)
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
	if code := run([]string{"version"}, &out, io.Discard); code != 0 {
		t.Errorf("version: exit code %d", code)
	}
	if !strings.HasPrefix(out.String(), "tuntap-cli ") {
		t.Errorf("version printed %q", out.String())
	}

	out.Reset()
	if code := run([]string{"help"}, &out, io.Discard); code != 0 {
		t.Errorf("help: exit code %d", code)
	}
	for _, command := range []string{"status", "up", "down", "version"} {
		if !strings.Contains(out.String(), command) {
			t.Errorf("the help does not name %q:\n%s", command, out.String())
		}
	}
}
