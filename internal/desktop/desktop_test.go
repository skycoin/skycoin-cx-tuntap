package desktop

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
	"github.com/skycoin/tuntap/internal/version"
)

// The command line of tuntap-gui, and what the bridge knows without a
// service.

// TestMainReadsTheCommandLine: help and version are done there, and an
// argument that does not work says so, with the usage and the code 2.
func TestMainReadsTheCommandLine(t *testing.T) {
	tests := []struct {
		args     []string
		code     int
		out, err string
	}{
		{[]string{"help"}, 0, "Usage: tuntap-gui [hidden]", ""},
		{[]string{"-h"}, 0, "Usage: tuntap-gui [hidden]", ""},
		{[]string{"--help"}, 0, "Usage: tuntap-gui [hidden]", ""},
		{[]string{"version"}, 0, "tuntap-gui " + version.Version + "\n", ""},
		{[]string{"-v"}, 0, "tuntap-gui " + version.Version + "\n", ""},
		{[]string{"--version"}, 0, "tuntap-gui " + version.Version + "\n", ""},
		{[]string{"help", "extra"}, 2, "", `help takes no argument "extra"`},
		{[]string{"version", "extra"}, 2, "", `version takes no argument "extra"`},
		{[]string{"hidden", "extra"}, 2, "", `hidden takes no argument "extra"`},
		{[]string{"bogus"}, 2, "", `unexpected argument "bogus"`},
		{[]string{"HIDDEN"}, 2, "", `unexpected argument "HIDDEN"`},
		{[]string{"--hidden"}, 2, "", `unexpected argument "--hidden"`},
	}
	for _, test := range tests {
		var out, errOut strings.Builder
		code := Main(Options{
			Args: test.args, Stdout: &out, Stderr: &errOut,
		})
		if code != test.code {
			t.Errorf("%q gave the code %d, want %d", test.args, code, test.code)
		}
		if test.out != "" && (!strings.Contains(out.String(), test.out) || errOut.Len() != 0) {
			t.Errorf("%q wrote %q and %q, want %q on the standard output only",
				test.args, out.String(), errOut.String(), test.out)
		}
		if !strings.Contains(errOut.String(), test.err) ||
			(test.err != "" && !strings.Contains(errOut.String(), "Usage: tuntap-gui")) {
			t.Errorf("%q wrote %q and %q, want %q and the usage on the error output",
				test.args, out.String(), errOut.String(), test.err)
		}
	}
	// No place to write is no problem.
	if code := Main(Options{Args: []string{"help"}}); code != 0 {
		t.Errorf("help without an output gave the code %d", code)
	}
}

// TestChangesSaysWhetherTheTrayAndThePageAreGivenTheWorldAfterIt: only
// a command that can change anything of the tunnel is followed by the
// world.
func TestChangesSaysWhetherTheTrayAndThePageAreGivenTheWorldAfterIt(t *testing.T) {
	for _, test := range []struct {
		argv []string
		want bool
	}{
		{nil, false},
		{[]string{"status"}, false},
		{[]string{"status", "-json"}, false},
		{[]string{"key"}, false},
		{[]string{"key", "-base64"}, false},
		{[]string{"version"}, false},
		{[]string{"help"}, false},
		{[]string{"-h"}, false},
		{[]string{"--help"}, false},
		{[]string{"-v"}, false},
		{[]string{"--version"}, false},
		{[]string{"conns"}, false},
		{[]string{"peer", "list"}, false},
		{[]string{"peer", "list", "-json"}, false},
		{[]string{"allow", "list"}, false},
		{[]string{"deny", "list"}, false},
		{[]string{"cx", "list"}, false},
		{[]string{"cx", "files"}, false},
		{[]string{"cx", "logs", "worker"}, false},
		{[]string{"up"}, true},
		{[]string{"down"}, true},
		{[]string{"peer"}, true},
		{[]string{"peer", "add", "11", "10.10.0.5"}, true},
		{[]string{"peer", "remove", "11"}, true},
		{[]string{"allow", "add", "10.10.0.9"}, true},
		{[]string{"deny", "remove", "10.10.0.9"}, true},
		{[]string{"cx"}, true},
		{[]string{"cx", "start", "worker"}, true},
		{[]string{"cx", "stop", "worker"}, true},
		{[]string{"cx", "restart", "worker"}, true},
		{[]string{"cx", "remove", "worker"}, true},
		{[]string{"cx", "add", "hello", "hello.cx"}, true},
		{[]string{"cx", "run", "hello.cx"}, true},
		{[]string{"bogus"}, true}, // it asked, and nothing else does
	} {
		if got := changes(test.argv); got != test.want {
			t.Errorf("changes(%q) is %v, want %v", test.argv, got, test.want)
		}
	}
}

// TestFailureOfTheServiceIsInCodesOfTheWindow: 503 when it does not
// run, 403 when this program may not ask, and 500 for the rest, with
// what went wrong.
func TestFailureOfTheServiceIsInCodesOfTheWindow(t *testing.T) {
	for _, test := range []struct {
		err  error
		code int
		text string
	}{
		{ipc.ErrNotRunning, 503, "The tuntap service is not running."},
		{ipc.ErrDenied, 403, "The service answers only programs that run as administrator."},
		{errors.New("i/o timeout"), 500,
			"The service did not answer: GET /v1/status: i/o timeout"},
	} {
		f := failureOf(fmt.Errorf("GET /v1/status: %w", test.err))
		if f == nil || f.Code != test.code || f.Text != test.text {
			t.Errorf("%v gave %+v, want %d %q", test.err, f, test.code, test.text)
		}
	}
}

// TestWhatIsEmptyIsAnEmptyList: the page reads the length of every list,
// so the world gives lists, also where the service sent none.
func TestWhatIsEmptyIsAnEmptyList(t *testing.T) {
	st := statusOf(api.Status{})
	if st.Routes == nil || st.Filter.Allow == nil || st.Filter.Deny == nil || st.Peers == nil {
		t.Errorf("an empty status gives the lists %q, %q, %q and %d peers",
			st.Routes, st.Filter.Allow, st.Filter.Deny, len(st.Peers))
	}
	one := cxsOf([]api.CXStatus{{}})[0]
	if one.Args == nil || one.Enable == nil || len(one.Args) != 0 {
		t.Errorf("a program without arguments gives %q and %q", one.Args, one.Enable)
	}
	if connsOf(nil) == nil || len(connsOf([]api.Conn{{}})) != 1 {
		t.Errorf("the connection table is not a list when the service sends none")
	}
}
