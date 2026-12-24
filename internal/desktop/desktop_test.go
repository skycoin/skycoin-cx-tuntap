package desktop

import (
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// The command line of tuntap, and what the bridge knows without a
// service.

// TestMainReadsTheCommandLine: help and version are done there, and an
// argument that does not work says so, with the usage and the code 2.
func TestMainReadsTheCommandLine(t *testing.T) {
	tests := []struct {
		args     []string
		code     int
		out, err string
	}{
		{[]string{"help"}, 0, "Usage: tuntap [hidden]", ""},
		{[]string{"-h"}, 0, "Usage: tuntap [hidden]", ""},
		{[]string{"--help"}, 0, "Usage: tuntap [hidden]", ""},
		{[]string{"version"}, 0, "tuntap " + version.Version + "\n", ""},
		{[]string{"-v"}, 0, "tuntap " + version.Version + "\n", ""},
		{[]string{"--version"}, 0, "tuntap " + version.Version + "\n", ""},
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
			(test.err != "" && !strings.Contains(errOut.String(), "Usage: tuntap")) {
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
		{[]string{"version"}, false},
		{[]string{"help"}, false},
		{[]string{"-h"}, false},
		{[]string{"--help"}, false},
		{[]string{"-v"}, false},
		{[]string{"--version"}, false},
		{[]string{"conns"}, false},
		{[]string{"allow", "list"}, false},
		{[]string{"deny", "list"}, false},
		{[]string{"cx", "list"}, false},
		{[]string{"cx", "files"}, false},
		{[]string{"cx", "logs", "worker"}, false},
		{[]string{"up"}, true},
		{[]string{"down"}, true},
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
