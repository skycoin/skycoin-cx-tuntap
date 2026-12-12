package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/svc"
)

// The local commands: they need no service, and ask none.

// standInForTheLocalCommands makes the two that the local commands do say
// what they were asked, and stands in for the server so that a test sees
// when one is asked.
type localCalls struct {
	started  int
	answered []bool
	set      []bool
}

func standInForTheLocalCommands(t *testing.T, installed bool, err error) *localCalls {
	t.Helper()
	calls := &localCalls{}
	oldStart, oldInstalled, oldSet, oldDial := startService, signInInstalled, setSignIn, dial
	startService = func() error { calls.started++; return err }
	signInInstalled = func() (bool, error) { calls.answered = append(calls.answered, installed); return installed, err }
	setSignIn = func(on bool) error { calls.set = append(calls.set, on); return err }
	dial = func(context.Context) (net.Conn, error) {
		t.Errorf("the server was asked, and the command is local")
		return nil, errors.New("a test does not reach a server")
	}
	t.Cleanup(func() {
		startService, signInInstalled, setSignIn, dial = oldStart, oldInstalled, oldSet, oldDial
	})
	return calls
}

func run(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Command(args, &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestServiceStartStartsTheService(t *testing.T) {
	calls := standInForTheLocalCommands(t, false, nil)
	out, errOut, code := run(t, "service", "start")
	if code != 0 || errOut != "" {
		t.Fatalf("the code is %d and stderr says %q; want 0 and nothing", code, errOut)
	}
	if out != "The tuntap service is running.\n" {
		t.Errorf("stdout says %q", out)
	}
	if calls.started != 1 {
		t.Errorf("the service was asked to start %d times; want once", calls.started)
	}
}

func TestServiceStartSaysWhyWhenTheServiceIsNotInstalled(t *testing.T) {
	standInForTheLocalCommands(t, false, svc.ErrNotInstalled)
	_, errOut, code := run(t, "service", "start")
	if code != 1 {
		t.Errorf("the code is %d; want 1", code)
	}
	for _, want := range []string{"tuntap: The tuntap service is not installed", `"tuntap install"`} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr does not say %q:\n%s", want, errOut)
		}
	}
}

func TestServiceStartSaysWhatWentWrongOtherwise(t *testing.T) {
	standInForTheLocalCommands(t, false, errors.New("the service did not come up"))
	_, errOut, code := run(t, "service", "start")
	if code != 1 || !strings.Contains(errOut, "tuntap: the service did not come up") {
		t.Errorf("the code is %d and stderr says %q; want 1 and the reason", code, errOut)
	}
}

// TestServiceTakesStartOnly: "service" alone is the service itself, which
// Windows starts, and no other word belongs to it here.
func TestServiceTakesStartOnly(t *testing.T) {
	for _, args := range [][]string{{"service"}, {"service", "stop"}, {"service", "start", "now"}} {
		_, errOut, code := run(t, args...)
		if code != 2 || !strings.Contains(errOut, "service takes start") {
			t.Errorf("%q gave the code %d and stderr %q; want 2 and that service takes start",
				strings.Join(args, " "), code, errOut)
		}
	}
}

func TestSignInSaysWhetherTuntapOpensAtSignIn(t *testing.T) {
	for _, installed := range []bool{false, true} {
		calls := standInForTheLocalCommands(t, installed, nil)
		out, errOut, code := run(t, "sign-in")
		want := signInOff
		if installed {
			want = signInOn
		}
		if code != 0 || out != want+"\n" || errOut != "" {
			t.Errorf("installed %v: the code is %d, stdout %q, stderr %q; want 0, %q and nothing",
				installed, code, out, errOut, want)
		}
		if len(calls.set) != 0 {
			t.Errorf("installed %v: the task was changed; want only asked", installed)
		}
	}
}

func TestSignInTurnsItOnAndOff(t *testing.T) {
	for _, word := range []string{"on", "off"} {
		calls := standInForTheLocalCommands(t, false, nil)
		out, errOut, code := run(t, "sign-in", word)
		want := signInOff
		if word == "on" {
			want = signInOn
		}
		if code != 0 || out != want+"\n" || errOut != "" {
			t.Errorf("sign-in %s: the code is %d, stdout %q, stderr %q; want 0, %q and nothing",
				word, code, out, errOut, want)
		}
		if len(calls.set) != 1 || calls.set[0] != (word == "on") {
			t.Errorf("sign-in %s: the task was set to %v; want %v", word, calls.set, word == "on")
		}
	}
}

func TestSignInTakesOnOrOffOnly(t *testing.T) {
	for _, args := range [][]string{{"sign-in", "yes"}, {"sign-in", "on", "off"}, {"sign-in", "-x"}} {
		_, errOut, code := run(t, args...)
		if code != 2 || !strings.Contains(errOut, `sign-in takes "on" or "off"`) ||
			!strings.Contains(errOut, "Usage: tuntap <command>") {
			t.Errorf("%q gave the code %d and stderr %q; want 2, the reason and the usage",
				strings.Join(args, " "), code, errOut)
		}
	}
}

func TestSignInSaysWhatWentWrong(t *testing.T) {
	standInForTheLocalCommands(t, false, errors.New("the Task Scheduler said no"))
	_, errOut, code := run(t, "sign-in", "on")
	if code != 1 || !strings.Contains(errOut, "tuntap: the Task Scheduler said no") {
		t.Errorf("the code is %d and stderr says %q; want 1 and the reason", code, errOut)
	}
}

// TestTheWindowRunsALocalCommandToo: with no client, as the command line of
// the window gives it.
func TestTheWindowRunsALocalCommandToo(t *testing.T) {
	calls := standInForTheLocalCommands(t, false, nil)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), nil, time.Second, []string{"service", "start"}, &out, &errOut)
	if code != 0 || out.String() != "The tuntap service is running.\n" || calls.started != 1 {
		t.Errorf("the code is %d, stdout %q, started %d; want 0, the answer, once", code,
			out.String(), calls.started)
	}
}

// TestParseReadsACommandAndRunsNothing: the window reads a command with
// Parse before it asks the administrator whether a change is made. So
// Parse must do nothing but read: the server is not asked (the stand-in
// fails the test when it is), and neither the service nor the sign-in
// task of the machine is touched.
func TestParseReadsACommandAndRunsNothing(t *testing.T) {
	calls := standInForTheLocalCommands(t, false, nil)
	peerKey := strings.Repeat("A", 43) + "="
	for _, args := range [][]string{
		{"status"}, {"status", "-json"}, {"key"}, {"conns"}, {"up"}, {"down"},
		{"peer", "list"}, {"peer", "add", peerKey, "10.10.0.7"}, {"peer", "remove", peerKey},
		{"allow", "list"}, {"allow", "add", "10.10.0.0/24"}, {"deny", "remove", "10.10.0.9"},
		{"kill-switch"}, {"kill-switch", "on"}, {"kill-switch", "off"},
		{"cx", "list"}, {"cx", "files"}, {"cx", "logs", "relay"},
		{"cx", "add", "relay", "relay.cx"}, {"cx", "start", "relay"}, {"cx", "stop", "relay"},
		{"cx", "run", "relay.cx", "an argument"}, {"cx", "remove", "relay"},
		{"service", "start"}, {"sign-in"}, {"sign-in", "on"}, {"sign-in", "off"},
	} {
		var out, errOut bytes.Buffer
		command, code := Parse(args, &out, &errOut)
		if command == nil || code != 0 {
			t.Errorf("Parse of %q gave no command and the code %d (%q); want the command", args, code, errOut.String())
		}
		if out.Len() != 0 || errOut.Len() != 0 {
			t.Errorf("Parse of %q said %q and %q; want nothing said before the command is run",
				args, out.String(), errOut.String())
		}
	}
	if calls.started != 0 || len(calls.answered) != 0 || len(calls.set) != 0 {
		t.Errorf("reading the commands started the service %d times, asked for the sign-in task %d times "+
			"and set it %d times; want nothing done", calls.started, len(calls.answered), len(calls.set))
	}

	// What there is nothing to run of: Parse gives no command, and says
	// what the command line says, with its code. That is 2 for what is no
	// command, and 0 for "help" and "version", which are answered here.
	for _, c := range []struct {
		args []string
		code int
	}{
		{nil, 2}, {[]string{"bogus"}, 2}, {[]string{"allowcx", "list"}, 2},
		{[]string{"peer"}, 2}, {[]string{"peer", "frobnicate"}, 2}, {[]string{"allow", "add"}, 2},
		{[]string{"up", "now"}, 2}, {[]string{"service"}, 2}, {[]string{"service", "stop"}, 2},
		{[]string{"sign-in", "perhaps"}, 2}, {[]string{"kill-switch", "maybe"}, 2},
		{[]string{"cx"}, 2}, {[]string{"cx", "frobnicate"}, 2}, {[]string{"cx", "start"}, 2},
		{[]string{"version", "more"}, 2},
		{[]string{"help"}, 0}, {[]string{"-h"}, 0}, {[]string{"version"}, 0},
	} {
		var out, errOut bytes.Buffer
		command, code := Parse(c.args, &out, &errOut)
		wantOut, wantErr, wantCode := run(t, c.args...)
		if command != nil {
			t.Errorf("Parse of %q gave a command; want none: there is nothing to run", c.args)
		}
		if code != c.code {
			t.Errorf("Parse of %q gave the code %d; want %d", c.args, code, c.code)
		}
		if code != wantCode || out.String() != wantOut || errOut.String() != wantErr {
			t.Errorf("Parse of %q gave the code %d, %q and %q; the command line gives %d, %q and %q",
				c.args, code, out.String(), errOut.String(), wantCode, wantOut, wantErr)
		}
	}
	if calls.started != 0 || len(calls.answered) != 0 || len(calls.set) != 0 {
		t.Errorf("what is no command still did something: %+v", *calls)
	}
}
