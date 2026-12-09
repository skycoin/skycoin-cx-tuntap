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
