package server

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// keepLogger puts the standard logger back after the test: uninstall
// changes where it writes.
func keepLogger(t *testing.T) {
	t.Helper()
	output, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		log.SetOutput(output)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
}

// driverSays is what the Wintun driver says to the standard logger.
func driverSays() {
	log.Print(`2026/12/05 19:53:38 Removed orphaned adapter "tuntap"`)
}

func TestUninstallThatGoesWellSaysNothingOfTheDriver(t *testing.T) {
	keepLogger(t)
	var out, errOut bytes.Buffer

	code := uninstallWith(&out, &errOut, func() error {
		driverSays()
		return nil
	})
	if code != 0 {
		t.Errorf("uninstall gave exit code %d; want 0", code)
	}
	if !strings.Contains(out.String(), `The service "tuntap" is removed.`) {
		t.Errorf("uninstall did not say that the service is removed:\n%s",
			out.String())
	}
	if errOut.Len() != 0 {
		t.Errorf("uninstall that went well said on stderr:\n%s", errOut.String())
	}

	// What the driver says after its work is over is chatter too.
	driverSays()
	if errOut.Len() != 0 {
		t.Errorf("what the driver said after Uninstall returned was "+
			"printed:\n%s", errOut.String())
	}
}

// TestUninstallSaysEverythingThatStays: the message named the program files
// and the state folder, and not the driver of Wintun, which stays in the
// driver store of Windows (R2-04). It says now what stays and where, and
// what takes the driver away. The program makes no key from M-Fixing,
// part 6: a private.key that a program of before left is named as that.
func TestUninstallSaysEverythingThatStays(t *testing.T) {
	keepLogger(t)
	var out, errOut bytes.Buffer

	uninstallWith(&out, &errOut, func() error { return nil })
	said := out.String()
	for _, want := range []string{
		"the program files stay",
		"the state folder " + state.DefaultDir(),
		"config.json and the log",
		"a private.key where a program of before left one",
		"the driver of Wintun stays in the driver store of Windows",
		"another program may use it",
		"pnputil /enum-drivers",
		"wintun.inf",
		"pnputil /delete-driver oem<N>.inf",
	} {
		if !strings.Contains(strings.ToLower(said), strings.ToLower(want)) {
			t.Errorf("uninstall did not say %q:\n%s", want, said)
		}
	}
}

func TestUninstallThatFailedSaysWhatTheDriverSaid(t *testing.T) {
	keepLogger(t)
	var out, errOut bytes.Buffer
	cause := errors.New("removing the service: access is denied")

	code := uninstallWith(&out, &errOut, func() error {
		driverSays()
		return cause
	})
	if code != 1 {
		t.Errorf("uninstall gave exit code %d; want 1", code)
	}
	said := errOut.String()
	for _, want := range []string{
		"the Wintun driver said:",
		`Removed orphaned adapter "tuntap"`,
		cause.Error(),
	} {
		if !strings.Contains(said, want) {
			t.Errorf("uninstall did not say %q:\n%s", want, said)
		}
	}
	// And the standard logger writes to the terminal again.
	if log.Writer() != os.Stderr {
		t.Errorf("the standard logger does not write to stderr after a failed uninstall")
	}
}

func TestUninstallThatFailedSaysNoHeaderWithoutTheDriver(t *testing.T) {
	keepLogger(t)
	var out, errOut bytes.Buffer

	code := uninstallWith(&out, &errOut, func() error {
		return errors.New("removing the service: access is denied")
	})
	if code != 1 {
		t.Errorf("uninstall gave exit code %d; want 1", code)
	}
	if strings.Contains(errOut.String(), "the Wintun driver said") {
		t.Errorf("uninstall began a list of what the driver said, "+
			"although it said nothing:\n%s", errOut.String())
	}
}
