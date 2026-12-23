//go:build !windows && !darwin

package server

import (
	"errors"
	"fmt"
	"io"

	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// What the program says on a system that has neither Windows nor macOS
// (words_*.go): Linux comes with M9. Until then every command fails with
// ErrUnsupported before a word of here is said, but the first.

// serviceLine is the usage of "service".
const serviceLine = "run as the service of the system; the system starts the program with it"

// saidWith is what failed adds to an error that every administrator
// meets once; "" for the others. The error of the rights says what to do
// itself.
func saidWith(err error) string {
	switch {
	case errors.Is(err, state.ErrUnsupported),
		errors.Is(err, ipc.ErrUnsupported),
		errors.Is(err, svc.ErrUnsupported):
		return "tuntap runs as a service on Windows and on macOS only " +
			"until Linux (M9)."
	case errors.Is(err, ipc.ErrRunning):
		return "Only one tuntap service can run. Stop it first."
	}
	return ""
}

// driverHeader is said above what the standard logger wrote while
// uninstall ran.
const driverHeader = "tuntap said:"

// afterInstall says how to go on.
func afterInstall(w io.Writer) {
	fmt.Fprintf(w, "%s\n", `Type "tuntap help" for every command.`)
}

// afterUninstall says what stays after the service is gone.
func afterUninstall(w io.Writer) {
	fmt.Fprintf(w, "The program files stay, and so does the state folder "+
		"%s (config.json and the log).\n", state.DefaultDir())
}
