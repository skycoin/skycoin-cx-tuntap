//go:build windows

package server

import (
	"errors"
	"fmt"
	"io"

	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// What the program says that is of Windows alone (words_*.go): the words
// of every system are in server.go.

// serviceLine is the usage of "service".
const serviceLine = "run as the Windows service; Windows starts the program with it"

// saidWith is what failed adds to an error that every administrator
// meets once; "" for the others. The error of the rights says what to do
// itself.
func saidWith(err error) string {
	switch {
	case errors.Is(err, state.ErrUnsupported),
		errors.Is(err, ipc.ErrUnsupported),
		errors.Is(err, svc.ErrUnsupported):
		return "tuntap runs as a service on Windows only until macOS (M7) " +
			"and Linux (M9)."
	case errors.Is(err, ipc.ErrRunning):
		return "Only one tuntap service can run. Stop it first, or remove the " +
			"pipe of a program that ended wrongly."
	}
	return ""
}

// driverHeader is said above what the driver of the adapter wrote to the
// standard logger while uninstall ran.
const driverHeader = "the Wintun driver said:"

// afterInstall says how to go on: the window, and how the service is
// stopped.
func afterInstall(w io.Writer) {
	fmt.Fprintf(w, "%s\n",
		`Type "tuntap" in a new terminal to open the window, and "tuntap `+
			`help" for every command. Stop the service with "net stop tuntap".`)
}

// afterUninstall says what stays after the service is gone, and how it
// goes. The driver of Wintun stays: another program on the machine may
// use it, as one did on a machine of R2 (R2-04). So it is named here, and
// not taken away.
func afterUninstall(w io.Writer) {
	fmt.Fprintf(w, "The program files stay, and so does the state "+
		"folder %s (config.json and the log, and a private.key where a "+
		"program of before left one), and the "+
		"driver of Wintun stays in the driver store of Windows, since "+
		"another program may use it.\n", state.DefaultDir())
	fmt.Fprintf(w, "To remove everything, delete the two folders. "+
		"Take the driver away only when no other program uses Wintun: "+
		"\"pnputil /enum-drivers\" lists it, with wintun.inf as its "+
		"original name, and \"pnputil /delete-driver oem<N>.inf\" takes it "+
		"away.\n")
}
