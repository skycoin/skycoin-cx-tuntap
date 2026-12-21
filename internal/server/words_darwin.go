//go:build darwin

package server

import (
	"errors"
	"fmt"
	"io"

	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// What the program says that is of macOS alone (words_*.go): the words of
// every system are in server.go. The service is a daemon of launchd
// (svc_darwin.go), and there is no driver to stay and no window: the
// window of tuntap comes to the Mac after M7, as its engine needs cgo.

// serviceLine is the usage of "service".
const serviceLine = "run as the service of launchd; launchd starts the program with it"

// saidWith is what failed adds to an error that every administrator
// meets once; "" for the others. The error of the rights says what to do
// itself.
func saidWith(err error) string {
	switch {
	case errors.Is(err, state.ErrUnsupported),
		errors.Is(err, ipc.ErrUnsupported),
		errors.Is(err, svc.ErrUnsupported):
		return "tuntap does not do that on this system yet."
	case errors.Is(err, ipc.ErrRunning):
		return "Only one tuntap service can run: the service of launchd, or " +
			"\"tuntap run\" in a console. Stop one of them first."
	}
	return ""
}

// driverHeader is said above what the standard logger wrote while
// uninstall ran. No driver speaks on macOS; the program does.
const driverHeader = "tuntap said:"

// afterInstall says how to go on without a window: the commands, and how
// the service is stopped and started again.
func afterInstall(w io.Writer) {
	fmt.Fprintf(w, "%s\n",
		`There is no window of tuntap on macOS: the commands are typed `+
			`in a terminal, with "sudo" for the rights of root, as `+
			`"sudo tuntap help" says what there is. The service stops with `+
			`"sudo launchctl stop `+svc.Label+`" and starts again with `+
			`"sudo tuntap service start".`)
}

// afterUninstall says what stays after the service is gone. Nothing of a
// driver stays: a utun is made by the service and ends with it.
func afterUninstall(w io.Writer) {
	fmt.Fprintf(w, "The program files stay in %s, and so does the state "+
		"folder %s (config.json and the log, and the folders of the CX "+
		"instances). The account of the CX processes, the lines of pf and "+
		"the file of the PATH are taken away. To remove everything, delete "+
		"the two folders.\n", svc.ProgramFolder, state.DefaultDir())
}
