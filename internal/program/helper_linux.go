//go:build linux && !android

package program

import (
	"fmt"
	"io"

	"github.com/skycoin/skycoin-cx-tuntap/internal/helper"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// windowHelper is "tuntap window-helper", which the window starts as root
// (package helper). It says whether args ask for it, and gives the exit code.
func windowHelper(args []string, stderr io.Writer) (int, bool) {
	if args[0] != helper.Command {
		return 0, false
	}
	err := error(nil)
	switch {
	case len(args) > 1:
		return usageError(stderr, helper.Command+" takes no argument", args[1]), true
	case !state.IsAdmin():
		err = state.ErrNotAdmin
	default:
		conn, e := helper.Stdin()
		if err = e; err == nil {
			err = helper.Serve(conn, ipc.DialContext, svc.StartService)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, Name+":", err)
		return 1, true
	}
	return 0, true
}
