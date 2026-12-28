//go:build (windows && (amd64 || arm64)) || (darwin && purego)

package desktop

import (
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// Where the window has the rights of an administrator itself, on Windows and on
// macOS, it opens the socket of the service and starts the service itself. On
// Linux it has not (rights_linux.go).
var (
	dialService  = ipc.DialContext
	startService = svc.StartService
)

// elevate asks for the rights: there is nothing to ask for.
func elevate() {}

// closeRights gives them back.
func closeRights() {}

// trayThere says whether the desktop has a tray.
func trayThere() bool { return true }
