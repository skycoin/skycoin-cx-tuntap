// Command tuntap-gui is the window of tuntap, in the tray (playbook, M5;
// the design is in docs/design/M5-desktop-gui.md).
//
//	tuntap-gui            the icon of tuntap is in the tray; a click opens the window
//	tuntap-gui hidden     the same, without opening the window at the start
//	tuntap-gui version    print the version
//	tuntap-gui help       print the usage
//
// The window shows the sign of the tunnel, the peers, the lists, the
// traffic and the CX programs, and has the commands of tuntap-cli under
// its tabs. The service and the tunnel go on when the program ends.
//
// It runs as administrator: the manifest of the program makes Windows ask
// for that at the start, because only administrators can open the local
// socket of the service. The program listens on no port.
//
// It is built for 64-bit Windows only (internal/desktop).
package main

import (
	"os"

	"github.com/skycoin/tuntap/internal/desktop"
)

func main() {
	os.Exit(desktop.Main(desktop.Options{
		Args:   os.Args[1:],
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}))
}
