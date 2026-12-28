//go:build linux && !android && purego

// Command tuntap-window is the window of tuntap on Linux
// (docs/design/M9-linux.md, section 4). "tuntap" without a command starts it.
//
// On Windows and on macOS the window is in tuntap itself. Here it is a program of
// its own: one that has the window in it loads GTK and WebKit of the system when
// it starts, whatever it was started for, and the service, which runs as root, is
// not to have them. A machine without a desktop has neither, and runs tuntap.
package main

import (
	"os"

	"github.com/skycoin/skycoin-cx-tuntap/internal/desktop"
)

func main() {
	os.Exit(desktop.Main(desktop.Options{Args: os.Args[1:], Stdout: os.Stdout, Stderr: os.Stderr}))
}
