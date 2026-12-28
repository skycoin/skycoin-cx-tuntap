// Command tuntap is the one program: the window of tuntap in the tray, the
// service, and every command of the terminal (playbook, M6, part 1;
// docs/design/M6-one-program.md).
//
//	tuntap                    the window, in the tray
//	tuntap help               what the program does
//
// The first word of the command line decides what runs (internal/program).
//
// On Windows the program has no console, so that a double-click opens no
// black window; a command finds the console of the program that started it
// (internal/program/output_windows.go). The manifest makes Windows ask for
// the rights of an administrator, because only administrators can open the
// local socket of the service. On 64-bit Windows and on macOS the window is
// in this program (internal/desktop). On Linux it is in one of its own,
// cmd/tuntap-window, which this one starts.
package main

import (
	"os"

	"github.com/skycoin/skycoin-cx-tuntap/internal/program"
)

func main() {
	os.Exit(program.Run(program.Options{
		Args:   os.Args[1:],
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}))
}
