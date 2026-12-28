// Package desktop is the window of tuntap, the program of the tray
// (docs/design/M5-desktop-gui.md). It is one of the parts of the one
// program (internal/program).
//
// It holds one window that shows the page of assets (the design of
// new-app-ui), an icon in the tray, and the bridge between the page and
// the service. The page reaches Go through one method (pageBridge.Call,
// which is Bridge.Call), and Go reaches the service through its local
// socket, as a command of the terminal does:
// every change the window makes is a command of the CLI, with its answer.
//
// The program listens on no port. The web engine serves the page in the
// process itself (Wails v3), and nothing else is loaded: the page has a
// content security policy that allows its own files only.
//
// The code of the window is in app.go, which is the same on every system,
// and in a file for each: app_windows.go, for 64-bit Windows, and
// app_darwin.go and app_linux.go, for a build with the tag purego, as
// tools/build makes it (Wails v3 makes its window there without cgo
// through that tag; rule B3; docs/design/M7-macos.md and M9-linux.md). On
// 32-bit Windows and on a build of macOS without the tag the program says
// that it does not run there. On Linux tuntap is built without the tag,
// and starts the program that has the window (launch_linux.go).
package desktop

import (
	"errors"
	"fmt"
	"io"

	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// Name is the name of the program.
const Name = "tuntap"

// ErrUnsupported says that the window does not run on this system. It
// runs on 64-bit Windows and on macOS in a build with the tag purego, as
// tools/build makes it. Wails v3 does not support 32-bit Windows. On Linux it is
// a program of its own (launch_linux.go).
var ErrUnsupported = errors.New(
	"the window of tuntap does not run on this system yet: it needs 64-bit " +
		"Windows, or macOS in a build with the tag purego, as tools/build " +
		"makes it")

// Options says how tuntap starts.
type Options struct {
	// Args are the arguments of the command line, without the name of
	// the program.
	Args []string
	// Stdout and Stderr are where the version, the usage and errors go.
	Stdout, Stderr io.Writer
	// Hidden starts the program in the tray, without the window. The task
	// that starts it at sign-in does so: a window that opens by itself at
	// every sign-in is in the way.
	Hidden bool
}

// Main runs tuntap as the command line says, and returns the exit
// code: 0 when the user ended it, 1 for an error, 2 for a command line
// that does not work.
func Main(opts Options) int {
	if opts.Stdout == nil || opts.Stderr == nil {
		opts.Stdout, opts.Stderr = io.Discard, io.Discard
	}
	args := opts.Args
	if len(args) > 0 {
		switch args[0] {
		case "help", "-h", "--help":
			if len(args) > 1 {
				return usageError(opts.Stderr, "help takes no argument", args[1])
			}
			usage(opts.Stdout)
			return 0
		case "version", "-v", "--version":
			if len(args) > 1 {
				return usageError(opts.Stderr, "version takes no argument", args[1])
			}
			fmt.Fprintln(opts.Stdout, Name, version.Version)
			return 0
		case "hidden":
			if len(args) > 1 {
				return usageError(opts.Stderr, "hidden takes no argument", args[1])
			}
			opts.Hidden = true
		default:
			return usageError(opts.Stderr, "unexpected argument", args[0])
		}
	}
	if err := start(opts); err != nil {
		fmt.Fprintln(opts.Stderr, Name+":", err)
		return 1
	}
	return 0
}

// usageError says what is wrong with the command line, with the usage,
// and returns the exit code.
func usageError(stderr io.Writer, what, arg string) int {
	fmt.Fprintf(stderr, "%s: %s %q\n\n", Name, what, arg)
	usage(stderr)
	return 2
}

// usage is what the program does, for a command prompt. How the program
// is started is of the system (words_*.go).
func usage(w io.Writer) {
	fmt.Fprintf(w, `Usage: %[1]s [hidden]

%[1]s is the window of tuntap, in the tray. %[2]s A click opens the
window: whether the adapter is up, the lists, the traffic, and the CX
programs. Under the tabs is the command line, with every command of
tuntap.

  hidden    start in the tray, without the window%[3]s

Quit is in the menu of the tray; the service and the adapter go on when
the program ends. "%[1]s help" says what else the program does.
`, Name, howItStarts, hiddenNote)
}
