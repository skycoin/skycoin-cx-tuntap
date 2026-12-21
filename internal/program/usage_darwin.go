//go:build darwin

package program

import (
	"fmt"
	"io"
)

// What the usage says that is of macOS alone (usage_*.go). tuntap is run
// from the terminal: the window of tuntap does not run on macOS, as its
// engine needs cgo there and the programs of tuntap are built without it
// (playbook, section 2, B3). Whether that changes is open with the owner
// (playbook, section 10).

// usageHead is the usage at the top: the commands, and the service.
func usageHead(w io.Writer) {
	fmt.Fprintf(w, `Usage: %s <command>            a command of the terminal, as below
       %s service | run | install | uninstall
                              the service of tuntap
       %s version              print the version
       %s help                 print what the program does

%s is run from the terminal on macOS: the window of tuntap does not run
on the Mac, for its engine needs cgo there and the programs of tuntap are
built without it. The commands that open the service need the rights of
root, which "sudo" gives, as "sudo tuntap status" does.

The service of tuntap (the server needs them too):
  service               run as the service of launchd; launchd starts the program
  run                   run the service in this terminal, for debugging
  install               install the service and start it
  uninstall             stop the service and remove it

`, Name, Name, Name, Name, Name)
}

// usageNote says nothing on macOS: a command in Terminal waits, and gives
// its exit code.
func usageNote(io.Writer) {}
