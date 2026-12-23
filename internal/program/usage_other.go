//go:build !windows && !darwin

package program

import (
	"fmt"
	"io"
)

// What the usage says on a system that is neither Windows nor macOS
// (usage_*.go). Linux comes with M9; until then every command fails with
// ErrUnsupported, and the usage says so.

// usageHead is the usage at the top.
func usageHead(w io.Writer) {
	fmt.Fprintf(w, `Usage: %s <command>            a command of the terminal, as below
       %s service | run | install | uninstall
                              the service of tuntap
       %s version              print the version
       %s help                 print what the program does

%s does not run on this system yet: Linux comes with M9.

The service of tuntap (the server needs administrator rights too):
  service               run as the service of the system; it starts the program
  run                   run the service in this console, for debugging
  install               install the service and start it
  uninstall             stop the service and remove it

`, Name, Name, Name, Name, Name)
}

// usageNote says nothing on this system.
func usageNote(io.Writer) {}
