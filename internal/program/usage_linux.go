//go:build !android

package program

import (
	"fmt"
	"io"
)

// What the usage says that is of Linux alone (usage_*.go): the service, which
// is one of systemd, and the rights, which sudo gives.

// usageHead is the usage at the top: the commands, and the service.
func usageHead(w io.Writer) {
	fmt.Fprintf(w, `Usage: %s <command>            a command of the terminal, as below
       %s service | run | install | uninstall
                              the service of tuntap
       %s version              print the version
       %s help                 print what the program does

On Linux %s needs the rights of root, which "sudo" gives: "sudo %s status".
Its window is not on Linux yet.

The service of tuntap (the server needs them too):
  service               run as the service of systemd; systemd starts the program
  run                   run the service in this terminal, for debugging
  install               install the service and start it
  uninstall             stop the service and remove it

`, Name, Name, Name, Name, Name, Name)
}

// usageNote says nothing on Linux: a command in a terminal waits, and gives its
// exit code.
func usageNote(io.Writer) {}
