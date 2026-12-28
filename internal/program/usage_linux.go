//go:build !android

package program

import (
	"fmt"
	"io"
)

// What the usage says that is of Linux alone (usage_*.go): the window, which runs
// as the user, the service, which is one of systemd, and the rights of the
// commands, which sudo gives.

// usageHead is the usage at the top: the window, and the service.
func usageHead(w io.Writer) {
	fmt.Fprintf(w, `Usage: %s                      the window of tuntap, in the tray
       %s hidden               the same, without opening the window
       %s <command>            a command of the terminal, as below
       %s service | run | install | uninstall
                              the service of tuntap
       %s version              print the version
       %s help                 print what the program does

%s is the window of tuntap, in the tray. It runs as you: start it without
"sudo". When it opens, the desktop asks for the password of an administrator, for
only root may speak to the service. The window shows whether the adapter is up,
the lists, the traffic and the CX programs. Under its tabs is the command line,
with every command below. It needs a desktop, with GTK 4 and WebKitGTK 6.0.

The commands of the terminal need the rights of root, which "sudo" gives:
"sudo %s status".

The service of tuntap (the server needs them too):
  service               run as the service of systemd; systemd starts the program
  run                   run the service in this terminal, for debugging
  install               install the service and start it
  uninstall             stop the service and remove it

`, Name, Name, Name, Name, Name, Name, Name, Name)
}

// usageNote says nothing on Linux: a command in a terminal waits, and gives its
// exit code.
func usageNote(io.Writer) {}
