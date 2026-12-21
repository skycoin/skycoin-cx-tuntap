//go:build darwin

package program

import (
	"fmt"
	"io"
)

// What the usage says that is of macOS alone (usage_*.go): the window,
// which has the rights of root and is started from the terminal with
// sudo, and the service, a daemon of launchd.

// usageHead is the usage at the top: the window, and the service.
func usageHead(w io.Writer) {
	fmt.Fprintf(w, `Usage: %s                      the window of tuntap, in the tray
       %s hidden               the same, without opening the window
       %s <command>            a command of the terminal, as below
       %s service | run | install | uninstall
                              the service of tuntap
       %s version              print the version
       %s help                 print what the program does

%s is the window of tuntap, in the tray. On macOS it has the rights of
root, which "sudo" gives: it is started from the terminal, as "sudo %s",
and sudo asks for the password of the administrator who types it. Then
the icon of tuntap is in the bar of the menu. A click opens the window:
whether the adapter is up, the lists, the traffic and the CX programs.
Under its tabs is the command line, with every command below. "tuntap"
without sudo says that it needs the rights, and ends.

The commands that open the service need root too, as "sudo tuntap status".

The service of tuntap (the server needs them too):
  service               run as the service of launchd; launchd starts the program
  run                   run the service in this terminal, for debugging
  install               install the service and start it
  uninstall             stop the service and remove it

`, Name, Name, Name, Name, Name, Name, Name, Name)
}

// usageNote says nothing on macOS: a command in Terminal waits, and gives
// its exit code.
func usageNote(io.Writer) {}
