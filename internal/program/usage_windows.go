//go:build windows

package program

import (
	"fmt"
	"io"
)

// What the usage says that is of Windows alone (usage_*.go): the window,
// and how a command in cmd or in PowerShell waits.

// usageHead is the usage at the top: the window, and the service.
func usageHead(w io.Writer) {
	fmt.Fprintf(w, `Usage: %s                      the window of tuntap, in the tray
       %s hidden               the same, without opening the window
       %s <command>            a command of the terminal, as below
       %s service | run | install | uninstall
                              the service of tuntap
       %s version              print the version

%s is the window of tuntap, in the tray. A double-click starts it: Windows
asks once for the rights of an administrator, and the icon of tuntap is in
the tray. A click opens the window: whether the adapter is up, the
lists, the traffic and the CX programs. Under its tabs is the command line,
with every command below.

The service of tuntap (the server needs administrator rights too):
  service               run as the Windows service; Windows starts the program
  run                   run the service in this console, for debugging
  install               install the service and start it
  uninstall             stop the service and remove it

`, Name, Name, Name, Name, Name, Name)
}

// usageNote is the usage at the end: in cmd, a program without a console
// is not waited for.
func usageNote(w io.Writer) {
	fmt.Fprint(w, `
In cmd, a program without a console is not waited for: the prompt comes
back at once. "start /wait tuntap <command>" waits, and gives the exit code.
In PowerShell, "tuntap <command> | Out-Host" waits, and $LASTEXITCODE has
the exit code.
`)
}
