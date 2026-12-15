// Package server is the service of tuntap: the commands of tuntap that run,
// install and take away the service (playbook, M1 and M6).
//
//	tuntap service         run as the Windows service (Windows starts it so)
//	tuntap run             run in this console, for debugging
//	tuntap install         install the service and start it
//	tuntap uninstall       stop and remove the service
//
// The other commands of tuntap talk to the service over the local API
// (playbook, section 5.4). On Windows the program files must be in the
// folder "tuntap" in Program Files; docs/BUILD.md says how to install.
//
// The first word of the command line decides which of these runs
// (internal/program): this package sees the word only.
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/skycoin/skycoin-cx-tuntap/internal/engine"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// name is how the program names itself in what it says.
const name = "tuntap"

// Run runs the command in args, which are service, run, install or
// uninstall. It returns the exit code: 0 when all went well, 1 for an error,
// 2 for a command that does not work.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	command, rest := args[0], args[1:]
	takesNone := command != "help" && command != "version"
	if takesNone && len(rest) != 0 {
		fmt.Fprintf(stderr, "%s: %s takes no argument\n\n", name, command)
		usage(stderr)
		return 2
	}

	switch command {
	case "run":
		return failed(stderr, svc.RunConsole(stderr, func(ctx context.Context,
			ready func()) error {
			return serve(ctx, stderr, ready)
		}))
	case "service":
		return failed(stderr, svc.RunService(func(ctx context.Context,
			ready func()) error {
			return serve(ctx, nil, ready)
		}))
	case "install":
		return install(stdout, stderr)
	case "uninstall":
		return uninstall(stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, name, version.Version)
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "%s: %q is not a command\n\n", name, command)
		usage(stderr)
		return 2
	}
}

// serve is the server: the state folder, the log, the local socket and the
// engine. With a console (not nil), which is for "run" in a console, the log
// also goes there. A service gives nil.
//
// ready is called once, when clients can connect: the state folder, the
// log and the local socket exist. A service is "running" only then.
func serve(ctx context.Context, console io.Writer, ready func()) (err error) {
	dir := state.DefaultDir()
	store, err := state.Open(dir)
	if err != nil {
		return err
	}
	logFile, err := store.OpenLog()
	if err != nil {
		return fmt.Errorf("opening the log file in %s: %w", dir, err)
	}
	// An error of the close is not dropped (rule C4): it goes with the
	// result to the caller, which says it in the event log or in the
	// console.
	defer func() {
		if cerr := logFile.Close(); cerr != nil {
			err = errors.Join(err,
				fmt.Errorf("closing the log file: %w", cerr))
		}
	}()

	var output io.Writer = logFile
	if console != nil {
		output = io.MultiWriter(console, logFile)
	}
	// The messages of the Wintun driver go to the standard logger too.
	log.SetFlags(log.Ldate | log.Ltime | log.LUTC | log.Lmsgprefix)
	log.SetPrefix(name + ": ")
	log.SetOutput(output)
	log.Printf("the tuntap service %s starts (%s)", version.Version,
		runtime.GOOS+"/"+runtime.GOARCH)

	// The rule of the adapter is made by the engine after the adapter
	// came up, and the rule of a hub's port, which a program of before
	// made, is taken away by the service (svc.Firewall). The CX manager
	// starts
	// cx, which is next to this program, and takes the .cx files from the
	// folder cx next to it (svc.CXFiles).
	cx, err := svc.CXFiles()
	if err != nil {
		return err
	}
	eng, err := engine.New(engine.Options{
		Store:    store,
		Firewall: svc.Firewall{},
		CX: engine.CXOptions{Program: cx.Program, Programs: cx.Programs,
			System: svc.CXProcesses{}},
	})
	if err != nil {
		return err
	}
	listener, err := ipc.Listen()
	if err != nil {
		return fmt.Errorf("listening on the local socket: %w", err)
	}
	// Everything exists that a client needs. The adapter comes after
	// this: after a boot that takes minutes, and the service must be
	// running meanwhile.
	log.Printf("the tuntap service is ready: the local socket listens")
	ready()
	err = eng.Run(ctx, listener)
	log.Printf("the tuntap service stopped")
	return err
}

// uninstall removes the service and the adapter, and says what stays.
func uninstall(stdout, stderr io.Writer) int {
	return uninstallWith(stdout, stderr, svc.Uninstall)
}

// uninstallWith is uninstall, with the work of removing given. So a test
// stands in for the service control manager.
//
// The Wintun driver says what it does to the standard logger. When all
// goes well that is chatter, like "Failed to find matching adapter name"
// for an adapter that is not there, which is the normal case after a
// clean stop. It is said only when something went wrong.
//
// The driver says some of it after its work is over: "Removed orphaned
// adapter" came after Uninstall returned (seen on a runner of GitHub).
// So when all went well, the standard logger keeps writing to the
// buffer until the program ends, which is right after this.
func uninstallWith(stdout, stderr io.Writer, remove func() error) int {
	var said bytes.Buffer
	log.SetOutput(&said)
	err := remove()
	if err != nil {
		log.SetOutput(os.Stderr)
		if text := strings.TrimSpace(said.String()); text != "" {
			fmt.Fprintf(stderr, "%s: the Wintun driver said:\n%s\n", name,
				text)
		}
		return failed(stderr, err)
	}
	fmt.Fprintf(stdout, "%s\n",
		`The service "tuntap" is removed. The adapter is gone with it.`)
	// The driver of Wintun stays: another program on the machine may use
	// it, as one did on a machine of R2 (R2-04). So it is named here, and
	// not taken away.
	fmt.Fprintf(stdout, "The program files stay, and so does the state "+
		"folder %s (config.json and the log, and a private.key where a "+
		"program of before left one), and the "+
		"driver of Wintun stays in the driver store of Windows, since "+
		"another program may use it.\n", state.DefaultDir())
	fmt.Fprintf(stdout, "To remove everything, delete the two folders. "+
		"Take the driver away only when no other program uses Wintun: "+
		"\"pnputil /enum-drivers\" lists it, with wintun.inf as its "+
		"original name, and \"pnputil /delete-driver oem<N>.inf\" takes it "+
		"away.\n")
	return 0
}

// install installs the service and says where everything is.
func install(stdout, stderr io.Writer) int {
	if err := svc.Install(svc.InstallOptions{}); err != nil {
		return failed(stderr, err)
	}
	exe, err := os.Executable()
	if err != nil {
		return failed(stderr, err)
	}
	cx, err := svc.CXFiles()
	if err != nil {
		return failed(stderr, err)
	}
	fmt.Fprintf(stdout, "%s\n",
		`The service "tuntap" is installed and running. `+
			`It starts again after a reboot.`)
	fmt.Fprintf(stdout, "  Program:  %s\n", filepath.Dir(exe))
	fmt.Fprintf(stdout, "  CX:       %s, and the .cx files go in %s\n",
		filepath.Base(cx.Program), cx.Programs)
	fmt.Fprintf(stdout, "  Config:   %s\n",
		filepath.Join(state.DefaultDir(), state.ConfigFile))
	fmt.Fprintf(stdout, "  Log:      %s\n",
		filepath.Join(state.DefaultDir(), state.LogFile))
	fmt.Fprintf(stdout, "%s\n",
		`Type "tuntap" in a new terminal to open the window, and "tuntap `+
			`help" for every command. Stop the service with "net stop tuntap".`)
	return 0
}

// failed prints err and returns the exit code of an error. It says what to
// do for the errors that every administrator meets once.
func failed(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "%s: %v\n", name, err)
	switch {
	case errors.Is(err, state.ErrNotAdmin):
		// The error says what to do.
	case errors.Is(err, state.ErrUnsupported),
		errors.Is(err, ipc.ErrUnsupported),
		errors.Is(err, svc.ErrUnsupported):
		fmt.Fprintln(stderr,
			"tuntap runs as a service on Windows only until macOS (M7) "+
				"and Linux (M9).")
	case errors.Is(err, ipc.ErrRunning):
		fmt.Fprintln(stderr,
			"Only one tuntap service can run. Stop it first, or remove the "+
				"pipe of a program that ended wrongly.")
	}
	return 1
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `Usage: tuntap service
       tuntap run
       tuntap install
       tuntap uninstall

  service     run as the Windows service; Windows starts the program with it
  run         run the server in this console, for debugging (Ctrl+C stops it)
  install     install the service and start it
  uninstall   stop the service and remove it

The server needs administrator rights. "tuntap help" says what else the
program does.`)
}
