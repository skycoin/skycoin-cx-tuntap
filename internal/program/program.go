// Package program is tuntap, the one program (playbook, M6, part 1;
// docs/design/M6-one-program.md): the window in the tray, the service, and
// every command of the terminal. The first word of the command line decides
// what runs:
//
//	tuntap                    the window of the tray. A click opens it. On
//	                          macOS it is started as "sudo tuntap", for it
//	                          needs the rights of root (usage_darwin.go)
//	tuntap hidden             the same, without opening the window
//	tuntap help               print what the program does
//	tuntap version            print the version
//	tuntap service            run as the service of the system
//	tuntap run                run the service in this console
//	tuntap install            install the service
//	tuntap uninstall          stop and remove the service
//	tuntap <command>          a command of the terminal (package cli)
//
// "tuntap guard" is there too, for the service alone (svc.RunGuard), and on
// Linux "tuntap window-helper", for the window alone (package helper).
//
// On Windows tuntap is a program without a console, so that a double-click
// opens no black window. A command then writes to what it was given at the
// start when that works, and else to the screen of the console that the
// program that started it gave it (output_windows.go).
package program

import (
	"fmt"
	"io"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cli"
	"github.com/skycoin/skycoin-cx-tuntap/internal/desktop"
	"github.com/skycoin/skycoin-cx-tuntap/internal/server"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// Name is the name of the program.
const Name = "tuntap"

// Options says how tuntap starts.
type Options struct {
	// Args are the words of the command line after the name of the program.
	Args []string
	// Stdout and Stderr are what the program was given to write to. A
	// program without a console gets nothing from cmd, and it writes to
	// the console cmd gave it (output_windows.go).
	Stdout, Stderr io.Writer
}

// Output is where a command writes.
type Output struct {
	// Out is for what a command says, and Err for what is wrong.
	Out, Err io.Writer
}

// What runs. A test stands in for each, so that nothing opens a window,
// speaks to a service or writes to a console in a test.
var (
	window  = desktop.Main
	service = server.Run
	command = cli.Command
	// where says where a command writes. It is consoleOutput on Windows,
	// which finds the screen of the console the program was given.
	where = given
)

// Run runs tuntap as the command line says, and returns the exit code: 0
// when all went well, 1 for an error, 2 for a command line that does not
// work.
func Run(opts Options) int {
	args := opts.Args
	if len(args) == 0 || args[0] == "hidden" {
		// The window. It writes nothing to a console: a command finds where
		// it writes (where), and the window does not.
		return window(desktop.Options{Args: args,
			Stdout: orDiscard(opts.Stdout), Stderr: orDiscard(opts.Stderr)})
	}
	out := where(opts.Stdout, opts.Stderr)
	if word(args[0]) == "help" {
		if len(args) > 1 {
			return usageError(out.Err, "help takes no argument", args[1])
		}
		usage(out.Out)
		return 0
	}
	if word(args[0]) == "version" {
		if len(args) > 1 {
			return usageError(out.Err, "version takes no argument", args[1])
		}
		fmt.Fprintln(out.Out, Name, version.Version)
		return 0
	}
	// "service" alone is the service, which the system starts. With a word
	// after it ("service start") it is a command of the terminal.
	if args[0] == "service" && len(args) == 1 {
		return service(args, out.Out, out.Err)
	}
	if code, mine := windowHelper(args, out.Err); mine {
		return code
	}
	switch args[0] {
	case "run", "install", "uninstall", svc.GuardCommand:
		return service(args, out.Out, out.Err)
	}
	return command(args, out.Out, out.Err)
}

// word is what args[0] names: help and version have the forms that many
// programs take.
func word(first string) string {
	switch first {
	case "-h", "--help":
		return "help"
	case "-v", "--version":
		return "version"
	}
	return first
}

// usageError says what is wrong with the command line, with the usage, and
// returns the exit code.
func usageError(stderr io.Writer, what, arg string) int {
	fmt.Fprintf(stderr, "%s: %s %q\n\n", Name, what, arg)
	usage(stderr)
	return 2
}

// given leaves what the program was given as it is: where a command writes
// on a system whose programs have a console. Windows has its own.
func given(stdout, stderr io.Writer) Output {
	return Output{Out: orDiscard(stdout), Err: orDiscard(stderr)}
}

// orDiscard is w, or nowhere.
func orDiscard(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

// usage is what the program does: the window, the service, and every command
// of the terminal. What is of one system alone is in usage_*.go: the top
// of the usage, and a note at its end.
func usage(w io.Writer) {
	usageHead(w)
	// The usage of the commands ends with what every command needs: the
	// rights of an administrator. It is not said a second time here.
	cli.Usage(w)
	usageNote(w)
}
