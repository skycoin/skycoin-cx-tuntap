// Command tuntap-cli is the command-line client of the server's local API.
// It never touches the adapter or the state folder itself.
//
//	tuntap-cli status [-json]   show the state of the tunnel
//	tuntap-cli up               bring the adapter up
//	tuntap-cli down             take the adapter down
//	tuntap-cli version          print the version
//
// It needs administrator rights: only administrators can open the local
// socket of the server (playbook, section 5.4).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
	"github.com/skycoin/tuntap/internal/version"
)

const name = "tuntap-cli"

// dial connects to the server. A test replaces it.
var dial = ipc.DialContext

// timeout is how long the CLI waits for the server. "up" can take a while:
// after a boot, Windows needs time before the adapter is there.
var timeout = time.Minute

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run runs the command in args. It returns the exit code: 0 when all went
// well, 1 for an error, 2 for a command that does not work.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	command, rest := args[0], args[1:]

	switch command {
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	case "version", "-v", "--version":
		if len(rest) != 0 {
			fmt.Fprintf(stderr, "%s: version takes no argument %q\n\n", name, rest[0])
			usage(stderr)
			return 2
		}
		fmt.Fprintln(stdout, name, version.Version)
		return 0
	}

	// What the command asks for.
	var call func(*api.Client, context.Context) (api.Status, error)
	asJSON := false
	switch command {
	case "status":
		call = (*api.Client).Status
		flags := flag.NewFlagSet("status", flag.ContinueOnError)
		flags.SetOutput(stderr)
		flags.BoolVar(&asJSON, "json", false,
			"print the status as JSON, as the API sends it")
		if err := flags.Parse(rest); err != nil {
			return 2 // the help was printed, or the flag is not known
		}
		rest = flags.Args()
	case "up":
		call = (*api.Client).Up
	case "down":
		call = (*api.Client).Down
	default:
		fmt.Fprintf(stderr, "%s: %q is not a command\n\n", name, command)
		usage(stderr)
		return 2
	}
	if len(rest) != 0 {
		fmt.Fprintf(stderr, "%s: %s takes no argument %q\n\n",
			name, command, rest[0])
		usage(stderr)
		return 2
	}

	client := api.NewClient(dial)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	st, err := call(client, ctx)
	if err != nil {
		return failed(stderr, err)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(st); err != nil {
			return failed(stderr, err)
		}
	} else {
		printStatus(stdout, st)
	}
	return 0
}

// failed prints err in words that say what to do, and returns 1.
func failed(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "%s: %s\n", name, explain(err))
	return 1
}

// explain says an error of the server in words.
func explain(err error) string {
	var apiErr *api.Error
	switch {
	case errors.Is(err, ipc.ErrNotRunning):
		return `The tuntap service is not running. ` +
			`Start it with "net start tuntap".`
	case errors.Is(err, ipc.ErrDenied):
		return `Access is denied. Only an administrator can control tuntap: ` +
			`start the command prompt with "Run as administrator".`
	case errors.Is(err, ipc.ErrUnsupported):
		return "tuntap does not run on this system yet: " +
			"macOS comes with M7 and Linux with M9."
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("The server did not answer in %v.", timeout)
	case errors.As(err, &apiErr):
		return apiErr.Message
	}
	return err.Error()
}

// printStatus prints the status as text for an administrator.
func printStatus(w io.Writer, st api.Status) {
	state := st.State
	if st.Busy {
		state += " (the server is bringing the adapter up or down)"
	}
	fmt.Fprintf(w, "State:    %s\n", state)
	fmt.Fprintf(w, "Adapter:  %s\n", text(st.Adapter))
	fmt.Fprintf(w, "Address:  %s\n", text(st.Address))
	fmt.Fprintf(w, "Routes:   %s\n", text(strings.Join(st.Routes, ", ")))
	mtu := ""
	if st.MTU != 0 {
		mtu = fmt.Sprint(st.MTU)
	}
	fmt.Fprintf(w, "MTU:      %s\n", text(mtu))
	if st.Error != "" {
		fmt.Fprintf(w, "Error:    %s\n", st.Error)
	}
	fmt.Fprintf(w, "Version:  %s\n", st.Version)
}

// text is s, or a word that says that there is nothing.
func text(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `Usage: tuntap-cli <command>

  status [-json]   show the state of the tunnel
  up               bring the adapter up
  down             take the adapter down
  version          print the version

The CLI needs administrator rights, like everything that opens the local
socket of the server.`)
}
