// Command tuntap-gui serves the embedded web UI on 127.0.0.1 and forwards its
// allow-listed requests to the server's local socket (playbook, M5).
//
//	tuntap-gui [-no-open]   start on 127.0.0.1 and open the browser
//	tuntap-gui version      print the version
//	tuntap-gui help         print usage
//
// In version 1, only administrators or root can open the server's local
// socket, so tuntap-gui runs as administrator.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
	"github.com/skycoin/tuntap/internal/svc"
	"github.com/skycoin/tuntap/internal/version"
	"github.com/skycoin/tuntap/internal/webui"
)

const name = "tuntap-gui"

// Hooks replaced by tests so unit tests never dial the system pipe or open a
// real browser.
var (
	dial        = ipc.DialContext
	listen      = webui.Listen
	openBrowser = svc.OpenBrowser
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run executes tuntap-gui until ctx is canceled or an error occurs.
// Exit codes: 0 on normal stop, 1 on runtime error, 2 on usage error.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "help", "-h", "--help":
			if len(args) > 1 {
				fmt.Fprintf(stderr, "%s: help takes no argument %q\n\n", name, args[1])
				usage(stderr)
				return 2
			}
			usage(stdout)
			return 0
		case "version", "-v", "--version":
			if len(args) > 1 {
				fmt.Fprintf(stderr, "%s: version takes no argument %q\n\n", name, args[1])
				usage(stderr)
				return 2
			}
			if _, err := fmt.Fprintln(stdout, name, version.Version); err != nil {
				fmt.Fprintln(stderr, name+":", err)
				return 1
			}
			return 0
		}
	}

	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	noOpen := flags.Bool("no-open", false,
		"do not open the browser automatically; print the one-time address instead")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		usage(stderr)
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "%s: unexpected argument %q\n\n", name, flags.Arg(0))
		usage(stderr)
		return 2
	}

	return serve(ctx, *noOpen, stdout, stderr)
}

func serve(ctx context.Context, noOpen bool, stdout, stderr io.Writer) int {
	client := api.NewClient(dial)
	defer client.Close()

	logf := func(format string, args ...any) {
		fmt.Fprintf(stderr, "%s: %s\n", name, fmt.Sprintf(format, args...))
	}
	srv, err := webui.NewServer(client, logf)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}

	ln, err := listen()
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
	return serveListener(ctx, srv, ln, noOpen, stdout, stderr)
}

func serveListener(ctx context.Context, srv *webui.Server, ln net.Listener,
	noOpen bool, stdout, stderr io.Writer) int {
	baseURL, err := srv.BaseURL(ln)
	if err != nil {
		if cerr := ln.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
	authURL, err := srv.AuthURL(ln)
	if err != nil {
		if cerr := ln.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}

	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ctx, ln) }()

	if noOpen {
		fmt.Fprintln(stdout, authURL)
		fmt.Fprintf(stderr, "%s: listening on %s (press Ctrl+C to stop)\n", name, baseURL)
	} else {
		if err := openBrowser(authURL); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", name, err)
			fmt.Fprintf(stdout, "Open this address in a browser: %s\n", authURL)
			fmt.Fprintln(stdout, "Press Ctrl+C to stop.")
		} else {
			// When the browser opened cleanly, never print the token.
			fmt.Fprintf(stdout, "%s: listening on %s (press Ctrl+C to stop)\n", name, baseURL)
		}
	}

	if err := <-serveDone; err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `Usage: tuntap-gui [-no-open]
       tuntap-gui version

  -no-open    do not open the browser automatically; print the address
              with its session token to standard output
  version     print the version

tuntap-gui listens only on 127.0.0.1 on a random port, opens the web UI
in your browser, and forwards requests to tuntap-server over its local
socket. It needs administrator rights, like tuntap-cli.`)
}
