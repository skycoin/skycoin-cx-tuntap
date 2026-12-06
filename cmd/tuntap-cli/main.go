// Command tuntap-cli is the command-line client of the server's local API.
// It never touches the adapter or the state folder itself.
//
//	tuntap-cli status [-json]        show the state of the tunnel
//	tuntap-cli up                    bring the adapter up
//	tuntap-cli down                  take the adapter down
//	tuntap-cli key [-base64]         print the public key of this machine
//	tuntap-cli peer list [-json]     list the peers
//	tuntap-cli peer add <public-key> <address> [<endpoint>]
//	tuntap-cli peer remove <public-key>
//	tuntap-cli version               print the version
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
	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/version"
)

const name = "tuntap-cli"

// dial connects to the server. A test replaces it.
var dial = ipc.DialContext

// timeout is how long the CLI waits for the server. "up" can take a while:
// after a boot, Windows needs time before the adapter is there.
var timeout = time.Minute

// answer is what the server said to a request: a status, or the list of
// the peers.
type answer any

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

	// What the command asks of the server, and how what the server said
	// is printed as text. print is nil for what is printed as every
	// answer is: a status as the text of "status", the peers as a list.
	var (
		call   func(*api.Client, context.Context) (answer, error)
		print  func(io.Writer, answer) error
		asJSON bool
	)
	flags := func(what string) *flag.FlagSet {
		f := flag.NewFlagSet(what, flag.ContinueOnError)
		f.SetOutput(stderr)
		return f
	}
	switch command {
	case "status":
		call = statusOf
		f := flags("status")
		f.BoolVar(&asJSON, "json", false,
			"print the status as JSON, as the API sends it")
		if err := f.Parse(rest); err != nil {
			return 2 // the help was printed, or the flag is not known
		}
		rest = f.Args()
	case "up":
		call = upOf
	case "down":
		call = downOf
	case "key":
		call = statusOf
		base64 := false
		print = func(w io.Writer, what answer) error {
			return printKey(w, what, base64)
		}
		f := flags("key")
		f.BoolVar(&base64, "base64", false,
			"print the key as base64, as the tools of WireGuard do")
		if err := f.Parse(rest); err != nil {
			return 2
		}
		rest = f.Args()
	case "peer":
		var ok bool
		call, asJSON, rest, ok = peerCommand(rest, flags, stderr)
		if !ok {
			return 2
		}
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

	what, err := call(client, ctx)
	if err != nil {
		return failed(stderr, err)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(what); err != nil {
			return failed(stderr, err)
		}
		return 0
	}
	if print == nil {
		print = printAnswer
	}
	if err := print(stdout, what); err != nil {
		return failed(stderr, err)
	}
	return 0
}

// statusOf, upOf and downOf are requests of the API as the CLI calls
// them: each gives what the server answered.
func statusOf(c *api.Client, ctx context.Context) (answer, error) {
	return c.Status(ctx)
}

func upOf(c *api.Client, ctx context.Context) (answer, error) {
	return c.Up(ctx)
}

func downOf(c *api.Client, ctx context.Context) (answer, error) {
	return c.Down(ctx)
}

// peerCommand is the command after "peer": list, add or remove. It returns
// what the command asks of the server, whether the answer is printed as
// JSON, the arguments that are left, and whether the command is one.
// When it is not, it says so on stderr, with the usage.
func peerCommand(args []string, flags func(string) *flag.FlagSet,
	stderr io.Writer) (call func(*api.Client, context.Context) (answer,
	error), asJSON bool, rest []string, ok bool) {
	if len(args) == 0 {
		fmt.Fprintf(stderr, "%s: peer takes a command: list, add or remove\n\n", name)
		usage(stderr)
		return nil, false, nil, false
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "list":
		call = func(c *api.Client, ctx context.Context) (answer, error) {
			return c.Peers(ctx)
		}
		f := flags("peer list")
		f.BoolVar(&asJSON, "json", false,
			"print the peers as JSON, as the API sends them")
		if err := f.Parse(args); err != nil {
			return nil, false, nil, false
		}
		return call, asJSON, f.Args(), true
	case "add":
		if len(args) < 2 || len(args) > 3 {
			fmt.Fprintf(stderr, "%s: peer add takes the public key of the "+
				"peer, its address in the tunnel, and where the peer is "+
				"reached, as \"address:port\". A hub leaves the last one "+
				"out: a client reaches the hub, not the other way round. "+
				"Got %d arguments\n\n", name, len(args))
			usage(stderr)
			return nil, false, nil, false
		}
		peer := api.PeerConfig{PublicKey: args[0], Address: args[1]}
		if len(args) == 3 {
			peer.Endpoint = args[2]
		}
		call = func(c *api.Client, ctx context.Context) (answer, error) {
			return c.AddPeer(ctx, peer)
		}
		return call, false, nil, true
	case "remove":
		if len(args) != 1 {
			fmt.Fprintf(stderr, "%s: peer remove takes the public key of "+
				"the peer, and got %d arguments\n\n", name, len(args))
			usage(stderr)
			return nil, false, nil, false
		}
		publicKey := args[0]
		call = func(c *api.Client, ctx context.Context) (answer, error) {
			return c.RemovePeer(ctx, publicKey)
		}
		return call, false, nil, true
	}
	fmt.Fprintf(stderr, "%s: %q is not a command of \"peer\"\n\n", name, sub)
	usage(stderr)
	return nil, false, nil, false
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

// printAnswer prints what the server said as text: a status as "status"
// does, the list of the peers as "peer list" does.
func printAnswer(w io.Writer, what answer) error {
	switch said := what.(type) {
	case api.Status:
		printStatus(w, said)
		return nil
	case []api.PeerStatus:
		printPeers(w, said)
		return nil
	}
	return fmt.Errorf("the server answered something that is not known: %T", what)
}

// printStatus prints the status as text for an administrator.
func printStatus(w io.Writer, st api.Status) {
	state := st.State
	if st.Busy {
		state += " (the server is bringing the adapter up or down)"
	}
	port := ""
	if st.UDPPort != 0 {
		port = fmt.Sprint(st.UDPPort)
	}
	fmt.Fprintf(w, "State:    %s\n", state)
	fmt.Fprintf(w, "Adapter:  %s\n", text(st.Adapter))
	fmt.Fprintf(w, "Role:     %s\n", text(st.Role))
	fmt.Fprintf(w, "Address:  %s\n", text(st.Address))
	fmt.Fprintf(w, "Routes:   %s\n", text(strings.Join(st.Routes, ", ")))
	mtu := ""
	if st.MTU != 0 {
		mtu = fmt.Sprint(st.MTU)
	}
	fmt.Fprintf(w, "MTU:      %s\n", text(mtu))
	fmt.Fprintf(w, "Key:      %s\n", text(st.PublicKey))
	fmt.Fprintf(w, "UDP port: %s\n", text(port))
	if len(st.Peers) == 0 {
		fmt.Fprint(w, "Peers:    (none)\n")
	} else {
		fmt.Fprintf(w, "Peers:    %d\n", len(st.Peers))
	}
	printPeers(w, st.Peers)
	if st.Warning != "" {
		fmt.Fprintf(w, "Warning:  %s\n", st.Warning)
	}
	if st.Error != "" {
		fmt.Fprintf(w, "Error:    %s\n", st.Error)
	}
	fmt.Fprintf(w, "Version:  %s\n", st.Version)
}

// printPeers prints each peer with what the server knows of it.
func printPeers(w io.Writer, peers []api.PeerStatus) {
	for _, p := range peers {
		address := p.Address
		if address == "" {
			address = "(unknown)"
		}
		fmt.Fprintf(w, "Peer %s:\n", address)
		fmt.Fprintf(w, "  Key:        %s\n", text(p.PublicKey))
		fmt.Fprintf(w, "  Endpoint:   %s\n", text(p.Endpoint))
		fmt.Fprintf(w, "  Handshake:  %s\n", ago(p.LastHandshake))
		fmt.Fprintf(w, "  Sent:       %s\n", size(p.TxBytes))
		fmt.Fprintf(w, "  Received:   %s\n", size(p.RxBytes))
	}
}

// printKey prints the public key of this machine, which the hub needs of
// a client, and a client of its hub. It is the public key: the private
// one is in nothing the server says.
func printKey(w io.Writer, what answer, base64 bool) error {
	st := what.(api.Status)
	if st.PublicKey == "" {
		why := "the server has no public key"
		if st.Error != "" {
			why += ". The server says: " + st.Error
		}
		return errors.New(why)
	}
	k, err := key.Parse(st.PublicKey)
	if err != nil {
		return fmt.Errorf("the server sent no public key: %w", err)
	}
	if base64 {
		fmt.Fprintln(w, k.Base64())
	} else {
		fmt.Fprintln(w, k)
	}
	return nil
}

// ago is when the last handshake was, in words, from the time that the
// server sent (RFC 3339). A time that is a day or more ago is printed as
// it is: then the tunnel is down, and the administrator wants to know
// when it went down.
func ago(at string) string {
	if at == "" {
		return "(none)"
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return at
	}
	since := time.Since(t)
	if since < 0 {
		since = 0
	}
	switch {
	case since < time.Minute:
		return fmt.Sprintf("%ds ago", int(since.Seconds()))
	case since < time.Hour:
		return fmt.Sprintf("%dm ago", int(since.Minutes()))
	case since < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(since.Hours()))
	}
	return at
}

// size is how many bytes went over the tunnel, in a size an administrator
// reads at once.
func size(n uint64) string {
	var (
		f      float64
		suffix string
	)
	const k = 1024
	switch {
	case n < k:
		return fmt.Sprintf("%d B", n)
	case n < k*k:
		f, suffix = float64(n)/k, "kB"
	case n < k*k*k:
		f, suffix = float64(n)/(k*k), "MB"
	default:
		f, suffix = float64(n)/(k*k*k), "GB"
	}
	return fmt.Sprintf("%.1f %s", f, suffix)
}

// text is s, or a word that says that there is nothing.
func text(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: tuntap-cli <command>

  status [-json]        show the state of the tunnel
  up                    bring the adapter up
  down                  take the adapter down
  key [-base64]         print the public key of this machine
  peer list [-json]     list the peers
  peer add <public-key> <address> [<endpoint>]
                        make another machine a peer. The endpoint is
                        where it is reached, as "address:port"; a hub
                        leaves it out, as a client reaches the hub
  peer remove <public-key>
                        take a peer away
  version               print the version

The CLI needs administrator rights, like everything that opens the local
socket of the server.`)
	fmt.Fprintln(w)
}
