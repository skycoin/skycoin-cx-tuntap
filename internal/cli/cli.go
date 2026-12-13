// Package cli is the command-line client of the server's local API: the
// commands of tuntap, their parser and their printers. It never touches
// the adapter or the state folder itself.
//
//	status [-json]        show the state of the tunnel
//	up                    bring the adapter up
//	down                  take the adapter down
//	key [-base64]         print the public key of this machine
//	peer list [-json]     list the peers
//	peer add <public-key> <address>[,<address of the other family>] [<endpoint>]
//	peer remove <public-key>
//	allow list [-json]    list the rules that let traffic pass
//	allow add <rule>
//	allow remove <rule>
//	deny list [-json]     list the rules that drop traffic
//	deny add <rule>
//	deny remove <rule>
//	conns [-json]         show what passed and what was dropped
//	cx list [-json]       list the CX instances and their state
//	cx files [-json]      list the .cx files that an instance can run
//	cx add [-autostart] [-restart <policy>] [-memory <size>]
//	                 [-enable <libraries>] [-events <kinds>]
//	                 [-control <words>] [-remote <addresses>]
//	                 <name> <file.cx> [arguments]
//	cx start | stop | restart <name>
//	cx logs [-lines N] [-json] <name>
//	cx run [-memory <size>] [-enable <libraries>] [-events <kinds>]
//	                 [-control <words>] <file.cx> [arguments]
//	cx remove <name>
//	cx open <name> <address|any> [address ...]
//	cx close <name> [address ...]
//	cx remote [-port N] [-lines N] [-json] <address>
//	                 list | start <name> | stop <name> | restart <name> | logs <name>
//	version               print the version
//	service start         start the service, when it does not run
//	sign-in [on|off]      say whether tuntap opens at sign-in, or turn that
//	                      on or off
//	kill-switch [on|off]  say whether the kill switch is on, or turn it on
//	                      or off
//
// It needs administrator rights: only administrators can open the local
// socket of the server (playbook, section 5.4).
//
// tuntap runs the commands from a terminal (Command), and the window runs
// the same code under its tabs (Run): what the window does there, the
// terminal does in the same words.
//
// Most commands ask the service through its socket. Two do not, because they
// are for when there is no service to ask: "service start" starts it, and
// "sign-in" is a task of the Task Scheduler of the machine. They are the
// local commands.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/svc"
	"github.com/skycoin/tuntap/internal/version"
)

// name is how the program names itself in what it says.
const name = "tuntap"

// What the local commands do. A test stands in for each, so that no test
// starts a service or asks the Task Scheduler of the runner.
var (
	startService    = svc.StartService
	signInInstalled = svc.SignInInstalled
	setSignIn       = svc.SetSignIn
)

// dial connects to the server, as a command of the terminal does. A test
// replaces it.
var dial = ipc.DialContext

// timeout is how long a command waits for the server. "up" can take a while:
// after a boot, Windows needs time before the adapter is there.
var timeout = time.Minute

// Command runs a command of the terminal: it reaches the server through the
// local socket, and waits timeout for it. A local command needs no server,
// and none is asked. It returns the exit code: 0 when all went well, 1 for an
// error, 2 for a command that does not work.
func Command(args []string, stdout, stderr io.Writer) int {
	p, code := prepare(args, stdout, stderr)
	if p == nil {
		return code
	}
	if p.local != nil {
		return execute(context.Background(), nil, timeout, p, stdout, stderr)
	}
	client := api.NewClient(dial)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return execute(ctx, client, timeout, p, stdout, stderr)
}

// Run runs a command against the server that client reaches. It is the
// command line of the window: the same commands, with the same answers. A
// local command does not use client. wait is how long the server may take,
// and is said when it does not answer in that time. The exit code is as of
// Command.
func Run(ctx context.Context, client *api.Client, wait time.Duration,
	args []string, stdout, stderr io.Writer) int {
	command, code := Parse(args, stdout, stderr)
	if command == nil {
		return code
	}
	return command.Run(ctx, client, wait, stdout, stderr)
}

// Parsed is a command that is read and not yet run.
type Parsed struct {
	p *plan
}

// Parse reads the command in args, and runs nothing: nothing is asked of
// the server or of the machine. It returns the command, for Run to run.
// It returns nil, with the exit code, for what there is nothing to run
// of: "help" and "version", which are answered on stdout here (the code
// 0), and what is no command, which is said on stderr with the usage (the
// code 2).
//
// The window reads a command with it before it asks the administrator
// whether a change is made: what is no command is answered as in a
// terminal, and is not asked about.
func Parse(args []string, stdout, stderr io.Writer) (*Parsed, int) {
	p, code := prepare(args, stdout, stderr)
	if p == nil {
		return nil, code
	}
	return &Parsed{p: p}, 0
}

// Run runs the command that Parse read against the server that client
// reaches, and prints what it said. The rest is as of the function Run.
func (c *Parsed) Run(ctx context.Context, client *api.Client, wait time.Duration,
	stdout, stderr io.Writer) int {
	return execute(ctx, client, wait, c.p, stdout, stderr)
}

// plan is a command that is parsed and not run.
type plan struct {
	// call is what the command asks of the server, and print how what the
	// server said is printed as text. print is nil for what is printed as
	// every answer is: a status as the text of "status", the peers as a
	// list.
	call func(*api.Client, context.Context) (answer, error)
	// local is what a local command does. It is set instead of call.
	local  func() (answer, error)
	print  func(io.Writer, answer) error
	asJSON bool
	rest   []string // the arguments that are left; a command takes none
}

// prepare reads the command in args. It returns the plan, or nil and the
// exit code: "help" and "version" are done here, and a command that does
// not work says so on stderr, with the usage.
func prepare(args []string, stdout, stderr io.Writer) (*plan, int) {
	if len(args) == 0 {
		usage(stderr)
		return nil, 2
	}

	command, rest := args[0], args[1:]

	switch command {
	case "help", "-h", "--help":
		usage(stdout)
		return nil, 0
	case "version", "-v", "--version":
		if len(rest) != 0 {
			fmt.Fprintf(stderr, "%s: version takes no argument %q\n\n", name, rest[0])
			usage(stderr)
			return nil, 2
		}
		fmt.Fprintln(stdout, name, version.Version)
		return nil, 0
	}

	// What the command asks of the server, and how what the server said
	// is printed as text. print is nil for what is printed as every
	// answer is: a status as the text of "status", the peers as a list.
	var (
		call   func(*api.Client, context.Context) (answer, error)
		local  func() (answer, error)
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
			return nil, 2 // the help was printed, or the flag is not known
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
			return nil, 2
		}
		rest = f.Args()
	case "peer":
		var ok bool
		call, asJSON, rest, ok = peerCommand(rest, flags, stderr)
		if !ok {
			return nil, 2
		}
	case "allow", "deny":
		var ok bool
		call, asJSON, rest, ok = listCommand(api.List(command), rest, flags, stderr)
		if !ok {
			return nil, 2
		}
	case "cx":
		var ok bool
		call, asJSON, rest, ok = cxCommand(rest, flags, stderr)
		if !ok {
			return nil, 2
		}
	case "service":
		// "service" alone is the service itself, which Windows starts
		// (package server). Here it has "start" after it.
		if len(rest) != 1 || rest[0] != "start" {
			fmt.Fprintf(stderr, "%s: service takes start, as \"service "+
				"start\". Got %d words after it\n\n", name, len(rest))
			usage(stderr)
			return nil, 2
		}
		local = serviceStart
		rest = nil
	case "sign-in":
		local, rest = signInCommand(rest, stderr)
		if local == nil {
			usage(stderr)
			return nil, 2
		}
	case "kill-switch":
		if call = killSwitchCommand(rest, stderr); call == nil {
			usage(stderr)
			return nil, 2
		}
		rest = nil
	case "conns":
		call = connsOf
		f := flags("conns")
		f.BoolVar(&asJSON, "json", false,
			"print the connections as JSON, as the API sends them")
		if err := f.Parse(rest); err != nil {
			return nil, 2
		}
		rest = f.Args()
	default:
		fmt.Fprintf(stderr, "%s: %q is not a command\n\n", name, command)
		usage(stderr)
		return nil, 2
	}
	if len(rest) != 0 {
		fmt.Fprintf(stderr, "%s: %s takes no argument %q\n\n",
			name, command, rest[0])
		usage(stderr)
		return nil, 2
	}

	return &plan{call: call, local: local, print: print, asJSON: asJSON,
		rest: rest}, 0
}

// execute runs the plan against the server, and prints what it said.
func execute(ctx context.Context, client *api.Client, wait time.Duration,
	p *plan, stdout, stderr io.Writer) int {
	call := p.call
	if p.local != nil {
		call = func(*api.Client, context.Context) (answer, error) {
			return p.local()
		}
	}
	what, err := call(client, ctx)
	if err != nil {
		return failed(stderr, err, wait)
	}
	if p.asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(what); err != nil {
			return failed(stderr, err, wait)
		}
		return 0
	}
	print := p.print
	if print == nil {
		print = printAnswer
	}
	if err := print(stdout, what); err != nil {
		return failed(stderr, err, wait)
	}
	return 0
}

// answer is what the server said to a request: a status, the list of the
// peers, the rules of a list, the connection table, the CX instances, the
// files of the CX programs, one of the instances, or what one of them
// printed.
type answer any

// statusOf, upOf, downOf and connsOf are requests of the API as a command of
// the terminal calls them: each gives what the server answered.
func statusOf(c *api.Client, ctx context.Context) (answer, error) {
	return c.Status(ctx)
}

func connsOf(c *api.Client, ctx context.Context) (answer, error) {
	return c.Conns(ctx)
}

func upOf(c *api.Client, ctx context.Context) (answer, error) {
	return c.Up(ctx)
}

func downOf(c *api.Client, ctx context.Context) (answer, error) {
	return c.Down(ctx)
}

// sentence is what a local command answers: one sentence, printed as it is.
type sentence string

// What "kill-switch" says (M6).
const (
	killIsOff = "The kill switch is off."
	killIsOn  = "The kill switch is on: when the tunnel goes down by itself, " +
		"nothing leaves this machine until it is up again."
	killIsIdle = "The kill switch is on, and does nothing until the tunnel is in " +
		"full-tunnel mode: put 0.0.0.0/0 in \"routes\" in config.json, and " +
		"\"tuntap up\"."
	killFreed = "The kill switch is off, and the rules of the network lock are " +
		"taken off. The service does not run."
)

// turnOffWithoutService is what "kill-switch off" does when the service
// does not run: the rules of the lock would keep the machine without a
// network until it does.
var turnOffWithoutService = svc.TurnKillSwitchOff

// killSwitchCommand is the command "kill-switch", with the words after it.
// Without them it says whether the kill switch is on; "on" and "off" turn
// that. It returns what the command asks of the server, and nil when the
// words after it do not work (they are said on stderr).
func killSwitchCommand(rest []string, stderr io.Writer) func(*api.Client, context.Context) (answer, error) {
	switch {
	case len(rest) == 0:
		return func(c *api.Client, ctx context.Context) (answer, error) {
			st, err := c.Status(ctx)
			if err != nil {
				return nil, err
			}
			switch {
			case !st.KillSwitch:
				return sentence(killIsOff), nil
			case !st.FullTunnel:
				return sentence(killIsIdle), nil
			}
			return sentence(killIsOn), nil
		}
	case len(rest) == 1 && (rest[0] == "on" || rest[0] == "off"):
		on := rest[0] == "on"
		return func(c *api.Client, ctx context.Context) (answer, error) {
			if _, err := c.SetKillSwitch(ctx, on); err != nil {
				if on || !errors.Is(err, ipc.ErrNotRunning) {
					return nil, err
				}
				if err := turnOffWithoutService(); err != nil {
					return nil, err
				}
				return sentence(killFreed), nil
			}
			if on {
				return sentence(killIsOn), nil
			}
			return sentence(killIsOff), nil
		}
	}
	fmt.Fprintf(stderr, "%s: kill-switch takes \"on\" or \"off\", or nothing to "+
		"say whether it is on\n", name)
	return nil
}

// serviceStart is the local command "service start": what the window does
// when the service is not running.
func serviceStart() (answer, error) {
	if err := startService(); err != nil {
		return nil, err
	}
	return sentence("The tuntap service is running."), nil
}

// signInCommand is the local command "sign-in", with the words after it.
// Without them it says whether tuntap opens at sign-in; "on" and "off" turn
// that. It returns what the command does, and the arguments that are left.
// When the words after it do not work, it says so on stderr and returns nil.
func signInCommand(rest []string, stderr io.Writer) (func() (answer, error),
	[]string) {
	switch {
	case len(rest) == 0:
		return func() (answer, error) {
			installed, err := signInInstalled()
			if err != nil {
				return nil, err
			}
			if installed {
				return sentence(signInOn), nil
			}
			return sentence(signInOff), nil
		}, nil
	case len(rest) == 1 && (rest[0] == "on" || rest[0] == "off"):
		on := rest[0] == "on"
		return func() (answer, error) {
			if err := setSignIn(on); err != nil {
				return nil, err
			}
			if on {
				return sentence(signInOn), nil
			}
			return sentence(signInOff), nil
		}, nil
	}
	fmt.Fprintf(stderr, "%s: sign-in takes \"on\" or \"off\", or nothing to "+
		"say whether tuntap opens at sign-in. Got %d words after it\n\n",
		name, len(rest))
	return nil, nil
}

// What "sign-in" says.
const (
	signInOn  = "tuntap opens at sign-in."
	signInOff = "tuntap does not open at sign-in."
)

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
				"A machine with two addresses gives both, with a comma. "+
				"Got %d arguments\n\n", name, len(args))
			usage(stderr)
			return nil, false, nil, false
		}
		peer, ok := peerOfArgs(args, stderr, name)
		if !ok {
			return nil, false, nil, false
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

// listCommand is the command after "allow" or "deny": list, add or
// remove, for that list of the filter. It returns what the command asks of
// the server, whether the answer is printed as JSON, the arguments that
// are left, and whether the command is one. When it is not, it says so on
// stderr, with the usage.
func listCommand(list api.List, args []string,
	flags func(string) *flag.FlagSet, stderr io.Writer) (
	call func(*api.Client, context.Context) (answer, error), asJSON bool,
	rest []string, ok bool) {
	if len(args) == 0 {
		fmt.Fprintf(stderr, "%s: %s takes a command: list, add or remove\n\n",
			name, list)
		usage(stderr)
		return nil, false, nil, false
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "list":
		call = func(c *api.Client, ctx context.Context) (answer, error) {
			rules, err := c.Rules(ctx, list)
			if err != nil || asJSON {
				return rules, err // as JSON: the rules, as the API sends them
			}
			// On a hub the lists say more than the rules show (S6-05):
			// what the clients reach, and which clients use the hub. The
			// status has what is needed to say it. When it cannot be
			// read, the rules are printed as on every machine.
			st, err := c.Status(ctx)
			if err != nil || st.Role != roleHub {
				return rules, nil
			}
			return hubLists{rules: rules, status: st}, nil
		}
		f := flags(string(list) + " list")
		f.BoolVar(&asJSON, "json", false,
			"print the rules as JSON, as the API sends them")
		if err := f.Parse(args); err != nil {
			return nil, false, nil, false
		}
		return call, asJSON, f.Args(), true
	case "add", "remove":
		if len(args) == 0 || len(args) > 3 {
			fmt.Fprintf(stderr, "%s: %s %s takes one rule: an address, "+
				"\"10.10.0.1\", or a network, \"10.10.0.0/24\", with a "+
				"protocol and a port when they are wanted, "+
				"\"10.0.0.0/8 tcp 443\". Got %d arguments\n\n", name, list,
				sub, len(args))
			usage(stderr)
			return nil, false, nil, false
		}
		// A rule is one to three words, which a shell gives apart, as the
		// playbook writes it: "10.0.0.0/8 tcp 443". Quoted, it is one.
		rule := strings.Join(args, " ")
		call = func(c *api.Client, ctx context.Context) (answer, error) {
			if sub == "add" {
				return c.AddRule(ctx, list, rule)
			}
			return c.RemoveRule(ctx, list, rule)
		}
		return call, false, nil, true
	}
	fmt.Fprintf(stderr, "%s: %q is not a command of %q\n\n", name, sub, list)
	usage(stderr)
	return nil, false, nil, false
}

// failed prints err in words that say what to do, and returns 1. wait is
// how long the server had, for when it did not answer in that time.
func failed(stderr io.Writer, err error, wait time.Duration) int {
	fmt.Fprintf(stderr, "%s: %s\n", name, explain(err, wait))
	return 1
}

// explain says an error of the server in words.
func explain(err error, wait time.Duration) string {
	var apiErr *api.Error
	switch {
	case errors.Is(err, ipc.ErrNotRunning):
		return `The tuntap service is not running. ` +
			`Start it with "net start tuntap".`
	case errors.Is(err, ipc.ErrDenied):
		return `Access is denied. Only an administrator can control tuntap: ` +
			`start the command prompt with "Run as administrator".`
	case errors.Is(err, ipc.ErrUnsupported), errors.Is(err, svc.ErrUnsupported):
		return "tuntap does not run on this system yet: " +
			"macOS comes with M7 and Linux with M9."
	case errors.Is(err, svc.ErrNotInstalled):
		return `The tuntap service is not installed on this machine. ` +
			`Install it with "tuntap install".`
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Sprintf("The server did not answer in %v.", wait)
	case errors.As(err, &apiErr):
		return apiErr.Message
	}
	return err.Error()
}

// printAnswer prints what the server said as text: a status as "status"
// does, the list of the peers as "peer list" does, the rules of a list as
// "allow list" and "deny list" do, the connection table as "conns" does,
// the CX instances as "cx list" does, the .cx files as "cx files" does, one
// of the instances as "cx start" does, and what one of them printed as
// "cx logs" does.

func printAnswer(w io.Writer, what answer) error {
	if text, ok := what.(sentence); ok {
		fmt.Fprintln(w, text)
		return nil
	}
	switch said := what.(type) {
	case api.Status:
		printStatus(w, said)
		return nil
	case []api.PeerStatus:
		printPeers(w, said)
		return nil
	case []string:
		printRules(w, said)
		return nil
	case hubLists:
		printRules(w, said.rules)
		return printHub(w, said.status)
	case []api.Conn:
		return printConns(w, said)
	case []api.CXStatus:
		printCXList(w, said)
		return nil
	case cxFiles:
		printCXFiles(w, said)
		return nil
	case api.CXStatus:
		printCXStatus(w, said)
		return nil
	case logLines:
		printCXLogs(w, said)
		return nil
	case api.CXRemoteAnswer:
		printCXRemote(w, said)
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
	if second := secondOf(st.Address4, st.Address6); second != "" {
		fmt.Fprintf(w, "Also:     %s\n", second)
	}
	fmt.Fprintf(w, "Routes:   %s\n", text(strings.Join(st.Routes, ", ")))
	mtu := ""
	if st.MTU != 0 {
		mtu = fmt.Sprint(st.MTU)
	}
	fmt.Fprintf(w, "MTU:      %s\n", text(mtu))
	switch {
	case st.Transport == "none":
		// The adapter of this machine ends in the program (M-Fixing, part
		// 1): there is no tunnel between machines, and so no key and no
		// port.
		fmt.Fprint(w, "Tunnel:   none (the adapter ends in this program)\n")
	case st.Transport == "ssh":
		// The transport on SSH has a TCP port, and only where it
		// listens: on a hub. A client dials its hub.
		fmt.Fprintf(w, "Key:      %s\n", text(st.PublicKey))
		tcp := ""
		if st.TCPPort != 0 {
			tcp = fmt.Sprint(st.TCPPort)
		}
		fmt.Fprint(w, "Tunnel:   over SSH (TCP)\n")
		fmt.Fprintf(w, "TCP port: %s\n", text(tcp))
	default:
		fmt.Fprintf(w, "Key:      %s\n", text(st.PublicKey))
		fmt.Fprintf(w, "UDP port: %s\n", text(port))
	}
	if len(st.Peers) == 0 {
		fmt.Fprint(w, "Peers:    (none)\n")
	} else {
		fmt.Fprintf(w, "Peers:    %d\n", len(st.Peers))
	}
	printPeers(w, st.Peers)
	if st.Filter.Default == "" {
		fmt.Fprint(w, "Filter:   (none)\n") // config.json could not be read
	} else {
		fmt.Fprintf(w, "Filter:   default %s\n", st.Filter.Default)
	}
	printRuleList(w, "Allow:    ", st.Filter.Allow)
	printRuleList(w, "Deny:     ", st.Filter.Deny)
	// What full-tunnel mode adds (M6): said when any of it is set.
	if st.FullTunnel || st.KillSwitch || len(st.DNS) > 0 || st.LockError != "" {
		fmt.Fprintf(w, "Full tunnel: %s\n", onOrOff(st.FullTunnel))
		fmt.Fprintf(w, "Kill switch: %s\n", onOrOff(st.KillSwitch))
		lock := onOrOff(st.Lock)
		if st.LockError != "" {
			lock += ", but: " + st.LockError
		}
		fmt.Fprintf(w, "Lock:        %s\n", lock)
		fmt.Fprintf(w, "DNS:         %s\n", text(strings.Join(st.DNS, ", ")))
	}
	if st.Warning != "" {
		fmt.Fprintf(w, "Warning:  %s\n", st.Warning)
	}
	if st.Error != "" {
		fmt.Fprintf(w, "Error:    %s\n", st.Error)
	}
	fmt.Fprintf(w, "Version:  %s\n", st.Version)
}

// onOrOff says a setting of the status as "on" or "off".
func onOrOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// secondOf is the second address of a machine as "status" gives it: in
// "address4" or in "address6". "" when it has none.
func secondOf(address4, address6 string) string {
	if address4 != "" {
		return address4
	}
	return address6
}

// printPeers prints each peer with what the server knows of it.
func printPeers(w io.Writer, peers []api.PeerStatus) {
	for _, p := range peers {
		address := p.Address
		if address == "" {
			address = "(unknown)"
		}
		if second := secondOf(p.Address4, p.Address6); second != "" {
			address += ", " + second
		}
		fmt.Fprintf(w, "Peer %s:\n", address)
		fmt.Fprintf(w, "  Key:        %s\n", text(p.PublicKey))
		fmt.Fprintf(w, "  Endpoint:   %s\n", text(p.Endpoint))
		fmt.Fprintf(w, "  Handshake:  %s\n", ago(p.LastHandshake))
		fmt.Fprintf(w, "  Online:     %s\n", map[bool]string{true: "yes", false: "no"}[p.Online])
		if len(p.Use) > 0 { // a client of this hub (S6-05)
			fmt.Fprintf(w, "  Forwarded:  %s\n", usesHub(p.Use))
			fmt.Fprintf(w, "  Hub itself: %s\n", reachesHub(p.Use))
		}
		fmt.Fprintf(w, "  Sent:       %s\n", size(p.TxBytes))
		fmt.Fprintf(w, "  Received:   %s\n", size(p.RxBytes))
	}
}

// printRules prints each rule of a list on its own line, as it is kept: a
// network, so "10.10.0.1/32" for one machine.
func printRules(w io.Writer, rules []string) {
	if len(rules) == 0 {
		fmt.Fprint(w, "(none)\n")
		return
	}
	for _, rule := range rules {
		fmt.Fprintln(w, rule)
	}
}

// roleHub is the role of a hub, as the status says it.
const roleHub = "hub"

// hubLists is what "allow list" and "deny list" answer on a hub: the rules
// of the list, as on every machine, and the status, for what the lists of
// a hub say (printHub).
type hubLists struct {
	rules  []string
	status api.Status
}

// printHub prints what the lists of a hub say (S6-05). They say two
// things: what the clients may reach through the hub, and which clients
// may use it: for which the hub forwards. With each client it says
// whether it is online now. "May use" and "online" are two things: a
// client that may use the hub can be away.
func printHub(w io.Writer, st api.Status) error {
	fmt.Fprint(w, "\nThis machine is a hub. Its lists say what its clients may reach, and\n"+
		"which clients may use it.\n")

	fmt.Fprint(w, "\nWhat the clients may reach through the hub:\n")
	def := "deny: an address in neither list is not reached"
	if st.Filter.Default == "allow" {
		def = "allow: an address in neither list is reached"
	}
	fmt.Fprintf(w, "  Default:  %s\n", def)
	fmt.Fprintf(w, "  Allow:    %s\n", text(strings.Join(st.Filter.Allow, ", ")))
	fmt.Fprintf(w, "  Deny:     %s\n", text(strings.Join(st.Filter.Deny, ", ")))
	fmt.Fprint(w, "  The deny list wins over the allow list.\n")

	online := 0
	for _, p := range st.Peers {
		if p.Online {
			online++
		}
	}
	fmt.Fprintf(w, "\nWhich clients may use the hub (%d of %d online now):\n", online, len(st.Peers))
	if len(st.Peers) == 0 {
		fmt.Fprint(w, "  (none)\n")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  Client\tNow\tMay use the hub\tMay reach the hub itself\tHandshake")
	for _, p := range st.Peers {
		address := p.Address
		if address == "" {
			address = "(unknown)"
		}
		if second := secondOf(p.Address4, p.Address6); second != "" {
			address += ", " + second
		}
		now := "offline"
		if p.Online {
			now = "online"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", address, now,
			text(usesHub(p.Use)), text(reachesHub(p.Use)), ago(p.LastHandshake))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprint(w, "\nA client that the deny list names is forwarded nothing. A client is\n"+
		"online when it made a handshake in the last 3 minutes.\n")
	return nil
}

// usesHub says whether the hub forwards for a client: "yes", or "no" with
// the rule of the deny list that names it. A client with two addresses of
// which one is named is said address by address.
func usesHub(use []api.PeerUse) string {
	return perAddress(use, func(u api.PeerUse) (string, string) {
		if u.Forwarded {
			return "yes", ""
		}
		return "no: deny", u.DeniedBy
	})
}

// reachesHub says whether a client reaches the hub itself, and what in
// the lists says so.
func reachesHub(use []api.PeerUse) string {
	return perAddress(use, func(u api.PeerUse) (string, string) {
		word := "no"
		if u.Hub {
			word = "yes"
		}
		if u.Rule == "" {
			return word + ": the default", ""
		}
		return word + ": " + u.By, u.Rule
	})
}

// perAddress is what say gives for the addresses of a client: what is
// said, and the rule that says it. When the same is said of each address
// it is printed once, with the rules after it; else for each address,
// with the address before it.
func perAddress(use []api.PeerUse, say func(api.PeerUse) (what, rule string)) string {
	if len(use) == 0 {
		return ""
	}
	first, _ := say(use[0])
	same := true
	var rules []string
	for _, u := range use {
		what, rule := say(u)
		same = same && what == first
		if rule != "" && !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	if same {
		return strings.TrimSpace(first + " " + strings.Join(rules, ", "))
	}
	parts := make([]string, 0, len(use))
	for _, u := range use {
		what, rule := say(u)
		parts = append(parts, strings.TrimSpace(u.Address+" "+what+" "+rule))
	}
	return strings.Join(parts, "; ")
}

// printRuleList prints how many rules a list of the status has, and each
// rule under it.
func printRuleList(w io.Writer, label string, rules []string) {
	if len(rules) == 0 {
		fmt.Fprintf(w, "%s(none)\n", label)
		return
	}
	fmt.Fprintf(w, "%s%d\n", label, len(rules))
	for _, rule := range rules {
		fmt.Fprintf(w, "  %s\n", rule)
	}
}

// printConns prints the connection table, the entry seen last first.
func printConns(w io.Writer, conns []api.Conn) error {
	if len(conns) == 0 {
		fmt.Fprint(w, "Connections: (none)\n")
		return nil
	}
	fmt.Fprintf(w, "Connections: %d\n", len(conns))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "Verdict\tDir\tProtocol\tSource\tDestination\t"+
		"First seen\tLast seen\tPackets\tBytes")
	for _, c := range conns {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			c.Verdict, c.Direction, protocolOf(c),
			endPoint(c.Src, c.SrcPort), endPoint(c.Dst, c.DstPort),
			ago(c.FirstSeen), ago(c.LastSeen), c.Packets, size(c.Bytes))
	}
	return tw.Flush()
}

// protocolOf is what an entry says of its protocol, with what makes its
// packets what they are: the type of a message of ICMP, or that they are
// fragments.
func protocolOf(c api.Conn) string {
	p := c.Protocol
	if c.ICMP != "" {
		p += " " + c.ICMP
	}
	if c.Fragment {
		p += " fragment"
	}
	return p
}

// peerOfArgs is the peer that "peer add" was given: the public key, the
// addresses (one, or two with a comma: the second is of the other family
// than the first, R6-02), and where the peer is reached.
func peerOfArgs(args []string, stderr io.Writer, name string) (api.PeerConfig, bool) {
	peer := api.PeerConfig{PublicKey: args[0]}
	addresses := strings.Split(args[1], ",")
	if len(addresses) > 2 {
		fmt.Fprintf(stderr, "%s: a peer has one address in the tunnel, and "+
			"at most one more. Got %d: %s\n\n", name, len(addresses), args[1])
		usage(stderr)
		return peer, false
	}
	peer.Address = strings.TrimSpace(addresses[0])
	if len(addresses) == 2 {
		// The second goes under the key of its family.
		second, err := netip.ParseAddr(strings.TrimSpace(addresses[1]))
		if err != nil {
			fmt.Fprintf(stderr, "%s: the second address %q is not an IP "+
				"address\n\n", name, strings.TrimSpace(addresses[1]))
			usage(stderr)
			return peer, false
		}
		if second.Is4() {
			peer.Address4 = second.String()
		} else {
			peer.Address6 = second.String()
		}
	}
	if len(args) == 3 {
		peer.Endpoint = args[2]
	}
	return peer, true
}

// endPoint is an address with its port, when the protocol has one. An
// address of IPv6 is put in brackets, so that none of its ":" is read as
// the one before the port.
func endPoint(address string, port uint16) string {
	if port == 0 {
		return address
	}
	return net.JoinHostPort(address, strconv.Itoa(int(port)))
}

// printKey prints the public key of this machine, which the hub needs of
// a client, and a client of its hub. It is the public key: the private
// one is in nothing the server says.
func printKey(w io.Writer, what answer, base64 bool) error {
	st := what.(api.Status)
	if st.PublicKey == "" {
		why := "the server has no public key"
		if st.Transport == "none" {
			// The adapter of this machine ends in the program (M-Fixing,
			// part 1): no key is read, and none is made.
			why = "this machine has no key: config.json says \"transport\": \"none\", " +
				"and there is no tunnel between machines"
		} else if st.Error != "" {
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

// usage is what a command of the terminal is, for when one does not work.
func usage(w io.Writer) {
	fmt.Fprintf(w, "Usage: %s <command>\n\n", name)
	Usage(w)
	fmt.Fprintf(w, "%q says what else the program does.\n", name+" help")
}

// Usage prints every command of the terminal, with what it does. The usage
// of the whole program (package program) prints it after its own part.
func Usage(w io.Writer) {
	fmt.Fprint(w, `  status [-json]        show the state of the tunnel
  up                    bring the adapter up
  down                  take the adapter down
  key [-base64]         print the public key of this machine
  peer list [-json]     list the peers, with which are online now. On a
                        hub also, for each client, whether the hub
                        forwards for it and whether it may reach the hub
                        itself
  peer add <public-key> <address>[,<address of the other family>] [<endpoint>]
                        make another machine a peer. The endpoint is
                        where it is reached, as "address:port"; a hub
                        leaves it out, as a client reaches the hub. A
                        machine with two addresses in the tunnel gives
                        both, with a comma: 10.10.0.3,fd00::3
  peer remove <public-key>
                        take a peer away
  allow list [-json]    list the rules that let traffic pass. On a hub
                        also what the lists say there: what its clients
                        may reach, which clients may use it, and which
                        are online now
  allow add <rule>      let the traffic to an address or to a network
                        pass: "10.10.0.1" for one machine,
                        "10.10.0.0/24" for a network. With a protocol
                        and a port, the rule is for that alone: "10.0.0.0/8
                        tcp 443", or "0.0.0.0/0 udp 6881-6999" for a row
                        of ports. The rule is applied at once, and saved
                        in config.json
  allow remove <rule>   take a rule away
  deny list [-json]     list the rules that drop traffic. They win
                        over the allow list. On a hub as "allow list"
  deny add <rule>       drop the traffic to an address or to a network,
                        and with a protocol and a port that alone
  deny remove <rule>    take a rule away
  conns [-json]         show what passed and what was dropped: the
                        addresses, the ports, when it was seen
  cx list [-json]       list the CX instances: their state, the process
                        that runs each, and whether it starts with the
                        server
  cx files [-json]      list the .cx files that an instance can run: the
                        files in the folder of the CX programs
  cx add [-autostart] [-restart never|on-failure|always]
         [-memory <size>] [-enable <libraries>] [-events <kinds>]
         [-control <words>] [-remote <addresses>]
         <name> <file.cx> [arguments]
                        register a CX program as an instance, and save it
                        in config.json. The file is in the folder of the
                        CX programs. What comes after it is the program's.
                        It starts with "cx start", or with the server.
                        With -events the program is told of the tunnel,
                        as lines on its standard input: tunnel, peers
                        and conns, as "-events tunnel,peers". With
                        -control it may ask the server for what the
                        words say, with a line "@tuntap <command>" on
                        its standard output: status, lists, peers and
                        tunnel, as "-control status,lists". With -remote
                        the peers with these addresses in the tunnel may
                        start and stop it from their machine, as
                        "-remote 10.10.0.2", and every peer with
                        "-remote any": also a peer that is added later
  cx start <name>       start the process of an instance
  cx stop <name>        ask the process to end, and end it after five
                        seconds
  cx restart <name>     stop the instance and start it again
  cx logs [-lines N] [-json] <name>
                        show the last lines the program printed
  cx run [-memory <size>] [-enable <libraries>] [-events <kinds>]
         [-control <words>] <file.cx> [arguments]
                        start a CX program once. It is not saved in
                        config.json, and it is named after its file
  cx remove <name>      take an instance out of config.json. Its log
                        and its folder stay
  cx open <name> <address|any> [address ...]
                        let the peers with these addresses in the tunnel
                        start and stop the instance from their machine,
                        or every peer with "any": also a peer that is
                        added later. Nobody may until this, or "-remote"
                        of "cx add", says so
  cx close <name> [address ...]
                        take that away from these peers again, and from
                        everybody when no address is given
  cx remote [-port N] [-lines N] [-json] <address>
         list | start <name> | stop <name> | restart <name> | logs <name>
                        ask the machine with the address in the tunnel,
                        which is a peer of this one, for the instances
                        that it opened to this machine with "cx add
                        -remote": list them, start or stop one, or show
                        the last lines that one printed
  version               print the version
  service start         start the service, when it does not run
  sign-in [on|off]      say whether tuntap opens at sign-in, or turn that
                        on or off
  kill-switch [on|off]  say whether the kill switch is on, or turn it on
                        or off. On, nothing leaves this machine when the
                        tunnel goes down by itself, until it is up again

An address in neither list gets the default, which is "deny": nothing
passes through the tunnel until "allow add" says what may. A rule may say
a protocol, tcp, udp or icmp, and then a port, which is the one at the
other end of a connection: "tuntap deny add 0.0.0.0/0 tcp 80" drops plain
HTTP to every address. Deny wins over allow.

Full-tunnel mode (M6) is a default route in "routes" in config.json, as
0.0.0.0/0: then all traffic goes through the tunnel, the network lock stops
what would go around it, and the DNS servers of the adapter are "dns" there
(docs/BUILD.md).

Every command needs administrator rights, like everything that opens the
local socket of the service.`)
	fmt.Fprintln(w)
}
