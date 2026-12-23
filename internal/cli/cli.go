// Package cli is the command-line client of the server's local API: the
// commands of tuntap, their parser and their printers. It never touches
// the adapter or the state folder itself.
//
//	status [-json]        show the state of the adapter
//	up                    bring the adapter up
//	down                  take the adapter down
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
//	                 [-control <words>] <name> <file.cx> [arguments]
//	cx start | stop | restart <name>
//	cx logs [-lines N] [-json] <name>
//	cx run [-memory <size>] [-enable <libraries>] [-events <kinds>]
//	                 [-control <words>] <file.cx> [arguments]
//	cx remove <name>
//	version               print the version
//	service start         start the service, when it does not run
//	sign-in [on|off]      say whether tuntap opens at sign-in, or turn that
//	                      on or off
//	kill-switch [on|off]  say whether the kill switch is on, or turn it on
//	                      or off
//	capture [on|off]      say whether the traffic of the machine is
//	                      captured, or turn the capture on or off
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
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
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
	// every answer is: a status as the text of "status", the rules of a
	// list one on a line.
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
	// answer is: a status as the text of "status", the rules of a list
	// one on a line.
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
		// "service" alone is the service itself, which the system starts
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
	case "capture":
		if call = captureCommand(rest, stderr); call == nil {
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

// answer is what the server said to a request: a status, the rules of a
// list, the connection table, the CX instances, the files of the CX
// programs, one of the instances, or what one of them printed.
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
	killIsOn  = "The kill switch is on: when the adapter goes down by itself, " +
		"nothing leaves this machine until it is up again."
	killIsIdle = "The kill switch is on, and does nothing until the traffic of the " +
		"machine is captured: run \"tuntap capture on\", or put 0.0.0.0/0 in " +
		"\"routes\" in config.json and \"tuntap up\"."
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
			case !st.Capture:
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

// What "capture" says (M-Fixing, part 5).
const (
	captureIsOff = "The traffic of the machine is not captured: what its programs " +
		"send goes by the network card, and only what is sent to the network " +
		"of the adapter comes to tuntap."
	captureIsOn = "The traffic of the machine is captured: what its programs send " +
		"comes into the adapter, and what the lists let through goes on by " +
		"the network card."
	// captureCuts is said with capture on: what the network lock does
	// while it is on. The answer of this very command may not reach a
	// session from another machine: it ends with the lock.
	captureCuts = "Nothing comes into the machine from outside while it is on, so " +
		"a session from another machine ends there."
	// captureNothingLeaves is said with capture on, when the lists let
	// nothing out: with the default deny, no rule, and no instance that
	// decides, nothing the machine sends is passed on.
	captureNothingLeaves = "With the default \"deny\" of the lists, no rule and no " +
		"instance that decides, nothing leaves the machine."
	captureLeaves = "What the lists let through leaves by the network card."
)

// routedDNS are the DNS servers that have a route of one address, as
// "capture off" makes it (state.Config.RoutedDNS).
func routedDNS(st api.Status) []string {
	var servers []string
	for _, server := range st.DNS {
		if slices.Contains(st.Routes, server+"/32") || slices.Contains(st.Routes, server+"/128") {
			servers = append(servers, server)
		}
	}
	return servers
}

// captureCommand is the command "capture", with the words after it.
// Without them it says whether the traffic of the machine is captured;
// "on" and "off" turn that. It returns what the command asks of the
// server, and nil when the words after it do not work (they are said on
// stderr).
func captureCommand(rest []string, stderr io.Writer) func(*api.Client, context.Context) (answer, error) {
	switch {
	case len(rest) == 0:
		return func(c *api.Client, ctx context.Context) (answer, error) {
			st, err := c.Status(ctx)
			if err != nil {
				return nil, err
			}
			if st.Capture {
				return sentence(captureIsOn), nil
			}
			return sentence(captureIsOff), nil
		}
	case len(rest) == 1 && (rest[0] == "on" || rest[0] == "off"):
		on := rest[0] == "on"
		return func(c *api.Client, ctx context.Context) (answer, error) {
			st, err := c.Capture(ctx, on)
			if err != nil {
				return nil, err
			}
			said := ""
			if on {
				said = captureIsOn + " " + captureCuts
				if st.Filter.Default == "deny" && len(st.Filter.Allow) == 0 &&
					st.Decider == "" {
					said += " " + captureNothingLeaves
				} else {
					said += " " + captureLeaves
				}
				if st.State != api.StateUp {
					said += " The adapter is down: \"tuntap up\" puts the routes on."
				}
			} else {
				said = captureIsOff
				if servers := routedDNS(st); len(servers) > 0 {
					said += " The DNS servers of config.json (" + strings.Join(servers, ", ") +
						") are still asked through the adapter, and the lists say whether they " +
						"are reached: each has a route of its own now. \"tuntap capture on\" takes " +
						"those routes out again."
				}
				if st.Lock {
					said += " The network lock is still on: \"tuntap capture off\" " +
						"says what went wrong with taking it off."
				}
			}
			return sentence(said), nil
		}
	}
	fmt.Fprintf(stderr, "%s: capture takes \"on\" or \"off\", or nothing to say "+
		"whether the traffic of the machine is captured\n", name)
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
			return c.Rules(ctx, list)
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

// explain says an error of the server in words. How the service is
// started, how a command gets its rights, and what is not on the system
// yet is said in the words of the system (words_*.go).
func explain(err error, wait time.Duration) string {
	var apiErr *api.Error
	switch {
	case errors.Is(err, ipc.ErrNotRunning):
		return "The tuntap service is not running. " + startHint
	case errors.Is(err, ipc.ErrDenied):
		return "Access is denied. " + rightsHint
	case errors.Is(err, ipc.ErrUnsupported), errors.Is(err, svc.ErrUnsupported):
		return unsupportedHint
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
// does, the rules of a list as "allow list" and "deny list" do, the
// connection table as "conns" does, the CX instances as "cx list" does,
// the .cx files as "cx files" does, one of the instances as "cx start"
// does, and what one of them printed as "cx logs" does.
func printAnswer(w io.Writer, what answer) error {
	if text, ok := what.(sentence); ok {
		fmt.Fprintln(w, text)
		return nil
	}
	switch said := what.(type) {
	case api.Status:
		printStatus(w, said)
		return nil
	case []string:
		printRules(w, said)
		return nil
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
	}
	return fmt.Errorf("the server answered something that is not known: %T", what)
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
	if second := secondOf(st.Address4, st.Address6); second != "" {
		fmt.Fprintf(w, "Also:     %s\n", second)
	}
	fmt.Fprintf(w, "Routes:   %s\n", text(strings.Join(st.Routes, ", ")))
	mtu := ""
	if st.MTU != 0 {
		mtu = fmt.Sprint(st.MTU)
	}
	fmt.Fprintf(w, "MTU:      %s\n", text(mtu))
	if st.Filter.Default == "" {
		fmt.Fprint(w, "Filter:   (none)\n") // config.json could not be read
	} else {
		fmt.Fprintf(w, "Filter:   default %s\n", st.Filter.Default)
	}
	printRuleList(w, "Allow:    ", st.Filter.Allow)
	printRuleList(w, "Deny:     ", st.Filter.Deny)
	// The capture of the traffic of the machine (M-Fixing, part 5):
	// whether it is on, and which instance decides.
	fmt.Fprintf(w, "Capture:  %s\n", onOrOff(st.Capture))
	if st.Decider != "" {
		fmt.Fprintf(w, "Decides:  %s\n", st.Decider)
	}
	// What the network lock adds (M6): said when any of it is set.
	if st.KillSwitch || st.Lock || len(st.DNS) > 0 || st.LockError != "" {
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
		// The verdict column says what happened to the connection, and
		// who decided of it is said beside it, when somebody did: the
		// allow list, the deny list, the default, or the name of the
		// instance (M-Fixing, parts 3 and 5; the JSON and the window
		// carry both, and the text does not hide the verdict).
		verdict := c.Verdict
		if c.By != "" && c.By != c.Verdict {
			verdict += " (" + c.By + ")"
		}
		dst := endPoint(c.Dst, c.DstPort)
		if c.To != "" {
			dst += " -> " + c.To
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			verdict, c.Direction, protocolOf(c),
			endPoint(c.Src, c.SrcPort), dst,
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

// endPoint is an address with its port, when the protocol has one. An
// address of IPv6 is put in brackets, so that none of its ":" is read as
// the one before the port.
func endPoint(address string, port uint16) string {
	if port == 0 {
		return address
	}
	return net.JoinHostPort(address, strconv.Itoa(int(port)))
}

// ago is a time that the server sent (RFC 3339), in words from now: "3m
// ago". A time that is a day or more ago is printed as it is.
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

// size is a number of bytes, in a size an administrator reads at once.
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
	fmt.Fprint(w, `  status [-json]        show the state of the adapter
  up                    bring the adapter up
  down                  take the adapter down
  allow list [-json]    list the rules that let traffic pass
  allow add <rule>      let the traffic to an address or to a network
                        pass: "10.10.0.1" for one machine,
                        "10.10.0.0/24" for a network. With a protocol
                        and a port, the rule is for that alone: "10.0.0.0/8
                        tcp 443", or "0.0.0.0/0 udp 6881-6999" for a row
                        of ports. The rule is applied at once, and saved
                        in config.json
  allow remove <rule>   take a rule away
  deny list [-json]     list the rules that drop traffic. They win
                        over the allow list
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
         [-control <words>] <name> <file.cx> [arguments]
                        register a CX program as an instance, and save it
                        in config.json. The file is in the folder of the
                        CX programs. What comes after it is the program's.
                        It starts with "cx start", or with the server.
                        With -events the program is told of what happens
                        to the adapter and the connections, as lines on
                        its standard input: tunnel and conns, as
                        "-events tunnel,conns". With -control it may ask
                        the server for what the words say, with a line
                        "@tuntap <command>" on its standard output, and
                        decide of the connections: status, lists,
                        tunnel, decide, forward, process and ports, as
                        "-control decide" or
                        "-control decide,forward". decide needs no other
                        word; forward and process need decide, and a
                        ports instance opens ports at the address of
                        tuntap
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
  version               print the version
  service start         start the service, when it does not run
  sign-in [on|off]      say whether tuntap opens at sign-in, or turn that
                        on or off. On macOS it never does
  kill-switch [on|off]  say whether the kill switch is on, or turn it on
                        or off. On, nothing leaves this machine when the
                        capture ends by itself, until it is on again
  capture [on|off]      say whether the traffic of the machine is captured,
                        or turn that on or off. On, the routes to
                        everything go on the adapter, the network lock
                        stops what would go around it, and what a program
                        sends to a network the machine is in is decided as
                        everything else is. Nothing comes into the machine
                        from outside while it is on, so a session from
                        another machine ends there. With the default
                        "deny", no rule and no instance that decides,
                        nothing leaves. Off, a DNS server of config.json
                        that no other route reaches gets a route of its
                        own, until the capture is on again

The deny list is asked first, and then the allow list. A connection that
neither names is for the CX program that decides, when one runs (cx add
with "-control decide"). Without one, or without its answer in time, it
gets the default, which is "deny": nothing passes through the adapter until
"allow add" or a program says what may. A rule may say a protocol, tcp, udp
or icmp, and then a port, which is the one at the other end of a connection:
"tuntap deny add 0.0.0.0/0 tcp 80" drops plain HTTP to every address.

The capture (M-Fixing) is the routes to everything in "routes" in
config.json, as "capture on" writes them: then all traffic of the machine
comes into the adapter, the network lock stops what would go around it, and
the DNS servers of the adapter are "dns" there (docs/BUILD.md).

Every command needs administrator rights, like everything that opens the
local socket of the service.`)
	fmt.Fprintln(w)
}
