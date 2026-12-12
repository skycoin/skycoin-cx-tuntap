package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/skycoin/tuntap/internal/api"
)

// The commands after "cx" (playbook, M4; docs/design/M4-cx-manager.md):
//
//	tuntap cx list [-json]
//	tuntap cx files [-json]
//	tuntap cx start | stop | restart <name>
//	tuntap cx logs [-lines N] [-json] <name>
//	tuntap cx add [-autostart] [-restart never|on-failure|always]
//	                [-memory <size>] [-enable <libraries>] [-events <kinds>]
//	                [-control <words>] [-remote <addresses>]
//	                <name> <file.cx> [arguments]
//	tuntap cx remove <name>
//	tuntap cx run [-memory <size>] [-enable <libraries>] [-events <kinds>]
//	                [-control <words>] <file.cx> [arguments]
//	tuntap cx open <name> <address|any> [address ...]
//	tuntap cx close <name> [address ...]
//	tuntap cx remote [-port N] [-lines N] [-json] <address>
//	                list | start <name> | stop <name> | restart <name> | logs <name>
//
// The flags of add and of run go before the file: everything after the
// file is the program's, also what looks like a flag.

// logLines is what "cx logs" answers, as a type of its own: "allow list"
// answers a []string too, and the two are not printed the same.
type logLines []string

// cxFiles is what "cx files" answers, as a type of its own: "allow list"
// answers a []string too, and a name is printed as the file of an instance
// is, as text that a terminal shows and nothing more.
type cxFiles []string

// defaultMemory is the most a CX process may use when nothing says
// another number (state.DefaultCXMemory). The list leaves it out.
const defaultMemory = 256 << 20

// cxCommand is the command after "cx": list, files, start, stop, restart,
// logs, add, remove or run. It returns what the command asks of the server,
// whether the answer is printed as JSON, the arguments that are left, and
// whether the command is one. When it is not, it says so on stderr, with
// the usage.
func cxCommand(args []string, flags func(string) *flag.FlagSet,
	stderr io.Writer) (call func(*api.Client, context.Context) (answer,
	error), asJSON bool, rest []string, ok bool) {
	if len(args) == 0 {
		fmt.Fprintf(stderr, "%s: cx takes a command: list, files, start, "+
			"stop, restart, logs, add, remove, run, open, close or remote\n\n", name)
		usage(stderr)
		return nil, false, nil, false
	}
	sub, args := args[0], args[1:]

	// named takes exactly one name, of an instance, and is what the
	// server is asked for it.
	named := func(ask func(*api.Client, context.Context,
		string) (answer, error)) (func(*api.Client, context.Context) (answer,
		error), bool) {
		if len(args) != 1 {
			fmt.Fprintf(stderr, "%s: cx %s takes the name of one instance, "+
				"and got %d arguments\n\n", name, sub, len(args))
			usage(stderr)
			return nil, false
		}
		return func(c *api.Client, ctx context.Context) (answer, error) {
			return ask(c, ctx, args[0])
		}, true
	}

	switch sub {
	case "list":
		f := flags("cx list")
		f.BoolVar(&asJSON, "json", false,
			"print the instances as JSON, as the API sends them")
		if err := f.Parse(args); err != nil {
			return nil, false, nil, false
		}
		return func(c *api.Client, ctx context.Context) (answer, error) {
			return c.CXList(ctx)
		}, asJSON, f.Args(), true
	case "files":
		f := flags("cx files")
		f.BoolVar(&asJSON, "json", false,
			"print the files as JSON, as the API sends them")
		if err := f.Parse(args); err != nil {
			return nil, false, nil, false
		}
		return func(c *api.Client, ctx context.Context) (answer, error) {
			files, err := c.CXFiles(ctx)
			return cxFiles(files), err
		}, asJSON, f.Args(), true
	case "start", "stop", "restart":
		asks := map[string]func(*api.Client, context.Context,
			string) (api.CXStatus, error){
			"start": (*api.Client).CXStart, "stop": (*api.Client).CXStop,
			"restart": (*api.Client).CXRestart,
		}
		ask, ok := named(func(c *api.Client, ctx context.Context,
			name string) (answer, error) {
			return asks[sub](c, ctx, name)
		})
		return ask, false, nil, ok
	case "remove":
		// The server answers with the instances that follow.
		ask, ok := named(func(c *api.Client, ctx context.Context,
			name string) (answer, error) {
			if err := c.CXRemove(ctx, name); err != nil {
				return nil, err
			}
			return c.CXList(ctx)
		})
		return ask, false, nil, ok
	case "logs":
		// The flags go before the name.
		var lines int
		f := flags("cx logs")
		f.IntVar(&lines, "lines", api.CXLines,
			"how many lines to show, from the end; 1000 at most")
		f.BoolVar(&asJSON, "json", false,
			"print the lines as JSON, as the API sends them")
		if err := f.Parse(args); err != nil {
			return nil, false, nil, false
		}
		if args = f.Args(); len(args) != 1 {
			fmt.Fprintf(stderr, "%s: cx logs takes the name of one instance, "+
				"and got %d arguments\n\n", name, len(args))
			usage(stderr)
			return nil, false, nil, false
		}
		return func(c *api.Client, ctx context.Context) (answer, error) {
			log, err := c.CXLogs(ctx, args[0], lines)
			return logLines(log), err
		}, asJSON, nil, true
	case "add", "run":
		return cxProgramCommand(sub, args, flags, stderr)
	case "remote":
		return cxRemoteCommand(args, flags, stderr)
	case "open", "close":
		// Who may start the instance from another machine: the name,
		// and the peers after it.
		least := map[string]int{"open": 2, "close": 1}[sub]
		if len(args) < least {
			if sub == "open" {
				fmt.Fprintf(stderr, "%s: cx open takes the name of an instance, and who it is "+
					"opened to: the addresses of peers in the tunnel, or \"any\" for every peer, also one that is added later. "+
					"Got %d arguments\n\n", name, len(args))
			} else {
				fmt.Fprintf(stderr, "%s: cx close takes the name of an instance, and the "+
					"addresses of the peers it is closed to; with none it is closed to "+
					"everybody. Got no argument\n\n", name)
			}
			usage(stderr)
			return nil, false, nil, false
		}
		instance, addresses := args[0], args[1:]
		return func(c *api.Client, ctx context.Context) (answer, error) {
			if sub == "open" {
				return c.CXOpen(ctx, instance, addresses)
			}
			return c.CXClose(ctx, instance, addresses)
		}, false, nil, true
	}
	fmt.Fprintf(stderr, "%s: %q is not a command of \"cx\"\n\n", name, sub)
	usage(stderr)
	return nil, false, nil, false
}

// cxRemoteCommand is "cx remote": what another machine of the tunnel is
// asked for one of its CX instances (docs/design/CX-and-the-tunnel.md,
// section 6). The flags go before the address.
func cxRemoteCommand(args []string, flags func(string) *flag.FlagSet,
	stderr io.Writer) (call func(*api.Client, context.Context) (answer, error),
	asJSON bool, rest []string, ok bool) {
	var ask api.CXRemote
	f := flags("cx remote")
	f.IntVar(&ask.Port, "port", 0,
		"the port that the other machine is asked at (the \"cx.remote_port\" of this "+
			"machine when left out, which is 51821)")
	f.IntVar(&ask.Lines, "lines", 0,
		"how many lines of the log to show, from the end; 200 at most (50 when left out)")
	f.BoolVar(&asJSON, "json", false,
		"print the answer as JSON, as the API sends it")
	if err := f.Parse(args); err != nil {
		return nil, false, nil, false
	}
	wrong := func(format string, a ...any) (func(*api.Client, context.Context) (answer, error),
		bool, []string, bool) {
		fmt.Fprintf(stderr, "%s: "+format+"\n\n", append([]any{name}, a...)...)
		usage(stderr)
		return nil, false, nil, false
	}
	given := f.Args()
	if len(given) < 2 {
		return wrong("cx remote takes the address of the other machine in the tunnel, and "+
			"what it is asked: list, start, stop, restart or logs. Got %d arguments", len(given))
	}
	ask.Address, ask.Command = given[0], given[1]
	switch ask.Command {
	case "list":
		if len(given) != 2 {
			return wrong("cx remote %s list takes nothing after it, and got %d arguments",
				printable(ask.Address), len(given)-2)
		}
	case "start", "stop", "restart", "logs":
		if len(given) != 3 {
			return wrong("cx remote %s %s takes the name of one instance of that machine, "+
				"and got %d arguments", printable(ask.Address), ask.Command, len(given)-2)
		}
		ask.Name = given[2]
	default:
		return wrong("%q is not what another machine can be asked: it is list, start, stop, "+
			"restart or logs", ask.Command)
	}
	if ask.Lines != 0 && ask.Command != "logs" {
		return wrong("-lines is for the log: cx remote %s logs <name>", printable(ask.Address))
	}
	return func(c *api.Client, ctx context.Context) (answer, error) {
		return c.CXRemote(ctx, ask)
	}, asJSON, nil, true
}

// cxProgramCommand is "cx add" and "cx run". To register takes the name
// of the instance before the file; a run takes its name from the file.
// What comes after the file is the program's.
func cxProgramCommand(sub string, args []string,
	flags func(string) *flag.FlagSet, stderr io.Writer) (
	call func(*api.Client, context.Context) (answer, error),
	asJSON bool, rest []string, ok bool) {
	var (
		instance api.CXConfig
		run      api.CXRun
		memory   memoryFlag
		enable   string
		events   string
		control  string
		remote   string
	)
	f := flags("cx " + sub)
	if sub == "add" {
		f.BoolVar(&instance.Autostart, "autostart", false,
			"start the instance when the server starts")
		f.StringVar(&instance.Restart, "restart", "never",
			"start the process again when it ended by itself: never, on-failure or always")
	}
	f.Var(&memory, "memory",
		"the most the process may use, as 256MiB, 1GiB or a number of bytes (256MiB when left out)")
	f.StringVar(&enable, "enable", "",
		"what the program may call of the system libraries of cx: a library, as file, or one "+
			"operation of one, as cipher.HashStateNew, as file,cipher.HashStateNew (none when left out)")
	f.StringVar(&events, "events", "",
		"what the program is told of the tunnel, as lines on its standard input: tunnel, "+
			"peers and conns, as tunnel,peers (nothing when left out)")
	f.StringVar(&control, "control", "",
		"what the program may ask of the server with a line \"@tuntap <command>\" on its "+
			"standard output: status, lists, peers and tunnel, as status,lists (nothing when left out)")
	if sub == "add" {
		f.StringVar(&remote, "remote", "",
			"the peers that may start and stop the instance from their machine with \"cx remote\", "+
				"by their addresses in the tunnel, as 10.10.0.2,10.10.0.3, or any for every peer, also one that is added later "+
				"(nobody when left out; \"cx open\" and \"cx close\" change it later)")
	}
	if err := f.Parse(args); err != nil {
		return nil, false, nil, false
	}
	given := f.Args()
	if sub == "add" {
		if len(given) < 2 {
			fmt.Fprintf(stderr, "%s: cx add takes the name of the instance "+
				"and its .cx file, and the arguments of the program after "+
				"that. Got %d arguments\n\n", name, len(given))
			usage(stderr)
			return nil, false, nil, false
		}
		instance.Name, instance.File, instance.Args = given[0], given[1], given[2:]
		instance.Memory, instance.Enable = memory.bytes, splitList(enable)
		instance.Events, instance.Control = splitList(events), splitList(control)
		instance.Remote = splitList(remote)
		return func(c *api.Client, ctx context.Context) (answer, error) {
			return c.CXAdd(ctx, instance)
		}, false, nil, true
	}
	if len(given) < 1 {
		fmt.Fprintf(stderr, "%s: cx run takes a .cx file, and the "+
			"arguments of the program after that. Got %d arguments\n\n",
			name, len(given))
		usage(stderr)
		return nil, false, nil, false
	}
	run.File, run.Args = given[0], given[1:]
	run.Memory, run.Enable = memory.bytes, splitList(enable)
	run.Events, run.Control = splitList(events), splitList(control)
	return func(c *api.Client, ctx context.Context) (answer, error) {
		return c.CXRun(ctx, run)
	}, false, nil, true
}

// memoryFlag is the -memory flag: a number of bytes, or a size with a
// unit, as 256MiB, 1GiB, 500KB or 1G. Left out, it is 0: the server then
// takes its default.
type memoryFlag struct {
	bytes uint64
}

func (m *memoryFlag) String() string {
	if m.bytes == 0 {
		return "256MiB" // what the server takes when the flag is left out
	}
	return strconv.FormatUint(m.bytes, 10)
}

func (m *memoryFlag) Set(s string) error {
	bytes, err := memoryBytes(s)
	if err != nil {
		return err
	}
	m.bytes = bytes
	return nil
}

// memoryBytes is a size of memory as an administrator writes it: a number
// of bytes, or one with a unit. K, M, G and T are the powers of 1024, as
// KiB is; "KB" is read the same, for memory.
func memoryBytes(s string) (uint64, error) {
	units := map[string]uint64{
		"": 1, "B": 1,
		"K": 1 << 10, "KB": 1 << 10, "KIB": 1 << 10,
		"M": 1 << 20, "MB": 1 << 20, "MIB": 1 << 20,
		"G": 1 << 30, "GB": 1 << 30, "GIB": 1 << 30,
		"T": 1 << 40, "TB": 1 << 40, "TIB": 1 << 40,
	}
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	number, unit := s[:n], strings.ToUpper(s[n:])
	unitSize, found := units[unit]
	value, err := strconv.ParseUint(number, 10, 64)
	switch {
	case number == "":
		return 0, fmt.Errorf("%q does not start with a number", s)
	case !found:
		return 0, fmt.Errorf("%q has no unit that is known. It is B, K, M, G "+
			"or T, as in KiB, and the powers are of 1024", s)
	case err != nil || value > ^uint64(0)/unitSize:
		return 0, fmt.Errorf("%q is too large", s)
	}
	return value * unitSize, nil
}

// splitList is a comma separated list, without what is empty in it.
func splitList(s string) []string {
	var out []string
	for _, one := range strings.Split(s, ",") {
		if one = strings.TrimSpace(one); one != "" {
			out = append(out, one)
		}
	}
	return out
}

// printCXList prints the instances, one line each, with what the line
// holds no room for under it.
func printCXList(w io.Writer, list []api.CXStatus) {
	if len(list) == 0 {
		fmt.Fprint(w, "CX instances: (none)\n")
		return
	}
	fmt.Fprintf(w, "CX instances: %d\n", len(list))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "Name\tState\tProcess\tSince\tAutostart\tRestart\tFile")
	for _, st := range list {
		file := st.File
		if st.Run {
			file += " (run)"
		}
		if len(st.Args) > 0 {
			file += " " + strings.Join(st.Args, " ")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			st.Name, st.State, cxProcess(st), cxSince(st),
			yesNo(st.Autostart), st.Restart, printable(file))
		for _, said := range cxDetails(st) {
			fmt.Fprintf(tw, "\t\t\t\t\t\t%s\n", said) // under the last column
		}
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintf(w, "printing the instances: %v\n", err)
	}
}

// printCXFiles prints the files that an instance can run, one line each.
func printCXFiles(w io.Writer, files cxFiles) {
	if len(files) == 0 {
		fmt.Fprint(w, "(none)\n")
		return
	}
	for _, file := range files {
		fmt.Fprintln(w, printable(file))
	}
}

// printCXStatus prints one instance, as "cx start" and "cx stop" answer:
// how it is, with what else is to say of it under it.
func printCXStatus(w io.Writer, st api.CXStatus) {
	fmt.Fprintf(w, "%s is %s", st.Name, st.State)
	switch {
	case st.PID != 0:
		fmt.Fprintf(w, ", with process %d", st.PID)
	case st.Exit != nil && st.State == api.CXStateExited:
		fmt.Fprintf(w, ", %s", cxProcess(st)) // how the process ended
	}
	fmt.Fprintln(w)
	for _, said := range cxDetails(st) {
		fmt.Fprintln(w, "  "+said)
	}
}

// cxProcess is the process column: the process id while the process runs,
// and how it ended when it ended by itself.
func cxProcess(st api.CXStatus) string {
	switch {
	case st.PID != 0:
		return "pid " + strconv.Itoa(st.PID)
	case st.Exit == nil:
		return ""
	case st.Exit.Signal != "":
		return "signal " + st.Exit.Signal
	}
	return "code " + strconv.Itoa(st.Exit.Code)
}

// cxSince is when the process was started or ended last, for the state
// the instance is in.
func cxSince(st api.CXStatus) string {
	if st.PID != 0 || st.State == api.CXStateStopping {
		return ago(st.StartedAt)
	}
	return ago(st.EndedAt)
}

// cxDetails is what the line of an instance holds no room for: what is
// not the default, and what is wrong.
func cxDetails(st api.CXStatus) []string {
	var said []string
	if st.Memory != 0 && st.Memory != defaultMemory {
		said = append(said, "memory "+size(st.Memory))
	}
	if len(st.Enable) > 0 {
		said = append(said, "libraries "+printable(strings.Join(st.Enable, ", ")))
	}
	if len(st.Events) > 0 {
		said = append(said, "events "+printable(strings.Join(st.Events, ", ")))
	}
	if len(st.Control) > 0 {
		said = append(said, "control "+printable(strings.Join(st.Control, ", ")))
	}
	if len(st.Remote) == 1 && st.Remote[0] == "any" {
		said = append(said, "open to every peer")
	} else if len(st.Remote) > 0 {
		said = append(said, "open to "+printable(strings.Join(st.Remote, ", ")))
	}
	if st.Restarts == 1 {
		said = append(said, "started again 1 time after it ended by itself")
	} else if st.Restarts > 1 {
		said = append(said, fmt.Sprintf("started again %d times after it "+
			"ended by itself", st.Restarts))
	}
	if st.RestartAt != "" {
		said = append(said, "started again "+until(st.RestartAt))
	}
	if st.Error != "" {
		said = append(said, "error: "+printable(st.Error))
	}
	if st.Warning != "" {
		said = append(said, "warning: "+printable(st.Warning))
	}
	return said
}

// until is a time the server sent, in words from now: "in 4s".
func until(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return printable(at)
	}
	left := max(time.Until(t), 0)
	return fmt.Sprintf("in %ds", int(left.Round(time.Second).Seconds()))
}

func yesNo(yes bool) string {
	if yes {
		return "yes"
	}
	return "no"
}

// printable is s as it can go to a terminal. What a CX program printed is
// not trusted: a control character, also the one that starts an escape
// sequence, and a character that is not printable, as one that changes
// the direction of the text, is shown as its escape (as finding S3-02
// asked for the lists).
func printable(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

// printCXRemote prints what another machine answered to "cx remote". What
// it sent is not trusted more than what a program printed: every name
// and every line is shown as text and nothing more.
func printCXRemote(w io.Writer, answer api.CXRemoteAnswer) {
	at := printable(answer.Address)
	switch answer.Command {
	case "logs":
		printCXLogs(w, logLines(answer.Lines))
		return
	case "list":
		if len(answer.Instances) == 0 {
			fmt.Fprintf(w, "CX instances of %s that are open to this machine: (none)\n", at)
			return
		}
		fmt.Fprintf(w, "CX instances of %s that are open to this machine: %d\n", at, len(answer.Instances))
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "Name\tState\tEnded\tSince")
		for _, in := range answer.Instances {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", printable(in.Name), printable(in.State),
				cxProcess(remoteStatus(in)), remoteSince(in))
			if in.Problem {
				fmt.Fprintf(tw, "\t\t\t%s\n", remoteProblem)
			}
		}
		if err := tw.Flush(); err != nil {
			fmt.Fprintf(w, "printing the instances: %v\n", err)
		}
		return
	}
	for _, in := range answer.Instances {
		fmt.Fprintf(w, "%s on %s is %s", printable(in.Name), at, printable(in.State))
		if ended := cxProcess(remoteStatus(in)); ended != "" {
			fmt.Fprintf(w, ", %s", ended)
		}
		fmt.Fprintln(w)
		if in.Problem {
			fmt.Fprintln(w, "  "+remoteProblem)
		}
	}
}

// remoteProblem is what is said of an instance of another machine that
// has a problem: that machine does not say more to a peer.
const remoteProblem = "something is wrong with it: the log of the server of that machine says what"

// remoteSince is when the process of an instance of another machine was
// started, while it runs, and when it ended, when it does not.
func remoteSince(in api.CXRemoteInstance) string {
	if in.State == api.CXStateRunning || in.State == api.CXStateStopping {
		return ago(in.StartedAt)
	}
	return ago(in.EndedAt)
}

// remoteStatus is an instance of another machine as the columns of an
// instance of this machine read it. It has no process id: that is of no
// use here.
func remoteStatus(in api.CXRemoteInstance) api.CXStatus {
	return api.CXStatus{Name: in.Name, State: in.State, StartedAt: in.StartedAt,
		EndedAt: in.EndedAt, Exit: in.Exit}
}

// printCXLogs prints what an instance printed, as text: a terminal shows
// nothing more than that.
func printCXLogs(w io.Writer, log logLines) {
	if len(log) == 0 {
		fmt.Fprint(w, "(nothing printed)\n")
		return
	}
	for _, line := range log {
		fmt.Fprintln(w, printable(line))
	}
}
