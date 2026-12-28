// Package pagedata is what the page of tuntap is given to show, and how its
// calls are read. The window of the desktop (package desktop) and the app of
// Android (package mobile) show one page, and give it the same world.
package pagedata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// logLines is how many lines of the log of a program the window is given.
const logLines = 1000

// MaxWatchedLogs is how many logs the page may look at at once. The window
// shows one, in the sheet of a program. Each one is read from the service
// once a second.
const MaxWatchedLogs = 4

// Decode reads args into into. args must be one JSON object, with the
// fields of into and no others: the page is given what it may ask, and
// nothing in a call may mean more than that.
func Decode(args string, into any) error {
	if !strings.HasPrefix(strings.TrimSpace(args), "{") {
		return fmt.Errorf("%w: the arguments are not an object", ErrArgs)
	}
	dec := json.NewDecoder(strings.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%w: %v", ErrArgs, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: there is more after the object", ErrArgs)
	}
	return nil
}

// ErrArgs is what a call gives that is not as the table of Call says.
var ErrArgs = errors.New("the arguments of the call are not as they should be")

// Watch says what the page looks at: the connection table, only while its
// tab is open, as it can be large, and the logs of these programs, only
// while their sheet is open.
type Watch struct {
	Conns bool     `json:"conns"`
	Logs  []string `json:"logs"`
}

// Check refuses a watch that asks for more than the window shows: more
// logs than MaxWatchedLogs, or the log of a name that no program can have.
// Such a name is not asked of the service at all.
func (w Watch) Check() error {
	if len(w.Logs) > MaxWatchedLogs {
		return fmt.Errorf("%w: %d logs are asked for, and the window looks at %d at most",
			ErrArgs, len(w.Logs), MaxWatchedLogs)
	}
	for _, name := range w.Logs {
		if !cxmgr.ValidName(name) {
			return fmt.Errorf("%w: a log is asked for by a name that no program can have", ErrArgs)
		}
	}
	return nil
}

// World is what the window shows, in the shape of the design of the
// window (new-app-ui/data.js): the fields of the API, with the times in
// milliseconds since 1970.
type World struct {
	Status *Status             `json:"status"`
	Conns  []Conn              `json:"conns"`
	CX     []CX                `json:"cx"`
	Logs   map[string][]string `json:"logs"`
	Folder []string            `json:"folder"`
	// LogsError says, for a program, why its log could not be read.
	LogsError map[string]string `json:"logs_error,omitempty"`
	// MoreConns is how many connections are not in Conns, the ones seen
	// longest ago: the page of a phone is given the latest alone.
	MoreConns int `json:"more_conns,omitempty"`
	// Fail says that the service could not be reached, and why.
	Fail *Failure `json:"fail"`
	// Badconfig says that config.json could not be read at the start of
	// the server. The status says what is wrong with it.
	Badconfig bool  `json:"badconfig,omitempty"`
	SignIn    *bool `json:"sign_in"`
	// SignInErr says why it cannot be said whether the program starts at
	// sign-in.
	SignInErr string `json:"sign_in_error,omitempty"`
	Pinned    bool   `json:"pinned"`
	// Platform is the system the page is on, "win", "mac", "linux" or "android": the
	// page has words of its own for each.
	Platform string `json:"platform"`
	// What could not be read, when a part of the service did not answer.
	CXError    string `json:"cx_error,omitempty"`
	FilesError string `json:"files_error,omitempty"`
	ConnsError string `json:"conns_error,omitempty"`
	// Version is the version of the program.
	Version string `json:"version"`
}

// Failure is why the service could not be reached: 503 when it does not
// run, 403 when this program may not ask, and 500 for the rest.
type Failure struct {
	Code int    `json:"code"`
	Text string `json:"text"`
}

// Status, Filter, Conn, CX and cxExit are what the API sends, with the
// times in milliseconds since 1970, and 0 when there was none.
type Status struct {
	Version string `json:"version"`
	State   string `json:"state"`
	Busy    bool   `json:"busy"`
	Adapter string `json:"adapter"`
	// Address is the address of this machine on the adapter; Address6 or
	// Address4 its second address when it has one (R6-02).
	Address  string   `json:"address"`
	Address6 string   `json:"address6,omitempty"`
	Address4 string   `json:"address4,omitempty"`
	Routes   []string `json:"routes"`
	MTU      int      `json:"mtu"`
	Error    string   `json:"error"`
	Filter   Filter   `json:"filter"`
	Warning  string   `json:"warning"`
	// The capture of the traffic of the machine (M-Fixing, part 5), and
	// the instance that decides of the connections.
	Capture    bool     `json:"capture"`
	Decider    string   `json:"decider,omitempty"`
	KillSwitch bool     `json:"kill_switch"`
	DNS        []string `json:"dns"`
	Lock       bool     `json:"lock"`
	LockError  string   `json:"lock_error,omitempty"`
}

type Filter struct {
	Default string   `json:"default"`
	Allow   []string `json:"allow"`
	Deny    []string `json:"deny"`
}

// Conn is one entry of the connection table.
type Conn struct {
	Verdict string `json:"verdict"`
	// By is who decided of the connection, when somebody did (M-Fixing,
	// part 3): the allow list, the deny list, the default, or the name of
	// the instance. To is where a forwarded or processed connection went
	// (part 4). The page says more of them with part 5.
	By        string `json:"by,omitempty"`
	To        string `json:"to,omitempty"`
	Direction string `json:"direction"`
	Protocol  string `json:"protocol"`
	Src       string `json:"src"`
	Dst       string `json:"dst"`
	SrcPort   uint16 `json:"src_port,omitempty"`
	DstPort   uint16 `json:"dst_port,omitempty"`
	ICMP      string `json:"icmp,omitempty"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
	Packets   uint64 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
	// App is the app that made the connection. Android says it, and the
	// desktop does not.
	App string `json:"app,omitempty"`
}

// CX is one of the CX programs.
type CX struct {
	Name      string   `json:"name"`
	File      string   `json:"file"`
	Args      []string `json:"args"`
	Autostart bool     `json:"autostart"`
	Restart   string   `json:"restart"`
	Memory    uint64   `json:"memory"`
	Enable    []string `json:"enable"`
	// What the instance may do for as long as its program runs: the kinds
	// of events it is told, and the words of what it may ask of tuntap.
	// The page prints them under the program (CXT-01).
	Events  []string `json:"events"`
	Control []string `json:"control"`
	// Ports are the ports the program has open at the address of tuntap,
	// and Decides whether it decides of the connections now (M-Fixing,
	// part 5).
	Ports     []string `json:"ports"`
	Decides   bool     `json:"decides"`
	Run       bool     `json:"run,omitempty"`
	State     string   `json:"state"`
	PID       int      `json:"pid"`
	Exit      *cxExit  `json:"exit,omitempty"`
	Error     string   `json:"error,omitempty"`
	Warning   string   `json:"warning,omitempty"`
	StartedAt int64    `json:"started_at"`
	EndedAt   int64    `json:"ended_at"`
	RestartAt int64    `json:"restart_at"`
	Restarts  int      `json:"restarts"`
}

type cxExit struct {
	Code   int    `json:"code"`
	Signal string `json:"signal,omitempty"`
}

// Read asks the service, and returns what the window shows. When one part
// does not answer, the world says so in that part. What the program that
// shows the page knows itself (Platform, SignIn, Pinned) is left to it.
func Read(ctx context.Context, client *api.Client, w Watch) World {
	out := World{
		Conns: []Conn{}, CX: []CX{}, Logs: map[string][]string{},
		Folder: []string{}, Version: version.Version,
	}

	st, err := client.Status(ctx)
	if err != nil {
		out.Fail = failureOf(err)
		return out
	}
	out.Status = statusOf(st)
	// The default of the filter is empty only when config.json could not
	// be read: then the status says what is wrong with it.
	out.Badconfig = st.Filter.Default == "" && st.Error != ""
	if instances, err := client.CXList(ctx); err != nil {
		out.CXError = err.Error()
	} else {
		out.CX = cxsOf(instances)
	}
	if files, err := client.CXFiles(ctx); err != nil {
		out.FilesError = err.Error()
	} else {
		out.Folder = files
		if out.Folder == nil {
			out.Folder = []string{}
		}
	}
	if w.Conns {
		if conns, err := client.Conns(ctx); err != nil {
			out.ConnsError = err.Error()
		} else {
			out.Conns = connsOf(conns)
		}
	}
	for _, name := range w.Logs {
		lines, err := client.CXLogs(ctx, name, logLines)
		if err != nil {
			out.Logs[name] = []string{}
			if out.LogsError == nil {
				out.LogsError = map[string]string{}
			}
			out.LogsError[name] = err.Error()
			continue
		}
		out.Logs[name] = lines
	}
	return out
}

// failureOf is why the service could not be reached, in the codes of the
// design of the window.
func failureOf(err error) *Failure {
	switch {
	case errors.Is(err, ipc.ErrNotRunning):
		return &Failure{Code: 503, Text: "The tuntap service is not running."}
	case errors.Is(err, ipc.ErrDenied):
		// Only when tuntap does not run as administrator. The window of Linux
		// knows more of it (internal/desktop, rights_linux.go).
		var known interface{ Why() string }
		if errors.As(err, &known) {
			return &Failure{Code: 403, Text: known.Why()}
		}
		return &Failure{Code: 403, Text: "The service answers only programs that run as administrator."}
	}
	return &Failure{Code: 500, Text: "The service did not answer: " + err.Error()}
}

// statusOf is the status of the API with the times in milliseconds.
func statusOf(st api.Status) *Status {
	out := &Status{
		Version: st.Version, State: st.State, Busy: st.Busy, Adapter: st.Adapter,
		Address: st.Address, MTU: st.MTU, Error: st.Error,
		Address6: st.Address6, Address4: st.Address4,
		Warning: st.Warning, Filter: Filter{Default: st.Filter.Default},
	}
	out.Capture, out.Decider = st.Capture, st.Decider
	out.KillSwitch, out.Lock = st.KillSwitch, st.Lock
	out.LockError = st.LockError
	out.Routes = listOrEmpty(st.Routes)
	out.DNS = listOrEmpty(st.DNS)
	out.Filter.Allow = listOrEmpty(st.Filter.Allow)
	out.Filter.Deny = listOrEmpty(st.Filter.Deny)
	return out
}

// listOrEmpty is list, and an empty list when there is none: the page
// reads the length of every list.
func listOrEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// connsOf is the connection table with the times in milliseconds.
func connsOf(conns []api.Conn) []Conn {
	out := make([]Conn, 0, len(conns))
	for _, c := range conns {
		out = append(out, Conn{
			Verdict: c.Verdict, By: c.By, To: c.To, Direction: c.Direction, Protocol: c.Protocol,
			Src: c.Src, Dst: c.Dst, SrcPort: c.SrcPort, DstPort: c.DstPort,
			ICMP: c.ICMP, FirstSeen: millis(c.FirstSeen), LastSeen: millis(c.LastSeen),
			Packets: c.Packets, Bytes: c.Bytes})
	}
	return out
}

// cxsOf is the list of the CX instances with the times in milliseconds.
func cxsOf(list []api.CXStatus) []CX {
	out := make([]CX, 0, len(list))
	for _, i := range list {
		one := CX{
			Name: i.Name, File: i.File, Args: listOrEmpty(i.Args),
			Autostart: i.Autostart, Restart: i.Restart, Memory: i.Memory,
			Enable: listOrEmpty(i.Enable), Events: listOrEmpty(i.Events),
			Control: listOrEmpty(i.Control),
			Ports:   listOrEmpty(i.Ports), Decides: i.Decides,
			Run: i.Run, State: i.State, PID: i.PID,
			Error: i.Error, Warning: i.Warning,
			StartedAt: millis(i.StartedAt), EndedAt: millis(i.EndedAt),
			RestartAt: millis(i.RestartAt), Restarts: i.Restarts,
		}
		if i.Exit != nil {
			one.Exit = &cxExit{Code: i.Exit.Code, Signal: i.Exit.Signal}
		}
		out = append(out, one)
	}
	return out
}

// millis is a time the service sent (RFC 3339) in milliseconds since
// 1970, and 0 when there was none.
func millis(at string) int64 {
	if at == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}
