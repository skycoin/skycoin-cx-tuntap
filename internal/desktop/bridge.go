package desktop

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cli"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// The bridge between the page and the service (docs/design/
// M5-desktop-gui.md). The page reaches Go through one method, Call, and
// through it a fixed table of names. Every change of the tunnel is a
// command of the CLI, run in this process with the words the page shows
// (cli.Run): no shell, and no other program.
//
// The bridge holds no window and no web engine. In a test it is the same
// code, with a service of the test and fakes for what the program does
// outside the service (Hooks).

// pollEvery is how often the program asks the service how the tunnel is.
// The program asks, and not the page: the icon of the tray follows the
// tunnel while the window is hidden, and a web engine slows the timers of
// a page that nobody sees.
const pollEvery = time.Second

// askTimeout is how long one reading of the service may take.
const askTimeout = 3 * time.Second

// cliTimeout is how long a command of the CLI may take. "up" can take a
// while after a boot, as for tuntap.
const cliTimeout = 2 * time.Minute

// logLines is how many lines of the log of a program the window is given.
const logLines = 1000

// The limits of a call of the page (S5-16). The page has the word of the
// run, and through "cli" the powers of the CLI, so these are no wall
// against it. They keep a page that goes wrong from making the program
// read, hold or hand on more than the window ever needs.
const (
	// maxWatchedLogs is how many logs the page may look at at once. The
	// window shows one, in the sheet of a program. Each one is read from
	// the service once a second (Poll).
	maxWatchedLogs = 4
	// maxCLIBytes is how long a command of the CLI may be, all its words
	// together. The longest that the service takes is "cx add" with 16384
	// bytes of arguments for the program (cxmgr.MaxArgsTotal).
	maxCLIBytes = 64 << 10
	// maxCopyBytes is the most text that goes to the clipboard at once.
	// It is what one call of the page can carry: the runtime of Wails
	// cuts a longer call into pieces, and the program refuses pieces
	// (policy.go). The page cuts a longer text itself (app.js, COPY_MAX).
	maxCopyBytes = 512 << 10
	// maxCallBytes is how long the arguments of any call may be. The
	// longest that the window makes is a copy of maxCopyBytes, and JSON
	// makes a text at most six times as long.
	maxCallBytes = 6*maxCopyBytes + 1024
)

// BridgeName is the name under which the page calls the bridge. It is the
// Call of pageBridge, and not of Bridge: Wails binds every exported method
// of the type it is given, so the page is given pageBridge, which has that
// one method.
const BridgeName = "github.com/skycoin/skycoin-cx-tuntap/internal/desktop.pageBridge.Call"

// Hooks is what the program does outside the service. The app gives the
// real ones (app_windows.go); a test gives fakes.
type Hooks struct {
	StartService func() error
	OpenFolder   func() error
	OpenConfig   func() error
	// SignIn says whether the program starts at sign-in. Asking takes a
	// moment, so the bridge asks once, and after each change.
	SignIn    func() (bool, error)
	SetSignIn func(bool) error
	Copy      func(string) error
	// Confirm shows the administrator a box of this program with text,
	// and says whether the answer was yes. Before a change that the page
	// asks for is made, the bridge asks here (consent.go).
	Confirm func(text string) bool
	Pin     func(bool)
	// Minimize is the button of the window that is kept open: the window
	// goes to the taskbar, and stays.
	Minimize func()
	Hide     func()
	Quit     func()
	// Drawn is told by the page that it has drawn the window once. The
	// program opens the window then, and not before: the web view is blank
	// until the page is painted.
	Drawn func()
	// Tray is told the state of the tunnel, when it changes.
	Tray func(sign.State)
	// Push gives the page a new world between two calls of it.
	Push func(world)
	// Logf says what went wrong and is not returned anywhere (rule C4).
	Logf func(format string, args ...any)
}

// missing says what the hooks lack, for the app to start.
func (h Hooks) missing() error {
	for _, step := range []struct {
		what string
		set  bool
	}{
		{"starting the service", h.StartService != nil},
		{"opening the folder", h.OpenFolder != nil},
		{"opening config.json", h.OpenConfig != nil},
		{"asking about the sign-in task", h.SignIn != nil},
		{"the sign-in task", h.SetSignIn != nil},
		{"the clipboard", h.Copy != nil},
		{"asking the administrator about a change", h.Confirm != nil},
		{"the pin", h.Pin != nil},
		{"minimizing the window", h.Minimize != nil},
		{"hiding the window", h.Hide != nil},
		{"quitting", h.Quit != nil},
		{"the page that says it is drawn", h.Drawn != nil},
		{"the tray", h.Tray != nil},
		{"the page", h.Push != nil},
	} {
		if !step.set {
			return fmt.Errorf("the program cannot start: nothing was given for %s", step.what)
		}
	}
	return nil
}

// Bridge is what the page can reach of the program. It has a word of its
// own, new at every start, that the page is given: a call without it is
// refused, so that nothing that is not the page this program opened can
// ask.
//
// The word keeps out what comes through the page. It does not keep out a
// program of the signed-in user, which can read it in the processes of the
// web engine (S5-17). So a call that changes anything waits for the yes of
// the administrator, in a box of this program (consent.go).
type Bridge struct {
	token  string
	client *api.Client
	hooks  Hooks
	// clock is the time, for the answers of the administrator.
	clock func() time.Time

	// asking is held while the administrator is asked about a change: one
	// box at a time. What is under it is read and written only with it
	// held: noes is how many times in a row the answer was no, lastNo when
	// the last one came, and quietUntil until when no change is asked.
	asking     sync.Mutex
	noes       int
	lastNo     time.Time
	quietUntil time.Time

	mu      sync.Mutex
	pinned  bool
	watched watch
	// signInKnown, signInOn and signInErr are what was asked last of the
	// Task Scheduler.
	signInKnown bool
	signInOn    bool
	signInErr   string
	// tray is the state the tray was told last; told says whether it was.
	tray sign.State
	told bool
}

// NewBridge makes the bridge that reaches the service through client,
// with the hooks. The client is closed by Close.
func NewBridge(client *api.Client, hooks Hooks) (*Bridge, error) {
	if client == nil {
		return nil, errors.New("the bridge needs a client of the service")
	}
	if err := hooks.missing(); err != nil {
		return nil, err
	}
	b := make([]byte, 32) // the word of this run: 256 bits
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("making the word of the bridge: %w", err)
	}
	return &Bridge{token: hex.EncodeToString(b), client: client, hooks: hooks,
		clock: time.Now}, nil
}

// Token is the word of this run. The app writes it into the page.
func (b *Bridge) Token() string { return b.token }

// pageBridge is what the page reaches: Call, and nothing else. Wails binds
// every exported method of the service it is given, so the page is given
// this type and not Bridge: Token, AskSignIn, PushNow and Poll are the
// program's own, and a page cannot call them.
type pageBridge struct{ bridge *Bridge }

// Call is the one method the page reaches. The rest of the page's way in is
// Bridge.Call, which asks for the word of the run.
func (p *pageBridge) Call(token, name, args string) (string, error) {
	return p.bridge.Call(token, name, args)
}

// Call is the one method the page reaches. token is the word of this run,
// name one of the table below, and args a JSON object. The answer is a
// JSON object. The error is for a call that is not of the table, or an
// argument that is not as it should be: what goes wrong in the service is
// in the answer, for the page to say.
//
// A call that changes anything is made after the administrator said yes
// to it in a box of this program (consent.go): a command of the CLI that
// is more than a reading (changes), startService, openConfig and
// setSignIn. The rest reads, or is of the window alone. OpenConfig is a
// change where an editor starts with the rights of this program
// (openConfigChange); where none does, as on macOS, nothing is asked and
// the answer says how the file is edited.
//
//	snapshot     {}                      the world, read now
//	watch        {"conns": bool,         what the page looks at, and the world
//	              "logs": [names]}       read for it
//	cli          {"argv": [...]} or      a command of the CLI, with what it
//	              {"line": "..."}        said, and the world after it
//	startService {}                      start the service, wait for it
//	openFolder   {}                      the folder of the CX programs
//	openConfig   {}                      config.json in the editor of the system
//	setSignIn    {"on": bool}            start at sign-in, or not
//	setPinned    {"on": bool}            a window that stays, or the tray
//	minimize     {}                      the window that stays goes to the taskbar
//	copy         {"text": "..."}         to the clipboard
//	hide         {}                      the window goes to the tray
//	quit         {}                      the program ends
//	drawn        {}                      the page has drawn the window once
func (b *Bridge) Call(token, name, args string) (string, error) {
	if subtle.ConstantTimeCompare([]byte(token), []byte(b.token)) != 1 {
		return "", errors.New("this is not the page that the program opened")
	}
	return b.call(name, args, true)
}

// Tray is a call of the menu of the tray, with the names and the arguments
// of Call. The menu is of this program and not of the page: Windows lets
// no program below the administrator choose in it, so what it asks is
// made without the box.
func (b *Bridge) Tray(name, args string) (string, error) {
	return b.call(name, args, false)
}

// call answers a call of the table of Call. page says that the page asks,
// and not the program itself: then a change waits for the yes of the
// administrator.
func (b *Bridge) call(name, args string, page bool) (string, error) {
	// refused is the answer to a change that the administrator did not
	// say yes to, and whether there is one.
	refused := func(change string) (string, bool) {
		if !page || change == "" {
			return "", false // no change of this system: nothing is asked
		}
		why := b.consent(change)
		return why, why != ""
	}
	if len(args) > maxCallBytes {
		return "", fmt.Errorf("%w: they are %d bytes, and a call has at most %d",
			errArgs, len(args), maxCallBytes)
	}
	var nothing struct{}
	switch name {
	case "snapshot":
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		return b.answer(b.world(b.watching()))
	case "watch":
		var w watch
		if err := decode(args, &w); err != nil {
			return "", err
		}
		if err := w.check(); err != nil {
			return "", err // and what the page looked at before stays
		}
		b.mu.Lock()
		b.watched = w
		b.mu.Unlock()
		return b.answer(b.world(w))
	case "cli":
		return b.runCLI(args, page)
	case "startService":
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		if why, no := refused("start the service of tuntap"); no {
			return b.answer(failed{Error: why})
		}
		if err := b.hooks.StartService(); err != nil {
			b.hooks.Logf("starting the service: %v", err)
			return b.answer(failed{Error: err.Error()})
		}
		w := b.world(b.watching())
		b.tellTray(trayOf(w))
		return b.answer(w)
	case "openFolder", "openConfig":
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		// The folder is opened by Explorer with the rights of the user of
		// the desktop: nothing is changed, and nothing is asked.
		open := b.hooks.OpenFolder
		if name == "openConfig" {
			if why, no := refused(openConfigChange); no {
				return b.answer(failed{Error: why})
			}
			open = b.hooks.OpenConfig
		}
		if err := open(); err != nil {
			b.hooks.Logf("%s: %v", name, err)
			return b.answer(failed{Error: err.Error()})
		}
		return "{}", nil
	case "setSignIn":
		var on flag
		if err := decode(args, &on); err != nil {
			return "", err
		}
		change := "do not open tuntap at sign-in any more"
		if on.On {
			change = "open tuntap at sign-in, with the rights of an administrator"
		}
		if why, no := refused(change); no {
			return b.answer(failed{Error: why})
		}
		if err := b.hooks.SetSignIn(on.On); err != nil {
			b.hooks.Logf("setSignIn(%v): %v", on.On, err)
			return b.answer(failed{Error: err.Error()})
		}
		b.mu.Lock()
		b.signInKnown, b.signInOn, b.signInErr = true, on.On, ""
		b.mu.Unlock()
		return "{}", nil
	case "setPinned":
		var on flag
		if err := decode(args, &on); err != nil {
			return "", err
		}
		b.mu.Lock()
		b.pinned = on.On
		b.mu.Unlock()
		b.hooks.Pin(on.On)
		return "{}", nil
	case "minimize":
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		b.hooks.Minimize()
		return "{}", nil
	case "copy":
		var c struct {
			Text string `json:"text"`
		}
		if err := decode(args, &c); err != nil {
			return "", err
		}
		if len(c.Text) > maxCopyBytes {
			return b.answer(failed{Error: fmt.Sprintf("The text is %d bytes, and at most "+
				"%d are copied at once. Nothing is copied.", len(c.Text), maxCopyBytes)})
		}
		if err := b.hooks.Copy(c.Text); err != nil {
			b.hooks.Logf("copy: %v", err)
			return b.answer(failed{Error: err.Error()})
		}
		return "{}", nil
	case "hide":
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		b.hooks.Hide()
		return "{}", nil
	case "quit":
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		b.hooks.Quit()
		return "{}", nil
	case "drawn":
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		b.hooks.Drawn()
		return "{}", nil
	}
	return "", fmt.Errorf("%q is not something the page may ask", name)
}

// flag is an argument that says on or off.
type flag struct {
	On bool `json:"on"`
}

// failed is an answer that says what went wrong.
type failed struct {
	Error string `json:"error"`
}

// decode reads args into into. args must be one JSON object, with the
// fields of into and no others: the page is given what it may ask, and
// nothing in a call may mean more than that.
func decode(args string, into any) error {
	if !strings.HasPrefix(strings.TrimSpace(args), "{") {
		return fmt.Errorf("%w: the arguments are not an object", errArgs)
	}
	dec := json.NewDecoder(strings.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%w: %v", errArgs, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: there is more after the object", errArgs)
	}
	return nil
}

// errArgs is what a call gives that is not as the table of Call says.
var errArgs = errors.New("the arguments of the call are not as they should be")

// answer is v as the page gets it.
func (b *Bridge) answer(v any) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("making the answer for the page: %w", err)
	}
	return string(data), nil
}

// watching is what the page looks at now.
func (b *Bridge) watching() watch {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.watched
}

// cliResult is what a command of the CLI said. World is the world after
// the command, when it changed anything.
type cliResult struct {
	Code  int    `json:"code"`
	Out   string `json:"out"`
	Err   string `json:"err"`
	World *world `json:"world,omitempty"`
}

// runCLI runs a command of the CLI, as tuntap runs it, in this
// process. page says that the page asks: then a command that changes
// anything is shown to the administrator first, and run after a yes.
func (b *Bridge) runCLI(args string, page bool) (string, error) {
	var a struct {
		Argv []string `json:"argv"`
		Line string   `json:"line"`
	}
	if err := decode(args, &a); err != nil {
		return "", err
	}
	argv := a.Argv
	switch {
	case len(argv) != 0 && a.Line != "":
		return "", errors.New("the call gives the command twice")
	case a.Line != "":
		argv = splitLine(a.Line)
	}
	// A command that is too long is not run, and is answered as the CLI
	// answers what is no command: with the code 2, and why.
	size := len(a.Line)
	for _, word := range a.Argv {
		size += len(word) + 1
	}
	if size > maxCLIBytes {
		return b.answer(cliResult{Code: 2, Err: fmt.Sprintf("tuntap: the command is %d "+
			"bytes long, and at most %d are run.\n", size, maxCLIBytes)})
	}
	// The command is read once, before anything is asked, and what was
	// read is what is run after the yes. Reading it asks nothing of the
	// service or of the machine (cli.Parse). What is no command (a word
	// that is none, a word too many, a flag that is not known) has
	// nothing that is run, and so no change to say yes to: it is answered
	// as in a terminal, with the code 2 and why, and no box is shown.
	var out, errOut strings.Builder
	command, code := cli.Parse(argv, &out, &errOut)
	if command == nil {
		return b.answer(cliResult{Code: code, Out: out.String(), Err: errOut.String()})
	}
	if page && changes(argv) {
		// The words are shown as they are run, also when they came as a
		// line: the line is cut into them above.
		if why := b.consentWith(commandText(argv), b.mayAsk(argv)); why != "" {
			return b.answer(cliResult{Code: 1, Err: "tuntap: " + why + "\n"})
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), cliTimeout)
	defer cancel()
	code = command.Run(ctx, b.client, cliTimeout, &out, &errOut)
	result := cliResult{Code: code, Out: out.String(), Err: errOut.String()}
	// The code 2 is of a command that is not one: nothing was asked of
	// the service, so there is nothing to read again.
	if code != 2 && changes(argv) {
		w := b.world(b.watching())
		b.tellTray(trayOf(w))
		result.World = &w
	}
	return b.answer(result)
}

// changes says whether the command can change anything: of the tunnel, of
// the service or of this machine. Then the page is given the world after
// it, the tray is told, and, when the page asks, the administrator says
// yes first (S5-17). So it names the commands that only read, and takes
// every other one for a change: a command that the CLI runs and that is
// not known here is asked about, and is not run unseen. It is asked of
// what the CLI read as a command (runCLI): a word that is no command is
// not run at all.
func changes(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	switch argv[0] {
	case "status", "version", "help", "conns",
		"-h", "--help", "-v", "--version":
		return false
	case "allow", "deny":
		return len(argv) < 2 || argv[1] != "list"
	case "kill-switch", "capture", "sign-in":
		return len(argv) > 1 // alone it only says whether it is on
	case "cx":
		return len(argv) < 2 ||
			(argv[1] != "list" && argv[1] != "files" && argv[1] != "logs")
	}
	return true
}

// AskSignIn asks whether the program starts at sign-in, for the world to
// say. The app asks once, before the page is shown.
func (b *Bridge) AskSignIn() {
	on, err := b.hooks.SignIn()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.signInKnown, b.signInOn, b.signInErr = err == nil, on, ""
	if err != nil {
		b.signInErr = err.Error()
		b.hooks.Logf("asking whether tuntap starts at sign-in: %v", err)
	}
}

// PushNow gives the page and the tray what the service says now. The app
// calls it when the window is shown: the page was not pushed to while it
// was hidden.
func (b *Bridge) PushNow() {
	w := b.world(b.watching())
	b.tellTray(trayOf(w))
	b.hooks.Push(w)
}

// tellTray tells the tray the state of the tunnel, when it is another
// than the one it was told.
func (b *Bridge) tellTray(state sign.State) {
	b.mu.Lock()
	same := b.told && state == b.tray
	b.tray, b.told = state, true
	b.mu.Unlock()
	if !same {
		b.hooks.Tray(state)
	}
}

// Poll asks the service until ctx ends, and tells the tray and the page
// what it says. It returns when ctx ends (rule C3). A world that was read
// while ctx ended is not given: the program is ending, and the window and
// the tray are going (app_windows.go, end).
func (b *Bridge) Poll(ctx context.Context) {
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		w := b.world(b.watching())
		if ctx.Err() != nil {
			return
		}
		b.tellTray(trayOf(w))
		b.hooks.Push(w)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// watch says what the page looks at: the connection table, only while its
// tab is open, as it can be large, and the logs of these programs, only
// while their sheet is open.
type watch struct {
	Conns bool     `json:"conns"`
	Logs  []string `json:"logs"`
}

// check refuses a watch that asks for more than the window shows: more
// logs than maxWatchedLogs, or the log of a name that no program can have.
// Such a name is not asked of the service at all.
func (w watch) check() error {
	if len(w.Logs) > maxWatchedLogs {
		return fmt.Errorf("%w: %d logs are asked for, and the window looks at %d at most",
			errArgs, len(w.Logs), maxWatchedLogs)
	}
	for _, name := range w.Logs {
		if !cxmgr.ValidName(name) {
			return fmt.Errorf("%w: a log is asked for by a name that no program can have", errArgs)
		}
	}
	return nil
}

// world is what the window shows, in the shape of the design of the
// window (new-app-ui/data.js): the fields of the API, with the times in
// milliseconds since 1970.
type world struct {
	Status *status             `json:"status"`
	Conns  []conn              `json:"conns"`
	CX     []cx                `json:"cx"`
	Logs   map[string][]string `json:"logs"`
	Folder []string            `json:"folder"`
	// LogsError says, for a program, why its log could not be read.
	LogsError map[string]string `json:"logs_error,omitempty"`
	// Fail says that the service could not be reached, and why.
	Fail *failure `json:"fail"`
	// Badconfig says that config.json could not be read at the start of
	// the server. The status says what is wrong with it.
	Badconfig bool  `json:"badconfig,omitempty"`
	SignIn    *bool `json:"sign_in"`
	// SignInErr says why it cannot be said whether the program starts at
	// sign-in.
	SignInErr string `json:"sign_in_error,omitempty"`
	Pinned    bool   `json:"pinned"`
	// Platform is the system the page is on, "win" or "mac": the page has
	// words and keys of its own for each.
	Platform string `json:"platform"`
	// What could not be read, when a part of the service did not answer.
	CXError    string `json:"cx_error,omitempty"`
	FilesError string `json:"files_error,omitempty"`
	ConnsError string `json:"conns_error,omitempty"`
	// Version is the version of the program.
	Version string `json:"version"`
}

// failure is why the service could not be reached: 503 when it does not
// run, 403 when this program may not ask, and 500 for the rest.
type failure struct {
	Code int    `json:"code"`
	Text string `json:"text"`
}

// status, filter, conn, cx and cxExit are what the API sends, with the
// times in milliseconds since 1970, and 0 when there was none.
type status struct {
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
	Filter   filter   `json:"filter"`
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

type filter struct {
	Default string   `json:"default"`
	Allow   []string `json:"allow"`
	Deny    []string `json:"deny"`
}

type conn struct {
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
}

type cx struct {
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

// world asks the service, and returns what the window shows. When one
// part does not answer, the world says so in that part.
func (b *Bridge) world(w watch) world {
	ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
	defer cancel()
	out := world{
		Conns: []conn{}, CX: []cx{}, Logs: map[string][]string{},
		Folder: []string{}, Version: version.Version, Platform: pagePlatform,
	}
	b.mu.Lock()
	out.Pinned = b.pinned
	if b.signInKnown {
		on := b.signInOn
		out.SignIn = &on
	}
	out.SignInErr = b.signInErr
	b.mu.Unlock()

	st, err := b.client.Status(ctx)
	if err != nil {
		out.Fail = failureOf(err)
		return out
	}
	out.Status = statusOf(st)
	// The default of the filter is empty only when config.json could not
	// be read: then the status says what is wrong with it.
	out.Badconfig = st.Filter.Default == "" && st.Error != ""
	if instances, err := b.client.CXList(ctx); err != nil {
		out.CXError = err.Error()
	} else {
		out.CX = cxsOf(instances)
	}
	if files, err := b.client.CXFiles(ctx); err != nil {
		out.FilesError = err.Error()
	} else {
		out.Folder = files
		if out.Folder == nil {
			out.Folder = []string{}
		}
	}
	if w.Conns {
		if conns, err := b.client.Conns(ctx); err != nil {
			out.ConnsError = err.Error()
		} else {
			out.Conns = connsOf(conns)
		}
	}
	for _, name := range w.Logs {
		lines, err := b.client.CXLogs(ctx, name, logLines)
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
func failureOf(err error) *failure {
	switch {
	case errors.Is(err, ipc.ErrNotRunning):
		return &failure{Code: 503, Text: "The tuntap service is not running."}
	case errors.Is(err, ipc.ErrDenied):
		// Only when tuntap does not run as administrator.
		return &failure{Code: 403, Text: "The service answers only programs that run as administrator."}
	}
	return &failure{Code: 500, Text: "The service did not answer: " + err.Error()}
}

// statusOf is the status of the API with the times in milliseconds.
func statusOf(st api.Status) *status {
	out := &status{
		Version: st.Version, State: st.State, Busy: st.Busy, Adapter: st.Adapter,
		Address: st.Address, MTU: st.MTU, Error: st.Error,
		Address6: st.Address6, Address4: st.Address4,
		Warning: st.Warning, Filter: filter{Default: st.Filter.Default},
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
func connsOf(conns []api.Conn) []conn {
	out := make([]conn, 0, len(conns))
	for _, c := range conns {
		out = append(out, conn{
			Verdict: c.Verdict, By: c.By, To: c.To, Direction: c.Direction, Protocol: c.Protocol,
			Src: c.Src, Dst: c.Dst, SrcPort: c.SrcPort, DstPort: c.DstPort,
			ICMP: c.ICMP, FirstSeen: millis(c.FirstSeen), LastSeen: millis(c.LastSeen),
			Packets: c.Packets, Bytes: c.Bytes})
	}
	return out
}

// cxsOf is the list of the CX instances with the times in milliseconds.
func cxsOf(list []api.CXStatus) []cx {
	out := make([]cx, 0, len(list))
	for _, i := range list {
		one := cx{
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

// trayOf is the state of the tunnel for the icon of the tray.
func trayOf(w world) sign.State {
	switch {
	case w.Fail != nil || w.Status == nil:
		return sign.Off
	case w.Status.Busy:
		return sign.Busy
	case w.Badconfig || (w.Status.State == api.StateDown && w.Status.Error != ""):
		return sign.Failed
	case w.Status.State == api.StateUp:
		return sign.Up
	}
	return sign.Down
}
