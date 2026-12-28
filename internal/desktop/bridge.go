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
	"github.com/skycoin/skycoin-cx-tuntap/internal/pagedata"
	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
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

// The limits of a call of the page (S5-16). The page has the word of the
// run, and through "cli" the powers of the CLI, so these are no wall
// against it. They keep a page that goes wrong from making the program
// read, hold or hand on more than the window ever needs.
const (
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

// What the page is given, and the reading of its calls, are of package
// pagedata: the page of the app of Android is the same one.
type (
	world = pagedata.World
	watch = pagedata.Watch
)

var (
	decode  = pagedata.Decode
	errArgs = pagedata.ErrArgs
)

// Hooks is what the program does outside the service. The app gives the
// real ones (app_windows.go); a test gives fakes.
type Hooks struct {
	StartService func() error
	// Elevate asks for the rights that the window needs to speak to the
	// service, and does not wait for them: on Linux, where the desktop asks
	// for the password.
	Elevate    func()
	OpenFolder func() error
	OpenConfig func() error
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
		{"asking for the rights", h.Elevate != nil},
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
	// trayAsks says whether the menu of the tray waits for the yes too
	// (words_*.go).
	trayAsks bool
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
		trayAsks: trayAsks, clock: time.Now}, nil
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
//	elevate      {}                      ask for the rights, where the window can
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
// made without the box. On Linux every program of the user can choose in
// it, and a change waits for the yes as one of the page does (trayAsks).
func (b *Bridge) Tray(name, args string) (string, error) {
	return b.call(name, args, b.trayAsks)
}

// call answers a call of the table of Call. asks says that a change waits for
// the yes of the administrator: always when the page asks.
func (b *Bridge) call(name, args string, asks bool) (string, error) {
	// refused is the answer to a change that the administrator did not
	// say yes to, and whether there is one.
	refused := func(change string) (string, bool) {
		if !asks || change == "" {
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
		if err := w.Check(); err != nil {
			return "", err // and what the page looked at before stays
		}
		b.mu.Lock()
		b.watched = w
		b.mu.Unlock()
		return b.answer(b.world(w))
	case "cli":
		return b.runCLI(args, asks)
	case "startService":
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		if why, no := refused("start the service of CX TUNTAP"); no {
			return b.answer(failed{Error: why})
		}
		if err := b.hooks.StartService(); err != nil {
			b.hooks.Logf("starting the service: %v", err)
			return b.answer(failed{Error: err.Error()})
		}
		w := b.world(b.watching())
		b.tellTray(trayOf(w))
		return b.answer(w)
	case "elevate":
		// The box of the system that asks for the password is what asks for
		// the yes.
		if err := decode(args, &nothing); err != nil {
			return "", err
		}
		b.hooks.Elevate()
		return b.answer(b.world(b.watching()))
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
		change := "do not open CX TUNTAP at sign-in any more"
		if on.On {
			change = signInChange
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
// process. asks says that a command that changes anything is shown to the
// administrator first, and run after a yes.
func (b *Bridge) runCLI(args string, asks bool) (string, error) {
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
	if asks && changes(argv) {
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

// world is what the window shows: what the service says (pagedata.Read), and
// what the program itself knows.
func (b *Bridge) world(w watch) world {
	ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
	defer cancel()
	out := pagedata.Read(ctx, b.client, w)
	out.Platform = pagePlatform
	b.mu.Lock()
	defer b.mu.Unlock()
	out.Pinned = b.pinned || !flyout
	if b.signInKnown {
		on := b.signInOn
		out.SignIn = &on
	}
	out.SignInErr = b.signInErr
	return out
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
