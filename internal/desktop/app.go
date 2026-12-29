//go:build (windows && (amd64 || arm64)) || (darwin && purego) || (linux && !android && purego)

package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// The program of the tray: a Wails app with one window and one icon in
// the tray. The window is a flyout while nothing keeps it: without a
// frame, 380 by 600, without a button in the taskbar, at the icon of the
// tray, and it goes back to the tray when it loses the focus or when Esc
// is pressed. "Keep open as a window" makes it a window that stays: still
// without a frame (the page has the title bar of its design, which drags
// the window), resizable from 380 by 480 to 380 by 900, with a button in
// the taskbar, and it does not go back to the tray when it loses the
// focus. Its title bar has the way back to the tray.
//
// What is here is what the program does, through the API of Wails, and is
// the same on Windows and on macOS. What is of one system alone is in
// app_windows.go and in app_darwin.go: what the system asks of the
// program before it starts (begin), what Wails is given of the system
// (appOptions, windowOptions), the picture of the tray, the box that asks
// for a yes, the way an error that ends the program is shown, and what is
// done when a window is kept open (taskbarButton).

// windowTitle is the name of the window of tuntap, as Wails gives it to
// the window of the system.
const windowTitle = "CX TUNTAP"

// instanceID names the one instance of the program for Wails: started
// again, the second one only tells the first to show its window.
const instanceID = "skycoin.tuntap-gui"

// The size of the window in the pixels the system counts (DIPs on
// Windows, points on macOS): the web engine scales them with the screen.
const (
	width, height        = 380, 600
	pinnedMin, pinnedMax = 480, 900
)

// gui is the program as it runs.
type gui struct {
	app    *application.App
	win    *application.WebviewWindow
	tray   *application.SystemTray
	bridge *Bridge
	icons  trayPictures
	log    *log.Logger
	// cancel ends what the workers were given to wait for, and endApp asks
	// Wails to end the program: start gives both.
	cancel context.CancelFunc
	endApp func()
	// ended is closed when the program begins to end: what waits for
	// something that may not come any more is let go then.
	ended chan struct{}
	// drawn is closed when the page says that it has drawn the window
	// once (pageDrawn): the window opens at the start after that, and not
	// before (showWhenDrawn).
	drawn     chan struct{}
	drawnOnce sync.Once

	// workers is what the program started in the background. It is waited
	// for when the program ends (end, R5-D03).
	workers sync.WaitGroup

	mu       sync.Mutex
	pinned   bool
	veiled   bool      // the first show of the window was made invisible (veil)
	asking   int       // the boxes of the program that are up (confirm)
	wentAway time.Time // when the window last went to the tray by itself
	menuFor  string    // what the menu of the tray was made for
	shown    time.Time // when the window was shown last
	started  time.Time // when the program started
	// ending is set when the program begins to end. From then on nothing
	// is given to Wails, and no worker is started: see live.
	ending bool
}

// Wails makes the icon of the tray in the background, after the program
// has started (R5-D01): a sign given to the tray before the icon is there
// is lost, and the window cannot be put at the icon. For a moment after
// the start the sign is given again with every world, and around the
// start the tray is waited for before the window is put at the icon.
const (
	trayAgainFor = 3 * time.Second
	trayStartFor = time.Second
	trayTries    = 40
	trayWait     = 50 * time.Millisecond
)

// pageWait is how long the start waits for the page to say that it drew
// the window (waitDrawn). A page that does not say it is not waited for
// any longer: the window opens as it is.
var pageWait = 2 * time.Second

// developerVariable is the variable of the environment with which a developer
// says that a development build is wanted.
const developerVariable = "TUNTAP_GUI_DEV"

// mayStart refuses a development build that has the rights of an
// administrator, unless a developer asked for it. In such a build the web
// engine has its developer tools and its context menu, and with them the page
// can be told to do anything that the program may do.
func mayStart(production, admin, asked bool) error {
	if production || !admin || asked {
		return nil
	}
	return errors.New("this is a development build, and it does not run with the rights of an " +
		"administrator: build tuntap with \"go run ./tools/build\", or set " + developerVariable)
}

// start is the program of the tray. It returns when the user quit it.
func start(opts Options) error {
	if err := mayStart(production, state.IsAdmin(), os.Getenv(developerVariable) != ""); err != nil {
		return shown(err, "CX TUNTAP does not start.")
	}
	// What the system asks of the program before it starts, and the folder
	// that is its own. Until then there is no log, so none is pointed at.
	folder, err := begin()
	if err != nil {
		return shown(err, "CX TUNTAP does not start.")
	}
	// Without its log the program does not start: see openLog.
	logFile, logger, err := openLog(folder)
	if err != nil {
		return shown(err, "Without its log CX TUNTAP does not start.")
	}
	client := api.NewClient(dialService)
	ctx, cancel := context.WithCancel(context.Background())
	g := &gui{log: logger, cancel: cancel, started: time.Now(), pinned: !flyout,
		ended: make(chan struct{}), drawn: make(chan struct{})}
	// From here everything that was opened is closed when start returns,
	// whether the program ran or not, in the order of end (R5-D03). What
	// went wrong and what did not close are returned together.
	stop := func(cause error) error {
		return errors.Join(cause, g.end(func() { client.Close(); closeRights() }, logFile.Close))
	}
	bridge, err := NewBridge(client, g.hooks())
	if err != nil {
		return said(stop(err))
	}
	g.bridge = bridge
	if g.icons, err = trayIcons(); err != nil {
		return said(stop(err))
	}

	// tools/build makes production builds only.
	if !production {
		logger.Print("this is a development build of tuntap: the developer tools of the web engine are on")
	}

	// What Wails is told that is the same on every system. What is of the
	// system alone is added by appOptions: on Windows the web engine and
	// where it keeps its files, and without the engine there is no window.
	options, err := appOptions(application.Options{
		Name:        windowTitle,
		Description: "The window of CX TUNTAP, in the tray",
		Services:    []application.Service{application.NewService(&pageBridge{bridge})},
		Assets: application.AssetOptions{
			Handler:        page(&assets, bridge.Token()),
			Middleware:     policy,
			DisableLogging: true,
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: instanceID,
			OnSecondInstanceLaunch: func(data application.SecondInstanceData) {
				// A second start with "hidden" is the task of the
				// sign-in: it asks for no window.
				if !slices.Contains(data.Args, "hidden") {
					g.show()
				}
			},
		},
		Logger:   slog.New(slog.NewTextHandler(logger.Writer(), nil)),
		LogLevel: slog.LevelError,
	})
	if err != nil {
		logger.Print(err)
		return said(stop(err))
	}
	app, err := makeApp(options)
	if err != nil {
		logger.Print(err)
		return said(stop(err))
	}
	g.app = app
	g.endApp = app.Quit

	g.win = app.Window.NewWithOptions(windowOptions(application.WebviewWindowOptions{
		Name:                       "main",
		Title:                      windowTitle,
		Width:                      width,
		Height:                     height,
		Frameless:                  true,
		DisableResize:              true,
		Hidden:                     true,
		DefaultContextMenuDisabled: true,
		DevToolsEnabled:            false,
		BackgroundType:             application.BackgroundTypeSolid,
		BackgroundColour:           application.NewRGBA(255, 255, 255, 255),
	}))

	g.tray = app.SystemTray.New()
	g.tray.SetIcon(g.icons.light[sign.Off]).
		SetDarkModeIcon(g.icons.dark[sign.Off]).
		SetTooltip(windowTitle)
	g.tray.OnClick(g.trayClick)
	g.tray.OnRightClick(g.tray.ShowMenu)
	g.menuFor = ""
	g.menu(&world{})

	// The flyout goes back to the tray when it loses the focus. A window
	// that is kept open stays. A box of the program counts as the program:
	// the window stays under it (boxIsUp).
	g.win.OnWindowEvent(events.Common.WindowLostFocus, func(*application.WindowEvent) {
		if g.pinnedNow() || g.boxIsUp() || !g.win.IsVisible() {
			return
		}
		g.hide()
	})
	// The close button of a window that is kept open brings back the
	// flyout: the program goes on in the tray.
	g.win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		g.setPinned(false)
		if flyout {
			g.hide()
		}
	})
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		if !opts.Hidden {
			// In a worker: it waits for the page, and ends with the program.
			g.worker(g.showWhenDrawn)
		}
	})

	// Asking whether the program starts at sign-in takes a moment: the
	// window opens first, and the world says the answer when it has it.
	g.worker(bridge.AskSignIn)
	// The workers below end when start returns (rule C3): end waits for
	// them, and then closes what they used.
	g.worker(func() {
		// The tray is told the state of the tunnel with the first world,
		// and then only when it changes: Wails is waited for first
		// (R5-D01).
		waitFor(trayTries, trayWait, g.nativeThere)
		bridge.Poll(ctx)
	})
	g.worker(func() { g.watchFocus(ctx) })

	runErr := app.Run()
	if runErr != nil {
		logger.Printf("tuntap ends with an error: %v", runErr)
	}
	if err := stop(runErr); err != nil {
		return said(err)
	}
	return nil
}

// wailsVariables is how the names of the variables begin that Wails reads
// for itself, and the web engine of Windows. This program uses none of them.
var wailsVariables = []string{"WAILS_", "WEBVIEW2_"}

// makeApp makes the app of Wails, and is the only place that does. The
// first thing application.New does is to look in the environment for the
// orders of the updater of Wails, which this program does not use: with
// WAILS_UPDATER_HELPER and two paths there it puts one file in the place of
// the other, starts it, and ends. The window has the rights of the
// administrator on Windows and of root on macOS, and the environment comes
// from who started it, who may have neither. So the variables of Wails are
// taken out first, and what this program starts does not get them either. So
// are those of the web engine: Wails sets the ones it knows, and one that it
// does not know can hold the page back until a debugger comes.
func makeApp(options application.Options) (*application.App, error) {
	if err := forgetWailsVariables(); err != nil {
		return nil, err
	}
	return application.New(options), nil
}

// forgetWailsVariables takes the variables of wailsVariables out of the
// environment of this program. Windows does not tell large letters from small ones in
// the name of a variable, so neither does this.
func forgetWailsVariables() error {
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if !slices.ContainsFunc(wailsVariables, func(begin string) bool {
			return len(name) >= len(begin) && strings.EqualFold(name[:len(begin)], begin)
		}) {
			continue
		}
		if err := os.Unsetenv(name); err != nil {
			return fmt.Errorf("taking %s out of the environment: %w", name, err)
		}
	}
	return nil
}

// endWait is how long end waits for the workers of the program. A reading
// of the service takes at most three seconds; a command of the tray can
// take two minutes, and is not waited for. A test makes it short.
var endWait = 5 * time.Second

// end is how the program ends, on every path of start (R5-D03). Nothing is
// given to Wails any more, and the workers are told to end. They are
// waited for, for endWait: a worker that is still busy then is left, and
// that is said in the log. Then the client of the service is closed, and
// then the log. An error of closing the log is returned, and not dropped
// (rule C4).
//
// The order matters. Wails runs what is asked of the window and the tray
// on the thread of app.Run, and a call waits for its answer there. After
// app.Run that thread is gone, and a call that waits for it then waits
// forever: so nothing is asked any more once the program begins to end,
// and what was asked before is let go first (quit). The client and the
// log are closed after the workers, so that none of them writes to a log
// that is closed.
func (g *gui) end(closeClient func(), closeLog func() error) error {
	// When the program was asked to end from the page or from the tray,
	// the end began then (quit). This says it for the other paths.
	g.beginEnd()
	g.cancel()
	gone := make(chan struct{})
	go func() {
		g.workers.Wait()
		close(gone)
	}()
	select {
	case <-gone:
	case <-time.After(endWait):
		g.log.Print("tuntap ends while something it started is still busy; it is not waited for")
	}
	closeClient()
	if err := closeLog(); err != nil {
		return fmt.Errorf("closing the log of tuntap: %w", err)
	}
	return nil
}

// beginEnd says that the program begins to end, and says whether this
// call is what began it.
func (g *gui) beginEnd() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	first := !g.ending
	g.ending = true
	if first && g.ended != nil {
		close(g.ended) // what waited for an answer is let go
	}
	return first
}

// live says whether the window and the tray of Wails are still there to be
// spoken to. It is false once the program begins to end (end).
func (g *gui) live() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.ending
}

// worker starts f as one of the program's: end waits for it. Nothing is
// started once the program begins to end, so that what end waits for is
// fixed when it begins to.
func (g *gui) worker(f func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ending {
		return
	}
	g.workers.Add(1)
	go func() {
		defer g.workers.Done()
		f()
	}()
}

// quit is what ends the program, from the page and from the menu of the
// tray. The end begins here, before Wails is asked, so that no worker
// asks Wails for anything after that. Quit itself is asked from a
// goroutine of its own: on the thread of Wails (a click on the menu of the
// tray is one there) it would end that thread at once, with the calls of
// the workers still waiting for it. From another goroutine it is one more
// call that waits, and Wails runs everything that waits at once: what
// waited already is answered, and then the thread ends.
func (g *gui) quit() {
	if !g.beginEnd() {
		return
	}
	go g.endApp()
}

// hooks is what the bridge may do outside the service.
func (g *gui) hooks() Hooks {
	return Hooks{
		StartService: startService,
		Elevate:      elevate,
		OpenFolder: func() error {
			place, err := svc.CXFiles()
			if err != nil {
				return err
			}
			return svc.OpenFolder(place.Programs)
		},
		OpenConfig: svc.OpenConfig,
		SignIn:     svc.SignInInstalled,
		SetSignIn:  svc.SetSignIn,
		Copy: func(text string) error {
			if g.app.Clipboard.SetText(text) {
				return nil
			}
			return errors.New("the clipboard did not take it")
		},
		Confirm:  g.confirm,
		Pin:      g.setPinned,
		Minimize: func() { g.win.Minimise() },
		Hide:     g.hide,
		Quit:     g.quit,
		Tray:     g.trayState,
		Push:     g.push,
		Drawn:    g.pageDrawn,
		Logf:     func(format string, args ...any) { g.log.Printf(format, args...) },
	}
}

// confirm shows the box over the window, when the window is on the
// screen, and says whether the answer was yes. A box that cannot be shown
// is a no. While it is up the window stays under it, and does not go back
// to the tray when the box takes the focus from it (boxIsUp).
func (g *gui) confirm(text string) bool {
	g.mu.Lock()
	g.asking++
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.asking--
		g.mu.Unlock()
	}()
	yes, err := askBox(g, text)
	if err != nil {
		g.log.Printf("the box that asks about a change: %v", err)
	}
	return yes
}

// askBox is the box of the system that asks for a yes, and says what it
// answered (app_windows.go, app_darwin.go). A test stands in for it.
var askBox = askBoxOfSystem

// boxIsUp says whether the window is to stay although it has not the
// focus: a box of the program is up, or is in front of it.
func (g *gui) boxIsUp() bool {
	g.mu.Lock()
	asking := g.asking > 0
	g.mu.Unlock()
	return asking || g.boxInFront()
}

// production says whether this is a production build, in which the web
// engine has no developer tools and no context menu.
const production = productionBuild

// trayPictures are the pictures of the tray for every state of the tunnel:
// the one Wails shows on a light taskbar and in a light menu, and the one
// it shows on a dark one. On Windows they differ in the plate of State Off
// alone: its outline takes the ink of the appearance around it.
type trayPictures struct {
	light map[sign.State][]byte
	dark  map[sign.State][]byte
}

// of is the picture of a state for a light and for a dark appearance, and
// whether the state has one.
func (p trayPictures) of(state sign.State) (light, dark []byte, ok bool) {
	light, dark, ok = p.light[state], p.dark[state], false
	if light != nil && dark != nil {
		ok = true
	}
	return light, dark, ok
}

// trayState is told the state of the tunnel: the picture of the tray
// follows, for a light appearance and for a dark one.
//
// Both are given, with every state. On Windows, Wails shows the one for a
// dark appearance on a dark taskbar, whatever the other is: given only the
// one for a light appearance, the tray kept the plate of the start for
// good (Windows 10 in the dark theme, 10 December 2026), while its tip
// followed the tunnel. On macOS the two are one (app_darwin.go).
func (g *gui) trayState(state sign.State) {
	if !g.live() {
		return
	}
	light, dark, ok := g.icons.of(state)
	if !ok {
		return
	}
	g.tray.SetIcon(light).SetDarkModeIcon(dark).
		SetTooltip(windowTitle + ": " + trayTitle(state, nil))
}

// push gives the page what the service says, and brings the menu of the
// tray up to date. It is asked from a worker, so nothing is given to Wails
// once the program begins to end (end): the thread that answers is gone
// with app.Run.
func (g *gui) push(w world) {
	if !g.live() {
		return
	}
	g.menu(&w)
	if time.Since(g.started) < trayAgainFor {
		// The sign is told to the tray only when it changes, and the first
		// one may have come before the tray had its icon (R5-D01).
		g.trayState(trayOf(w))
	}
	// The menu took a moment, in which the program may have begun to end.
	if !g.live() {
		return
	}
	if data, err := json.Marshal(w); err == nil {
		g.win.EmitEvent("world", json.RawMessage(data))
	} else {
		g.log.Printf("making the world for the page: %v", err)
	}
}

// menu brings the menu of the tray up to date with the world. It is made
// again only when something in it changed.
func (g *gui) menu(w *world) {
	title, sub, main, mainArg := trayTexts(w)
	key := menuKey(w)
	g.mu.Lock()
	same := key == g.menuFor
	g.menuFor = key
	g.mu.Unlock()
	if same {
		return
	}

	menu := g.app.NewMenu()
	menu.Add(title).SetEnabled(false)
	if sub != "" {
		menu.Add(sub).SetEnabled(false)
	}
	menu.AddSeparator()
	switch main {
	case "":
	case "Start the service":
		// Not a command of the CLI: the program starts the service
		// itself, as the window asks it to.
		menu.Add(main).OnClick(func(*application.Context) { g.worker(func() { g.ask("startService", nil) }) })
	default:
		menu.Add(main).OnClick(func(*application.Context) { g.worker(func() { g.command(mainArg) }) })
	}
	menu.Add("Open CX TUNTAP").OnClick(func(*application.Context) { g.show() })
	if w.Status != nil && w.Status.Address != "" {
		address := w.Status.Address
		menu.Add("Copy my address").OnClick(func(*application.Context) {
			g.worker(func() { g.ask("copy", map[string]any{"text": address}) })
		})
	}
	if w.Fail == nil {
		cx := menu.AddSubmenu("CX programs")
		if len(w.CX) == 0 {
			cx.Add("(none)").SetEnabled(false)
		}
		for _, one := range w.CX {
			stop := one.State == "running" || one.State == "stopping"
			label := "Start " + one.Name
			if stop {
				label = "Stop " + one.Name
			}
			cx.Add(label).OnClick(func(*application.Context) {
				verb := "start"
				if stop {
					verb = "stop"
				}
				g.worker(func() { g.command([]string{"cx", verb, one.Name}) })
			})
		}
	}
	if signIn {
		menu.AddSeparator()
		menu.AddCheckbox("Start at sign-in", w.SignIn != nil && *w.SignIn).
			OnClick(func(ctx *application.Context) {
				// The check is read here, where the menu of the tray still
				// exists: the click does not wait for the Task Scheduler. It
				// says what the setting is to be: Wails has turned it over
				// before it calls (the S5 Windows run found it taken for what
				// it was, so that the click changed nothing).
				on := ctx.IsChecked()
				g.worker(func() { g.askSignIn(on) })
			})
	}
	menu.AddSeparator()
	menu.Add("Quit CX TUNTAP").OnClick(func(*application.Context) { g.quit() })
	g.tray.SetMenu(menu)
}

// command runs a command of the CLI for the menu of the tray.
func (g *gui) command(argv []string) {
	g.ask("cli", map[string]any{"argv": argv})
}

// ask calls the bridge for the menu of the tray, and writes what went
// wrong to the log: there is no window to say it in.
func (g *gui) ask(name string, args map[string]any) {
	data := []byte("{}")
	if args != nil {
		data, _ = json.Marshal(args)
	}
	answer, err := g.bridge.Tray(name, string(data))
	if err != nil {
		g.log.Printf("the menu of the tray asked %s: %v", name, err)
		return
	}
	var said struct {
		Code  int    `json:"code"`
		Err   string `json:"err"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(answer), &said); err != nil {
		g.log.Printf("the menu of the tray asked %s, and the answer is not as it should be: %v",
			name, err)
		return
	}
	switch {
	case said.Error != "":
		g.log.Printf("the menu of the tray asked %s: %s", name, said.Error)
	case said.Code != 0:
		g.log.Printf("the menu of the tray ran a command of the CLI, which ended with %d: %s",
			said.Code, said.Err)
	}
}

// askSignIn turns the start at sign-in on or off for the menu of the tray, and
// has the menu made again: the click has turned its check over already, also
// when the answer was no or it could not be done.
func (g *gui) askSignIn(on bool) {
	g.ask("setSignIn", map[string]any{"on": on})
	g.mu.Lock()
	g.menuFor = ""
	g.mu.Unlock()
	g.bridge.PushNow()
}

// show opens the window: the flyout at the icon of the tray, and a window
// that is kept open where the user left it, also from the taskbar.
func (g *gui) show() {
	if veils {
		g.veil(g.setAlpha)
	}
	if g.pinnedNow() {
		if g.win.IsMinimised() {
			g.win.Restore()
		} else {
			g.win.Show()
		}
	} else {
		g.putAtTray()
		g.win.Show()
	}
	g.win.Focus()
	g.mu.Lock()
	first := g.shown.IsZero()
	g.shown = time.Now()
	g.mu.Unlock()
	if first {
		elevate() // on Linux the password is asked for now, and not at sign-in
	}
}

// showWhenDrawn opens the window at the start, when its page is drawn.
// Before the first paint of the page the web view shows its own blank, and
// white: seen on macOS for 70 ms, on 21 December 2026. The page says that
// it drew the window (drawn, in the bridge); a page that does not say it
// in pageWait is not waited for, and the window opens as it is.
//
// Where a page is painted only while its window is shown (veils), the window
// is shown at once, and is invisible until then (veil).
func (g *gui) showWhenDrawn() {
	if veils || g.waitDrawn() {
		g.show()
	}
}

// veil makes the window invisible before it is shown the first time, and
// visible again when the page says that it is painted. After pageWait it is
// visible in any case: the window never stays on the screen unseen, where it
// would take the clicks. setAlpha is how much of the window is seen, from 0
// to 1.
func (g *gui) veil(setAlpha func(float64) error) {
	g.mu.Lock()
	first := !g.veiled
	g.veiled = true
	g.mu.Unlock()
	if !first {
		return
	}
	if err := setAlpha(0); err != nil {
		g.log.Printf("the window opens before its page is painted: %v", err)
		return
	}
	g.worker(func() {
		if !g.waitDrawn() || !g.live() {
			return // the program ends, and the window with it
		}
		if err := setAlpha(1); err != nil {
			g.log.Printf("making the window visible: %v", err)
		}
	})
}

// waitDrawn waits for the page to say that it drew the window, and says
// whether the window is opened now: not when the program began to end
// first, for then nothing is given to Wails (live); in any case after
// pageWait.
func (g *gui) waitDrawn() bool {
	select {
	case <-g.drawn:
		return true
	case <-time.After(pageWait):
		g.log.Printf("the page did not say in %v that it drew the window: it opens as it is", pageWait)
		return true
	case <-g.ended:
		return false
	}
}

// pageDrawn is told by the page that it has drawn the window once.
func (g *gui) pageDrawn() {
	if g.drawn == nil {
		return // a gui that was not started (a test)
	}
	g.drawnOnce.Do(func() { close(g.drawn) })
}

// putAtTray puts the flyout at the icon of the tray, as the system has it
// (atTrayIcon). Around the start of the program it waits for Wails to have
// made the window and the tray (R5-D01), but not for long and never after
// the first second: a click is not held up.
func (g *gui) putAtTray() {
	if time.Since(g.started) < trayStartFor {
		waitFor(trayTries, trayWait, g.nativeThere)
	}
	if err := g.atTrayIcon(); err != nil {
		// The window opens where it was then: the icon of the tray could
		// not be found, as when it is in the overflow menu.
		g.log.Printf("putting the window at the icon of the tray: %v", err)
	}
}

// waitFor asks ok until it says yes, at most tries times and with wait
// between the tries. It says whether ok said yes.
func waitFor(tries int, wait time.Duration, ok func() bool) bool {
	for try := 1; try <= tries; try++ {
		if ok() {
			return true
		}
		if try < tries {
			time.Sleep(wait)
		}
	}
	return false
}

// hide brings the window back to the tray.
func (g *gui) hide() {
	if !trayThere() {
		// Nothing would bring the window back. The service goes on.
		g.quit()
		return
	}
	g.win.Hide()
	g.mu.Lock()
	g.wentAway = time.Now()
	g.mu.Unlock()
}

// toggle is a click on the icon of the tray: the window opens, or goes
// back to the tray.
func (g *gui) toggle() {
	// A window that is kept open is as the other windows of the desktop:
	// the icon of the tray brings it to the front, as its button in the
	// taskbar does, and never takes it away.
	if g.pinnedNow() {
		g.show()
		return
	}
	// The click that opens the menu of the tray takes the focus from the
	// window, which goes back to the tray by itself: that is not a click
	// to open it again.
	g.mu.Lock()
	went := time.Since(g.wentAway)
	g.mu.Unlock()
	if g.win.IsVisible() {
		g.hide()
		return
	}
	if went >= 300*time.Millisecond {
		g.show()
	}
}

// setPinned keeps the window open as a window, or brings back the flyout.
// The window stays without a frame either way: the page draws the title
// bar of a window that is kept open, and the page of the flyout has none.
//
// Where the window cannot be a flyout it is always kept open, and this only brings
// it back to the tray.
func (g *gui) setPinned(on bool) {
	if !flyout {
		if !on {
			g.hide()
		}
		return
	}
	g.mu.Lock()
	g.pinned = on
	g.mu.Unlock()
	if on {
		g.win.SetResizable(true)
		g.win.SetMinSize(width, pinnedMin)
		g.win.SetMaxSize(width, pinnedMax)
	} else {
		g.win.SetMinSize(width, height)
		g.win.SetMaxSize(width, height)
		g.win.SetSize(width, height)
		g.win.SetResizable(false)
	}
	if err := g.taskbarButton(on); err != nil {
		g.log.Print(err)
	}
	if !on {
		g.hide()
	}
}

// pinnedNow says whether the window is kept open now.
func (g *gui) pinnedNow() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pinned
}

// watchFocus brings the window back to the tray when it is shown and
// nothing gave it the focus: a window that never had it cannot lose it.
// It ends when ctx ends (rule C3), and when the program begins to end:
// each of its questions to the window waits for the thread of Wails, which
// is gone after app.Run (end).
func (g *gui) watchFocus(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if !g.live() {
			return
		}
		g.mu.Lock()
		shown, pinned := g.shown, g.pinned
		g.mu.Unlock()
		if pinned || shown.IsZero() || time.Since(shown) < 500*time.Millisecond {
			continue
		}
		visible := g.win.IsVisible()
		if !g.live() {
			return
		}
		if visible && !g.win.IsFocused() && g.live() && !g.boxIsUp() {
			// Unless a box of the program is in front, as the one that asks
			// for a yes to a change (confirm): the window stays under it,
			// and has the focus again when the box is answered.
			g.hide()
		}
	}
}

// said shows the error that ends the program, says where more may be, and
// returns the error.
func said(err error) error {
	return shown(err, "The log of CX TUNTAP may say more, in its folder next to the state folder.")
}

// openLog is the log of the program: a file in its folder. On Windows the
// program has no console; on macOS it is started from one, with sudo, and
// what goes wrong before this is opened is said there. It stays open until
// the program ends (end). When it cannot be opened the program does not
// start, as the service does not without its log: what goes wrong would be
// said nowhere.
func openLog(folder string) (*state.Log, *log.Logger, error) {
	file, err := state.OpenLogFile(filepath.Join(folder, "tuntap-gui.log"))
	if err != nil {
		return nil, nil, fmt.Errorf("opening the log of tuntap in %s: %w", folder, err)
	}
	return file, log.New(file, "", log.LstdFlags), nil
}
