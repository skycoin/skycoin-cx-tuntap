//go:build windows && (amd64 || arm64)

package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/color"
	"log"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// The program on Windows: a Wails app with one window and one icon in
// the tray. The window is a flyout while nothing keeps it: without a
// frame, 380 by 600, without a button in the taskbar, at the icon of the
// tray, and it goes back to the tray when it loses the focus or when Esc
// is pressed. "Keep open as a window" makes it a window that stays: still
// without a frame (the page has the title bar of its design, which drags
// the window), resizable from 380 by 480 to 380 by 900, with a button in
// the taskbar, and it does not go back to the tray when it loses the
// focus. Its title bar has the way back to the tray.

// windowClass is the class of every window that Wails makes in the
// process: its own hidden window, the window of the tray, and the window
// of tuntap. So the window of tuntap is not looked for by its class alone:
// Wails says which one it is (gui.handle), and at the start it is waited
// for by its class, its name and its owner (windowIsMade).
const windowClass = "tuntap-gui-window"

// windowTitle is the name of the window of tuntap, as Wails gives it to
// the window of Windows.
const windowTitle = "tuntap"

// instanceID names the one instance of the program for Wails: started
// again, the second one only tells the first to show its window.
const instanceID = "skycoin.tuntap-gui"

// The size of the window in the pixels Windows counts (DIPs): the web
// engine scales them with the screen.
const (
	width, height        = 380, 600
	pinnedMin, pinnedMax = 480, 900
)

// traySizes are the sizes the icon of the tray is made in: Windows takes
// the one that fits the taskbar.
var traySizes = []int{16, 20, 24, 32, 48}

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

	// workers is what the program started in the background. It is waited
	// for when the program ends (end, R5-D03).
	workers sync.WaitGroup

	mu       sync.Mutex
	pinned   bool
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

// start is the program on Windows. It returns when the user quit it.
func start(opts Options) error {
	folder, err := svc.GUIFolder()
	if err != nil {
		return said(err)
	}
	// Without its log the program does not start: see openLog.
	logFile, logger, err := openLog(folder)
	if err != nil {
		return shown(err, "Without its log tuntap does not start.")
	}
	client := api.NewClient(ipc.DialContext)
	ctx, cancel := context.WithCancel(context.Background())
	g := &gui{log: logger, cancel: cancel, started: time.Now()}
	// From here everything that was opened is closed when start returns,
	// whether the program ran or not, in the order of end (R5-D03). What
	// went wrong and what did not close are returned together.
	stop := func(cause error) error {
		return errors.Join(cause, g.end(client.Close, logFile.Close))
	}
	// Without the web engine there is no window, and Wails would end the
	// program without a word: it is looked for first, and it is said. Only
	// the runtime for the whole machine is used, and Wails is given its
	// folder, so that it cannot fall back to one of a user (S5).
	browser, err := webview2BrowserFolder()
	if err != nil {
		logger.Print(err)
		return said(stop(err))
	}
	// Where the web engine keeps its files: a folder of the user. The
	// browser process of the engine runs below the administrator and
	// cannot write in the folder of the program (S5-07).
	data, err := webview2DataFolder()
	if err != nil {
		logger.Print(err)
		return said(stop(err))
	}
	bridge, err := NewBridge(client, g.hooks())
	if err != nil {
		return said(stop(err))
	}
	g.bridge = bridge
	if g.icons, err = trayIcons(); err != nil {
		return said(stop(err))
	}

	// Not a development build: in one, the web engine has its developer
	// tools and its context menu, and neither may be in a program that
	// runs as administrator. tools/build makes production builds only.
	if !production {
		logger.Print("this is a development build of tuntap: the developer tools of the web engine are on")
	}

	app := application.New(application.Options{
		Name:        "tuntap",
		Description: "The window of tuntap, in the tray",
		Services:    []application.Service{application.NewService(&pageBridge{bridge})},
		Windows: application.WindowsOptions{
			WndClass:                      windowClass,
			DisableQuitOnLastWindowClosed: true,
			// The runtime of the machine, and not one of a user: Wails
			// loads a DLL of it into this process, which runs as an
			// administrator.
			WebviewBrowserPath: browser,
			// The files of the engine are in the local data of the user
			// (webview2DataFolder): its browser process runs below the
			// administrator, and can write nowhere else.
			WebviewUserDataPath: data,
		},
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
	g.app = app
	g.endApp = app.Quit

	g.win = app.Window.NewWithOptions(application.WebviewWindowOptions{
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
		Windows: application.WindowsWindow{
			HiddenOnTaskbar:                   true,
			DisableFramelessWindowDecorations: true,
		},
	})

	g.tray = app.SystemTray.New()
	g.tray.SetIcon(g.icons.light[sign.Off]).
		SetDarkModeIcon(g.icons.dark[sign.Off]).
		SetTooltip("tuntap")
	g.tray.OnClick(g.toggle)
	g.tray.OnRightClick(g.tray.ShowMenu)
	g.menuFor = ""
	g.menu(&world{})

	// The flyout goes back to the tray when it loses the focus. A window
	// that is kept open stays.
	//
	// Wails says that the focus is lost also when it goes to the page of
	// the window itself: after the window was dragged or resized, the
	// first click in the page moves it there. So what counts is not what
	// Wails says, but which window is in front: the window goes back to
	// the tray only when it is one of another program.
	g.win.OnWindowEvent(events.Common.WindowLostFocus, func(*application.WindowEvent) {
		if g.pinnedNow() || !g.win.IsVisible() {
			return
		}
		if mine, ok := g.handle(); ok && inFamily(foreground(), mine) {
			return
		}
		g.hide()
	})
	// The close button of a window that is kept open brings back the
	// flyout: the program goes on in the tray.
	g.win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		g.setPinned(false)
		g.hide()
	})
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		if !opts.Hidden {
			g.show()
		}
	})

	// Asking the Task Scheduler takes a moment: the window opens first,
	// and the world says the answer when it has it.
	g.worker(bridge.AskSignIn)
	// The workers below end when start returns (rule C3): end waits for
	// them, and then closes what they used.
	g.worker(func() {
		// The tray is told the state of the tunnel with the first world,
		// and then only when it changes: Wails is waited for first
		// (R5-D01).
		waitFor(trayTries, trayWait, nativeThere)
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
		StartService: svc.StartService,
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
		Logf:     func(format string, args ...any) { g.log.Printf(format, args...) },
	}
}

// confirm shows the box over the window, when the window is on the
// screen, and says whether the answer was yes. A box that cannot be shown
// is a no.
func (g *gui) confirm(text string) bool {
	var owner windows.HWND
	if hwnd, ok := g.handle(); ok && windows.IsWindowVisible(hwnd) {
		owner = hwnd
	}
	yes, err := confirmBox(owner, text)
	if err != nil {
		g.log.Printf("the box that asks about a change: %v", err)
	}
	return yes
}

// production says whether this is a production build, in which the web
// engine has no developer tools and no context menu.
const production = productionBuild

// trayPictures are the pictures of the tray for every state of the tunnel:
// the one Wails shows on a light taskbar and in a light menu, and the one
// it shows on a dark one. Only the plate of State Off differs: its outline
// takes the ink of the appearance around it.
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

// trayIcons draws the picture of the tray for every state of the tunnel, as
// an icon of Windows with every size of traySizes: one for a light
// appearance and one for a dark one.
func trayIcons() (trayPictures, error) {
	pictures := trayPictures{
		light: make(map[sign.State][]byte, 5),
		dark:  make(map[sign.State][]byte, 5),
	}
	for _, state := range []sign.State{sign.Up, sign.Down, sign.Busy, sign.Failed, sign.Off} {
		var err error
		if pictures.light[state], err = trayIcon(state, sign.InkDark); err != nil {
			return trayPictures{}, err
		}
		if pictures.dark[state], err = trayIcon(state, sign.InkLight); err != nil {
			return trayPictures{}, err
		}
	}
	return pictures, nil
}

// trayIcon is the picture of one state, as an icon of Windows with every
// size of traySizes. ink is the outline of State Off, which follows the
// appearance around it; the other states do not use it.
func trayIcon(state sign.State, ink color.NRGBA) ([]byte, error) {
	var images []sign.Image
	for _, size := range traySizes {
		img, err := sign.Plate(state, size, ink)
		if err != nil {
			return nil, fmt.Errorf("drawing the icon of the tray: %w", err)
		}
		dib, err := sign.DIB(img)
		if err != nil {
			return nil, fmt.Errorf("drawing the icon of the tray: %w", err)
		}
		images = append(images, dib)
	}
	ico, err := sign.EncodeICO(images...)
	if err != nil {
		return nil, fmt.Errorf("making the icon of the tray: %w", err)
	}
	return ico, nil
}

// trayState is told the state of the tunnel: the picture of the tray
// follows, for a light appearance and for a dark one.
//
// Both are given, with every state. Wails shows the one for a dark
// appearance on a dark taskbar, whatever the other is: given only the one
// for a light appearance, the tray kept the plate of the start for good
// (Windows 10 in the dark theme, 10 December 2026), while its tip followed
// the tunnel.
func (g *gui) trayState(state sign.State) {
	if !g.live() {
		return
	}
	light, dark, ok := g.icons.of(state)
	if !ok {
		return
	}
	g.tray.SetIcon(light).SetDarkModeIcon(dark).
		SetTooltip("tuntap: " + trayTitle(state, nil))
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
	menu.Add("Open tuntap").OnClick(func(*application.Context) { g.show() })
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
	menu.AddSeparator()
	menu.AddCheckbox("Start at sign-in", w.SignIn != nil && *w.SignIn).
		OnClick(func(ctx *application.Context) {
			// The check is read here, where the menu of the tray still
			// exists: the click does not wait for the Task Scheduler. It
			// says what the setting is to be: Wails has turned it over
			// before it calls (the S5 Windows run found it taken for what
			// it was, so that the click changed nothing).
			on := ctx.IsChecked()
			g.worker(func() { g.ask("setSignIn", map[string]any{"on": on}) })
		})
	menu.AddSeparator()
	menu.Add("Quit tuntap").OnClick(func(*application.Context) { g.quit() })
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

// show opens the window: the flyout at the icon of the tray, and a window
// that is kept open where the user left it, also from the taskbar.
func (g *gui) show() {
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
	g.shown = time.Now()
	g.mu.Unlock()
}

// putAtTray puts the flyout at the icon of the tray. Around the start of
// the program it waits for Wails to have made the windows (R5-D01), but
// not for long and never after the first second: a click is not held up.
func (g *gui) putAtTray() {
	if time.Since(g.started) < trayStartFor {
		waitFor(trayTries, trayWait, nativeThere)
	}
	if err := g.tray.PositionWindow(g.win, 0); err != nil {
		// The window opens where it was then: the icon of the tray could
		// not be found, as when it is in the overflow menu.
		g.log.Printf("putting the window at the icon of the tray: %v", err)
	}
}

// nativeThere says whether Wails has made the window of the program and
// the window of the tray in this process. Until then the window cannot be
// placed, and the sign given to the tray is lost: the icon is registered
// right after the window of the tray is made, on the thread that also
// places windows, so what is placed after it finds the icon.
func nativeThere() bool {
	return windowIsMade(windowTitle, false) && windowIsMade("", true)
}

// windowIsMade says whether there is a window of the class of the
// program, with the name title, in this process: among the windows of the
// desktop, or among the message-only windows. The helper of Wails's main
// thread and the window of the tray are of the class too, and
// message-only windows are seen all over the desktop, so the owner is
// looked at: another program of tuntap may be running.
func windowIsMade(title string, messageOnly bool) bool {
	class, _ := windows.UTF16PtrFromString(windowClass)
	// The name is given as empty, and not left out: left out, Windows
	// answers with a window of any name.
	name, _ := windows.UTF16PtrFromString(title)
	me := windows.GetCurrentProcessId()
	parent := uintptr(0)
	if messageOnly {
		parent = ^uintptr(2) // HWND_MESSAGE is -3
	}
	for after := uintptr(0); ; {
		hwnd, _, _ := findWindowEx.Call(parent, after, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(name)))
		if hwnd == 0 {
			return false
		}
		var owner uint32
		getWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&owner)))
		if owner == me {
			return true
		}
		after = hwnd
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
func (g *gui) setPinned(on bool) {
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
		if visible && !g.win.IsFocused() && g.live() {
			// A box of the program is in front, as the one that asks the
			// administrator about a change (consent.go): the window stays
			// under it, and has the focus again when the box is answered.
			if mine, ok := g.handle(); ok && inFamily(foreground(), mine) {
				continue
			}
			g.hide()
		}
	}
}

// shown shows the error that ends the program, as the program has no
// console to print it in, says where more may be, and returns the error.
func said(err error) error {
	return shown(err, "The log of tuntap may say more, in its folder next to the state folder.")
}

// shown shows the error that ends the program, as the program has no
// console to print it in, with more to say under it, and returns the
// error.
func shown(err error, more string) error {
	text, terr := windows.UTF16PtrFromString(err.Error() + "\n\n" + more)
	caption, _ := windows.UTF16PtrFromString("tuntap")
	if terr == nil {
		_, _ = windows.MessageBox(0, text, caption,
			windows.MB_OK|windows.MB_ICONERROR|windows.MB_SETFOREGROUND)
	}
	return err
}

// openLog is the log of the program: a file in its folder, as the program
// has no console. It stays open until the program ends (end). When it
// cannot be opened the program does not start, as the service does not
// without its log: what goes wrong would be said nowhere.
func openLog(folder string) (*state.Log, *log.Logger, error) {
	file, err := state.OpenLogFile(filepath.Join(folder, "tuntap-gui.log"))
	if err != nil {
		return nil, nil, fmt.Errorf("opening the log of tuntap in %s: %w", folder, err)
	}
	return file, log.New(file, "", log.LstdFlags), nil
}

// The functions of Windows that golang.org/x/sys does not have. user32.dll
// is a system DLL and is loaded from System32 only.
var (
	user32 = windows.NewLazySystemDLL("user32.dll")

	getWindowLongPtrW        = user32.NewProc("GetWindowLongPtrW")
	setWindowLongPtrW        = user32.NewProc("SetWindowLongPtrW")
	setWindowPos             = user32.NewProc("SetWindowPos")
	getAncestor              = user32.NewProc("GetAncestor")
	findWindowEx             = user32.NewProc("FindWindowExW")
	getWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
)

// The styles of a window of Windows that say whether it has a button in
// the taskbar.
const (
	gwlExStyle      = ^uintptr(19) // -20, as the index of the extended style is given
	wsExToolWindow  = 0x00000080
	wsExAppWindow   = 0x00040000
	swpNoSizeNoMove = 0x0001 | 0x0002 | 0x0004 // no size, no move, no order
	swpFrameChanged = 0x0020                   // the frame is said to have changed
	gaRootOwner     = 3
)

// handle is the window of Windows that is the window of tuntap, as Wails
// made it. It is false when the window is not made yet, or is gone.
func (g *gui) handle() (windows.HWND, bool) {
	hwnd := windows.HWND(g.win.NativeWindow())
	return hwnd, hwnd != 0
}

// taskbarButton gives the window a button in the taskbar (on), or takes
// it away. The flyout has none; a window that is kept open has one. Wails
// chooses at the making of the window only, so the style of the window is
// changed here, as Wails does it then.
func (g *gui) taskbarButton(on bool) error {
	hwnd, ok := g.handle()
	if !ok {
		return errors.New("the window of tuntap is not made yet")
	}
	style, _, err := getWindowLongPtrW.Call(uintptr(hwnd), uintptr(gwlExStyle))
	if err != syscall.Errno(0) {
		return fmt.Errorf("reading the style of the window of tuntap: %w", err)
	}
	if on {
		// The taskbar reads the style of a window when the window is
		// shown: the window goes, and comes back where it was.
		g.win.Hide()
		style = style&^wsExToolWindow | wsExAppWindow
	} else {
		style = style&^wsExAppWindow | wsExToolWindow
	}
	r, _, err := setWindowLongPtrW.Call(uintptr(hwnd), uintptr(gwlExStyle), style)
	if r == 0 && err != syscall.Errno(0) {
		return fmt.Errorf("setting the style of the window of tuntap: %w", err)
	}
	// Windows reads the style again when the frame is said to have changed.
	r, _, err = setWindowPos.Call(uintptr(hwnd), 0, 0, 0, 0, 0, swpNoSizeNoMove|swpFrameChanged)
	if r == 0 {
		return fmt.Errorf("bringing the taskbar up to date: %w", err)
	}
	if on {
		g.win.Show()
		g.win.Focus()
	}
	return nil
}

// foreground is the window that has the focus.
func foreground() windows.HWND { return windows.GetForegroundWindow() }

// inFamily says whether window belongs to the family of mine: it is mine,
// or its owner, from the root, is mine. The page of the window is a window
// of the family too: when it has the focus, the window of tuntap is the
// one in front.
func inFamily(window, mine windows.HWND) bool {
	if window == 0 || mine == 0 {
		return false
	}
	if window == mine {
		return true
	}
	root, _, _ := getAncestor.Call(uintptr(window), gaRootOwner)
	return windows.HWND(root) == mine
}
