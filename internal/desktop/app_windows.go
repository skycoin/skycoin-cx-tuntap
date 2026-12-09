//go:build windows && (amd64 || arm64)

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
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"golang.org/x/sys/windows"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
	"github.com/skycoin/tuntap/internal/sign"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/svc"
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
	icons  map[sign.State][]byte
	log    *log.Logger

	mu       sync.Mutex
	pinned   bool
	wentAway time.Time // when the window last went to the tray by itself
	menuFor  string    // what the menu of the tray was made for
	shown    time.Time // when the window was shown last
	started  time.Time // when the program started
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
func start(opts Options) (err error) {
	folder, err := svc.GUIFolder()
	if err != nil {
		return said(err)
	}
	logger := guiLogger(folder)
	// Without the web engine there is no window, and Wails would end the
	// program without a word: it is looked for first, and it is said. Only
	// the runtime for the whole machine is used, and Wails is given its
	// folder, so that it cannot fall back to one of a user (S5).
	browser, err := webview2BrowserFolder()
	if err != nil {
		logger.Print(err)
		return said(err)
	}
	client := api.NewClient(ipc.DialContext)
	defer client.Close()
	g := &gui{log: logger, started: time.Now()}
	bridge, err := NewBridge(client, g.hooks())
	if err != nil {
		return said(err)
	}
	g.bridge = bridge
	if g.icons, err = trayIcons(); err != nil {
		return said(err)
	}

	// Not a development build: in one, the web engine has its developer
	// tools and its context menu, and neither may be in a program that
	// runs as administrator. tools/build makes production builds only.
	if !production {
		logger.Print("this is a development build of tuntap-gui: the developer tools of the web engine are on")
	}

	app := application.New(application.Options{
		Name:        "tuntap",
		Description: "The window of tuntap, in the tray",
		Services:    []application.Service{application.NewService(&pageBridge{bridge})},
		Windows: application.WindowsOptions{
			WndClass:                      windowClass,
			DisableQuitOnLastWindowClosed: true,
			// The web engine keeps its files in the folder of the
			// program, which only administrators can reach. Where it
			// keeps them by default, the user could change them under
			// a program that runs as administrator.
			WebviewUserDataPath: filepath.Join(folder, "webview"),
			// The runtime of the machine, and not one of a user: Wails
			// loads a DLL of it into this process, which runs as an
			// administrator.
			WebviewBrowserPath: browser,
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
	g.tray.SetIcon(g.icons[sign.Off]).
		SetDarkModeIcon(g.icons[sign.Off]).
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
	go bridge.AskSignIn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The goroutines below end when start returns (rule C3).
	go func() {
		// The tray is told the state of the tunnel with the first world,
		// and then only when it changes: Wails is waited for first
		// (R5-D01).
		waitFor(trayTries, trayWait, nativeThere)
		bridge.Poll(ctx)
	}()
	go g.watchFocus(ctx)

	err = app.Run()
	if err != nil {
		return said(err)
	}
	return nil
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
		Pin:      g.setPinned,
		Minimize: func() { g.win.Minimise() },
		Hide:     g.hide,
		Quit:     func() { g.app.Quit() },
		Tray:     g.trayState,
		Push:     g.push,
		Logf:     func(format string, args ...any) { g.log.Printf(format, args...) },
	}
}

// production says whether this is a production build, in which the web
// engine has no developer tools and no context menu.
const production = productionBuild

// trayIcons draws the icon of the tray for every state of the tunnel, as
// an icon of Windows with every size of traySizes.
func trayIcons() (map[sign.State][]byte, error) {
	icons := make(map[sign.State][]byte, 5)
	for _, state := range []sign.State{sign.Up, sign.Down, sign.Busy, sign.Failed, sign.Off} {
		var images []sign.Image
		for _, size := range traySizes {
			img, err := sign.Plate(state, size, sign.InkDark)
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
		icons[state] = ico
	}
	return icons, nil
}

// trayState is told the state of the tunnel: the icon of the tray
// follows.
func (g *gui) trayState(state sign.State) {
	icon, ok := g.icons[state]
	if !ok {
		return
	}
	g.tray.SetIcon(icon).SetTooltip("tuntap: " + trayTitle(state, nil))
}

// push gives the page what the service says, and brings the menu of the
// tray up to date.
func (g *gui) push(w world) {
	g.menu(&w)
	if time.Since(g.started) < trayAgainFor {
		// The sign is told to the tray only when it changes, and the first
		// one may have come before the tray had its icon (R5-D01).
		g.trayState(trayOf(w))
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
		menu.Add(main).OnClick(func(*application.Context) { go g.ask("startService", nil) })
	default:
		menu.Add(main).OnClick(func(*application.Context) { go g.command(mainArg) })
	}
	menu.Add("Open tuntap").OnClick(func(*application.Context) { g.show() })
	if w.Status != nil && w.Status.Address != "" {
		address := w.Status.Address
		menu.Add("Copy my address").OnClick(func(*application.Context) {
			go g.ask("copy", map[string]any{"text": address})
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
				go g.command([]string{"cx", verb, one.Name})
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
			go g.ask("setSignIn", map[string]any{"on": on})
		})
	menu.AddSeparator()
	menu.Add("Quit tuntap").OnClick(func(*application.Context) { g.app.Quit() })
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
	answer, err := g.bridge.Call(g.bridge.Token(), name, string(data))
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
// It ends when ctx ends (rule C3).
func (g *gui) watchFocus(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		g.mu.Lock()
		shown, pinned := g.shown, g.pinned
		g.mu.Unlock()
		if pinned || shown.IsZero() || time.Since(shown) < 500*time.Millisecond {
			continue
		}
		if g.win.IsVisible() && !g.win.IsFocused() {
			g.hide()
		}
	}
}

// guiLogger is the log of the program: a file in its folder, as the
// program has no console. When the file cannot be made, the log goes to
// the error output, where there is one.
func guiLogger(folder string) *log.Logger {
	file, err := state.OpenLogFile(filepath.Join(folder, "tuntap-gui.log"))
	if err != nil {
		return log.New(os.Stderr, "", log.LstdFlags)
	}
	return log.New(file, "", log.LstdFlags)
}

// said shows the error that ends the program, as the program has no
// console to print it in, and returns it.
func said(err error) error {
	text, terr := windows.UTF16PtrFromString(err.Error() + "\n\nThe log of tuntap-gui may say more, in its folder next to the state folder.")
	caption, _ := windows.UTF16PtrFromString("tuntap")
	if terr == nil {
		_, _ = windows.MessageBox(0, text, caption,
			windows.MB_OK|windows.MB_ICONERROR|windows.MB_SETFOREGROUND)
	}
	return err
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
		return errors.New("the window of tuntap-gui is not made yet")
	}
	style, _, err := getWindowLongPtrW.Call(uintptr(hwnd), uintptr(gwlExStyle))
	if err != syscall.Errno(0) {
		return fmt.Errorf("reading the style of the window of tuntap-gui: %w", err)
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
		return fmt.Errorf("setting the style of the window of tuntap-gui: %w", err)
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
