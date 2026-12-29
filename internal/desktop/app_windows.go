//go:build windows && (amd64 || arm64)

package desktop

import (
	"errors"
	"fmt"
	"image/color"
	"syscall"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// The program of the tray on Windows (app.go says what it does). What is
// here is what Windows alone asks for: the web engine and where it keeps
// its files, the picture of the tray as an icon of Windows, the box of
// Windows that asks for a yes, the button in the taskbar of a window that
// is kept open, and the windows Wails makes, which are waited for at the
// start.

// windowClass is the class of every window that Wails makes in the
// process: its own hidden window, the window of the tray, and the window
// of tuntap. So the window of tuntap is not looked for by its class alone:
// Wails says which one it is (gui.handle), and at the start it is waited
// for by its class, its name and its owner (windowIsMade).
const windowClass = "tuntap-gui-window"

// signIn says that the menu of the tray has "Start at sign-in": the Task
// Scheduler of Windows starts tuntap when the user signs in (svc).
const signIn = true

// begin is what Windows asks of the program before it starts, and gives
// the folder that is its own. Windows asks nothing here: the manifest of
// tuntap says requireAdministrator, and Windows asks for the rights
// before it starts (design M5, section 6).
func begin() (string, error) { return svc.GUIFolder() }

// atTrayIcon puts the flyout at the icon of the tray.
func (g *gui) atTrayIcon() error { return g.tray.PositionWindow(g.win, 0) }

// appOptions is what Wails is given of Windows. Without the web engine
// there is no window, and Wails would end the program without a word: it
// is looked for first, and it is said. Only the runtime for the whole
// machine is used, and Wails is given its folder, so that it cannot fall
// back to one of a user (S5).
func appOptions(o application.Options) (application.Options, error) {
	browser, err := webview2BrowserFolder()
	if err != nil {
		return application.Options{}, err
	}
	// Where the web engine keeps its files: a folder of the user. The
	// browser process of the engine runs below the administrator and
	// cannot write in the folder of the program (S5-07).
	data, err := webview2DataFolder()
	if err != nil {
		return application.Options{}, err
	}
	o.Windows = application.WindowsOptions{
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
	}
	return o, nil
}

// windowOptions is what the window is given of Windows: the flyout has no
// button in the taskbar (taskbarButton gives one to a window that is kept
// open), and without a frame it has none of the decorations of Windows.
func windowOptions(o application.WebviewWindowOptions) application.WebviewWindowOptions {
	o.Windows = application.WindowsWindow{
		HiddenOnTaskbar:                   true,
		DisableFramelessWindowDecorations: true,
		Permissions:                       noPermissions(),
	}
	return o
}

// noPermissions refuses the page all that the web engine can ask the user for:
// the microphone, the camera, the place, the clipboard and so on. The page asks
// for none, and without a word on them Wails allows them all.
func noPermissions() map[application.CoreWebView2PermissionKind]application.CoreWebView2PermissionState {
	// COREWEBVIEW2_PERMISSION_KIND_WINDOW_MANAGEMENT. Wails has names for the
	// first seven alone.
	const last = 12
	refused := make(map[application.CoreWebView2PermissionKind]application.CoreWebView2PermissionState, last+1)
	for kind := application.CoreWebView2PermissionKindUnknownPermission; kind <= last; kind++ {
		refused[kind] = application.CoreWebView2PermissionStateDeny
	}
	return refused
}

// traySizes are the sizes the icon of the tray is made in: Windows takes
// the one that fits the taskbar.
var traySizes = []int{16, 20, 24, 32, 48}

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

// trayClick is a click on the icon of the tray. Wails calls it on its own
// thread, which runs what is asked of it there inline: toggle may ask the
// window of anything.
func (g *gui) trayClick() { g.toggle() }

// nativeThere says whether Wails has made the window of the program and
// the window of the tray in this process. Until then the window cannot be
// placed, and the sign given to the tray is lost: the icon is registered
// right after the window of the tray is made, on the thread that also
// places windows, so what is placed after it finds the icon.
func (g *gui) nativeThere() bool {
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

// askBoxOfSystem is askBox on Windows: the box of Windows, over the window
// when it is on the screen.
func askBoxOfSystem(g *gui, text string) (bool, error) {
	var owner windows.HWND
	if hwnd, ok := g.handle(); ok && windows.IsWindowVisible(hwnd) {
		owner = hwnd
	}
	return confirmBox(owner, text)
}

// boxInFront says whether the window in front is of the program: the box
// of Windows that asks for a yes (consent.go) is one, and so is the page
// of the window, to which the focus goes when the window was dragged or
// resized.
//
// Wails says that the focus is lost also when it goes to the page of the
// window itself: so what counts is not what Wails says, but which window
// is in front: the window goes back to the tray only when it is one of
// another program.
func (g *gui) boxInFront() bool {
	mine, ok := g.handle()
	return ok && inFamily(foreground(), mine)
}

// shown shows the error that ends the program, as the program has no
// console to print it in, with more to say under it, and returns the
// error.
func shown(err error, more string) error {
	text, terr := windows.UTF16PtrFromString(err.Error() + "\n\n" + more)
	caption, _ := windows.UTF16PtrFromString(windowTitle)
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
// made it. It is false when the window is not made yet, or is gone, and for
// a gui that was not started (a test).
func (g *gui) handle() (windows.HWND, bool) {
	if g.win == nil {
		return 0, false
	}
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

// veils says that the window opens when its page is drawn, and is not shown
// before it, as on macOS (app_darwin.go).
const veils = false

// setAlpha is not asked on Windows (veils).
func (g *gui) setAlpha(float64) error { return nil }
