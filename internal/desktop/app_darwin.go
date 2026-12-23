//go:build darwin && purego

package desktop

import (
	"bytes"
	"errors"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"time"

	"github.com/ebitengine/purego/objc"
	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// The program of the tray on macOS (app.go says what it does). Wails makes
// its window here with its backend that needs no cgo (the tag purego, as
// tools/build builds it): the calls into AppKit and WebKit go through
// purego. What is here is what macOS alone asks for.
//
// The program runs as root. Only root can open the socket of the service
// on macOS (state.ErrNotAdmin), and a program of the tray cannot ask for
// the rights in the middle: macOS has no prompt for a program that is
// started from a terminal (design M5, section 6). So tuntap is started
// with sudo, and without root it says so and does not run. With it, the
// processes of WebKit that show the page run as root too, where Windows
// keeps the processes of its web engine below the administrator: said for
// the security review (S7). The page is ours and loads nothing else
// (design M5, section 3), and a production build has neither the context
// menu nor the inspector of the engine.
//
// Two things are not as on Windows. Wails calls a click on the tray from
// inside its call of AppKit, on the thread of the run loop: nothing there
// may wait for that loop (trayClick). And it has one picture for the tray,
// not one for a light and one for a dark appearance (trayIcons).

// signIn says that the menu of the tray has "Start at sign-in". macOS has
// no such task: the setting is not of the system (svc).
const signIn = false

// begin is what macOS asks of the program before it starts, and gives the
// folder that is its own: the rights of root, then svc.GUIFolder.
func begin() (string, error) {
	dev := developing()
	if !state.IsAdmin() && !dev {
		return "", state.ErrNotAdmin
	}
	if dev && !state.IsAdmin() {
		return developmentFolder()
	}
	return svc.GUIFolder()
}

// developing says whether this is a development build (build_dev.go) that
// was asked to show its window without the rights of an administrator,
// with TUNTAP_GUI_DEV in the environment: so that a developer sees the
// window on a machine where sudo is not at hand. The service answers such
// a program with 403, as it does any program without the rights, and the
// log goes to the cache of the user (developmentFolder). A production
// build never says yes: productionBuild is a constant there, and the
// compiler takes the way out.
func developing() bool {
	return !productionBuild && os.Getenv("TUNTAP_GUI_DEV") != ""
}

// devFolderName is the folder a development build keeps its log in when it
// runs without the rights: in the cache of the user, under the name of the
// folder of the program.
const devFolderName = "tuntap-gui"

// developmentFolder is where a development build keeps its log when it
// runs without the rights: a folder of the user, for the folder of the
// program is root's.
func developmentFolder() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("finding the cache of the user: %w", err)
	}
	folder := filepath.Join(cache, devFolderName)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", fmt.Errorf("making the folder of tuntap: %w", err)
	}
	return folder, nil
}

// appOptions is what Wails is given of macOS: a program of the tray, with
// no icon in the Dock and none in the window that forces a program to
// quit, and one that goes on in the tray when its window is closed.
func appOptions(o application.Options) (application.Options, error) {
	o.Mac = application.MacOptions{
		ActivationPolicy: application.ActivationPolicyAccessory,
		ApplicationShouldTerminateAfterLastWindowClosed: false,
	}
	return o, nil
}

// windowOptions is what the window is given of macOS: nothing. There is
// no taskbar whose button the flyout would be without, and a frameless
// window keeps its rounded corners and its shadow.
func windowOptions(o application.WebviewWindowOptions) application.WebviewWindowOptions {
	return o
}

// traySize is the side of the picture of the tray, in pixels. The bar of
// the menu is 22 points high, and 24 where the camera is in it; Wails
// scales the picture to the bar. Drawn at 96, the forms of the design are
// whole, and the picture is larger than what it is shown as on a screen
// that counts two or three pixels to a point.
const traySize = 96

// inkBetween is the outline of State Off on macOS. On Windows the outline
// follows the appearance of the taskbar, and a picture is given for each.
// macOS takes one picture for both, so the outline takes an ink that is
// read on a light bar and on a dark one.
var inkBetween = sign.RGB(0x7a, 0x81, 0x85)

// trayIcons draws the picture of the tray for every state of the tunnel, as
// a PNG. Wails on macOS keeps the last picture it is given and shows it on
// a light bar and on a dark one, so the one for a light appearance and the
// one for a dark one are the same picture.
func trayIcons() (trayPictures, error) {
	pictures := trayPictures{
		light: make(map[sign.State][]byte, 5),
		dark:  make(map[sign.State][]byte, 5),
	}
	for _, state := range []sign.State{sign.Up, sign.Down, sign.Busy, sign.Failed, sign.Off} {
		picture, err := trayIcon(state)
		if err != nil {
			return trayPictures{}, err
		}
		pictures.light[state], pictures.dark[state] = picture, picture
	}
	return pictures, nil
}

// trayIcon is the picture of one state, as a PNG of traySize pixels.
func trayIcon(state sign.State) ([]byte, error) {
	img, err := sign.Plate(state, traySize, inkBetween)
	if err != nil {
		return nil, fmt.Errorf("drawing the icon of the tray: %w", err)
	}
	var picture bytes.Buffer
	if err := png.Encode(&picture, img); err != nil {
		return nil, fmt.Errorf("making the picture of the tray: %w", err)
	}
	return picture.Bytes(), nil
}

// trayClick is a click on the icon of the tray. Wails calls it inside the
// call of AppKit, on the thread of the run loop, and nothing there may
// wait for that loop: a call that asks the window of anything waits for
// the loop to turn, which it cannot while it is in this call. So the click
// is done in a worker, as the menu of the tray does with its commands.
func (g *gui) trayClick() { g.worker(g.toggle) }

// nativeThere says whether Wails has made the window of the program, which
// the tray cannot place before (R5-D01). Of the item of the tray in the bar
// it says nothing, for Wails gives no way to ask (atTrayIcon).
func (g *gui) nativeThere() bool {
	return g.win.NativeWindow() != nil
}

// veils says that the window is invisible when it is shown the first time,
// until its page is painted. WebKit paints a page only while its window is
// shown, and one with the alpha value 0 counts as shown.
const veils = true

// setAlpha sets how much of the window is seen: 0 is nothing, 1 is all. Wails
// has no call for it, so AppKit is asked, on the thread of the run loop.
func (g *gui) setAlpha(alpha float64) error {
	window := g.win.NativeWindow()
	if window == nil {
		return errors.New("the window is not made yet")
	}
	application.InvokeSync(func() {
		objc.ID(uintptr(window)).Send(objc.RegisterName("setAlphaValue:"), alpha)
	})
	return nil
}

// atTrayIcon puts the flyout at the icon of the tray. Wails places the
// window by the frame of the icon, and for a moment after the start the bar
// of the menu has not given the icon its place: the frame is zero then, and
// the window lands in the corner of the screen (measured on 21 December
// 2026: in its place 100 to 200 ms after the start). The frame cannot be
// asked for, only placed by. So the window is placed and asked where it
// went: in the corner of the screen, it is taken back at once, before a
// frame is drawn, and it is tried again (putAtTheIcon).
func (g *gui) atTrayIcon() error {
	return putAtTheIcon(trayTries, trayWait, func() (int, error) {
		if err := g.tray.PositionWindow(g.win, 0); err != nil {
			return 0, err
		}
		x, _ := g.win.RelativePosition()
		return x, nil
	}, func() { g.win.Hide() })
}

// putAtTheIcon puts the flyout at the icon of the tray until it is there,
// at most tries times and with wait between the tries. place puts it there
// and says how far the window then is from the left edge of its screen;
// away takes the window back. No distance means the corner of the screen,
// where Wails puts a window when the icon has no frame. After the last try
// the window stays where it is, to open there.
func putAtTheIcon(tries int, wait time.Duration, place func() (int, error), away func()) error {
	for try := 1; ; try++ {
		x, err := place()
		if err != nil {
			return err
		}
		if x > 0 {
			return nil
		}
		if try >= tries {
			return errors.New("the icon of the tray has no place in the bar of the menu")
		}
		away()
		time.Sleep(wait)
	}
}

// confirmCaption is the title of the box that asks for a yes. It is
// defined here and in consent_windows.go, for every Windows, and not once
// for both: app.go, where both could have it, is built only where the
// window runs.
const confirmCaption = "tuntap asks before a change"

// askBoxOfSystem is askBox on macOS: an alert of macOS, as a sheet over the
// window when it is on the screen. No is the button that a key pressed by
// mistake reaches, and the one that Esc answers.
func askBoxOfSystem(g *gui, text string) (bool, error) {
	if !g.live() {
		return false, errors.New("the program is ending")
	}
	answered := make(chan bool, 1)
	dialog := g.app.Dialog.Warning().SetTitle(confirmCaption).SetMessage(text)
	if g.win.IsVisible() {
		dialog.AttachToWindow(g.win)
	}
	yes := dialog.AddButton("Yes")
	no := dialog.AddButton("No")
	dialog.SetDefaultButton(no).SetCancelButton(no)
	yes.OnClick(func() { answered <- true })
	no.OnClick(func() { answered <- false })
	// The box is shown on the thread of the run loop, and Show returns at
	// once: the answer comes when a button is pressed. If the program ends
	// first, the one that asked is let go.
	dialog.Show()
	ended := g.ended
	if ended == nil {
		never := make(chan struct{})
		ended = never // a gui of a test: nothing ends it
	}
	select {
	case v := <-answered:
		return v, nil
	case <-ended:
		return false, errors.New("the program ended before the box was answered")
	}
}

// boxInFront says whether the window in front is of the program: on macOS
// the box that asks for a yes is a sheet on the window itself, and is
// counted by confirm (asking); nothing else of the program is a window.
func (g *gui) boxInFront() bool { return false }

// shown says the error that ends the program, with more under it, and
// returns it: Main prints what comes back to the terminal. The program of
// macOS has one, for it is started from a terminal, with sudo.
func shown(err error, more string) error {
	return fmt.Errorf("%w\n\n%s", err, more)
}

// taskbarButton is what is done on macOS when the window is kept open: it
// comes down from the level of a menu, where the tray put it to be a
// flyout, to the level of the other windows of the desktop. There is no
// taskbar here, and a program of the tray has no icon in the Dock.
func (g *gui) taskbarButton(on bool) error {
	if on {
		g.win.SetAlwaysOnTop(false)
	}
	return nil
}
