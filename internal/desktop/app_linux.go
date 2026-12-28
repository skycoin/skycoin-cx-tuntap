//go:build linux && !android && purego

package desktop

import (
	"bytes"
	"errors"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"time"

	"github.com/ebitengine/purego"
	"github.com/godbus/dbus/v5"
	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// The program of the tray on Linux (app.go says what it does), with GTK 4 and
// WebKitGTK 6.0 of the system, which Wails loads without cgo (the tag purego).
//
// It differs from Windows and macOS in two things. It runs as the user, and has
// its way to the service from a helper (rights_linux.go). And its window is never a
// flyout: on Wayland no program may put its window anywhere, and so not at the icon
// of the tray. The window is always one that is kept open (flyout, words_linux.go),
// and closing it brings it to the tray; where the desktop has no tray, it ends the
// program.

// signIn says that the menu of the tray has "Start at sign-in".
const signIn = true

// begin is what Linux asks of the program before it starts, and gives the folder
// that is its own: one of the user, for the log.
func begin() (string, error) {
	if os.Geteuid() == 0 {
		return "", errors.New("the window of tuntap runs as you and not as root: start it without sudo. " +
			"It asks for the password itself")
	}
	if os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("DISPLAY") == "" {
		return "", errors.New("there is no desktop here to open the window on. " +
			"The commands of the terminal need none: see tuntap help")
	}
	if err := libraries("libgtk-4.so.1", "libwebkitgtk-6.0.so.4"); err != nil {
		return "", err
	}
	base := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("finding the folder of the user: %w", err)
		}
		base = filepath.Join(home, ".local", "state")
	}
	folder := filepath.Join(base, "tuntap-gui")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", fmt.Errorf("making the folder of tuntap: %w", err)
	}
	return folder, nil
}

// libraries says which of the libraries of the system is not there. Wails ends the
// program with the trace of a panic when one is missing.
func libraries(names ...string) error {
	for _, name := range names {
		if _, err := purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_GLOBAL); err != nil {
			return fmt.Errorf("the window of tuntap needs GTK 4 and WebKitGTK 6.0 of the system: %w. "+
				"On Ubuntu and Debian they are in the packages libgtk-4-1 and libwebkitgtk-6.0-4", err)
		}
	}
	return nil // they stay loaded: Wails uses them
}

// appOptions is what Wails is given of Linux. The id is the name of the file that
// describes the program to the desktop; the name is the title of the window, for a
// window without a frame is given none by Wails.
func appOptions(o application.Options) (application.Options, error) {
	o.Linux = application.LinuxOptions{
		DisableQuitOnLastWindowClosed: true,
		ProgramName:                   windowTitle,
		ApplicationID:                 svc.DesktopID,
	}
	return o, nil
}

// windowOptions is what the window is given of Linux: it is one that is kept open
// from the start.
func windowOptions(o application.WebviewWindowOptions) application.WebviewWindowOptions {
	o.DisableResize = false
	o.MinWidth, o.MaxWidth = width, width
	o.MinHeight, o.MaxHeight = pinnedMin, pinnedMax
	if icon, err := trayIcon(sign.Up); err == nil {
		o.Linux.Icon = icon
	}
	return o
}

// traySize is the side of the picture of the tray, in pixels: the desktop scales it.
const traySize = 64

// inkBetween is the outline of State Off: the desktop takes one picture, so the ink
// is one that is read on a light bar and on a dark one.
var inkBetween = sign.RGB(0x7a, 0x81, 0x85)

// trayIcons draws the picture of the tray for every state of the tunnel, as a PNG.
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

// trayIcon is the picture of one state.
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

// trayThere says whether the desktop shows icons in a tray. GNOME does with an
// extension, which Ubuntu has on.
func trayThere() bool {
	conn, err := dbus.SessionBus() // the one of Wails: it is not closed here
	if err != nil {
		return false
	}
	shown, err := conn.Object("org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher").
		GetProperty("org.kde.StatusNotifierWatcher.IsStatusNotifierHostRegistered")
	if err != nil {
		return false
	}
	yes, ok := shown.Value().(bool)
	return ok && yes
}

// trayClick is a click on the icon of the tray, in a call of D-Bus that waits.
func (g *gui) trayClick() { g.worker(g.toggle) }

// nativeThere says whether Wails has made the window of the program.
func (g *gui) nativeThere() bool { return g.win.NativeWindow() != nil }

// veils: the page is drawn before the window is shown, as on Windows.
const veils = false

// setAlpha is for a system that veils.
func (g *gui) setAlpha(float64) error { return nil }

// atTrayIcon is for a flyout, which there is not here.
func (g *gui) atTrayIcon() error { return nil }

// confirmCaption is the title of the box that asks for a yes.
const confirmCaption = "CX TUNTAP asks before a change"

// askBoxOfSystem is askBox on Linux: a box of GTK over the window. No is the button
// that a key pressed by mistake reaches, and what Esc answers.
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
	dialog.Show()
	select {
	case v := <-answered:
		return v, nil
	case <-g.ended:
		return false, errors.New("the program ended before the box was answered")
	case <-time.After(passwordWait):
		return false, errors.New("nobody answered the box")
	}
}

// boxInFront is for a flyout, which there is not here.
func (g *gui) boxInFront() bool { return false }

// shown says the error that ends the program, with more under it.
func shown(err error, more string) error { return fmt.Errorf("%w\n\n%s", err, more) }

// taskbarButton: the window has its place among the others from the start.
func (g *gui) taskbarButton(bool) error { return nil }
