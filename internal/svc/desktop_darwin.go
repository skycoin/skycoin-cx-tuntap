//go:build darwin

package svc

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What the window of tuntap needs from macOS (svc/desktop.go says what it
// needs, and what it is on Windows). The window runs as root, for it is
// started with sudo from a terminal (internal/desktop, app_darwin.go), and
// what is started for it is chosen with that in mind: nothing gets the
// rights of root that had them not.

// ErrNoSignIn says that tuntap does not start when the user signs in on
// macOS. Windows has a task for it that starts the program with the
// highest rights of the user, without a prompt. On macOS the program
// needs root, and nothing may give it root at a sign-in without a
// password being given: so there is no setting, the menu of the tray has
// no "Start at sign-in", and the page says this.
var ErrNoSignIn = errors.New(
	"tuntap does not start at sign-in on macOS: it needs the rights of root, " +
		"which are given with sudo. Start it from a terminal: sudo tuntap")

// openTool is open, by its full path: a program of the system, and nowhere
// else.
const openTool = "/usr/bin/open"

// runOpen runs open with args, and gives what it printed. A test stands in
// for it, so that no window of Finder opens in a test.
var runOpen = func(args ...string) ([]byte, error) {
	return exec.Command(openTool, args...).CombinedOutput()
}

// openFolder opens folder in Finder. open hands the folder to Finder,
// which runs as the user who is signed in: Finder gets nothing of the
// rights of root, as Explorer gets nothing of the administrator's on
// Windows (S5-05). The user can look into the folder of the CX programs
// and put nothing there without the rights, as on Windows.
//
// As root, open reaches the Finder of the user who is signed in when the
// program was started from a terminal of that user. Where none is, or
// when open says no, the window says what it said.
func openFolder(folder string) error {
	out, err := runOpen(folder)
	if err != nil {
		return fmt.Errorf("opening %s in Finder: %w: %s", folder, err, bytes.TrimSpace(out))
	}
	return nil
}

// openConfig is OpenConfig on macOS: there is no editor to give config.json
// to. The file is root's, and only root can save it. An editor that a
// window running as root could start would run as root too, with the page
// of the window able to reach it: not a program of the user's choice.
// Notepad on Windows is one program, from System32 (desktop_windows.go);
// macOS has no one editor to name. So the window says how to edit the
// file from a terminal.
func openConfig() error {
	file := ConfigFile()
	return fmt.Errorf("%s cannot be opened from the window on macOS. The file is root's, and only root can "+
		"save it: edit it in a terminal with the rights of an administrator, as \"sudo nano '%s'\"", file, file)
}

// signInInstalled is SignInInstalled on macOS (ErrNoSignIn).
func signInInstalled() (bool, error) { return false, ErrNoSignIn }

// setSignIn is SetSignIn on macOS (ErrNoSignIn).
func setSignIn(bool) error { return ErrNoSignIn }

// guiFolder is GUIFolder on macOS: the folder next to the state folder,
// made when there is none, with the protection of the state folder. It is
// root's alone: the log of the program is in it.
func guiFolder() (string, error) {
	dir := guiFolderPlace()
	if err := state.MakePrivateDir(dir); err != nil {
		return "", fmt.Errorf("the folder of tuntap: %w", err)
	}
	return dir, nil
}
