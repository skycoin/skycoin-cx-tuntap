//go:build !android

package svc

import (
	"bytes"
	"errors"
	"fmt"
	"image/color"
	"image/png"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
)

// tuntap among the programs of the desktop: a file that describes it (the Desktop
// Entry Specification of freedesktop.org), and its icon.

// DesktopID is the name of the window of tuntap for the desktop. The file has it,
// and so the desktop knows whose the window is, and shows its icon.
const DesktopID = "skycoin.tuntap"

// WindowProgram is the program of the window, in the folder of tuntap
// (cmd/tuntap-window).
const WindowProgram = "tuntap-window"

// sharedFiles is where a machine keeps what an administrator adds for its desktops.
// A test points it elsewhere.
var sharedFiles = "/usr/local/share"

func launcherFile() string { return filepath.Join(sharedFiles, "applications", DesktopID+".desktop") }

func iconFile() string {
	return filepath.Join(sharedFiles, "icons", "hicolor", "128x128", "apps", DesktopID+".png")
}

func launcherText(exe string) string {
	return `[Desktop Entry]
Type=Application
Name=CX TUNTAP
Comment=The adapter, its lists and its CX programs
Exec=` + exe + `
TryExec=` + filepath.Join(filepath.Dir(exe), WindowProgram) + `
Icon=` + DesktopID + `
Terminal=false
Categories=Network;
`
}

// addLauncher puts tuntap among the programs of the desktop, where the window came
// with it. A machine without a desktop has two small files more.
func addLauncher(exe string) error {
	if _, err := os.Stat(filepath.Join(filepath.Dir(exe), WindowProgram)); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	img, err := sign.Plate(sign.Up, 128, color.NRGBA{A: 0xff})
	if err != nil {
		return err
	}
	var icon bytes.Buffer
	if err := png.Encode(&icon, img); err != nil {
		return err
	}
	for file, data := range map[string][]byte{iconFile(): icon.Bytes(), launcherFile(): []byte(launcherText(exe))} {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			return err
		}
		if err := writeSystemFile(file, data); err != nil {
			return fmt.Errorf("putting tuntap among the programs of the desktop: %w", err)
		}
	}
	return nil
}

// removeLauncher takes both files away. The folders stay: others use them.
func removeLauncher() error {
	var errs []error
	for _, file := range []string{launcherFile(), iconFile()} {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
