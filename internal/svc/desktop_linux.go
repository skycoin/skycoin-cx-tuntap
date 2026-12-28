//go:build !android

package svc

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The window of tuntap on Linux runs as the user (internal/desktop, app_linux.go),
// and so does everything here.

// openFolder opens folder in the file manager of the desktop, by xdg-open, which
// gives it to the file manager and ends.
func openFolder(folder string) error {
	out, err := exec.Command("xdg-open", folder).CombinedOutput()
	if err != nil {
		return fmt.Errorf("opening %s in the file manager: %w: %s", folder, err, bytes.TrimSpace(out))
	}
	return nil
}

// openConfig is OpenConfig on Linux: the file is root's, and the window is not. It
// says how the file is edited.
func openConfig() error {
	file := ConfigFile()
	return fmt.Errorf("%s cannot be opened from the window on Linux. The file is root's, and only root can "+
		"save it: edit it in a terminal, as \"sudo nano '%s'\"", file, file)
}

// ErrSignInOfRoot says that the start at sign-in is a setting of a user.
var ErrSignInOfRoot = errors.New(`the start at sign-in is a setting of yours, and not of root: ` +
	`type "tuntap sign-in" without "sudo"`)

// signInFile is the file that starts tuntap when the user signs in: one of the
// folder of the user that every desktop reads for this (the Desktop Application
// Autostart Specification of freedesktop.org).
func signInFile() (string, error) {
	if state.IsAdmin() {
		return "", ErrSignInOfRoot
	}
	folder, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("finding the settings of the user: %w", err)
	}
	return filepath.Join(folder, "autostart", "tuntap.desktop"), nil
}

// signInText is that file. TryExec makes the desktop pass over it when tuntap is
// gone: uninstall runs as root, and does not look into the folders of the users.
func signInText(program string) string {
	return `[Desktop Entry]
Type=Application
Name=CX TUNTAP
Comment=Start CX TUNTAP in the tray
Exec=` + desktopWord(program) + ` hidden
TryExec=` + program + `
Icon=` + DesktopID + `
Terminal=false
`
}

// desktopWord is s as one word of a line Exec.
func desktopWord(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", `$`, `\\$`, `%`, `%%`).Replace(s) + `"`
}

func signInInstalled() (bool, error) {
	file, err := signInFile()
	if err != nil {
		return false, err
	}
	switch _, err := os.Stat(file); {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("looking for the start at sign-in: %w", err)
	}
	return true, nil
}

func setSignIn(on bool) error {
	file, err := signInFile()
	if err != nil {
		return err
	}
	if !on {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("ending the start at sign-in: %w", err)
		}
		return nil
	}
	// What starts at every sign-in is the tuntap that is installed, whichever of
	// its programs was asked, and not one of a folder that anybody can change.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding tuntap: %w", err)
	}
	if dir := filepath.Dir(exe); dir != programFolder {
		return fmt.Errorf("%w: this tuntap is in %s, and what starts at sign-in must be in %s",
			ErrNotInProgramFolder, dir, programFolder)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return fmt.Errorf("setting the start at sign-in: %w", err)
	}
	if err := os.WriteFile(file, []byte(signInText(filepath.Join(programFolder, Name))), 0o644); err != nil {
		return fmt.Errorf("setting the start at sign-in: %w", err)
	}
	return nil
}

// guiFolder is of the systems where the window has the rights of an administrator.
func guiFolder() (string, error) {
	return "", errors.New("the window of tuntap keeps its log in the folder of the user on Linux")
}
