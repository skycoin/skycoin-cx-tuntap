//go:build windows && (amd64 || arm64)

package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The web engine of the window is the WebView2 Runtime of Microsoft Edge.
// Wails ends the program without a word when it is not there. So it is
// looked for before the window is made, and the user is told what to do.
//
// Only the runtime for the whole machine is used (S5). A runtime that one
// user installed lives in a folder that user can change, and this program
// runs as an administrator: Wails loads EmbeddedBrowserWebView.dll from
// the folder it is given into this process, so a runtime in a folder that
// a normal user can write would be code of that user running as an
// administrator. A per-user runtime is therefore refused, and the message
// says to install it for all users.

// webview2Channels are the keys of the runtime, in the order of Wails
// (internal/webview2/webviewloader of Wails): stable, beta, dev, canary.
var webview2Channels = []string{
	`{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`, // stable
	`{2CD8A007-E189-409D-A2C8-9AF4EF3C72AA}`, // beta
	`{0D50BFEC-CD6A-4F9A-964C-C7416E3ACB10}`, // dev
	`{65C35B14-6C1D-4122-AC46-7148CC9D6497}`, // canary
}

// webview2KeyPrefix is where the installer of the runtime says where it is
// (the value EBWebView is the folder of that version).
const webview2KeyPrefix = `Software\Microsoft\EdgeUpdate\ClientState\`

// webview2Root is where the runtime of the machine is read. It is not
// CURRENT_USER, and it may not become it: a runtime that a user installed
// can be changed by that user, and Wails loads its DLL into this process,
// which runs as an administrator (S5).
var webview2Root = registry.LOCAL_MACHINE

// ErrNoWebView2 says that the web engine of the window is not installed for
// the whole machine.
var ErrNoWebView2 = errors.New(
	"this machine has no WebView2 Runtime for all users, and tuntap-gui " +
		"needs it for its window. A copy that one user installed cannot be " +
		"used by a program that runs as an administrator: install the " +
		"WebView2 Runtime of Microsoft Edge for all users, and start " +
		"tuntap-gui again")

// webview2BrowserFolder is the folder of the machine-wide WebView2 Runtime,
// for the options of Wails: with it, Wails loads the runtime from that
// folder and cannot fall back to one of a user.
func webview2BrowserFolder() (string, error) {
	return findMachineRuntime(webview2ChannelValue, os.Stat)
}

// webview2DataFolder is where the web engine keeps its files: a folder of
// the user, in the local data of the account the program runs as
// (%LOCALAPPDATA%\tuntap-gui\webview).
//
// It is not the folder of the program, which only SYSTEM and
// Administrators reach (S5-07). The browser process of the engine runs
// below the administrator, with the rights of the user: in that folder it
// cannot make its own, the engine does not start, and the window has no
// page. That a program of the user can change what is kept here is
// accepted by the owner (2026-12-09): the engine has the rights of that
// user, so nothing is gained that such a program does not have (S5-17).
// The page is not kept here: the program serves it, and lets nothing of
// it be kept (the policy of the page).
func webview2DataFolder() (string, error) {
	local, err := localDataFolder()
	if err != nil {
		return "", err
	}
	return filepath.Join(local, userFolderName, "webview"), nil
}

// userFolderName is the folder of tuntap-gui in the local data of the
// user. It has the name of the folder of the program next to the state
// folder (svc.GUIFolder), so that what is of tuntap-gui on a machine is
// found under one name.
const userFolderName = "tuntap-gui"

// localDataFolder is where Windows keeps the local data of the user the
// program runs as. It is read from Windows and not from a variable of
// the environment, which a program of the user could give another value.
// It is a variable so a test can give another reader.
var localDataFolder = func() (string, error) {
	folder, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData,
		windows.KF_FLAG_DONT_VERIFY)
	if err == nil && folder == "" {
		err = errors.New("the path is empty")
	}
	if err != nil {
		return "", fmt.Errorf("finding the local data of the user: %w", err)
	}
	return folder, nil
}

// webview2Ready says whether the web engine is installed, and where.
func webview2Ready() error {
	_, err := webview2BrowserFolder()
	return err
}

// webview2ChannelValue reads the value EBWebView of the key of a channel,
// for the machine. It is a variable so a test can give another reader.
var webview2ChannelValue = func(channel string) (string, error) {
	key, err := registry.OpenKey(webview2Root,
		webview2KeyPrefix+channel, registry.READ|registry.WOW64_32KEY)
	if err != nil {
		return "", err
	}
	folder, _, err := key.GetStringValue("EBWebView")
	if cerr := key.Close(); cerr != nil && err == nil {
		return "", cerr
	}
	return folder, err
}

// findMachineRuntime is the folder of the first channel that has a runtime
// for the machine: an absolute folder that holds the DLL for this
// architecture. lookup reads the EBWebView value of a channel, and stat
// says whether a file is there. A relative folder is refused: the program
// would look for it next to itself, which is not the runtime that the
// installer of the machine made.
func findMachineRuntime(lookup func(string) (string, error),
	stat func(string) (os.FileInfo, error)) (string, error) {
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" {
		return "", fmt.Errorf("looking for the WebView2 Runtime: there is "+
			"no WebView2 Runtime for %s", runtime.GOARCH)
	}
	for _, channel := range webview2Channels {
		folder, err := lookup(channel)
		switch {
		case errors.Is(err, registry.ErrNotExist):
			continue
		case err != nil:
			return "", fmt.Errorf("looking for the WebView2 Runtime: %w", err)
		case folder == "":
			continue
		}
		if !filepath.IsAbs(folder) {
			return "", fmt.Errorf("the WebView2 Runtime for the machine is "+
				"in %q, which is not an absolute path; install it again for "+
				"all users", folder)
		}
		dll := filepath.Join(folder, "EBWebView", arch, "EmbeddedBrowserWebView.dll")
		info, err := stat(dll)
		if err != nil || info.IsDir() {
			continue
		}
		return folder, nil
	}
	return "", ErrNoWebView2
}
