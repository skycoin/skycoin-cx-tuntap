//go:build windows && (amd64 || arm64)

package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/windows/registry"
)

// The web engine of the window is the WebView2 Runtime of Microsoft
// Edge. Wails ends the program without a word when it is not there. So it
// is looked for where Wails looks for it, before the window is made, and
// the user is told what to do.

// webview2Key is where the installer of the runtime says where it is
// (the value EBWebView): the key of the stable runtime, as Wails reads it
// (internal/webview2/webviewloader of Wails).
const webview2Key = `Software\Microsoft\EdgeUpdate\ClientState\` +
	`{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`

// ErrNoWebView2 says that the web engine of the window is not installed.
var ErrNoWebView2 = errors.New(
	"this machine has no WebView2 Runtime, and tuntap-gui needs it for its " +
		"window: install the WebView2 Runtime of Microsoft Edge, and start " +
		"tuntap-gui again")

// webview2Ready says whether the web engine is installed, in the order of
// Wails: for the machine, then for this user.
func webview2Ready() error {
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		key, err := registry.OpenKey(root, webview2Key, registry.READ|registry.WOW64_32KEY)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("looking for the WebView2 Runtime: %w", err)
		}
		folder, _, err := key.GetStringValue("EBWebView")
		if cerr := key.Close(); cerr != nil {
			return fmt.Errorf("looking for the WebView2 Runtime: %w", cerr)
		}
		if errors.Is(err, registry.ErrNotExist) || folder == "" {
			continue
		}
		if err != nil {
			return fmt.Errorf("looking for the WebView2 Runtime: %w", err)
		}
		if !filepath.IsAbs(folder) {
			// A runtime that a program brings along, next to it.
			exe, err := os.Executable()
			if err != nil {
				return fmt.Errorf("looking for the WebView2 Runtime: %w", err)
			}
			folder = filepath.Join(filepath.Dir(exe), folder)
		}
		dll := filepath.Join(folder, "EBWebView", arch, "EmbeddedBrowserWebView.dll")
		if _, err := os.Stat(dll); err == nil {
			return nil
		}
	}
	return ErrNoWebView2
}
