//go:build linux && !android

package desktop

// How the window of tuntap is started, for its usage (usage): what is of Linux
// alone (words_*.go).

const howItStarts = `On Linux it runs as you, and not as root: start it without
sudo. It asks for the password when it opens, as only root may speak to the
service.`

const hiddenNote = `"tuntap hidden" starts it without its window, and asks for the
password when the window is opened.`

// pagePlatform is what the page is told it runs on. The page has words of its own
// for "win", "mac" and "linux".
const pagePlatform = "linux"

// flyout says whether the window can be one at the icon of the tray, that goes
// away with the focus. It cannot here (app_linux.go).
const flyout = false

// openConfigChange is empty: no editor starts, and svc.OpenConfig says how the
// file is edited from a terminal.
const openConfigChange = ""
