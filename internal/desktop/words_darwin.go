//go:build darwin

package desktop

// How the window of tuntap is started, for its usage (usage): what is of
// macOS alone (words_*.go). It has the rights of root, which only sudo
// gives (app_darwin.go).

const howItStarts = `On macOS it is started from the terminal, as "sudo
tuntap": it has the rights of root, which sudo gives, and then the icon
of tuntap is in the bar of the menu.`

const hiddenNote = ``

// pagePlatform is what the page is told it runs on. The page has words and
// keys of its own for "win" and for "mac".
const pagePlatform = "mac"

// openConfigChange is what the administrator says yes to before
// config.json is opened from the page: nothing, for no editor starts.
// The file is root's, and the answer of openConfig says how it is edited
// from a terminal (svc.OpenConfig).
const openConfigChange = ""

// flyout says whether the window can be one at the icon of the tray, that goes
// away with the focus: it is one until it is kept open.
const flyout = true

// trayAsks says whether a change that the menu of the tray asks for waits for the
// yes too. The menu is of the program, which runs as root.
const trayAsks = false

// signInChange is what is said yes to before "Start at sign-in" is turned on.
const signInChange = "open CX TUNTAP at sign-in, with the rights of an administrator"

// whoAsks is what the box says of a change that nobody asked for.
const whoAsks = "If you did not ask for it in the window, answer No. " +
	"Another program of this user can ask through the window. It cannot answer here."
