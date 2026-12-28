//go:build windows

package desktop

// How the window of tuntap is started, for its usage (usage): what is of
// Windows alone (words_*.go).

const howItStarts = `It starts by a double-click: Windows asks once for the rights
of an administrator, and then the icon of tuntap is in the tray.`

const hiddenNote = `. The task that starts
            tuntap at sign-in starts it so`

// pagePlatform is what the page is told it runs on. The page has words and
// keys of its own for "win" and for "mac".
const pagePlatform = "win"

// openConfigChange is what the administrator says yes to before
// config.json is opened from the page: Notepad starts with the rights of
// this program, which are the administrator's.
const openConfigChange = "open config.json in Notepad, with the rights of an administrator"

// flyout says whether the window can be one at the icon of the tray, that goes
// away with the focus: it is one until it is kept open.
const flyout = true

// trayAsks says whether a change that the menu of the tray asks for waits for the
// yes too. Windows lets no program below the administrator choose in the menu.
const trayAsks = false

// signInChange is what is said yes to before "Start at sign-in" is turned on.
const signInChange = "open CX TUNTAP at sign-in, with the rights of an administrator"

// whoAsks is what the box says of a change that nobody asked for.
const whoAsks = "If you did not ask for it in the window, answer No. " +
	"Another program of this user can ask through the window. It cannot answer here."
