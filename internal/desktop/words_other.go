//go:build !windows && !darwin && !(linux && !android)

package desktop

// How the window of tuntap is started, for its usage (usage): what is of
// this system alone (words_*.go). There is no window here yet.

const howItStarts = `It does not run on this system yet.`

const hiddenNote = ``

// pagePlatform is what the page is told it runs on: nothing, for the page
// does not run here.
const pagePlatform = ""

// openConfigChange is what would be said yes to before config.json is
// opened from the page, where the page ran.
const openConfigChange = "open config.json in an editor, with the rights of an administrator"

// flyout says whether the window can be one at the icon of the tray.
const flyout = true

// trayAsks says whether a change that the menu of the tray asks for waits for the
// yes too.
const trayAsks = false

// signInChange is what is said yes to before "Start at sign-in" is turned on.
const signInChange = "open CX TUNTAP at sign-in, with the rights of an administrator"

// whoAsks is what the box says of a change that nobody asked for.
const whoAsks = "If you did not ask for it in the window, answer No."
