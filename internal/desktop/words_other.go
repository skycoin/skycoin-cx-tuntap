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
