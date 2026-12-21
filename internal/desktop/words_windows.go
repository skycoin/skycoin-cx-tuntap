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
