package desktop

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"
)

// The box in which the administrator says yes to a change that the page
// asks for (consent.go).

// confirmCaption is the title of the box that asks for a yes. It is
// defined here, for every Windows, and in app_darwin.go for macOS: the
// two files are never built together. In app.go it was lost on
// windows/386, which has no window (the CI, 21 December 2026).
const confirmCaption = "CX TUNTAP asks before a change"

// What the box of Windows answers for its two buttons.
const (
	idYes = 6
	idNo  = 7
)

// confirmBox shows the box with text and waits for the answer. The box is
// a window of this process, which runs as administrator: Windows takes no
// click, no key and no message for it from a program that runs below
// (UIPI). No is the button that a key pressed by mistake reaches, the box
// is in front of the other windows, and while it is there the window
// under it takes no input.
func confirmBox(owner windows.HWND, text string) (bool, error) {
	body, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return false, fmt.Errorf("the text of the box: %w", err)
	}
	caption, err := windows.UTF16PtrFromString(confirmCaption)
	if err != nil {
		return false, fmt.Errorf("the title of the box: %w", err)
	}
	// The box runs its own loop of messages, on the thread that shows it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	answer, err := windows.MessageBox(owner, body, caption,
		windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONWARNING|
			windows.MB_SETFOREGROUND|windows.MB_TOPMOST)
	if answer == 0 {
		return false, fmt.Errorf("it was not shown: %w", err)
	}
	return answer == idYes, nil
}
