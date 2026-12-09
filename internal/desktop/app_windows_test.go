//go:build windows && (amd64 || arm64)

package desktop

import (
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestTheProgramWaitsForTheTray (R5-D01): after the start the program
// asks for the icon of the tray until it is there, and gives up after the
// last try; from then on it asks once.
func TestTheProgramWaitsForTheTray(t *testing.T) {
	asks := 0
	const thereOn = 3
	if !waitFor(5, time.Millisecond, func() bool {
		asks++
		return asks == thereOn
	}) {
		t.Errorf("waitFor said no, want yes on ask %d", thereOn)
	}
	if asks != thereOn {
		t.Errorf("asked %d times, want %d", asks, thereOn)
	}
	asks = 0
	if waitFor(4, time.Millisecond, func() bool {
		asks++
		return false
	}) {
		t.Error("waitFor said yes, want no")
	}
	if asks != 4 {
		t.Errorf("asked %d times, want 4", asks)
	}
	asks = 0
	if waitFor(1, time.Millisecond, func() bool {
		asks++
		return false
	}) || asks != 1 {
		t.Errorf("with one try it asked %d times", asks)
	}
	if waitFor(0, time.Millisecond, func() bool {
		t.Error("asked once, want not at all")
		return true
	}) {
		t.Error("waitFor with no try said yes")
	}
}

// TestTheWindowsOfWailsAreToldFromTheOthers (R5-D01): Wails has made the
// windows when the window of the program (on the desktop, with its name)
// and the window of the tray (a message-only window without a name) are
// there, both of this process. A window of the class with another name,
// or without a name on the desktop, is neither of them.
func TestTheWindowsOfWailsAreToldFromTheOthers(t *testing.T) {
	if nativeThere() || windowIsMade("", true) {
		t.Fatal("a window of Wails is there, and Wails does not run in this test")
	}
	class, _ := windows.UTF16PtrFromString(windowClass)
	instance, _, _ := procGetModuleHandle.Call(0, 0)
	defProc := procDefWindowProc.Addr()
	wc := wndClassEx{Size: uint32(unsafe.Sizeof(wndClassEx{})), WndProc: defProc, Instance: instance,
		ClassName: class}
	if atom, _, err := procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		t.Fatalf("the class of the window is not made: %v", err)
	}
	defer procUnregisterClass.Call(uintptr(unsafe.Pointer(class)), instance)
	title, _ := windows.UTF16PtrFromString(windowTitle)
	other, _ := windows.UTF16PtrFromString("a window with another name")
	const messages = ^uintptr(2) // HWND_MESSAGE
	for _, w := range []struct {
		name        *uint16 // the name of the window made
		messageOnly bool
		asked       string // the name asked for
		want        bool
	}{
		{other, true, "", false}, // as the helper of the main thread of Wails
		{nil, true, "", true},    // as the window of the tray
		{other, false, windowTitle, false},
		{nil, false, windowTitle, false},
		{title, false, windowTitle, true}, // as the window of the program
	} {
		parent := uintptr(0)
		if w.messageOnly {
			parent = messages
		}
		hwnd, _, err := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(w.name)),
			0, 0, 0, 0, 0, parent, 0, instance, 0)
		if hwnd == 0 {
			t.Fatalf("the window is not made: %v", err)
		}
		if got := windowIsMade(w.asked, w.messageOnly); got != w.want {
			t.Errorf("windowIsMade(%q, message-only %v) with a window named %v is %v, want %v",
				w.asked, w.messageOnly, w.name != nil, got, w.want)
		}
		procDestroyWindow.Call(hwnd)
	}
	// The two together are what the program waits for; one alone is not.
	tray, _, _ := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(class)), 0, 0, 0, 0, 0, 0, messages, 0, instance, 0)
	window, _, _ := procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, instance, 0)
	if tray == 0 || window == 0 {
		t.Fatal("the windows are not made")
	}
	procDestroyWindow.Call(window)
	if nativeThere() {
		t.Error("Wails is said to have made the windows, and the window of the program is not there")
	}
	window, _, _ = procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, instance, 0)
	if !nativeThere() {
		t.Error("Wails is said not to have made the windows, and both are there")
	}
	procDestroyWindow.Call(window)
	procDestroyWindow.Call(tray)
	if nativeThere() {
		t.Error("Wails is said to have made the windows after both were destroyed")
	}
}

// wndClassEx is WNDCLASSEXW of Windows, in the order of its fields, for
// making a window of a class.
type wndClassEx struct {
	Size, Style                        uint32
	WndProc                            uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	IconSm                             uintptr
}

var (
	procGetModuleHandle = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW")
	procRegisterClassEx = windows.NewLazySystemDLL("user32.dll").NewProc("RegisterClassExW")
	procUnregisterClass = windows.NewLazySystemDLL("user32.dll").NewProc("UnregisterClassW")
	procCreateWindowEx  = windows.NewLazySystemDLL("user32.dll").NewProc("CreateWindowExW")
	procDestroyWindow   = windows.NewLazySystemDLL("user32.dll").NewProc("DestroyWindow")
	procDefWindowProc   = windows.NewLazySystemDLL("user32.dll").NewProc("DefWindowProcW")
)
