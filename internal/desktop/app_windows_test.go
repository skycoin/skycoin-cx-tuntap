//go:build windows && (amd64 || arm64)

package desktop

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
)

// What is of Windows alone in the program of the tray (app_windows.go).
// What the program does is tested in app_test.go.

// TestTheTrayHasAPictureForBothAppearances: Wails shows the picture for a
// dark appearance on a dark taskbar, whatever the picture for a light
// appearance is. Every state has both, each an icon of Windows with every
// size of the tray, and only the plate of State Off differs between them:
// its outline takes the ink of the appearance. (With one picture for the
// light appearance only, the tray of a dark taskbar kept the plate of the
// start for good: Windows 10, 10 December 2026.)
func TestTheTrayHasAPictureForBothAppearances(t *testing.T) {
	pictures, err := trayIcons()
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []sign.State{sign.Up, sign.Down, sign.Busy, sign.Failed, sign.Off} {
		light, dark, ok := pictures.of(state)
		if !ok {
			t.Fatalf("state %d has no picture for a light and for a dark appearance", state)
		}
		for appearance, icon := range map[string][]byte{"light": light, "dark": dark} {
			sizes, err := iconSizes(icon)
			if err != nil {
				t.Fatalf("state %d, %s: %v", state, appearance, err)
			}
			if !slices.Equal(sizes, traySizes) {
				t.Errorf("state %d, %s: the icon holds the sizes %v, want %v",
					state, appearance, sizes, traySizes)
			}
		}
		if same := bytes.Equal(light, dark); same != (state != sign.Off) {
			t.Errorf("state %d: the picture is the same for both appearances: %v", state, same)
		}
	}
}

// iconSizes says which sizes an icon of Windows holds, in their order.
func iconSizes(icon []byte) ([]int, error) {
	if len(icon) < 6 || !bytes.Equal(icon[:4], []byte{0, 0, 1, 0}) {
		return nil, fmt.Errorf("it is not an icon of Windows")
	}
	count := int(binary.LittleEndian.Uint16(icon[4:6]))
	if count == 0 || 6+16*count > len(icon) {
		return nil, fmt.Errorf("the directory of the icon holds %d images and is cut", count)
	}
	sizes := make([]int, 0, count)
	for i := range count {
		sizes = append(sizes, int(icon[6+16*i]))
	}
	return sizes, nil
}

// TestTheWindowsOfWailsAreToldFromTheOthers (R5-D01): Wails has made the
// windows when the window of the program (on the desktop, with its name)
// and the window of the tray (a message-only window without a name) are
// there, both of this process. A window of the class with another name,
// or without a name on the desktop, is neither of them.
func TestTheWindowsOfWailsAreToldFromTheOthers(t *testing.T) {
	g := &gui{}
	if g.nativeThere() || windowIsMade("", true) {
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
	if g.nativeThere() {
		t.Error("Wails is said to have made the windows, and the window of the program is not there")
	}
	window, _, _ = procCreateWindowEx.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, instance, 0)
	if !g.nativeThere() {
		t.Error("Wails is said not to have made the windows, and both are there")
	}
	procDestroyWindow.Call(window)
	procDestroyWindow.Call(tray)
	if g.nativeThere() {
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
