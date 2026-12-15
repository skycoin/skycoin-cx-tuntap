//go:build windows && (amd64 || arm64)

package desktop

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
)

// TestTheWorkersEndBeforeTheClientAndTheLog (R5-D03): when the program
// ends, its workers are told to end and waited for; only then is the
// client of the service closed, and then the log. An error of the log is
// returned. After that nothing is started, and Wails is given nothing.
func TestTheWorkersEndBeforeTheClientAndTheLog(t *testing.T) {
	var mu sync.Mutex
	var order []string
	note := func(what string) {
		mu.Lock()
		order = append(order, what)
		mu.Unlock()
	}
	g := &gui{log: log.New(io.Discard, "", 0)}
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	for i := 0; i < 3; i++ {
		g.worker(func() {
			<-ctx.Done()
			note("worker")
		})
	}
	notClosed := errors.New("the log did not close")
	err := g.end(func() { note("client") }, func() error {
		note("log")
		return notClosed
	})
	if !errors.Is(err, notClosed) {
		t.Errorf("end gave %v, want the error of the log", err)
	}
	// A worker saw the end before the log was closed: that is the order
	// that lets it write what it has to say.
	want := []string{"worker", "worker", "worker", "client", "log"}
	if !slices.Equal(order, want) {
		t.Errorf("the end was %v, want %v", order, want)
	}
	if g.live() {
		t.Error("the window and the tray are said to be there after the end")
	}
	g.worker(func() { note("late") })
	g.push(world{})
	g.trayState(sign.Up)
	if !slices.Equal(order, want) {
		t.Errorf("after the end something was started or given: %v", order)
	}
}

// TestAWorkerStillBusyIsNotWaitedFor (R5-D03): end waits for the workers
// for a moment only, so that one that cannot end does not keep the program
// from ending. That it was left is said in the log, and the client and
// the log are closed all the same.
func TestAWorkerStillBusyIsNotWaitedFor(t *testing.T) {
	busy, release := make(chan struct{}), make(chan struct{})
	var said bytes.Buffer
	short, long := 20*time.Millisecond, endWait
	endWait = short
	defer func() { endWait = long }()
	g := &gui{log: log.New(&said, "", 0), cancel: func() {}}
	g.worker(func() {
		close(busy)
		<-release
	})
	<-busy
	var order []string
	err := g.end(func() { order = append(order, "client") },
		func() error { order = append(order, "log"); return nil })
	if err != nil {
		t.Errorf("end gave %v, want nothing", err)
	}
	if !slices.Equal(order, []string{"client", "log"}) {
		t.Errorf("the end was %v, want the client and then the log", order)
	}
	if !strings.Contains(said.String(), "still busy") {
		t.Errorf("the log says %q, want that a worker was left", said.String())
	}
	close(release)
	g.workers.Wait()
}

// TestNothingIsGivenToWailsAfterTheEnd (R5-D03): after the program began
// to end, the page and the tray are given nothing. There is no Wails in
// this test: without the guard, what is asked for here is not there, and
// the test fails.
func TestNothingIsGivenToWailsAfterTheEnd(t *testing.T) {
	// The pictures of the tray are real, so that only the guard keeps
	// trayState from the tray of Wails, which is not there in this test.
	pictures, err := trayIcons()
	if err != nil {
		t.Fatal(err)
	}
	g := &gui{log: log.New(io.Discard, "", 0), icons: pictures}
	if !g.live() {
		t.Fatal("the window and the tray are said to be gone before the end")
	}
	g.beginEnd()
	if g.live() {
		t.Fatal("the window and the tray are said to be there after the end")
	}
	g.trayState(sign.Up)
	g.push(world{})
}

// TestQuitBeginsTheEndAndAsksWailsOnce (R5-D03): quitting begins the end
// before Wails is asked, and Wails is asked once, however many times the
// page or the tray asks.
func TestQuitBeginsTheEndAndAsksWailsOnce(t *testing.T) {
	asked := make(chan struct{}, 2)
	g := &gui{log: log.New(io.Discard, "", 0), endApp: func() { asked <- struct{}{} }}
	g.quit()
	if g.live() {
		t.Error("the program was asked to quit, and the end has not begun")
	}
	g.quit()
	select {
	case <-asked:
	case <-time.After(3 * time.Second):
		t.Fatal("Wails was not asked to end the program")
	}
	select {
	case <-asked:
		t.Error("Wails was asked twice")
	case <-time.After(50 * time.Millisecond):
	}
}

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
	if _, _, ok := pictures.of(sign.State(9)); ok {
		t.Error("a state that is not one has a picture")
	}
	if _, _, ok := (trayPictures{}).of(sign.Up); ok {
		t.Error("no pictures made, and a state is said to have one")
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

// appSource is the source of the program of this file, for the test that
// reads what the program says to Wails for the tray: the tray of Wails is
// not there in a test, and the source is in the test program, wherever it
// runs.
//
//go:embed app_windows.go
var appSource string

// TestTheTrayIsGivenBothPictures: the program gives Wails the picture for
// a light appearance and the one for a dark appearance together, at the
// start and with every state. The tray of Wails is not there in a test, so
// this is read from what the program says.
func TestTheTrayIsGivenBothPictures(t *testing.T) {
	said := strings.ReplaceAll(appSource, "\r\n", "\n")
	for _, one := range []string{
		"SetIcon(g.icons.light[sign.Off]).\n\t\tSetDarkModeIcon(g.icons.dark[sign.Off]).",
		"SetIcon(light).SetDarkModeIcon(dark).",
	} {
		if !strings.Contains(said, one) {
			t.Errorf("the program does not say\n%s", one)
		}
	}
	if both := strings.Count(said, "SetIcon("); both != 2 {
		t.Errorf("a picture is given to the tray %d times, want twice: at the start and with a state", both)
	}
	if dark := strings.Count(said, "SetDarkModeIcon("); dark != 2 {
		t.Errorf("a picture for a dark appearance is given %d times, want twice", dark)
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

// TestTheProgramDoesNotStartWithoutItsLog (R5-D03): the log is the file
// of the program's folder, and it is closed by the program. When it cannot
// be opened, the error says where, for the program to say it and not
// start: it has no console for what goes wrong to go to instead.
func TestTheProgramDoesNotStartWithoutItsLog(t *testing.T) {
	folder := t.TempDir()
	file, logger, err := openLog(folder)
	if err != nil {
		t.Fatalf("openLog gave %v", err)
	}
	logger.Print("a line of the log")
	name := filepath.Join(folder, "tuntap-gui.log")
	if err := file.Close(); err != nil {
		t.Fatalf("closing the log gave %v", err)
	}
	written, err := os.ReadFile(name)
	if err != nil || !strings.Contains(string(written), "a line of the log") {
		t.Errorf("the log %s holds %q (%v)", name, written, err)
	}

	// A folder that is not there cannot hold the log.
	away := filepath.Join(folder, "not-there")
	if _, _, err := openLog(away); err == nil || !strings.Contains(err.Error(), away) {
		t.Errorf("openLog in a folder that is not there gave %v, want an error that names %s",
			err, away)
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
