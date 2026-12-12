//go:build windows && (amd64 || arm64)

package desktop

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The box of S5-17 on Windows itself: it is a window of a process that
// runs as administrator, and takes no answer from a program that runs
// below.

var (
	postMessage        = user32.NewProc("PostMessageW")
	sendMessageTimeout = user32.NewProc("SendMessageTimeoutW")
	getDlgItem         = user32.NewProc("GetDlgItem")
	getWindowText      = user32.NewProc("GetWindowTextW")
	isWindow           = user32.NewProc("IsWindow")
	sendInput          = user32.NewProc("SendInput")
)

const (
	wmCommand   = 0x0111
	bmClick     = 0x00F5
	dmGetDefID  = 0x0400 // WM_USER
	idBoxText   = 0xFFFF // the text of a message box
	wsExTopmost = 0x00000008
	// highIntegrity is the level of a process that runs as administrator.
	highIntegrity = 0x3000
)

// boxOfThisProcess is the box that this process shows, once it is there.
func boxOfThisProcess(t *testing.T) windows.HWND {
	t.Helper()
	class, _ := windows.UTF16PtrFromString("#32770")
	caption, _ := windows.UTF16PtrFromString(confirmCaption)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var after uintptr
		for {
			hwnd, _, _ := findWindowEx.Call(0, after, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(caption)))
			if hwnd == 0 {
				break
			}
			var owner uint32
			getWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&owner)))
			if owner == windows.GetCurrentProcessId() {
				return windows.HWND(hwnd)
			}
			after = hwnd
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the box did not come in 15 seconds")
	return 0
}

// integrityOfThisProcess is the integrity level of this process: 0x2000
// for a program of a user, 0x3000 for one that runs as administrator.
func integrityOfThisProcess(t *testing.T) uint32 {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	var n uint32
	_ = windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &n)
	if n == 0 {
		t.Fatal("the integrity level of this process is not given")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], n, &n); err != nil {
		t.Fatal(err)
	}
	sid := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0])).Label.Sid
	return sid.SubAuthority(uint32(sid.SubAuthorityCount()) - 1)
}

// TestTheBoxTakesNoAnswerFromBelowTheAdministrator shows the real box
// from this process, which runs as administrator, and starts this test
// program again at the integrity of a program of the user
// (TestTheProgramBelowTheAdministrator). That one tries to answer the
// box: a message to the box, a click on its Yes button, a key. The box
// must still be there after it. Then this process answers it, with the
// same message, to show that the message is one that answers: no, and for
// a second box yes.
//
// It runs only when asked, from an elevated process:
//
//	set TUNTAP_DESKTOP_TEST=1
//	desktop.test.exe -test.run TestTheBoxTakesNoAnswer -test.v
func TestTheBoxTakesNoAnswerFromBelowTheAdministrator(t *testing.T) {
	if os.Getenv("TUNTAP_DESKTOP_TEST") != "1" {
		t.Skip("set TUNTAP_DESKTOP_TEST=1 and run from an elevated console")
	}
	if level := integrityOfThisProcess(t); level < highIntegrity {
		t.Skipf("this process has the integrity 0x%x: run from a console that runs as administrator", level)
	}
	text := boxText(commandText([]string{"deny", "add", "10.10.0.9"}), "", false)
	answer := make(chan bool, 1)
	show := func() windows.HWND {
		go func() {
			yes, err := confirmBox(0, text)
			if err != nil {
				t.Errorf("the box: %v", err)
			}
			answer <- yes
		}()
		return boxOfThisProcess(t)
	}
	box := show()

	// What the box says, and how it stands.
	item, _, _ := getDlgItem.Call(uintptr(box), idBoxText)
	shownText := make([]uint16, 4096)
	getWindowText.Call(item, uintptr(unsafe.Pointer(&shownText[0])), uintptr(len(shownText)))
	if got := strings.ReplaceAll(windows.UTF16ToString(shownText), "\r", ""); got != text {
		t.Errorf("the box says\n%s\nwant\n%s", got, text)
	}
	style, _, _ := getWindowLongPtrW.Call(uintptr(box), uintptr(gwlExStyle))
	if style&wsExTopmost == 0 {
		t.Errorf("the box is not kept in front of the other windows (its extended style is 0x%x)", style)
	}
	var def uintptr
	sendMessageTimeout.Call(uintptr(box), dmGetDefID, 0, 0, 0, 2000, uintptr(unsafe.Pointer(&def)))
	if def&0xFFFF != idNo {
		t.Errorf("the button that Enter presses has the number %d; want %d, No", def&0xFFFF, idNo)
	}

	// The program below the administrator.
	out, level := below(t, box)
	t.Logf("the program below ran with the integrity 0x%x and said:\n%s", level, out)
	select {
	case yes := <-answer:
		t.Fatalf("the box was answered by the program below: yes=%v", yes)
	case <-time.After(time.Second):
	}
	if there, _, _ := isWindow.Call(uintptr(box)); there == 0 {
		t.Fatal("the box is gone after the program below")
	}

	// The same message from this process answers.
	if r, _, err := postMessage.Call(uintptr(box), wmCommand, idNo, 0); r == 0 {
		t.Fatalf("this process could not answer its own box: %v", err)
	}
	if yes := <-answer; yes {
		t.Fatal("a no was taken for a yes")
	}
	box = show()
	if r, _, err := postMessage.Call(uintptr(box), wmCommand, idYes, 0); r == 0 {
		t.Fatalf("this process could not answer its own box: %v", err)
	}
	if yes := <-answer; !yes {
		t.Fatal("a yes was taken for a no")
	}
	t.Logf("RESULT S5-17: the box took no answer from a program of the integrity 0x%x, "+
		"and took no and yes from this process, of the integrity 0x%x",
		level, integrityOfThisProcess(t))
}

// below runs this test program again with the integrity of a program of
// the user, and gives what it printed and the level it was given.
func below(t *testing.T, box windows.HWND) (string, uint32) {
	t.Helper()
	var mine, lower windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|
		windows.TOKEN_QUERY|windows.TOKEN_ADJUST_DEFAULT|windows.TOKEN_ASSIGN_PRIMARY, &mine); err != nil {
		t.Fatal(err)
	}
	defer mine.Close()
	if err := windows.DuplicateTokenEx(mine, windows.MAXIMUM_ALLOWED, nil,
		windows.SecurityImpersonation, windows.TokenPrimary, &lower); err != nil {
		t.Fatal(err)
	}
	defer lower.Close()
	medium, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		t.Fatal(err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{
		Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(lower, windows.TokenIntegrityLevel,
		(*byte)(unsafe.Pointer(&label)), label.Size()); err != nil {
		t.Fatalf("giving the token the integrity of a program of the user: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestTheProgramBelowTheAdministrator$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), fmt.Sprintf("TUNTAP_BOX=%d", uintptr(box)))
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(lower)}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the program below the administrator: %v\n%s", err, out)
	}
	level := uint32(0)
	for _, line := range strings.Split(string(out), "\n") {
		if _, rest, ok := strings.Cut(line, "BELOW integrity 0x"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(rest), 16, 32)
			level = uint32(n)
		}
	}
	if level == 0 || level >= highIntegrity {
		t.Fatalf("the program below ran with the integrity 0x%x; want one under 0x%x\n%s",
			level, highIntegrity, out)
	}
	return string(out), level
}

// keyInput is an INPUT of the keyboard, as SendInput takes it on a
// 64-bit Windows.
type keyInput struct {
	kind  uint32
	_     uint32
	vk    uint16
	scan  uint16
	flags uint32
	time  uint32
	_     uint32
	extra uintptr
	_     [8]byte
}

// TestTheProgramBelowTheAdministrator is the helper of the test above:
// it runs with the integrity of a program of the user, and tries to
// answer the box whose number is in TUNTAP_BOX with a yes. Each try must
// be refused by Windows.
func TestTheProgramBelowTheAdministrator(t *testing.T) {
	number, err := strconv.ParseUint(os.Getenv("TUNTAP_BOX"), 10, 64)
	if err != nil || number == 0 {
		t.Skip("the helper of TestTheBoxTakesNoAnswerFromBelowTheAdministrator")
	}
	box := uintptr(number)
	level := integrityOfThisProcess(t)
	fmt.Printf("BELOW integrity 0x%x\n", level)
	if level >= highIntegrity {
		t.Fatalf("this helper runs with the integrity 0x%x, as an administrator", level)
	}
	refused := func(what string, r uintptr, err error) {
		t.Helper()
		if r != 0 {
			t.Errorf("%s was taken by Windows; want it refused", what)
			return
		}
		fmt.Printf("BELOW %s: refused (%v)\n", what, err)
		if err != windows.ERROR_ACCESS_DENIED {
			t.Errorf("%s was refused with %v; want access denied, which is how Windows refuses a "+
				"message for a window above the sender", what, err)
		}
	}
	r, _, err := postMessage.Call(box, wmCommand, idYes, 0)
	refused("a message to the box that says yes", r, err)
	yes, _, _ := getDlgItem.Call(box, idYes)
	if yes == 0 {
		t.Error("the Yes button of the box was not found")
	} else {
		r, _, err = postMessage.Call(yes, bmClick, 0, 0)
		refused("a click on the Yes button", r, err)
	}
	var result uintptr
	r, _, err = sendMessageTimeout.Call(box, wmCommand, idYes, 0, 0, 2000, uintptr(unsafe.Pointer(&result)))
	refused("a message to the box that waits for its answer", r, err)

	// A key, as a keyboard gives it: Y is the key of the Yes button. It
	// reaches the window in front. Windows drops it when that window is
	// above the sender, and says nothing of it: the test above sees that
	// the box is still there.
	keys := []keyInput{{kind: 1, vk: 'Y'}, {kind: 1, vk: 'Y', flags: 2}}
	n, _, _ := sendInput.Call(uintptr(len(keys)), uintptr(unsafe.Pointer(&keys[0])), unsafe.Sizeof(keys[0]))
	fmt.Printf("BELOW the key Y, down and up: Windows said %d of 2 were put in; the box is the window in front: %v\n",
		n, uintptr(windows.GetForegroundWindow()) == box)
	time.Sleep(500 * time.Millisecond)
}
