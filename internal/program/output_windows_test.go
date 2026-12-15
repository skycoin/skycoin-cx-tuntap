//go:build windows

package program

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/desktop"
)

// A test does not write to the console of the runner: for what Windows says
// of the handles it stands in, and a buffer stands for the screen.

// givenHandle is a handle that the program was given: what GetStdHandle and
// GetFileType say of it. there false is a handle that is not there.
type givenHandle struct {
	there bool
	kind  uint32
}

// The numbers of the two handles, to tell them apart, and what a handle is:
// one of a console, or not.
const (
	outHandle   = windows.Handle(0x101)
	errHandle   = windows.Handle(0x102)
	kindConsole = uint32(windows.FILE_TYPE_CHAR)
	kindOfPipe  = uint32(windows.FILE_TYPE_PIPE)
)

// consoleOf stands in for Windows: what the program was given (a handle,
// and whether it is one of a console), and the console it can have: its own
// from the start (own), or that of the program that started it (ofTheParent),
// which a program of windows has to take. A buffer stands for the screen.
// It says how often the console was asked for.
func consoleOf(t *testing.T, out, errOut givenHandle, own, ofTheParent bool) (*bytes.Buffer, *int) {
	t.Helper()
	oldHandle, oldConsole, oldType, oldOpen, oldTake := stdHandle, ofAConsole, fileType, openScreen, takeTheConsole
	stdHandle = func(std uint32) (windows.Handle, error) {
		h, number := out, outHandle
		if std == windows.STD_ERROR_HANDLE {
			h, number = errOut, errHandle
		}
		if !h.there {
			return 0, nil // what Windows gives when there is no handle
		}
		return number, nil
	}
	ofAConsole = func(h windows.Handle) bool {
		for _, pair := range []struct {
			number windows.Handle
			given  givenHandle
		}{{outHandle, out}, {errHandle, errOut}} {
			if pair.given.there && pair.number == h {
				return pair.given.kind == kindConsole
			}
		}
		return false
	}
	fileType = func(h windows.Handle) (uint32, error) {
		for _, pair := range []struct {
			number windows.Handle
			given  givenHandle
		}{{outHandle, out}, {errHandle, errOut}} {
			if pair.number == h && pair.given.kind == 0 {
				return 0, errors.New("The handle is invalid.") // what Windows says
			}
		}
		return uint32(windows.FILE_TYPE_DISK), nil
	}
	screen := &bytes.Buffer{}
	taken := false
	asked := new(int)
	openScreen = func() io.Writer {
		*asked++
		if own || taken {
			return screen
		}
		return nil
	}
	takeTheConsole = func() error {
		*asked++
		if !ofTheParent {
			return errors.New("the program that started this one has no console")
		}
		taken = true
		return nil
	}
	t.Cleanup(func() {
		stdHandle, ofAConsole, fileType, openScreen, takeTheConsole = oldHandle, oldConsole, oldType, oldOpen, oldTake
	})
	return screen, asked
}

// givenPipes is what a terminal that gives pipes gives.
func givenPipes() (givenHandle, givenHandle) {
	return givenHandle{there: true, kind: kindOfPipe}, givenHandle{there: true, kind: kindOfPipe}
}

func isScreen(w io.Writer, screen *bytes.Buffer) bool {
	buffer, ok := w.(*bytes.Buffer)
	return ok && buffer == screen
}

func TestACommandWritesToWhatItWasGivenWhenThatWorks(t *testing.T) {
	out, errOut := givenPipes()
	screen, asked := consoleOf(t, out, errOut, true, true)

	got := consoleOutput(nil, nil)
	if got.Out == nil || got.Err == nil || isScreen(got.Out, screen) || isScreen(got.Err, screen) {
		t.Errorf("the writers are the screen or nothing (%T, %T); want what the program was given",
			got.Out, got.Err)
	}
	if *asked != 0 {
		t.Errorf("the console was asked for %d times; want never, the handles work", *asked)
	}
}

// TestACommandWithAConsoleWritesToTheConsoleItHas.
func TestACommandWithAConsoleWritesToTheConsoleItHas(t *testing.T) {
	screen, asked := consoleOf(t, givenHandle{}, givenHandle{}, true, true)

	got := consoleOutput(nil, nil)
	if !isScreen(got.Out, screen) || !isScreen(got.Err, screen) {
		t.Errorf("out is the screen: %v, err is the screen: %v; want the screen, the screen",
			isScreen(got.Out, screen), isScreen(got.Err, screen))
	}
	if *asked != 1 {
		t.Errorf("the console was asked for %d times; want once: the console it has", *asked)
	}
}

// TestACommandWithoutAConsoleTakesTheOneOfTheProgramThatStartedIt: the
// case of cmd at its prompt, which gives a program of windows no handle and
// no console.
func TestACommandWithoutAConsoleTakesTheOneOfTheProgramThatStartedIt(t *testing.T) {
	screen, asked := consoleOf(t, givenHandle{}, givenHandle{}, false, true)

	got := consoleOutput(nil, nil)
	if !isScreen(got.Out, screen) || !isScreen(got.Err, screen) {
		t.Errorf("out is the screen: %v, err is the screen: %v; want the screen taken, the same",
			isScreen(got.Out, screen), isScreen(got.Err, screen))
	}
	if *asked != 3 {
		t.Errorf("the console was asked for %d times; want 3: its own, the taking, and the one taken", *asked)
	}
}

// TestTheHandlesOfAConsoleAreNotUsedAsAFileIs: they say which console is
// meant, and that console is written to as a console is.
func TestTheHandlesOfAConsoleAreNotUsedAsAFileIs(t *testing.T) {
	screen, _ := consoleOf(t, givenHandle{there: true, kind: kindConsole},
		givenHandle{there: true, kind: kindConsole}, false, true)

	got := consoleOutput(nil, nil)
	if !isScreen(got.Out, screen) || !isScreen(got.Err, screen) {
		t.Errorf("out is the screen: %v, err is the screen: %v; want the screen taken, the same",
			isScreen(got.Out, screen), isScreen(got.Err, screen))
	}
}

// TestStartedFromTheDesktopThereIsNoConsoleAndNothingIsWritten: a command
// from a shortcut, or from the Run box.
func TestStartedFromTheDesktopThereIsNoConsoleAndNothingIsWritten(t *testing.T) {
	_, asked := consoleOf(t, givenHandle{}, givenHandle{}, false, false)

	got := consoleOutput(nil, nil)
	if got.Out != io.Discard || got.Err != io.Discard {
		t.Errorf("out is %T and err is %T; want nowhere, nowhere", got.Out, got.Err)
	}
	if *asked != 2 {
		t.Errorf("the console was asked for %d times; want 2: its own, and the taking that fails", *asked)
	}
}

// TestOneHandleMissing: "> file" in cmd gives a file for what a command
// says, and nothing for what is wrong with it.
func TestOneHandleMissing(t *testing.T) {
	screen, _ := consoleOf(t, givenHandle{there: true, kind: kindOfPipe}, givenHandle{}, false, true)

	got := consoleOutput(nil, nil)
	if got.Out == nil || isScreen(got.Out, screen) || !isScreen(got.Err, screen) {
		t.Errorf("out is the file: %v, err is the screen: %v; want the file it was given, and the screen",
			got.Out != nil && !isScreen(got.Out, screen), isScreen(got.Err, screen))
	}
}

// TestWhatIsNotThereIsNotUsed: a handle that is not there, or one of a kind
// Windows does not name, is no handle.
func TestWhatIsNotThereIsNotUsed(t *testing.T) {
	screen, _ := consoleOf(t, givenHandle{there: true, kind: 0}, givenHandle{}, true, false)

	got := consoleOutput(nil, nil)
	if !isScreen(got.Out, screen) {
		t.Errorf("out is %T; want the screen: the handle it was given is nothing", got.Out)
	}
}

func TestTheConsoleWriterWritesUTF16(t *testing.T) {
	// What WriteConsole takes is made of the bytes: one unit for a
	// character, and the mark for what is not UTF-8.
	units := utf16.Encode([]rune(string([]byte("tuntap \xe2\x9c\x93\n\xff"))))
	want := []uint16{'t', 'u', 'n', 't', 'a', 'p', ' ', 0x2713, '\n', 0xfffd}
	if len(units) != len(want) {
		t.Fatalf("the units are %v; want %v", units, want)
	}
	for i := range want {
		if units[i] != want[i] {
			t.Fatalf("the units are %04x; want %04x", units, want)
		}
	}
}

// TestTheConsoleOfThisProcessCanBeWrittenTo, when the test has one: the
// real CONOUT$, with the real call. A test runner without a console skips
// it. The console of another program is not taken here: that is for a
// command of tuntap, not for the test.
func TestTheConsoleOfThisProcessCanBeWrittenTo(t *testing.T) {
	screen := openConsoleScreen()
	if screen == nil {
		t.Skip("this process has no console to write to")
	}
	if _, err := io.WriteString(screen, "tuntap writes to the console of its test.\n"); err != nil {
		t.Fatalf("writing to the console: %v", err)
	}
}

// TestTheWindowIsNeverGivenAConsole: where is asked for a command, and not
// for the window.
func TestTheWindowIsNeverGivenAConsole(t *testing.T) {
	oldWhere, oldWindow, oldCommand := where, window, command
	asked := 0
	where = func(io.Writer, io.Writer) Output {
		asked++
		return Output{Out: io.Discard, Err: io.Discard}
	}
	command = func([]string, io.Writer, io.Writer) int { return 0 }
	window = func(desktop.Options) int { return 0 }
	t.Cleanup(func() { where, window, command = oldWhere, oldWindow, oldCommand })

	Run(Options{})
	if asked != 0 {
		t.Errorf("for the window, where was asked %d times; want never", asked)
	}
	Run(Options{Args: []string{"status"}})
	if asked != 1 {
		t.Errorf("for a command, where was asked %d times; want once", asked)
	}
}
