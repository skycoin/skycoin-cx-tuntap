//go:build windows

package program

import (
	"io"
	"os"
	"syscall"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Where a command writes on Windows. tuntap is a program without a console
// there (tools/build links it as a program of windows), so that a
// double-click opens no black window.
//
// What a terminal gives such a program is used as it is: pipes (Git Bash,
// WSL, "| more" and "| Out-Host") and a file ("> file"). What it is not
// given is a console. A program of windows does not get the console of the
// program that started it, as a program of the console does, and cmd at its
// prompt gives it no handle at all. So a command takes the console of the
// program that started it (AttachConsole) and writes on its screen, CONOUT$,
// with WriteConsole, which takes UTF-16: what is printed is what was said,
// whatever the code page of the console is. Started from the desktop there
// is no console to take, and what cannot be written is not written.
//
// The steps below are variables, so that a test can stand in for each: a
// test must not write to the console of the runner.
var (
	stdHandle = windows.GetStdHandle
	fileType  = windows.GetFileType
	// ofAConsole says whether a handle is one of a console. GetConsoleMode
	// works for those only.
	ofAConsole = func(h windows.Handle) bool {
		return windows.GetConsoleMode(h, new(uint32)) == nil
	}
	// openScreen opens CONOUT$, the screen of the console of this process;
	// nil when it has none.
	openScreen = openConsoleScreen
	// takeTheConsole takes the console of the program that started this one.
	takeTheConsole = takeTheConsoleOfTheParent
)

func init() { where = consoleOutput }

// consoleOutput is where a command writes: the comment at the top says it.
func consoleOutput(_, _ io.Writer) Output {
	out := handleWriter(windows.STD_OUTPUT_HANDLE)
	errOut := handleWriter(windows.STD_ERROR_HANDLE)
	if out != nil && errOut != nil {
		return Output{Out: out, Err: errOut}
	}
	screen := consoleScreen()
	if out == nil {
		out = screen
	}
	if errOut == nil {
		errOut = screen
	}
	return Output{Out: orDiscard(out), Err: orDiscard(errOut)}
}

// handleWriter is a writer for the handle std that the program was given,
// when that is a pipe or a file. nil for the rest: no handle, one that is
// not there any more, or one of a console, which is written to as a console
// is (consoleScreen).
func handleWriter(std uint32) io.Writer {
	h, err := stdHandle(std)
	if err != nil || h == 0 || h == windows.InvalidHandle || ofAConsole(h) {
		return nil
	}
	kind, err := fileType(h)
	if err != nil || kind == windows.FILE_TYPE_UNKNOWN {
		return nil
	}
	return os.NewFile(uintptr(h), "std")
}

// consoleScreen is the screen a command writes to when it was given none:
// that of the console of this process, and when it has none, that of the
// console of the program that started it, which is taken first. nil when
// there is none: the program was started from the desktop.
func consoleScreen() io.Writer {
	if screen := openScreen(); screen != nil {
		return screen
	}
	if takeTheConsole() != nil {
		return nil
	}
	return openScreen()
}

// ATTACH_PARENT_PROCESS: the program that started this one.
const parentProcess = ^uint32(0)

// attachConsole is AttachConsole of Windows, from System32 and by name: the
// system library of Go does not have it.
var attachConsole = windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole")

func takeTheConsoleOfTheParent() error {
	taken, _, err := attachConsole.Call(uintptr(parentProcess))
	if taken == 0 {
		return err
	}
	return nil
}

// openConsoleScreen is openScreen on Windows: CONOUT$, the screen of the
// console of this process. nil when there is none.
func openConsoleScreen() io.Writer {
	name, err := syscall.UTF16PtrFromString("CONOUT$")
	if err != nil {
		return nil
	}
	// A screen is opened for reading and writing, as the console asks of it.
	h, err := windows.CreateFile(name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil
	}
	return consoleWriter{screen: h}
}

// consoleWriter writes to the screen of a console with WriteConsole, which
// takes UTF-16: what is printed is what was said, whatever the code page of
// the console is. Written to as a file, a console prints the bytes of UTF-8
// as characters of its code page.
type consoleWriter struct{ screen windows.Handle }

func (c consoleWriter) Write(p []byte) (int, error) {
	units := utf16.Encode([]rune(string(p)))
	if len(units) == 0 {
		return len(p), nil
	}
	var written uint32
	if err := windows.WriteConsole(c.screen, &units[0], uint32(len(units)),
		&written, nil); err != nil {
		return 0, err
	}
	return len(p), nil
}
