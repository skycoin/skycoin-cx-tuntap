//go:build windows

package desktop

import (
	"slices"
	"syscall"
	"testing"
	"unsafe"
)

// On Windows the table of TestSplitLineCutsACommandLineAsWindowsDoes and
// more is held against Windows itself: splitLine must give what
// CommandLineToArgvW gives.

// windowsCuts is what Windows makes of the words after the name of a
// program on a command line.
func windowsCuts(t *testing.T, line string) []string {
	t.Helper()
	command, err := syscall.UTF16FromString("tuntap-gui.exe " + line)
	if err != nil {
		t.Fatal(err)
	}
	var argc int32
	argv, err := syscall.CommandLineToArgv(&command[0], &argc)
	if err != nil {
		t.Fatalf("CommandLineToArgvW(%q): %v", line, err)
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(argv)))

	out := make([]string, 0, int(argc)-1)
	for _, one := range argv[1:int(argc)] { // 0 is the name of the program
		out = append(out, syscall.UTF16ToString(one[:]))
	}
	return out
}

// TestSplitLineIsWhatWindowsMakesOfIt: for every kind of command line,
// splitLine and CommandLineToArgvW give the same words.
func TestSplitLineIsWhatWindowsMakesOfIt(t *testing.T) {
	for _, line := range []string{
		"", " ", "\t", "status", "  allow   add\t10.10.0.7 ",
		`cx run ticker.cx --out "a b"`, `cx run "--out=a b"c`, `allow add ""`, `""`,
		`cx run "ticker.cx --out a b`, `peer add a\"b`, `"a\"b"`, `a\\"b c`, `a\\\"b`,
		`C:\tuntap\x\\y`, `a\`, `"a""b"`, `"a"""`, `"",""`, `a"\b"c`, `a""b`, `a "b" c`,
		`x""y`, `"\\"`, `"\\"\"`, `\\`, `\\\\`, `"`, `""""`, `a b"`, `--out=""`,
		`"C:\Program Files\tuntap\tuntap-gui.exe" hidden`,
	} {
		want := windowsCuts(t, line)
		if got := splitLine(line); !slices.Equal(got, want) {
			t.Errorf("splitLine(%q) gave %q, and Windows gives %q", line, got, want)
		}
	}
}
