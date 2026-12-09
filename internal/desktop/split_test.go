package desktop

import (
	"slices"
	"testing"
)

// The command line of the window is cut as Windows cuts the command line
// of a program, so that the CLI in the window takes the words that a
// command prompt would give it.

func TestSplitLineCutsACommandLineAsWindowsDoes(t *testing.T) {
	tests := []struct {
		what string
		line string
		want []string
	}{
		{"nothing", "", nil},
		{"spaces only", " \t ", nil},
		{"one word", "status", []string{"status"}},
		{"spaces and tabs between the words", "  allow   add\t10.10.0.7 ",
			[]string{"allow", "add", "10.10.0.7"}},
		{"quotes keep a word together", `cx run ticker.cx --out "a b"`,
			[]string{"cx", "run", "ticker.cx", "--out", "a b"}},
		{"a word is in and out of the quotes", `cx run "--out=a b"c`,
			[]string{"cx", "run", "--out=a bc"}},
		{"spaces in quotes stay", `peer add 22 10.10.0.1 "198.51.100.7:51820 "`,
			[]string{"peer", "add", "22", "10.10.0.1", "198.51.100.7:51820 "}},
		{"empty quotes are an empty word", `allow add ""`,
			[]string{"allow", "add", ""}},
		{"quotes only", `""`, []string{""}},
		{"a quote that is not closed takes the rest", `cx run "ticker.cx --out a b`,
			[]string{"cx", "run", "ticker.cx --out a b"}},
		{"a word goes on after its quotes", `"ticker.cx --out "ab`,
			[]string{"ticker.cx --out ab"}},
		{"a backslash before a quote is the quote", `peer add a\"b`,
			[]string{"peer", "add", `a"b`}},
		{"a backslash before a quote, in quotes", `"a\"b"`,
			[]string{`a"b`}},
		{"two backslashes before a quote are one", `a\\"b c`,
			[]string{`a\b c`}},
		{"three backslashes before a quote", `a\\\"b`,
			[]string{`a\"b`}},
		{"backslashes that are not before a quote stay", `C:\tuntap\x\\y`,
			[]string{`C:\tuntap\x\\y`}},
		{"a backslash at the end stays", `a\`, []string{`a\`}},
		{"two quotes in quotes are a quote", `"a""b"`, []string{`a"b`}},
		{"the path of a program of Windows", `"C:\Program Files\tuntap\tuntap-gui.exe" hidden`,
			[]string{`C:\Program Files\tuntap\tuntap-gui.exe`, "hidden"}},
	}
	for _, test := range tests {
		if got := splitLine(test.line); !slices.Equal(got, test.want) {
			t.Errorf("%s: splitLine(%q) gave %q, want %q",
				test.what, test.line, got, test.want)
		}
	}
}
