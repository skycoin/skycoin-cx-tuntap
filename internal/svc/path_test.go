package svc

import (
	"strings"
	"testing"
)

// fill is what the PATH of a machine does with %ProgramFiles%.
var fill = func(written string) string {
	return strings.ReplaceAll(written, `%ProgramFiles%`, `C:\Program Files`)
}

func TestTheFolderGoesAtTheEndOfThePath(t *testing.T) {
	raw, kind, changed := pathWith(
		`C:\Windows\system32;C:\Windows;%ProgramFiles%\Git\cmd`, pathKindExpand,
		`C:\Program Files\tuntap`, fill)
	if !changed {
		t.Fatal("the folder is not in the PATH, and the PATH was not changed")
	}
	want := `C:\Windows\system32;C:\Windows;%ProgramFiles%\Git\cmd;C:\Program Files\tuntap`
	if raw != want {
		t.Errorf("the PATH is %q, want %q", raw, want)
	}
	if kind != pathKindExpand {
		t.Errorf("the kind is %d, want %d: a PATH with a variable in it must stay an EXPAND",
			kind, pathKindExpand)
	}
}

func TestThePathIsLeftAsItIsWhenTheFolderIsInIt(t *testing.T) {
	const folder = `C:\Program Files\tuntap`
	for _, raw := range []string{
		`C:\Windows;C:\Program Files\tuntap`,
		`C:\Windows;c:\program files\TUNTAP\`,      // another case, a separator at the end
		`C:\Windows;"C:\Program Files\tuntap"`,     // in quotes
		`C:\Windows;%ProgramFiles%\tuntap`,         // as a variable of the environment
		`C:\Program Files\tuntap;C:\Windows`,       // at the start
		`C:\Windows; C:\Program Files\tuntap ;C:\`, // with spaces around it
	} {
		got, kind, changed := pathWith(raw, pathKindString, folder, fill)
		if changed {
			t.Errorf("%q: the PATH was changed, and the folder is in it", raw)
		}
		if got != raw || kind != pathKindString {
			t.Errorf("%q: the PATH is %q of kind %d, want it as it was", raw, got, kind)
		}
	}
}

// TestAnotherFolderIsNotTakenForOurs: tuntap-gui next to tuntap is another
// folder.
func TestAnotherFolderIsNotTakenForOurs(t *testing.T) {
	got, _, changed := pathWith(`C:\Program Files\tuntap-gui`, pathKindExpand,
		`C:\Program Files\tuntap`, fill)
	if !changed || got != `C:\Program Files\tuntap-gui;C:\Program Files\tuntap` {
		t.Errorf("the PATH is %q, changed %v; want the folder after the other one", got, changed)
	}
}

func TestAPostThatIsNotThereGetsTheFolderAlone(t *testing.T) {
	for _, raw := range []string{"", ";;", " ; "} {
		got, kind, changed := pathWith(raw, 0, `C:\Program Files\tuntap`, fill)
		if !changed || got != `C:\Program Files\tuntap` || kind != pathKindExpand {
			t.Errorf("%q: the PATH is %q of kind %d, changed %v; want the folder alone, as an EXPAND",
				raw, got, kind, changed)
		}
	}
}

func TestTheFolderComesOutOfThePathAndNothingElse(t *testing.T) {
	const folder = `C:\Program Files\tuntap`
	got, kind, changed := pathWithout(
		`C:\Program Files\tuntap;C:\Windows\system32;%ProgramFiles%\tuntap;C:\Windows;`+
			`"c:\PROGRAM FILES\tuntap\";C:\Program Files\Git\cmd`,
		pathKindExpand, folder, fill)
	if !changed {
		t.Fatal("the folder is in the PATH, and the PATH was not changed")
	}
	want := `C:\Windows\system32;C:\Windows;C:\Program Files\Git\cmd`
	if got != want {
		t.Errorf("the PATH is %q, want %q", got, want)
	}
	if kind != pathKindExpand {
		t.Errorf("the kind is %d, want %d", kind, pathKindExpand)
	}
}

func TestThePathIsLeftAsItIsWhenTheFolderIsNotInIt(t *testing.T) {
	const raw = `C:\Windows\system32;C:\Program Files\tuntap-gui`
	got, kind, changed := pathWithout(raw, pathKindString, `C:\Program Files\tuntap`, fill)
	if changed {
		t.Errorf("the PATH was changed, and the folder is not in it")
	}
	if got != raw || kind != pathKindString {
		t.Errorf("the PATH is %q of kind %d, want it as it was", got, kind)
	}
}

// TestThePathIsNeverTakenAway: a PATH of only our folder is left empty, and
// the value stays, for a program that comes to read it.
func TestThePathIsNeverTakenAway(t *testing.T) {
	got, kind, changed := pathWithout(`C:\Program Files\tuntap`, pathKindExpand,
		`C:\Program Files\tuntap`, fill)
	if !changed || got != "" || kind != pathKindExpand {
		t.Errorf("the PATH is %q of kind %d, changed %v; want it empty, of the kind it had",
			got, kind, changed)
	}
}

func TestFoldersAreComparedAsWindowsComparesThem(t *testing.T) {
	same := [][2]string{
		{`C:\Program Files\tuntap`, `c:\program files\tuntap`},
		{`C:\Program Files\tuntap`, `C:\Program Files\tuntap\`},
		{`C:\Program Files\tuntap`, `"C:\Program Files\tuntap"`},
		{`C:\Program Files\tuntap`, `C:\Program Files\.\tuntap`},
		{`C:\Program Files\tuntap`, `C:\Program Files\x\..\tuntap`},
		{`C:\`, `c:\`}, // a root keeps its separator
	}
	for _, pair := range same {
		if folderKey(pair[0]) != folderKey(pair[1]) {
			t.Errorf("%q and %q are the same folder, and are not taken as such", pair[0], pair[1])
		}
	}
	other := [][2]string{
		{`C:\Program Files\tuntap`, `C:\Program Files\tuntap-gui`},
		{`C:\Program Files\tuntap`, `D:\Program Files\tuntap`},
		{`C:\Program Files\tuntap`, ``},
	}
	for _, pair := range other {
		if folderKey(pair[0]) == folderKey(pair[1]) {
			t.Errorf("%q and %q are not the same folder, and are taken as such", pair[0], pair[1])
		}
	}
}
