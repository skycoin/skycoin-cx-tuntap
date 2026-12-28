//go:build !android

package svc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheStartAtSignInIsAFileOfTheUser(t *testing.T) {
	if os.Getuid() == 0 {
		if err := SetSignIn(true); !errors.Is(err, ErrSignInOfRoot) {
			t.Errorf("as root: %v; want ErrSignInOfRoot", err)
		}
		return
	}
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	is := func(want bool) {
		t.Helper()
		if on, err := SignInInstalled(); on != want || err != nil {
			t.Errorf("installed: %v, %v; want %v", on, err, want)
		}
	}
	is(false)
	places(t)
	if err := SetSignIn(true); !errors.Is(err, ErrNotInProgramFolder) {
		t.Errorf("from another folder: %v; want ErrNotInProgramFolder", err)
	}
	is(false)
	this, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	programFolder = filepath.Dir(this) // places puts it back
	for range 2 {
		if err := SetSignIn(true); err != nil {
			t.Fatal(err)
		}
		is(true)
	}
	text, err := os.ReadFile(filepath.Join(home, "autostart", "tuntap.desktop"))
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(programFolder, "tuntap")
	for _, line := range []string{"[Desktop Entry]\n", "\nType=Application\n", "\nTryExec=" + exe + "\n",
		"\nExec=\"" + exe + "\" hidden\n"} {
		if !strings.Contains(string(text), line) {
			t.Errorf("the file has no line %q:\n%s", line, text)
		}
	}
	for range 2 {
		if err := SetSignIn(false); err != nil {
			t.Fatal(err)
		}
		is(false)
	}
	if got, want := desktopWord(`/a b/100%$x`), `"/a b/100%%\\$x"`; got != want {
		t.Errorf("the word is %s, want %s", got, want)
	}
}

func TestTuntapIsAmongTheProgramsOfTheDesktop(t *testing.T) {
	places(t)
	folder := t.TempDir()
	exe := filepath.Join(folder, "tuntap")
	there := func(want bool) {
		t.Helper()
		if isFile(launcherFile()) != want || isFile(iconFile()) != want {
			t.Errorf("the launcher and the icon: %v, %v; want %v", isFile(launcherFile()), isFile(iconFile()), want)
		}
	}
	if err := addLauncher(exe); err != nil {
		t.Error(err)
	}
	there(false) // the window did not come with this tuntap
	if err := os.WriteFile(filepath.Join(folder, WindowProgram), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := addLauncher(exe); err != nil {
		t.Error(err)
	}
	there(true)
	for range 2 {
		if err := removeLauncher(); err != nil {
			t.Error(err)
		}
		there(false)
	}
}
