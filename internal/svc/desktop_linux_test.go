//go:build !android

package svc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheStartAtSignInIsAFileOfTheUser(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	is := func(want bool) {
		t.Helper()
		if on, err := SignInInstalled(); on != want || err != nil {
			t.Errorf("installed: %v, %v; want %v", on, err, want)
		}
	}
	is(false)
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
	exe, _ := os.Executable()
	for _, line := range []string{"[Desktop Entry]\n", "\nType=Application\n", "\nTryExec=" + exe + "\n", " hidden\n"} {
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
