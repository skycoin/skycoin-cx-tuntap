//go:build darwin

package svc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What the window of tuntap needs from macOS (desktop_darwin.go).

// TestOpenFolderAsksOpenForTheFolderAndSaysWhenItCannot: open, by its
// full path, is given the folder and nothing else; what it says when it
// does not open the folder is in the error.
func TestOpenFolderAsksOpenForTheFolderAndSaysWhenItCannot(t *testing.T) {
	var asked [][]string
	cannot := errors.New("exit status 1")
	answers := map[string][]byte{}
	old := runOpen
	t.Cleanup(func() { runOpen = old })
	runOpen = func(args ...string) ([]byte, error) {
		asked = append(asked, args)
		if out, ok := answers[args[0]]; ok {
			return out, cannot
		}
		return nil, nil
	}
	folder := t.TempDir()
	if err := openFolder(folder); err != nil {
		t.Errorf("openFolder gave %v, want nothing", err)
	}
	answers[folder] = []byte("LSOpenURLsWithRole() failed with error -10810.\n")
	err := openFolder(folder)
	if !errors.Is(err, cannot) || !strings.Contains(err.Error(), "-10810") ||
		!strings.Contains(err.Error(), "in Finder") {
		t.Errorf("openFolder gave %v, want the error of open with what it said", err)
	}
	if len(asked) != 2 || len(asked[0]) != 1 || asked[0][0] != folder || asked[1][0] != folder {
		t.Errorf("open was asked %v, want %q alone, twice", asked, folder)
	}
	if openTool != "/usr/bin/open" || !filepath.IsAbs(openTool) {
		t.Errorf("open is %q, want the program of the system by its full path", openTool)
	}
}

// TestConfigJSONIsNotOpenedFromTheWindowOnMac: the window says why, and
// names the file and the way to edit it.
func TestConfigJSONIsNotOpenedFromTheWindowOnMac(t *testing.T) {
	err := openConfig()
	file := ConfigFile()
	if err == nil || !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), "sudo nano '"+file+"'") {
		t.Errorf("openConfig gave %v, want that it says the window cannot open %s, and how to edit it",
			err, file)
	}
}

// TestThereIsNoStartAtSignInOnMac: both say ErrNoSignIn, and it says how
// the program is started.
func TestThereIsNoStartAtSignInOnMac(t *testing.T) {
	if on, err := SignInInstalled(); on || !errors.Is(err, ErrNoSignIn) {
		t.Errorf("SignInInstalled gave %v, %v; want false and ErrNoSignIn", on, err)
	}
	if err := SetSignIn(true); !errors.Is(err, ErrNoSignIn) {
		t.Errorf("SetSignIn gave %v, want ErrNoSignIn", err)
	}
	if !strings.Contains(ErrNoSignIn.Error(), "sudo tuntap") {
		t.Errorf("ErrNoSignIn says %q, want how the program is started", ErrNoSignIn)
	}
}

// TestTheFolderOfTheGUIIsRootsAloneOnMac: where it is, and that without
// the rights of root it is not made.
func TestTheFolderOfTheGUIIsRootsAloneOnMac(t *testing.T) {
	dir := guiFolderPlace()
	if filepath.Dir(dir) != filepath.Dir(state.DefaultDir()) {
		t.Errorf("the folder of tuntap is %s, want it next to the state folder %s", dir, state.DefaultDir())
	}
	if os.Geteuid() == 0 {
		t.Skip("it needs a run without the rights of root")
	}
	if folder, err := guiFolder(); !errors.Is(err, state.ErrNotAdmin) || folder != "" {
		t.Errorf("without the rights guiFolder gave %q, %v; want nothing and that it needs root", folder, err)
	}
}
