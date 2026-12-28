//go:build darwin && purego

package desktop

import (
	"bytes"
	_ "embed"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What is of macOS alone in the program of the tray (app_darwin.go).
// What the program does is tested in app_test.go. There is no Wails in
// these tests.

// TestWithoutRootTheProgramDoesNotRun (design M5, "done when"): started
// without the rights of an administrator, which are root's on macOS, the
// program does not run, and says so (design M7).
func TestWithoutRootTheProgramDoesNotRun(t *testing.T) {
	if state.IsAdmin() {
		t.Skip("it needs a run without the rights of root")
	}
	t.Setenv("TUNTAP_GUI_DEV", "")
	if _, err := begin(); !errors.Is(err, state.ErrNotAdmin) {
		t.Errorf("begin gave %v, want %v", err, state.ErrNotAdmin)
	}
}

// TestADevelopmentBuildRunsWhenAskedAndAProductionBuildNeverDoes: with
// TUNTAP_GUI_DEV in the environment a development build shows its window
// without the rights, for a developer without sudo at hand. A production
// build takes no notice of the variable.
func TestADevelopmentBuildRunsWhenAskedAndAProductionBuildNeverDoes(t *testing.T) {
	t.Setenv("TUNTAP_GUI_DEV", "")
	if developing() {
		t.Error("nothing was asked, and the build says it develops")
	}
	t.Setenv("TUNTAP_GUI_DEV", "1")
	if want := !productionBuild; developing() != want {
		t.Errorf("with TUNTAP_GUI_DEV set, developing is %v; want %v, for this build is a production "+
			"build: %v", developing(), want, productionBuild)
	}
	if productionBuild {
		return // what follows is of a development build
	}
	folder, err := developmentFolder()
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	if folder != filepath.Join(cache, devFolderName) {
		t.Errorf("the folder of a development build is %s, want %s", folder, filepath.Join(cache, devFolderName))
	}
	if info, err := os.Stat(folder); err != nil || !info.IsDir() {
		t.Errorf("%s is not a folder (%v)", folder, err)
	}
	if !state.IsAdmin() {
		// Without the rights, begin gives that folder and no error.
		if got, err := begin(); err != nil || got != folder {
			t.Errorf("begin gave %q, %v; want the folder of the development build", got, err)
		}
	}
}

// TestTheTrayHasAPictureForBothAppearances: on macOS Wails keeps the last
// picture it is given and shows it on a light bar and on a dark one. So
// the picture for a light appearance and the one for a dark are the same,
// for every state, and each is a PNG of traySize pixels.
func TestTheTrayHasAPictureForBothAppearances(t *testing.T) {
	pictures, err := trayIcons()
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []sign.State{sign.Up, sign.Down, sign.Busy, sign.Failed, sign.Off} {
		light, dark, ok := pictures.of(state)
		if !ok {
			t.Fatalf("state %d has no picture", state)
		}
		if !bytes.Equal(light, dark) {
			t.Errorf("state %d: the picture differs between the appearances, and the one given last wins "+
				"on macOS", state)
		}
		img, err := png.Decode(bytes.NewReader(light))
		if err != nil {
			t.Errorf("state %d: the picture is not a PNG: %v", state, err)
			continue
		}
		if img.Bounds().Dx() != traySize || img.Bounds().Dy() != traySize {
			t.Errorf("state %d: the picture is %d by %d, want %d by %d",
				state, img.Bounds().Dx(), img.Bounds().Dy(), traySize, traySize)
		}
	}
}

// TestTheProgramIsOneOfTheTrayOnMac: Wails is told that this is a program
// of the tray (no icon in the Dock), which goes on when its window is
// closed; and the window is given what app.go gives it.
func TestTheProgramIsOneOfTheTrayOnMac(t *testing.T) {
	o, err := appOptions(application.Options{Name: "tuntap", Description: "kept"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Mac.ActivationPolicy != application.ActivationPolicyAccessory {
		t.Errorf("the activation policy is %v, want %v: a program of the tray has no icon in the Dock",
			o.Mac.ActivationPolicy, application.ActivationPolicyAccessory)
	}
	if o.Mac.ApplicationShouldTerminateAfterLastWindowClosed {
		t.Error("the program would end with its last window, and want that it goes on in the tray")
	}
	if o.Name != "tuntap" || o.Description != "kept" {
		t.Errorf("what app.go gave is not kept: %+v", o)
	}
	given := application.WebviewWindowOptions{Name: "main", Frameless: true, Hidden: true}
	if got := windowOptions(given); got.Name != "main" || !got.Frameless || !got.Hidden {
		t.Errorf("the window is given %+v, want what app.go gave: %+v", got, given)
	}
}

// TestAnErrorThatEndsTheProgramIsSaidWithWhatFollows: the program has a
// terminal on macOS, and what ends it is said there by Main: shown gives
// the error with what follows it.
func TestAnErrorThatEndsTheProgramIsSaidWithWhatFollows(t *testing.T) {
	cause := errors.New("opening the log of tuntap in /a/folder: permission denied")
	err := shown(cause, "Without its log CX TUNTAP does not start.")
	want := cause.Error() + "\n\nWithout its log CX TUNTAP does not start."
	if !errors.Is(err, cause) || err.Error() != want {
		t.Errorf("shown gave %q (%v), want %q", err, errors.Is(err, cause), want)
	}
	if !strings.Contains(said(cause).Error(), "The log of CX TUNTAP may say more") {
		t.Error("said does not say where more may be")
	}
}

// TestTheWindowIsTriedAgainWhileTheIconHasNoPlace: on macOS the bar of the
// menu gives the icon its place a moment after the start, and until then
// Wails puts a window at it in the corner of the screen. The window is
// placed again until it is not there, and taken back between the tries,
// before a frame is drawn. (The calls of Wails are not in this test.)
func TestTheWindowIsTriedAgainWhileTheIconHasNoPlace(t *testing.T) {
	var placed, taken int
	const corner = 3 // the tries that land in the corner of the screen
	place := func() (int, error) {
		placed++
		if placed <= corner {
			return 0, nil
		}
		return 750, nil
	}
	if err := putAtTheIcon(5, time.Millisecond, place, func() { taken++ }); err != nil {
		t.Errorf("the icon got its place on try %d, and putAtTheIcon gave %v", corner+1, err)
	}
	if placed != corner+1 || taken != corner {
		t.Errorf("placed %d times and taken back %d times, want %d and %d", placed, taken, corner+1, corner)
	}

	// The icon never gets its place: the window is left where the last try
	// put it, for it opens there, and what is wrong is said.
	placed, taken = 0, 0
	away := func() { taken++ }
	err := putAtTheIcon(4, time.Millisecond, func() (int, error) { placed++; return 0, nil }, away)
	if err == nil || !strings.Contains(err.Error(), "no place in the bar") {
		t.Errorf("putAtTheIcon gave %v, want that the icon has no place in the bar", err)
	}
	if placed != 4 || taken != 3 {
		t.Errorf("placed %d times and taken back %d times, want 4 and 3: the last place is kept", placed, taken)
	}

	// What Wails says of a placement it could not make comes back as it is,
	// after that one try, and the window is not taken back.
	refused := errors.New("window native implementation unavailable")
	placed, taken = 0, 0
	err = putAtTheIcon(4, time.Millisecond, func() (int, error) { placed++; return 0, refused }, away)
	if !errors.Is(err, refused) || placed != 1 || taken != 0 {
		t.Errorf("putAtTheIcon gave %v after %d placements and %d taken back; want the error of Wails after one",
			err, placed, taken)
	}
}

// darwinSource is the source of app_darwin.go, for the test that reads how
// the click on the tray is run: Wails is not there in a test.
//
//go:embed app_darwin.go
var darwinSource string

// TestAClickOnTheTrayIsDoneInAWorker: Wails calls the click from inside
// its call of AppKit, on the thread of the run loop, where nothing may
// wait for that loop. So the click is done in a worker, never where it
// comes. (Read from the source, for the deadlock cannot be shown without
// Wails.)
func TestAClickOnTheTrayIsDoneInAWorker(t *testing.T) {
	source := strings.ReplaceAll(darwinSource, "\r\n", "\n")
	i := strings.Index(source, "func (g *gui) trayClick()")
	if i < 0 {
		t.Fatal("there is no trayClick in app_darwin.go")
	}
	line := source[i:]
	if end := strings.Index(line, "\n"); end > 0 {
		line = line[:end]
	}
	const want = "func (g *gui) trayClick() { g.worker(g.toggle) }"
	if line != want {
		t.Errorf("the click is %q, want it done in a worker: %q", line, want)
	}
}
