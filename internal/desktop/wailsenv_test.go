//go:build (windows && (amd64 || arm64)) || (darwin && purego) || (linux && !android && purego)

package desktop

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// What Wails reads in the environment is not for the window, which has more
// rights than who started it (makeApp).

// childOfWails tells the test program that it is the child of
// TestTheUpdaterOfWailsTakesNoOrders. Its name is not one of Wails.
const childOfWails = "TUNTAP_TEST_MAKE_APP"

// pastTheUpdater is what the child writes when Wails went on to make the app.
const pastTheUpdater = "Wails makes the app"

// endsHere is a transport of Wails that ends the child as soon as Wails
// starts it: after the updater was asked, and before anything of a desktop
// is needed.
type endsHere struct{}

func (endsHere) Start(context.Context, *application.MessageProcessor) error {
	fmt.Println(pastTheUpdater)
	os.Exit(0)
	return nil
}
func (endsHere) JSClient() []byte { return nil }
func (endsHere) Stop() error      { return nil }

// TestTheUpdaterOfWailsTakesNoOrders: a program that is started with the
// variables of the updater of Wails makes its app, and replaces no file. The
// child is a real process, with the variables in its environment from the
// start, and the files are in a folder of the test.
func TestTheUpdaterOfWailsTakesNoOrders(t *testing.T) {
	if os.Getenv(childOfWails) != "" {
		if runtime.GOOS == "linux" {
			// On a machine without GTK, Wails panics when it asks for the
			// version of it: that is after the updater too.
			defer func() {
				if said := recover(); said != nil {
					fmt.Println(pastTheUpdater, "and has no GTK:", said)
					os.Exit(0)
				}
			}()
		}
		_, err := makeApp(application.Options{Name: "test", Transport: endsHere{}})
		t.Fatalf("Wails did not start its transport: %v", err)
	}
	dir := t.TempDir()
	target, payload := filepath.Join(dir, "target"), filepath.Join(dir, "new")
	log, ready := filepath.Join(dir, "log"), filepath.Join(dir, "ready")
	const before = "the file that was there"
	for path, text := range map[string]string{target: before, payload: "the file of somebody else"} {
		if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestTheUpdaterOfWailsTakesNoOrders$", "-test.count=1")
	cmd.Env = append(os.Environ(), childOfWails+"=1",
		"WAILS_UPDATER_HELPER=1",
		"WAILS_UPDATER_HELPER_TARGET="+target,
		"WAILS_UPDATER_HELPER_NEW="+payload,
		"WAILS_UPDATER_HELPER_PID=0",
		"WAILS_UPDATER_HELPER_LOG="+log,
		"WAILS_UPDATER_HELPER_READY="+ready)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), pastTheUpdater) {
		t.Errorf("the program did not go on to make its app: %v\n%s", err, out)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != before {
		t.Errorf("the file is %q (%v), want it as it was", got, err)
	}
	if _, err := os.Stat(payload); err != nil {
		t.Errorf("the other file was taken: %v", err)
	}
	for _, path := range []string{log, ready, target + ".bak"} {
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the updater wrote %s (%v)", filepath.Base(path), err)
		}
	}
}

// TestTheVariablesOfWailsAreForgotten: every one of them and of the web engine, however its
// letters are written, and nothing else.
func TestTheVariablesOfWailsAreForgotten(t *testing.T) {
	gone := []string{"WAILS_UPDATER_HELPER", "WAILS_SOMETHING_NEW", "Wails_Mixed", "WAILS_",
		"WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER", "WebView2_Release_Channels"}
	kept := []string{"TUNTAP_TEST_KEPT", "MY_WAILS_THING", "WAILS", "WEBVIEW"}
	for _, name := range append(gone, kept...) {
		t.Setenv(name, "x")
	}
	if err := forgetWailsVariables(); err != nil {
		t.Fatal(err)
	}
	for _, name := range gone {
		if _, there := os.LookupEnv(name); there {
			t.Errorf("%s is still there", name)
		}
	}
	for _, name := range kept {
		if os.Getenv(name) != "x" {
			t.Errorf("%s was taken out too", name)
		}
	}
}

// TestTheAppIsMadeInOnePlace: application.New is called by makeApp alone,
// after the variables are gone.
func TestTheAppIsMadeInOnePlace(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		calls += strings.Count(string(text), "application.New(")
	}
	if calls != 1 {
		t.Errorf("application.New( is called in %d places, want makeApp alone", calls)
	}
}

// TestADevelopmentBuildHasNoRights: with the developer tools in it, the program
// does not run as an administrator, unless a developer asked for that.
func TestADevelopmentBuildHasNoRights(t *testing.T) {
	for _, tc := range []struct{ production, admin, asked, starts bool }{
		{production: true, admin: true, starts: true},
		{production: true, starts: true},
		{admin: true},
		{admin: true, asked: true, starts: true},
		{starts: true},
	} {
		if err := mayStart(tc.production, tc.admin, tc.asked); (err == nil) != tc.starts {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
