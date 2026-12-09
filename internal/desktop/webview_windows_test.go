//go:build windows && (amd64 || arm64)

package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// TestTheWebEngineIsLookedFor: on a machine with the WebView2 Runtime for
// all users the check says nothing, and on one without it says
// ErrNoWebView2, and never anything else. (The machines of the tests have
// it, or they cannot show the window: then this says so.)
func TestTheWebEngineIsLookedFor(t *testing.T) {
	err := webview2Ready()
	if err != nil && !errors.Is(err, ErrNoWebView2) {
		t.Fatalf("looking for the WebView2 Runtime gave %v", err)
	}
	if errors.Is(err, ErrNoWebView2) {
		t.Logf("this machine has no WebView2 Runtime for all users: the window cannot be shown here")
	}
}

// TestTheEngineKeepsItsFilesInTheFolderOfTheUser (S5-07): the files of
// the web engine go to the local data of the user, where the browser
// process of the engine, below the administrator, can write. They do not
// go under Program Data: the folder of the program there is closed to
// that process, and the engine could not start. When Windows does not
// say where the local data is, it is an error and not a guess.
func TestTheEngineKeepsItsFilesInTheFolderOfTheUser(t *testing.T) {
	data, err := webview2DataFolder()
	if err != nil {
		t.Fatal(err)
	}
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData,
		windows.KF_FLAG_DONT_VERIFY)
	if err != nil || local == "" {
		t.Skipf("this system does not say where the local data of the user is: %v", err)
	}
	if want := filepath.Join(local, userFolderName, "webview"); data != filepath.Clean(want) {
		t.Errorf("the files of the engine go to %q, want %q", data, want)
	}
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData,
		windows.KF_FLAG_DONT_VERIFY)
	if err == nil && programData != "" &&
		strings.HasPrefix(strings.ToLower(data), strings.ToLower(programData)+`\`) {
		t.Errorf("the files of the engine go to %q, under Program Data %q, where the engine cannot write",
			data, programData)
	}

	old := localDataFolder
	defer func() { localDataFolder = old }()
	localDataFolder = func() (string, error) { return "", errors.New("Windows said no") }
	if _, err := webview2DataFolder(); err == nil ||
		!strings.Contains(err.Error(), "Windows said no") {
		t.Errorf("when Windows does not say where the local data is, the folder is %v, want the error", err)
	}
}

// TestOnlyAMachineWideRuntimeIsUsed (S5): the program runs as an
// administrator, and Wails loads a DLL of the runtime into it. A runtime
// that one user installed is in a folder that user can change; it is not
// used, and the program says to install the runtime for all users.
func TestOnlyAMachineWideRuntimeIsUsed(t *testing.T) {
	if webview2Root != registry.LOCAL_MACHINE {
		t.Fatalf("the runtime is looked for under %v, want the machine (LOCAL_MACHINE)", webview2Root)
	}
	file := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	notThere := func(string) (string, error) { return "", registry.ErrNotExist }

	if _, err := findMachineRuntime(notThere, file); !errors.Is(err, ErrNoWebView2) {
		t.Errorf("with no runtime the check gave %v, want ErrNoWebView2", err)
	}

	// A relative value would be looked for next to the program, which is
	// not where the installer of the machine put it.
	relative := func(string) (string, error) { return `EdgeWebView\Application\1.0`, nil }
	if _, err := findMachineRuntime(relative, file); err == nil ||
		errors.Is(err, ErrNoWebView2) {
		t.Errorf("a relative runtime gave %v, want an error that is not ErrNoWebView2", err)
	}

	// An absolute folder that holds no DLL of this architecture is not a
	// runtime: the next channel is looked at, and then there is none.
	empty := t.TempDir()
	absolute := func(string) (string, error) { return empty, nil }
	if _, err := findMachineRuntime(absolute, file); !errors.Is(err, ErrNoWebView2) {
		t.Errorf("a folder without the DLL gave %v, want ErrNoWebView2", err)
	}

	// A reader that fails for another reason is said, and not taken for
	// "there is none".
	fail := func(string) (string, error) { return "", os.ErrPermission }
	if _, err := findMachineRuntime(fail, file); err == nil ||
		errors.Is(err, ErrNoWebView2) {
		t.Errorf("a reader that fails gave %v, want the error and not ErrNoWebView2", err)
	}

	// A runtime for the machine is taken, with the DLL of this
	// architecture.
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	dll := filepath.Join(empty, "EBWebView", arch, "EmbeddedBrowserWebView.dll")
	if err := os.MkdirAll(filepath.Dir(dll), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dll, []byte("not a DLL, a file that is there"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := findMachineRuntime(absolute, os.Stat)
	if err != nil {
		t.Fatalf("a runtime for the machine gave %v", err)
	}
	if got != empty {
		t.Errorf("the folder of the runtime is %q, want %q", got, empty)
	}
}

// TestTheRuntimeOfTheMachineIsOutsideTheProfile (S5): what is given to
// Wails is a folder of the machine, under Program Files, and not one of
// the user's profile, which the user can change.
func TestTheRuntimeOfTheMachineIsOutsideTheProfile(t *testing.T) {
	folder, err := webview2BrowserFolder()
	if errors.Is(err, ErrNoWebView2) {
		t.Skip("this machine has no WebView2 Runtime for all users")
	}
	if err != nil {
		t.Fatal(err)
	}
	var roots []string
	for _, id := range []*windows.KNOWNFOLDERID{
		windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86,
	} {
		root, err := windows.KnownFolderPath(id, windows.KF_FLAG_DEFAULT)
		if err == nil && root != "" {
			roots = append(roots, root)
		}
	}
	if len(roots) == 0 {
		t.Fatal("this system has no Program Files folder")
	}
	found := false
	for _, root := range roots {
		if strings.HasPrefix(strings.ToLower(folder), strings.ToLower(root)+`\`) {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("the runtime is in %q, outside %v", folder, roots)
	}
	for _, name := range []string{"LOCALAPPDATA", "APPDATA", "USERPROFILE"} {
		if profile := os.Getenv(name); profile != "" &&
			strings.HasPrefix(strings.ToLower(folder), strings.ToLower(profile)+`\`) {
			t.Errorf("the runtime is in %q, inside the profile %s=%q", folder, name, profile)
		}
	}
}
