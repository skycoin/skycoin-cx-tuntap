//go:build windows

package svc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/skycoin/skycoin-cx-tuntap/internal/wintuntest"
)

// The PATH of the machine is in the registry, and a test does not write to
// the registry of the machine: a fake key stands in for the key, and
// something that counts stands in for the call that tells the desktop.
// What reads and writes the key itself is tested on a key of its own, under
// the account of the test, which it takes away after.

// fakePathKey is the key of the environment of the machine, as a test makes
// it: the PATH and its kind, and how often it was written.
type fakePathKey struct {
	raw    string
	kind   uint32
	writes int
}

func (k *fakePathKey) path() (string, uint32, error) { return k.raw, k.kind, nil }

func (k *fakePathKey) setPath(raw string, kind uint32) error {
	k.raw, k.kind, k.writes = raw, kind, k.writes+1
	return nil
}

func (k *fakePathKey) Close() error { return nil }

// pathOfTheMachine stands in for the PATH of the machine with key. It
// returns how often the desktop was told that it changed.
func pathOfTheMachine(t *testing.T, key *fakePathKey) *int {
	t.Helper()
	requireAdminForTest(t)
	oldKey, oldTell := machineEnvironment, tellEnvironmentChanged
	told := 0
	machineEnvironment = func() (pathKey, error) { return key, nil }
	tellEnvironmentChanged = func() error { told++; return nil }
	t.Cleanup(func() { machineEnvironment, tellEnvironmentChanged = oldKey, oldTell })
	return &told
}

const programFolderOnDisk = `C:\Program Files\tuntap`

func TestTheFolderGoesIntoThePathOfTheMachineOnce(t *testing.T) {
	key := &fakePathKey{raw: `C:\Windows\system32;C:\Windows`, kind: pathKindExpand}
	told := pathOfTheMachine(t, key)

	changed, err := AddProgramFolderToPath(programFolderOnDisk)
	if err != nil || !changed {
		t.Fatalf("the first install changed %v, err %v; want the PATH changed", changed, err)
	}
	if key.raw != `C:\Windows\system32;C:\Windows;`+programFolderOnDisk {
		t.Errorf("the PATH is %q", key.raw)
	}
	if key.kind != pathKindExpand || key.writes != 1 || *told != 1 {
		t.Errorf("kind %d, writes %d, told %d; want %d, 1, 1", key.kind, key.writes, *told,
			pathKindExpand)
	}

	// Installed again: the PATH is not written again, and the desktop is not
	// told again.
	changed, err = AddProgramFolderToPath(programFolderOnDisk)
	if err != nil || changed || key.writes != 1 || *told != 1 {
		t.Errorf("the second install changed %v, err %v, writes %d, told %d; want no change",
			changed, err, key.writes, *told)
	}
}

func TestUninstallTakesTheFolderOutOfThePathOfTheMachine(t *testing.T) {
	key := &fakePathKey{raw: `C:\Windows\system32;` + programFolderOnDisk + `;C:\Windows`,
		kind: pathKindExpand}
	told := pathOfTheMachine(t, key)

	changed, err := RemoveProgramFolderFromPath(programFolderOnDisk)
	if err != nil || !changed {
		t.Fatalf("uninstall changed %v, err %v; want the PATH changed", changed, err)
	}
	if key.raw != `C:\Windows\system32;C:\Windows` || key.writes != 1 || *told != 1 {
		t.Errorf("the PATH is %q, writes %d, told %d", key.raw, key.writes, *told)
	}

	// Uninstalled again, or installed from somewhere else: nothing is
	// written, and nobody is told.
	changed, err = RemoveProgramFolderFromPath(programFolderOnDisk)
	if err != nil || changed || key.writes != 1 || *told != 1 {
		t.Errorf("the second uninstall changed %v, err %v, writes %d, told %d; want no change",
			changed, err, key.writes, *told)
	}
}

func TestThePathOfTheMachineIsNotChangedWhenTheDesktopCannotBeTold(t *testing.T) {
	key := &fakePathKey{raw: `C:\Windows`, kind: pathKindString}
	pathOfTheMachine(t, key)
	tellEnvironmentChanged = func() error { return errors.New("no window took the message") }

	changed, err := AddProgramFolderToPath(programFolderOnDisk)
	// The PATH is changed all the same: what was not told reads it at the
	// next sign-in. The error is said in the log (rule C4), and is not
	// returned.
	if err != nil || !changed || key.writes != 1 {
		t.Errorf("changed %v, err %v, writes %d; want the PATH changed, once", changed, err,
			key.writes)
	}
}

// TestWhatIsToldWhenTheDesktopCannotBeTold: the message that goes to the
// log says what happened, and not only that something did.
func TestWhatIsToldWhenTheDesktopCannotBeTold(t *testing.T) {
	key := &fakePathKey{raw: `C:\Windows`, kind: pathKindString}
	pathOfTheMachine(t, key)
	said := ""
	oldLog := logPrintf
	logPrintf = func(format string, args ...any) {
		said += strings.TrimSpace(fmt.Sprintf(format, args...))
	}
	t.Cleanup(func() { logPrintf = oldLog })
	tellEnvironmentChanged = func() error { return errors.New("no window took the message") }

	if _, err := AddProgramFolderToPath(programFolderOnDisk); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"the PATH of the machine is changed", "no window took the message"} {
		if !strings.Contains(said, want) {
			t.Errorf("the log does not say %q:\n%s", want, said)
		}
	}
}

// TestTheKeyReadsAndWritesThePathAsTheRegistryHasIt: on a key of its own,
// with the code that the PATH of the machine uses.
func TestTheKeyReadsAndWritesThePathAsTheRegistryHasIt(t *testing.T) {
	name := fmt.Sprintf(`Software\tuntap-test-%d-%s`, os.Getpid(),
		strings.ReplaceAll(t.Name(), "/", "-"))
	key, _, err := registry.CreateKey(registry.CURRENT_USER, name,
		registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.DeleteKey(registry.CURRENT_USER, name)
	defer key.Close()
	k := registryKey{key}

	// No PATH there: "", 0, and no error.
	raw, kind, err := k.path()
	if err != nil || raw != "" || kind != 0 {
		t.Fatalf("a PATH that is not there gave %q, %d, %v; want \"\", 0, nil", raw, kind, err)
	}
	for _, want := range []uint32{pathKindExpand, pathKindString} {
		if err := k.setPath(`C:\Windows;%TEMP%\x`, want); err != nil {
			t.Fatal(err)
		}
		raw, kind, err = k.path()
		if err != nil || raw != `C:\Windows;%TEMP%\x` || kind != want {
			t.Errorf("the PATH came back as %q of kind %d, %v; want it as it was written, of kind %d",
				raw, kind, err, want)
		}
	}
	// A PATH that is not text is not read as one, and not written over.
	if err := key.SetDWordValue(pathValueName, 7); err != nil {
		t.Fatal(err)
	}
	if _, _, err := k.path(); err == nil || !strings.Contains(err.Error(), "not as text") {
		t.Errorf("a PATH that is a number gave %v; want an error that says it is not text", err)
	}
}

// TestInstallPutsTheProgramFolderInThePath installs the real service and
// looks at the PATH of the machine, and uninstalls and looks again.
//
// It changes a setting of the machine, the PATH, so it runs only when
// TUNTAP_MACHINE_TEST is set, which is for a machine whose owner said yes:
//
//	set TUNTAP_MACHINE_TEST=1
//	go test -run TestInstallPutsTheProgramFolderInThePath -v ./internal/svc
//
// The program files must be in the folder "tuntap" in Program Files, and
// the folder must not be in the PATH before.
func TestInstallPutsTheProgramFolderInThePath(t *testing.T) {
	if os.Getenv("TUNTAP_MACHINE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_MACHINE_TEST is set: it changes the PATH of the machine")
	}
	requireAdminForTest(t)
	wintuntest.BringDLL(t)
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(programFiles, ProgramFolder)
	exe := filepath.Join(folder, "tuntap.exe")
	if _, err := os.Stat(exe); err != nil {
		t.Skipf("the program is not installed as a program: %v", err)
	}
	readPath := func() (string, uint32) {
		t.Helper()
		key, err := machineEnvironment()
		if err != nil {
			t.Fatal(err)
		}
		defer key.Close()
		raw, kind, err := key.path()
		if err != nil {
			t.Fatal(err)
		}
		return raw, kind
	}
	before, kind := readPath()
	if _, _, there := pathWith(before, kind, folder, fillVariables); !there {
		t.Skip("the folder is in the PATH of this machine already; the change cannot be seen here")
	}
	if err := Install(InstallOptions{ExePath: exe}); err != nil {
		t.Fatalf("install: %v", err)
	}
	installed := true
	defer func() {
		if installed {
			if err := Uninstall(); err != nil {
				t.Errorf("removing the service after the test: %v", err)
			}
		}
	}()

	after, kindAfter := readPath()
	if want, _, _ := pathWith(before, kind, folder, fillVariables); after != want ||
		kindAfter != kind {
		t.Errorf("after install the PATH is %q of kind %d; want %q of kind %d",
			after, kindAfter, want, kind)
	}
	t.Logf("RESULT the PATH of the machine has %q after install: %v", folder,
		strings.Contains(strings.ToLower(after), strings.ToLower(folder)))

	if err := Uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	installed = false
	if back, kindBack := readPath(); back != before || kindBack != kind {
		t.Errorf("after uninstall the PATH is %q of kind %d; want the PATH of before, %q of kind %d",
			back, kindBack, before, kind)
	}
}
