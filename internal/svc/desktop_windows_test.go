//go:build windows

package svc

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// requireAdminForTest skips the test when this process has no
// administrator rights: what the test asks of Windows needs them.
func requireAdminForTest(t *testing.T) {
	t.Helper()
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights")
	}
}

// The tests of this file that ask Windows for something need administrator
// rights (requireAdminForTest of svc_windows_test.go).

const testSID = "S-1-5-21-3623811015-3361044348-30300820-1001"

// S5-05, for the folder of the CX programs: an elevated process starts the
// file manager only with the rights of the desktop's user, and never as
// itself.
func TestAnElevatedProcessStartsTheFileManagerOnlyAsTheDesktopUser(t *testing.T) {
	prevElevated, prevOwn, prevUser := processElevated, startOwn, openAsShellUser
	t.Cleanup(func() {
		processElevated, startOwn, openAsShellUser = prevElevated, prevOwn, prevUser
	})
	var calls []string
	startOwn = func(app string, args ...string) error {
		calls = append(calls, "as itself "+strings.Join(append([]string{app}, args...), " "))
		return nil
	}
	userErr := errors.New("no desktop shell")
	openAsShellUser = func(app string, args ...string) error {
		calls = append(calls, "as the desktop's user "+strings.Join(append([]string{app}, args...), " "))
		return userErr
	}
	folder := t.TempDir()
	asUser := "as the desktop's user " + filepath.Join(winDir(t), "explorer.exe") + " " + folder
	asSelf := strings.Replace(asUser, "as the desktop's user", "as itself", 1)

	processElevated = func() (bool, error) { return true, nil }
	if err := openFolder(folder); !errors.Is(err, userErr) {
		t.Errorf("elevated, the start as the desktop's user failing: err = %v, want %v", err, userErr)
	}
	if want := []string{asUser}; !slices.Equal(calls, want) {
		t.Errorf("elevated, the start as the desktop's user failing: calls = %v, want %v", calls, want)
	}

	calls = nil
	openAsShellUser = func(app string, args ...string) error {
		calls = append(calls, "as the desktop's user "+strings.Join(append([]string{app}, args...), " "))
		return nil
	}
	if err := openFolder(folder); err != nil {
		t.Errorf("elevated: %v", err)
	}
	if want := []string{asUser}; !slices.Equal(calls, want) {
		t.Errorf("elevated: calls = %v, want %v", calls, want)
	}

	calls = nil
	processElevated = func() (bool, error) { return false, nil }
	if err := openFolder(folder); err != nil {
		t.Errorf("not elevated: %v", err)
	}
	if want := []string{asSelf}; !slices.Equal(calls, want) {
		t.Errorf("not elevated: calls = %v, want %v", calls, want)
	}

	// When the elevation cannot be read, the check fails closed: the start
	// as the desktop's user, and none as itself.
	calls = nil
	readErr := errors.New("GetTokenInformation failed")
	processElevated = func() (bool, error) { return false, readErr }
	openAsShellUser = func(app string, args ...string) error {
		calls = append(calls, "as the desktop's user "+strings.Join(append([]string{app}, args...), " "))
		return userErr
	}
	err := openFolder(folder)
	if !errors.Is(err, readErr) || !errors.Is(err, userErr) {
		t.Errorf("elevation unknown: err = %v, want both errors", err)
	}
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "as the desktop's user ") {
		t.Errorf("elevation unknown: calls = %v, want the start as the desktop's user only", calls)
	}
}

// winDir is the folder of Windows, where Explorer is.
func winDir(t *testing.T) string {
	t.Helper()
	dir, err := windows.GetWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// The token that openFolder borrows is never elevated. Runners and SSH
// sessions have no desktop shell; there the test has nothing to check.
func TestTheBorrowedTokenIsNotElevated(t *testing.T) {
	if windows.GetShellWindow() == 0 {
		t.Skip("no desktop shell in this session")
	}
	token, err := shellUserToken()
	if err != nil {
		t.Skipf("no token of the desktop's user here: %v", err)
	}
	defer token.Close()
	if elevated, err := tokenElevated(token); err != nil || elevated {
		t.Fatalf("the borrowed token is elevated (%v, %v)", elevated, err)
	}
	if rid, err := tokenIntegrity(token); err != nil {
		t.Fatal(err)
	} else if rid > mediumIntegrity {
		t.Fatalf("the borrowed token has integrity 0x%x, more than medium", rid)
	}
}

// The file manager gets the shell's token only when it is the same
// account's, not elevated, and at most of medium integrity.
func TestCheckShellToken(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    shellFacts
		ok   bool
	}{
		{"the user's shell", shellFacts{integrity: mediumIntegrity, sameUser: true}, true},
		{"a low shell", shellFacts{integrity: 0x1000, sameUser: true}, true},
		{"an elevated shell (UAC off)", shellFacts{elevated: true, integrity: 0x3000, sameUser: true}, false},
		{"a high shell that says it is not elevated", shellFacts{integrity: 0x3000, sameUser: true}, false},
		{"a system shell", shellFacts{integrity: 0x4000, sameUser: true}, false},
		{"another account's desktop", shellFacts{integrity: mediumIntegrity}, false},
	} {
		if err := checkShellToken(tc.f); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want accepted %v", tc.name, err, tc.ok)
		}
	}
}

// OpenConfig starts Notepad from System32 with config.json, with the
// rights of this process; and says it when config.json is not there.
func TestOpenConfigStartsNotepadWithConfigJSON(t *testing.T) {
	prevStart, prevFile := startProgram, configFile
	t.Cleanup(func() { startProgram, configFile = prevStart, prevFile })
	var started []string
	startProgram = func(app string, args ...string) error {
		started = append(started, strings.Join(append([]string{app}, args...), " "))
		return nil
	}
	file := filepath.Join(t.TempDir(), "config.json")
	configFile = func() string { return file }

	if err := OpenConfig(); err == nil || !strings.Contains(err.Error(), "is not there") {
		t.Errorf("without config.json OpenConfig gave %v, want an error that says so", err)
	}
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := OpenConfig(); err != nil {
		t.Fatalf("OpenConfig gave %v", err)
	}
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(sysDir, "notepad.exe") + " " + file}
	if !slices.Equal(started, want) {
		t.Errorf("started %v, want %v", started, want)
	}
}

// fakeSchtasks is the Task Scheduler of a test: it answers what it is told,
// and says what it was asked.
type fakeSchtasks struct {
	list   string // what "Query /FO CSV /NH" prints
	task   string // what "Query /TN <task> /XML" prints
	failOn string // the argument that makes every call fail
	fail   error
	calls  [][]string
	// onCreate is called with the file of "/Create" while it is there.
	onCreate func(file string)
}

func (f *fakeSchtasks) run(args ...string) (string, error) {
	f.calls = append(f.calls, args)
	for _, arg := range args {
		if arg == f.failOn {
			return "ERROR: The Task Scheduler service is not available.", f.fail
		}
	}
	switch {
	case slices.Contains(args, "/Create"):
		if f.onCreate != nil {
			for n, arg := range args {
				if n > 0 && args[n-1] == "/XML" {
					f.onCreate(arg)
				}
			}
		}
		return "", nil
	case slices.Contains(args, "/Delete"):
		return "", nil
	case slices.Contains(args, "/XML"):
		return f.task, nil
	case slices.Contains(args, "/FO"):
		return f.list, nil
	}
	return "", errors.New("the test does not know this call: " + strings.Join(args, " "))
}

func (f *fakeSchtasks) asked() []string {
	out := make([]string, len(f.calls))
	for n, call := range f.calls {
		out[n] = strings.Join(call, " ")
	}
	return out
}

// signInTest is the sign-in task with a Task Scheduler of a test, and
// tuntap in the folder of the programs.
func signInTest(t *testing.T, scheduler *fakeSchtasks) (exe string, folder string) {
	t.Helper()
	requireAdminForTest(t)
	programs, err := programFolder()
	if err != nil {
		t.Fatal(err)
	}
	exe = filepath.Join(programs, "tuntap.exe")
	folder = t.TempDir()
	prevRun, prevProgram, prevUser, prevFolder := runSchtasks, guiProgram, taskUser, signInFolder
	runSchtasks = scheduler.run
	guiProgram = func() (string, error) { return exe, nil }
	taskUser = func() (string, error) { return testSID, nil }
	signInFolder = func() (string, error) { return folder, nil }
	t.Cleanup(func() {
		runSchtasks, guiProgram, taskUser, signInFolder = prevRun, prevProgram, prevUser, prevFolder
	})
	return exe, folder
}

// TestSignInWhenThereIsNoTask: nothing is installed, nothing to take away.
func TestSignInWhenThereIsNoTask(t *testing.T) {
	s := &fakeSchtasks{list: "\"\\Microsoft\\Windows\\Foo\",\"N/A\",\"Ready\"\r\n"}
	signInTest(t, s)
	installed, err := SignInInstalled()
	if err != nil || installed {
		t.Errorf("SignInInstalled gave %v, %v; want false, nil", installed, err)
	}
	if err := SetSignIn(false); err != nil {
		t.Errorf("SetSignIn(false) without a task gave %v", err)
	}
	// Each asks the Task Scheduler for its tasks first: SignInInstalled to
	// say whether there is one, and SetSignIn to see that there is nothing
	// to take away.
	if want := []string{"/Query /FO CSV /NH", "/Query /FO CSV /NH"}; !slices.Equal(s.asked(), want) {
		t.Errorf("asked %v, want %v", s.asked(), want)
	}
}

// TestSetSignInMakesTheTaskWithAFileThatOnlyAdministratorsCanChange ...
func TestSetSignInMakesTheTask(t *testing.T) {
	exe, folder := signInTest(t, nil)
	s := &fakeSchtasks{}
	runSchtasks = s.run
	var got []byte
	s.onCreate = func(file string) {
		if filepath.Dir(file) != folder || filepath.Base(file) != signInFile {
			t.Errorf("the file for schtasks is %s, want %s in the folder of tuntap", file, signInFile)
		}
		got, _ = os.ReadFile(file)
	}
	if err := SetSignIn(true); err != nil {
		t.Fatalf("SetSignIn(true) gave %v", err)
	}
	// The Task Scheduler is asked first whether a task with the name is
	// there (S5-14); there is none.
	want := []string{"/Query /FO CSV /NH",
		"/Create /TN " + SignInTask + " /XML " + filepath.Join(folder, signInFile) + " /F"}
	if !slices.Equal(s.asked(), want) {
		t.Errorf("asked %v, want %v", s.asked(), want)
	}
	if len(got) < 2 || got[0] != 0xff || got[1] != 0xfe {
		t.Fatalf("the file for schtasks is not UTF-16: % x", got)
	}
	units := make([]uint16, 0, len(got)/2)
	for n := 2; n+1 < len(got); n += 2 {
		units = append(units, uint16(got[n])|uint16(got[n+1])<<8)
	}
	if text := string(utf16.Decode(units)); text != SignInTaskXML(exe, testSID) {
		t.Errorf("the file holds another task than the one for %s and %s", exe, testSID)
	}
	if _, err := os.Stat(filepath.Join(folder, signInFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file for schtasks is still there (%v)", err)
	}

	// The task is installed when it is there and starts this program.
	s.list, s.task = "\r\n\""+SignInTask+"\",\"N/A\",\"Ready\"\r\n", SignInTaskXML(exe, testSID)
	s.calls = nil
	if installed, err := SignInInstalled(); err != nil || !installed {
		t.Errorf("SignInInstalled gave %v, %v; want true, nil", installed, err)
	}
	if err := SetSignIn(false); err != nil {
		t.Errorf("SetSignIn(false) gave %v", err)
	}
	if want := []string{
		"/Query /FO CSV /NH",
		"/Query /TN " + SignInTask + " /XML",
		"/Query /FO CSV /NH",
		"/Query /TN " + SignInTask + " /XML",
		"/Delete /TN " + SignInTask + " /F",
	}; !slices.Equal(s.asked(), want) {
		t.Errorf("asked %v, want %v", s.asked(), want)
	}
}

// TestATaskOfAnotherProgramIsNotOursToChange: a task with the name of ours
// that starts something else is said, and left.
func TestATaskOfAnotherProgramIsNotOursToChange(t *testing.T) {
	exe, _ := signInTest(t, nil)
	s := &fakeSchtasks{list: "\"" + SignInTask + "\",\"N/A\",\"Ready\"\r\n",
		task: SignInTaskXML(`C:\Users\a\evil.exe`, testSID)}
	runSchtasks = s.run
	if installed, err := SignInInstalled(); err == nil || installed ||
		!strings.Contains(err.Error(), "not ours to change") {
		t.Errorf("SignInInstalled gave %v, %v; want an error that says it is not ours", installed, err)
	}
	if err := SetSignIn(false); err == nil {
		t.Errorf("SetSignIn(false) took a task away that is not ours")
	}
	if err := removeSignInWithService(); err != nil {
		t.Errorf("uninstall does not fail for a task that is not ours: %v", err)
	}
	for _, call := range s.asked() {
		if strings.HasPrefix(call, "/Delete") {
			t.Errorf("asked %s", call)
		}
	}

	// A task that starts a program of the folder of the programs, under
	// another name than tuntap.exe, is ours as far as uninstall cares.
	other := filepath.Join(filepath.Dir(exe), "tuntap-old.exe")
	s.task = SignInTaskXML(other, testSID)
	if installed, err := SignInInstalled(); err == nil || installed {
		t.Errorf("a task that starts another program of the folder is taken for this one's (%v, %v)", installed, err)
	}
	s.calls = nil
	if err := removeSignInWithService(); err != nil {
		t.Errorf("removeSignInWithService gave %v", err)
	}
	if want := []string{"/Query /FO CSV /NH", "/Query /TN " + SignInTask + " /XML",
		"/Delete /TN " + SignInTask + " /F"}; !slices.Equal(s.asked(), want) {
		t.Errorf("asked %v, want %v", s.asked(), want)
	}
}

// TestSetSignInLeavesATaskThatIsNotOurs is S5-14: turning the sign-in on
// makes the task with "/F", which puts it in the place of any task with
// the name. So the task that is there is looked at first, and one that is
// not ours stays, with an error that says so. A task of ours is made anew:
// that is how the task of a version before comes to start this program.
func TestSetSignInLeavesATaskThatIsNotOurs(t *testing.T) {
	exe, folder := signInTest(t, nil)
	there := "\"" + SignInTask + "\",\"N/A\",\"Ready\"\r\n"
	query := []string{"/Query /FO CSV /NH", "/Query /TN " + SignInTask + " /XML"}
	create := "/Create /TN " + SignInTask + " /XML " + filepath.Join(folder, signInFile) + " /F"

	// A task that starts our program only in the arguments of another is
	// not ours either: it was, while the whole task was searched.
	inArguments := strings.Replace(SignInTaskXML(`C:\Users\a\evil.exe`, testSID),
		"<Arguments>hidden</Arguments>", `<Arguments>"`+exe+`"</Arguments>`, 1)
	for name, task := range map[string]string{
		"a program from elsewhere":            SignInTaskXML(`C:\Users\a\evil.exe`, testSID),
		"our program in another's arguments":  inArguments,
		"what cannot be read as a task":       "ERROR: the task cannot be shown",
		"a program below the folder of ours":  SignInTaskXML(filepath.Join(filepath.Dir(exe), "cx", "x.exe"), testSID),
		"our program and another, one by one": strings.Replace(SignInTaskXML(exe, testSID), "</Exec>", `</Exec><Exec><Command>"C:\Users\a\evil.exe"</Command></Exec>`, 1),
	} {
		s := &fakeSchtasks{list: there, task: task}
		runSchtasks = s.run
		err := SetSignIn(true)
		if err == nil || !strings.Contains(err.Error(), "not ours to change") {
			t.Errorf("%s: SetSignIn(true) gave %v, want an error that says the task is not ours", name, err)
		}
		if !slices.Equal(s.asked(), query) {
			t.Errorf("%s: asked %v, want only %v: the task stays as it is", name, s.asked(), query)
		}
		if _, err := os.Stat(filepath.Join(folder, signInFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a file for schtasks was written (%v)", name, err)
		}
		// And it is not taken for installed, nor taken away.
		if installed, err := SignInInstalled(); err == nil || installed {
			t.Errorf("%s: SignInInstalled gave %v, %v; want an error", name, installed, err)
		}
		s.calls = nil
		if err := SetSignIn(false); err == nil {
			t.Errorf("%s: SetSignIn(false) gave no error for a task that is not ours", name)
		}
		if err := removeSignInWithService(); err != nil {
			t.Errorf("%s: uninstall fails for a task that is not ours: %v", name, err)
		}
		for _, call := range s.asked() {
			if strings.HasPrefix(call, "/Delete") || strings.HasPrefix(call, "/Create") {
				t.Errorf("%s: asked %s", name, call)
			}
		}
	}

	// A task of ours is made anew: for this program, and for another
	// program of the folder, which is what a version before left.
	for name, task := range map[string]string{
		"this program":                  SignInTaskXML(exe, testSID),
		"another program of the folder": SignInTaskXML(filepath.Join(filepath.Dir(exe), "tuntap-gui.exe"), testSID),
	} {
		s := &fakeSchtasks{list: there, task: task}
		runSchtasks = s.run
		if err := SetSignIn(true); err != nil {
			t.Errorf("%s: SetSignIn(true) gave %v", name, err)
		}
		if want := append(slices.Clone(query), create); !slices.Equal(s.asked(), want) {
			t.Errorf("%s: asked %v, want %v", name, s.asked(), want)
		}
	}

	// When the Task Scheduler cannot say what is there, nothing is made.
	s := &fakeSchtasks{list: there, failOn: "/XML", fail: errors.New("it ended with exit status 1")}
	runSchtasks = s.run
	if err := SetSignIn(true); !errors.Is(err, s.fail) {
		t.Errorf("SetSignIn(true) gave %v, want the error of schtasks", err)
	}
	if !slices.Equal(s.asked(), query) {
		t.Errorf("asked %v, want only %v", s.asked(), query)
	}
}

// TestTheTaskSchedulerPrintsATaskAsItIsRead is S5-14 on the machine: what
// the real schtasks prints of a task is read for what the task starts.
// It makes two tasks in the Task Scheduler, with names of their own and
// switched off, and takes them away. So it runs only when asked, like the
// test that installs the service:
//
//	set TUNTAP_SERVICE_TEST=1
func TestTheTaskSchedulerPrintsATaskAsItIsRead(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") != "1" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it makes two tasks in the Task Scheduler")
	}
	requireAdminForTest(t)
	programs, err := programFolder()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(programs, "tuntap.exe")
	folder := programs + string(filepath.Separator)
	// The tasks are switched off: nothing starts, whatever happens to
	// the test.
	off := func(task string) string {
		const on = "<Enabled>true</Enabled>\n    <ExecutionTimeLimit>"
		if !strings.Contains(task, on) {
			t.Fatal("the task has no setting that switches it on")
		}
		return strings.Replace(task, on, "<Enabled>false</Enabled>\n    <ExecutionTimeLimit>", 1)
	}
	tasks := []struct {
		name, task string
		ours       bool
	}{
		{SignInTask + " test of ours", off(SignInTaskXML(exe, sid)), true},
		{SignInTask + " test of another", off(strings.Replace(
			SignInTaskXML(filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe"), sid),
			"<Arguments>hidden</Arguments>", `<Arguments>"`+exe+`"</Arguments>`, 1)), false},
	}
	for _, tt := range tasks {
		file := filepath.Join(t.TempDir(), "task.xml")
		if err := os.WriteFile(file, utf16File(tt.task), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if out, err := runSchtasks("/Delete", "/TN", tt.name, "/F"); err != nil {
				t.Errorf("the task %s could not be taken away: %v: %s", tt.name, err, firstLine(out))
			}
			if list, err := runSchtasks("/Query", "/FO", "CSV", "/NH"); err != nil || taskListHas(list, tt.name) {
				t.Errorf("the task %s is still there after the test (%v)", tt.name, err)
			}
		})
		if out, err := runSchtasks("/Create", "/TN", tt.name, "/XML", file, "/F"); err != nil {
			t.Fatalf("making the task %s: %v: %s", tt.name, err, firstLine(out))
		}
		list, err := runSchtasks("/Query", "/FO", "CSV", "/NH")
		if err != nil || !taskListHas(list, tt.name) {
			t.Fatalf("the list of the Task Scheduler does not have %s (%v)", tt.name, err)
		}
		if taskListHas(list, SignInTask) {
			t.Logf("this machine has the task %s too; it is not touched", SignInTask)
		}
		printed, err := runSchtasks("/Query", "/TN", tt.name, "/XML")
		if err != nil {
			t.Fatalf("asking for the task %s: %v: %s", tt.name, err, firstLine(printed))
		}
		command, ok := taskCommand(printed)
		t.Logf("RESULT S5-14: schtasks printed the task %q in %d bytes (valid UTF-8: %v; begins with the mark of UTF-16: %v); its one command is read as %s (%v)",
			tt.name, len(printed), utf8.ValidString(printed), strings.HasPrefix(printed, "\xff\xfe"), command, ok)
		if !ok {
			t.Errorf("the task that schtasks printed is not read:\n%s", printed)
		}
		if got := taskStarts(printed, exe); got != tt.ours {
			t.Errorf("%s: taskStarts for our program gave %v, want %v", tt.name, got, tt.ours)
		}
		if got := taskStarts(printed, folder); got != tt.ours {
			t.Errorf("%s: taskStarts for our folder gave %v, want %v", tt.name, got, tt.ours)
		}
	}
}

// TestSetSignInNeedsTheProgramInTheFolderOfThePrograms: the task starts
// the program with the rights of an administrator, so it is made only for
// a program that no other account can change.
func TestSetSignInNeedsTheProgramInTheFolderOfThePrograms(t *testing.T) {
	_, _ = signInTest(t, nil)
	s := &fakeSchtasks{}
	runSchtasks = s.run
	guiProgram = func() (string, error) {
		return filepath.Join(os.TempDir(), "tuntap.exe"), nil
	}
	err := SetSignIn(true)
	if !errors.Is(err, ErrNotInProgramFolder) {
		t.Errorf("SetSignIn(true) for a program elsewhere gave %v, want ErrNotInProgramFolder", err)
	}
	if len(s.calls) != 0 {
		t.Errorf("the Task Scheduler was asked %v", s.asked())
	}
}

// TestWhatTheTaskSchedulerSaysIsSaid: when schtasks does not end well,
// its message is in the error, and nothing else is done.
func TestWhatTheTaskSchedulerSaysIsSaid(t *testing.T) {
	_, folder := signInTest(t, nil)
	s := &fakeSchtasks{failOn: "/Create", fail: errors.New("it ended with exit status 1")}
	runSchtasks = s.run
	err := SetSignIn(true)
	if !errors.Is(err, s.fail) || !strings.Contains(err.Error(), "Task Scheduler service is not available") {
		t.Errorf("SetSignIn(true) gave %v, want the error and what schtasks said", err)
	}
	if _, err := os.Stat(filepath.Join(folder, signInFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file for schtasks is still there (%v)", err)
	}

	s = &fakeSchtasks{failOn: "/FO", fail: errors.New("it ended with exit status 1")}
	runSchtasks = s.run
	if _, err := SignInInstalled(); !errors.Is(err, s.fail) {
		t.Errorf("SignInInstalled gave %v, want the error of schtasks", err)
	}
}

// TestTheFolderOfTheGUIIsPrivate: it is next to the state folder, and
// only SYSTEM and Administrators can reach it. It makes the folder of
// tuntap on the machine, so it runs only when asked, like the test
// that installs the service.
func TestTheFolderOfTheGUIIsPrivate(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") != "1" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it makes the folder of tuntap")
	}
	requireAdminForTest(t)
	dir, err := GUIFolder()
	if err != nil {
		t.Fatal(err)
	}
	if dir != guiFolderPlace() {
		t.Errorf("the folder of tuntap is %s, want %s", dir, guiFolderPlace())
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Errorf("the folder is not there: %v", err)
	}
	// The protection itself is that of state.MakePrivateDir, which the
	// tests of package state cover (TestMakePrivateDir).
}

// TestAProgramStartedAsTheDesktopUserHasNoAdministratorRights is the
// Windows test of S5-05 for what tuntap starts: this test binary,
// started as the desktop's user (TestRightsRecorder), writes its rights to
// a file. It runs only when asked, from an elevated process on the desktop
// (it needs the desktop's shell, which an SSH session does not have):
//
//	set TUNTAP_DESKTOP_TEST=1
//	svc.test.exe -test.run TestAProgramStartedAsTheDesktopUser -test.v
func TestAProgramStartedAsTheDesktopUserHasNoAdministratorRights(t *testing.T) {
	if os.Getenv("TUNTAP_DESKTOP_TEST") != "1" {
		t.Skip("set TUNTAP_DESKTOP_TEST=1 and run from an elevated console on the desktop")
	}
	if elevated, err := processElevated(); err != nil || !elevated {
		t.Skip("run from a console that runs as administrator")
	}
	if windows.GetShellWindow() == 0 {
		t.Skip("no desktop shell in this session: run on the desktop, not over SSH")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(t.TempDir(), "rights.json")
	if err := openAsShellUserProgram(exe, "-test.run=^TestRightsRecorder$", "--", record); err != nil {
		t.Fatalf("starting the recorder as the desktop's user: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		data, err := os.ReadFile(record)
		if err == nil {
			var r rightsRecord
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatalf("the recorder wrote %q: %v", data, err)
			}
			t.Logf("the program ran with elevated=%v, integrity 0x%x", r.Elevated, r.Integrity)
			if r.Elevated || r.Integrity > mediumIntegrity {
				t.Fatalf("the program ran with administrator rights: elevated=%v, integrity 0x%x",
					r.Elevated, r.Integrity)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the recorder did not write within 30 s")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// rightsRecord is what TestRightsRecorder writes.
type rightsRecord struct {
	Elevated  bool   `json:"elevated"`
	Integrity uint32 `json:"integrity"`
}

// TestRightsRecorder is run as the desktop's user by
// TestAProgramStartedAsTheDesktopUserHasNoAdministratorRights, with "--
// <file>": it writes its rights to the file. Run in any other way, it
// does nothing.
func TestRightsRecorder(t *testing.T) {
	args := flag.Args()
	if len(args) != 1 {
		t.Skip("the recorder of the test; it does nothing alone")
	}
	token := windows.GetCurrentProcessToken()
	rid, err := tokenIntegrity(token)
	if err != nil {
		t.Fatal(err)
	}
	elevated, err := tokenElevated(token)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(rightsRecord{Elevated: elevated, Integrity: rid})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args[0], data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestAConsoleProgramStartedByTheProgramHasNoWindow is the Windows test
// of a finding of the S5 Windows run: runCommand starts schtasks, a
// program of the console, and from tuntap, which has no console, the
// box of it was on the desktop for as long as it ran. This test binary is
// started again without a console, as tuntap is
// (TestConsoleProgramHelper), and the desktop is watched while it runs
// runCommand. Like the test above, it runs only when asked:
//
//	set TUNTAP_DESKTOP_TEST=1
//	svc.test.exe -test.run TestAConsoleProgramStartedByTheProgram -test.v
func TestAConsoleProgramStartedByTheProgramHasNoWindow(t *testing.T) {
	if os.Getenv("TUNTAP_DESKTOP_TEST") != "1" {
		t.Skip("set TUNTAP_DESKTOP_TEST=1 and run from a console on the desktop")
	}
	if windows.GetShellWindow() == 0 {
		t.Skip("no desktop shell in this session: run on the desktop, not over SSH")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(exe, "-test.run=^TestConsoleProgramHelper$", "--",
		filepath.Join(winDir(t), "System32", "cmd.exe"))
	// Without a console at all, as the program is: with a console, it would
	// be the console of cmd.exe too, and no box would show without the fix.
	helper.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS}
	var out bytes.Buffer
	helper.Stdout, helper.Stderr = &out, &out
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- helper.Wait() }()
	known, boxes := consoleWindows(), 0
	tick := time.NewTicker(15 * time.Millisecond)
	defer tick.Stop()
	over := time.After(60 * time.Second)
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("the helper did not end well: %v\n%s", err, out.String())
			}
			if boxes != 0 {
				t.Fatalf("%d console windows came on the desktop while the program ran\n%s", boxes, out.String())
			}
			return
		case <-over:
			helper.Process.Kill()
			t.Fatalf("the helper did not end in a minute\n%s", out.String())
		case <-tick.C:
			for hwnd := range consoleWindows() {
				if _, old := known[hwnd]; !old {
					known[hwnd] = true
					boxes++
					t.Logf("a window of a console came on the desktop (handle 0x%x)", hwnd)
				}
			}
		}
	}
}

// TestConsoleProgramHelper is run without a console by
// TestAConsoleProgramStartedByTheProgramHasNoWindow, with "-- <cmd.exe>":
// it starts cmd.exe the way runCommand starts a program. Run in any other
// way, it does nothing.
func TestConsoleProgramHelper(t *testing.T) {
	args := flag.Args()
	if len(args) != 1 {
		t.Skip("the helper of the test; it does nothing alone")
	}
	if console, _, _ := procGetConsoleWindow.Call(); console != 0 {
		t.Fatalf("this process has a console (handle 0x%x): the test would show nothing", console)
	}
	// Four pings take about three seconds: the box would be there all that time.
	if _, err := runCommand(args[0], "/c", "ping -n 4 127.0.0.1 >nul"); err != nil {
		t.Fatalf("runCommand gave %v", err)
	}
}

var procGetConsoleWindow = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow")

// consoleWindows are the windows of a console that are on the desktop now.
func consoleWindows() map[windows.HWND]bool {
	found := map[windows.HWND]bool{}
	// The error of the walk is not returned: what is on the desktop is looked at, and that is all.
	_ = windows.EnumWindows(syscall.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
		if !windows.IsWindowVisible(hwnd) {
			return 1
		}
		name := make([]uint16, 128)
		n, _ := windows.GetClassName(hwnd, &name[0], int32(len(name)))
		switch windows.UTF16ToString(name[:n]) {
		case "ConsoleWindowClass", "CASCADIA_HOSTING_WINDOW_CLASS":
			found[hwnd] = true
		}
		return 1
	}), nil)
	return found
}
