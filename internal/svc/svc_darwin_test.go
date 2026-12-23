//go:build darwin

package svc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/device"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The tests of this file need no rights: launchd is stood in for, the
// files of the system are written in a folder of the test, and what only
// root may do is stood in for too. The plist is read by plutil, the tool
// of the system, for real. What root alone can do is in
// svc_darwin_root_test.go.

// places points the files of the service at folders of the test: the
// plist, the file of the PATH, and the folder of the programs.
func places(t *testing.T) (daemons, paths, program string) {
	t.Helper()
	root := t.TempDir()
	daemons = filepath.Join(root, "LaunchDaemons")
	paths = filepath.Join(root, "paths.d")
	program = filepath.Join(root, "tuntap")
	// As install sees it, with no link in it: what a test is given is
	// below a folder that macOS keeps behind a link (/var).
	if real, err := filepath.EvalSymlinks(root); err == nil {
		program = filepath.Join(real, "tuntap")
	}
	oldD, oldP, oldProg := launchDaemonsFolder, pathsFolder, programFolder
	launchDaemonsFolder, pathsFolder, programFolder = daemons, paths, program
	t.Cleanup(func() {
		launchDaemonsFolder, pathsFolder, programFolder = oldD, oldP, oldProg
	})
	return daemons, paths, program
}

// asRoot makes the program take the test for root.
func asRoot(t *testing.T) {
	t.Helper()
	old := admin
	admin = func() bool { return true }
	t.Cleanup(func() { admin = old })
}

// programFiles makes the folder of the programs with tuntap and cx in it,
// and returns the path of tuntap.
func programFiles(t *testing.T, program string) string {
	t.Helper()
	if err := os.MkdirAll(program, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range requiredFiles {
		if err := os.WriteFile(filepath.Join(program, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(program, "tuntap")
}

// launchctlFake stands in for launchctl and keeps what it was asked. answer
// says what it answers, by its arguments; nil answers as launchctl answers
// a service it does not know.
type launchctlFake struct {
	mu     sync.Mutex
	calls  []string
	answer func(args []string) (string, error)
}

func (f *launchctlFake) use(t *testing.T) {
	t.Helper()
	old := launchctl
	launchctl = f.run
	t.Cleanup(func() { launchctl = old })
}

func (f *launchctlFake) run(args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, strings.Join(args, " "))
	answer := f.answer
	f.mu.Unlock()
	if answer == nil {
		return notKnown()
	}
	out, err := answer(args)
	if err != nil {
		// As runLaunchctl says it: what was asked, and what launchctl said.
		return out, fmt.Errorf("launchctl %s: %w: %s", strings.Join(args, " "),
			err, strings.TrimSpace(out))
	}
	return out, nil
}

// asked is what launchctl was asked, one line for each call.
func (f *launchctlFake) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// notKnown is what launchctl answers when it is asked about a service it
// does not know: it says so, and ends with the code noService.
func notKnown() (string, error) {
	return "Could not find service \"" + Label + "\" in domain for system\n",
		endedWith(noService)
}

var (
	endedErrs = map[int]error{}
	endedMu   sync.Mutex
)

// endedWith is the error a program gives when it ended with the code: that
// of a real program, as launchctl gives it.
func endedWith(code int) error {
	endedMu.Lock()
	defer endedMu.Unlock()
	if err, ok := endedErrs[code]; ok {
		return err
	}
	err := exec.Command("/bin/sh", "-c", "exit "+strconv.Itoa(code)).Run()
	endedErrs[code] = err
	return err
}

// runningJob is what launchctl prints of the service while it runs.
func runningJob(pid int) string {
	return "system/" + Label + " = {\n" +
		"\tactive count = 1\n" +
		"\tpath = " + plistFile() + "\n" +
		"\ttype = LaunchDaemon\n" +
		"\tstate = running\n" +
		"\n" +
		"\tprogram = " + ProgramFolder + "/tuntap\n" +
		"\targuments = {\n" +
		"\t\t" + ProgramFolder + "/tuntap\n" +
		"\t\tservice\n" +
		"\t}\n" +
		"\n" +
		"\tdefault environment = {\n" +
		"\t\tPATH => /usr/bin:/bin:/usr/sbin:/sbin\n" +
		"\t}\n" +
		"\n" +
		"\tenvironment = {\n" +
		"\t\tXPC_SERVICE_NAME => " + Label + "\n" +
		"\t}\n" +
		"\n" +
		"\tdomain = system\n" +
		"\tminimum runtime = 10\n" +
		"\texit timeout = 35\n" +
		"\truns = 1\n" +
		"\tpid = " + strconv.Itoa(pid) + "\n" +
		"\n" +
		"\tlast exit code = (never exited)\n" +
		"}\n"
}

// endedJob is what launchctl prints of a service that ended since it was
// loaded, and is to be started again.
func endedJob(how string) string {
	return "system/" + Label + " = {\n" +
		"\tactive count = 0\n" +
		"\tpath = " + plistFile() + "\n" +
		"\tstate = spawn scheduled\n" +
		"\n" +
		"\truns = 1\n" +
		"\tlast exit code = " + how + "\n" +
		"}\n"
}

// TestBootoutWaitsForLaunchdToLetTheServiceGo: launchctl returns at once,
// and launchd forgets the service only when its process ended. bootout
// asks until then (the root test of 21 December 2026), and says so when
// launchd keeps it for longer than it may.
func TestBootoutWaitsForLaunchdToLetTheServiceGo(t *testing.T) {
	lc := &launchctlFake{}
	lc.use(t)
	asked, prints := false, 0
	lc.answer = func(args []string) (string, error) {
		switch args[0] {
		case "print":
			prints++
			// The service ends a moment after launchd was asked to: it is
			// asked twice more before launchd has forgotten it.
			if asked && prints > 3 {
				return notKnown()
			}
			return runningJob(4321), nil
		case "bootout":
			asked = true
		}
		return "", nil
	}
	if err := bootout(); err != nil {
		t.Fatalf("bootout: %v", err)
	}
	if prints != 4 {
		t.Errorf("launchd was asked %d times about the service; want 4: until it was forgotten", prints)
	}
	// Kept longer than launchd may keep it: said, and not waited for.
	long := bootoutWait
	bootoutWait = 20 * time.Millisecond
	t.Cleanup(func() { bootoutWait = long })
	lc.answer = func(args []string) (string, error) {
		if args[0] == "print" {
			return runningJob(4321), nil // never forgotten
		}
		return "", nil
	}
	if err := bootout(); err == nil || !strings.Contains(err.Error(), "still knows the service") {
		t.Errorf("a service that launchd keeps: %v, want an error that says so", err)
	}
}

// theServerAnswers makes serverAnswers say answers.
func theServerAnswers(t *testing.T, answers func() bool) {
	t.Helper()
	old := serverAnswers
	serverAnswers = answers
	t.Cleanup(func() { serverAnswers = old })
}

// fakeStore stands in for the state folder.
type fakeStore struct {
	dir   string
	saved []state.Config
	loads int
}

func (f *fakeStore) Dir() string                 { return f.dir }
func (f *fakeStore) Save(c state.Config) error   { f.saved = append(f.saved, c); return nil }
func (f *fakeStore) Load() (state.Config, error) { f.loads++; return state.DefaultConfig(), nil }

// systemStandingIn stands in for what only root may do, and keeps what it
// was asked: securing the folder of the programs, the rules of the network
// lock, and the adapter. It returns the folder of the state folder.
func systemStandingIn(t *testing.T) (store *fakeStore, secured *[]string,
	lockAndAdapter *[]string) {
	t.Helper()
	store = &fakeStore{dir: filepath.Join(t.TempDir(), "state")}
	if err := os.MkdirAll(store.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	secured, lockAndAdapter = &[]string{}, &[]string{}
	oldOpen, oldSecure := openState, secureProgram
	oldInstall, oldLock, oldGone, oldDevice := installLock, disableLock, uninstallLock, removeTheDevice
	oldMake, oldDelete := makeTheAccount, deleteTheAccount
	oldMakeG, oldDeleteG, oldDNS, oldCX := makeTheGroup, deleteTheGroup, takeDNSAway, endCXLeft
	oldFiles, oldGuard, oldRest := cleanFiles, guardFile, restLock
	note := func(what string) func() error {
		return func() error { *lockAndAdapter = append(*lockAndAdapter, what); return nil }
	}
	makeTheGroup, deleteTheGroup = note("group made"), note("group gone")
	takeDNSAway, endCXLeft = note("DNS gone"), note("CX ended")
	restLock = note("rules rest")
	cleanFiles = func() error { return nil }
	guardFile = func() string { return filepath.Join(store.dir, "guard.lock") }
	openState = func(string) (stateStore, error) { return store, nil }
	secureProgram = func(dir string) error { *secured = append(*secured, dir); return nil }
	installLock = func() error { *lockAndAdapter = append(*lockAndAdapter, "lock installed"); return nil }
	disableLock = func() (bool, error) { *lockAndAdapter = append(*lockAndAdapter, "lock"); return false, nil }
	uninstallLock = func() error { *lockAndAdapter = append(*lockAndAdapter, "lock gone"); return nil }
	makeTheAccount = func() error { *lockAndAdapter = append(*lockAndAdapter, "account made"); return nil }
	deleteTheAccount = func() error { *lockAndAdapter = append(*lockAndAdapter, "account gone"); return nil }
	removeTheDevice = func(name string) error {
		*lockAndAdapter = append(*lockAndAdapter, "adapter "+name)
		return nil
	}
	t.Cleanup(func() {
		makeTheGroup, deleteTheGroup, takeDNSAway, endCXLeft = oldMakeG, oldDeleteG, oldDNS, oldCX
		cleanFiles, guardFile, restLock = oldFiles, oldGuard, oldRest
		openState, secureProgram, installLock, disableLock, uninstallLock, removeTheDevice,
			makeTheAccount, deleteTheAccount =
			oldOpen, oldSecure, oldInstall, oldLock, oldGone, oldDevice, oldMake, oldDelete
	})
	return store, secured, lockAndAdapter
}

// TestThePlistIsWhatLaunchdReads: launchd is told to run tuntap as the
// service at every boot and again after an error, to give it time to
// stop, and where to keep what it prints. plutil reads it, as the system
// does.
func TestThePlistIsWhatLaunchdReads(t *testing.T) {
	exe := ProgramFolder + "/tuntap"
	text := launchdPlist(exe)
	file := filepath.Join(t.TempDir(), Label+".plist")
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/usr/bin/plutil"); err != nil {
		t.Skip("this machine has no plutil")
	}
	read := func(key string) string {
		t.Helper()
		form := "raw"
		if key == "ProgramArguments" {
			form = "json" // what is written there is a list
		}
		out, err := exec.Command("/usr/bin/plutil", "-extract", key, form,
			"-o", "-", file).CombinedOutput()
		if err != nil {
			t.Fatalf("plutil -extract %s: %v: %s", key, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for key, want := range map[string]string{
		"Label":                    Label,
		"RunAtLoad":                "true",
		"KeepAlive.SuccessfulExit": "false",
		"ExitTimeOut":              strconv.Itoa(exitTimeOut()),
		"StandardOutPath":          serviceOutput(),
		"StandardErrorPath":        serviceOutput(),
	} {
		if got := read(key); got != want {
			t.Errorf("%s of the plist is %s; want %s", key, got, want)
		}
	}
	var args []string
	if err := json.Unmarshal([]byte(read("ProgramArguments")), &args); err != nil ||
		!slices.Equal(args, []string{exe, ServiceCommand}) {
		t.Errorf("ProgramArguments of the plist is %v, %v; want %s and %s", args, err, exe, ServiceCommand)
	}
	if exitTimeOut() != 35 {
		t.Errorf("ExitTimeOut is %d seconds; want stopGrace and five more, 35", exitTimeOut())
	}
	// The service runs as root: launchd is told no other account. And how
	// often it may be started is left to launchd.
	for _, key := range []string{"UserName", "ThrottleInterval", "Disabled"} {
		if strings.Contains(text, "<key>"+key+"</key>") {
			t.Errorf("the plist says %s; it is not ours to say", key)
		}
	}
	// What the service prints goes to the state folder, which only root
	// reads.
	if got := serviceOutput(); filepath.Dir(got) != state.DefaultDir() {
		t.Errorf("what the service prints goes to %s; want the state folder", got)
	}

	// A path with what XML gives a meaning is written as it is, and read
	// back as it was.
	odd := "/Library/PrivilegedHelperTools/a&b<tuntap>/tuntap"
	if err := os.WriteFile(file, []byte(launchdPlist(odd)), 0o644); err != nil {
		t.Fatal(err)
	}
	var back []string
	if err := json.Unmarshal([]byte(read("ProgramArguments")), &back); err != nil ||
		!slices.Equal(back, []string{odd, "service"}) {
		t.Errorf("a path with what XML gives a meaning is read back as %v, %v; want %s", back, err, odd)
	}
}

// TestLaunchctlSaysWhenThereIsNoService: launchctl is asked for real,
// which needs no rights: of a service it does not know it says so, and
// ends with the code noService.
func TestLaunchctlSaysWhenThereIsNoService(t *testing.T) {
	// Not the name of ours: tuntap may be installed on the machine.
	out, err := runLaunchctl("print", "system/"+Label+".not-there")
	if exitCodeOf(err) != noService || !strings.Contains(err.Error(), "Could not find service") {
		t.Errorf("launchctl print of a service that is not there: %q, %v; want noService, and its words in the error",
			out, err)
	}
	if exitCodeOf(nil) != -1 || exitCodeOf(errors.New("no code")) != -1 {
		t.Error("exitCodeOf of what did not end with a code is not -1")
	}
}

// TestWhatLaunchctlSaysIsRead: the lines of "launchctl print" that say
// how the service is.
func TestWhatLaunchctlSaysIsRead(t *testing.T) {
	running := parseJob(runningJob(4321))
	if !running.loaded || running.pid != 4321 || running.runs != 1 || running.ended {
		t.Errorf("a running service is read as %+v; want loaded, pid 4321, runs 1, not ended", running)
	}
	ended := parseJob(endedJob("1"))
	if ended.pid != 0 || ended.runs != 1 || !ended.ended || ended.exitText != "exit code 1" {
		t.Errorf("a service that ended is read as %+v; want pid 0, runs 1, ended with exit code 1", ended)
	}
	// As launchd says it when a program ended with a code it names.
	bySignal := parseJob(strings.Replace(endedJob("78: EX_CONFIG"),
		"last exit code = 78: EX_CONFIG", "last exit code = (never exited)\n\tlast terminating signal = Killed: 9", 1))
	if !bySignal.ended || bySignal.exitText != "the signal Killed: 9" {
		t.Errorf("a service that was killed is read as %+v; want ended with the signal Killed: 9", bySignal)
	}
	// Started again after it was killed: launchd still says how the run
	// before ended, and the service runs. So it is not ended, and the
	// waiting for the server to be ready comes to an end (the root test of
	// 21 December 2026 found it waiting for good).
	startedAgain := strings.Replace(runningJob(5432), "runs = 1", "runs = 2", 1)
	startedAgain = strings.Replace(startedAgain, "last exit code = (never exited)",
		"last exit code = (never exited)\n\tlast terminating signal = Killed: 9", 1)
	again := parseJob(startedAgain)
	if again.pid != 5432 || again.runs != 2 || again.ended {
		t.Errorf("a service that runs again after it was killed is read as %+v; "+
			"want pid 5432, runs 2, not ended", again)
	}
	if again.exitText != "the signal Killed: 9" {
		t.Errorf("of how the run before ended launchd is read as %q; want the signal Killed: 9", again.exitText)
	}
	// A line that only begins like one that is read is not one.
	other := parseJob("system/x = {\n\tspid = 7\n\tmy runs = 3\n\tpid = 9\n}")
	if other.pid != 9 || other.runs != 0 {
		t.Errorf("%+v: only a line that begins with the word is read", other)
	}
}

// TestTheServiceIsAskedOfLaunchd: a service that launchd does not know is
// not loaded, and is not taken out; one it knows is taken out with
// bootout and handed to it with bootstrap, after it is turned on.
func TestTheServiceIsAskedOfLaunchd(t *testing.T) {
	lc := &launchctlFake{}
	lc.use(t)

	j, err := askJob()
	if err != nil || j.loaded {
		t.Errorf("a service launchctl does not know: %+v, %v; want not loaded, and no error", j, err)
	}
	if got := lc.asked(); len(got) != 1 || got[0] != "print system/"+Label {
		t.Errorf("launchctl was asked %v; want print alone", got)
	}
	if err := bootout(); err != nil {
		t.Errorf("bootout of a service that is not loaded: %v, want no error", err)
	}
	if got := lc.asked(); len(got) != 2 {
		t.Errorf("a service that is not loaded was taken out: %v", got)
	}

	// What launchctl says when it cannot: the error says so.
	lc.answer = func([]string) (string, error) {
		return "Bootstrap failed: 5: Input/output error\n", endedWith(5)
	}
	if _, err := askJob(); err == nil || !strings.Contains(err.Error(), "Input/output error") {
		t.Errorf("launchctl fails: %v, want what it said", err)
	}
	if err := bootout(); err == nil {
		t.Error("bootout that launchctl refuses gave no error")
	}

	// The service is known: it is taken out, and handed over.
	running := true
	lc.answer = func(args []string) (string, error) {
		switch args[0] {
		case "print":
			if running {
				return runningJob(4321), nil
			}
			return notKnown()
		case "bootout":
			running = false
		}
		return "", nil
	}
	lc.calls = nil
	if err := bootout(); err != nil {
		t.Errorf("bootout: %v", err)
	}
	if err := bootstrap(); err != nil {
		t.Errorf("bootstrap: %v", err)
	}
	// After the bootout it is asked until launchd has forgotten the service.
	want := []string{
		"print system/" + Label,
		"bootout system/" + Label,
		"print system/" + Label,
		"enable system/" + Label,
		"bootstrap system " + plistFile(),
	}
	if got := lc.asked(); !slices.Equal(got, want) {
		t.Errorf("launchctl was asked %v; want %v", got, want)
	}
	// What launchctl refuses is said with the step.
	lc.answer = func(args []string) (string, error) {
		if args[0] == "enable" {
			return "", errors.New("not today")
		}
		return "", nil
	}
	if err := bootstrap(); err == nil || !strings.Contains(err.Error(), "turning the service on") {
		t.Errorf("enable that launchctl refuses: %v, want the error to say the step", err)
	}
}

// TestInstallWaitsUntilTheServerIsReady: install waits for the server, and
// says why it does not come up: a service that ended before the server was
// ready, or one that is not ready in time, or one whose place is held by
// another server.
func TestInstallWaitsUntilTheServerIsReady(t *testing.T) {
	lc := &launchctlFake{}
	lc.use(t)
	started := time.Now()

	// The server answers: ready. It must still run a moment later.
	answers := false
	theServerAnswers(t, func() bool { return answers })
	lc.answer = func([]string) (string, error) { return runningJob(4321), nil }
	answers = true
	if err := waitReady(10 * time.Second); err != nil {
		t.Fatalf("waitReady of a server that answers: %v", err)
	}
	if time.Since(started) < 400*time.Millisecond {
		t.Error("waitReady did not look again a moment later whether the service still runs")
	}
	if got := len(lc.asked()); got != 2 {
		t.Errorf("launchctl was asked %d times; want twice: before and after", got)
	}

	// Another server holds the socket, and the service ends: not ready.
	lc.calls = nil
	lc.answer = func([]string) (string, error) {
		if len(lc.asked()) == 1 {
			return runningJob(1), nil
		}
		return endedJob("1"), nil
	}
	err := waitReady(10 * time.Second)
	if err == nil || !strings.Contains(err.Error(), "stopped again, with exit code 1") {
		t.Errorf("a service that ends while another server holds the socket: %v, want it said", err)
	}

	// A service that ended before the server was ready.
	lc.answer = func([]string) (string, error) { return endedJob("1"), nil }
	err = waitReady(10 * time.Second)
	if err == nil || !strings.Contains(err.Error(), "before the server was ready") ||
		!strings.Contains(err.Error(), state.DefaultDir()) {
		t.Errorf("a service that ended before the server was ready: %v, want it said, and where the logs are", err)
	}

	// One that never is ready.
	answers = false
	lc.answer = func([]string) (string, error) { return runningJob(4321), nil }
	started = time.Now()
	err = waitReady(700 * time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "the server is not ready") ||
		time.Since(started) < 700*time.Millisecond {
		t.Errorf("a server that is not ready in time: %v (after %v)", err, time.Since(started))
	}

	// launchctl that fails says so.
	lc.answer = func([]string) (string, error) { return "", errors.New("launchd is gone") }
	if err := waitReady(time.Second); err == nil || !strings.Contains(err.Error(), "launchd is gone") {
		t.Errorf("launchctl fails: %v, want what it said", err)
	}
}

// TestTheProgramFilesMustBeWhereOnlyRootChangesThem: install runs only
// from the folder of the programs, with cx next to tuntap, and gives the
// folder its rights.
func TestTheProgramFilesMustBeWhereOnlyRootChangesThem(t *testing.T) {
	_, _, program := places(t)
	exe := programFiles(t, program)
	secured := ""
	old := secureProgram
	secureProgram = func(dir string) error { secured = dir; return nil }
	t.Cleanup(func() { secureProgram = old })

	if err := protectProgramFolder(exe); err != nil {
		t.Fatalf("protectProgramFolder: %v", err)
	}
	if secured != program {
		t.Errorf("the rights were given to %q; want %q", secured, program)
	}
	if info, err := os.Stat(filepath.Join(program, cxPrograms)); err != nil || !info.IsDir() {
		t.Errorf("the folder of the .cx files was not made: %v", err)
	}

	// Somewhere else is refused, and says where and how.
	err := protectProgramFolder(filepath.Join(t.TempDir(), "tuntap"))
	if !errors.Is(err, ErrNotInProgramFolder) || !strings.Contains(err.Error(), program) ||
		!strings.Contains(err.Error(), "sudo") {
		t.Errorf("program files somewhere else: %v, want ErrNotInProgramFolder, the folder, and sudo", err)
	}
	// What giving the rights refuses is said.
	secureProgram = func(string) error { return errors.New("not permitted") }
	if err := protectProgramFolder(exe); err == nil || !strings.Contains(err.Error(), "its rights") {
		t.Errorf("the rights cannot be given: %v, want it said", err)
	}
	secureProgram = func(dir string) error { secured = dir; return nil }

	// Without cx: the CX manager could start nothing.
	if err := os.Remove(filepath.Join(program, "cx")); err != nil {
		t.Fatal(err)
	}
	if err := protectProgramFolder(exe); err == nil || !strings.Contains(err.Error(), "cx") {
		t.Errorf("no cx next to tuntap: %v, want it said", err)
	}
}

// TestTheFolderOfTheProgramsGoesIntoThePathOfTheMachine: a file in
// /etc/paths.d names the folder. It is written once, and taken away only
// when it names that folder alone.
func TestTheFolderOfTheProgramsGoesIntoThePathOfTheMachine(t *testing.T) {
	_, paths, program := places(t)
	if err := addToPath(program); err != nil {
		t.Fatalf("addToPath: %v", err)
	}
	name := filepath.Join(paths, pathsFile)
	content, err := os.ReadFile(name)
	if err != nil || string(content) != program+"\n" {
		t.Errorf("%s holds %q, %v; want the folder of the programs", name, content, err)
	}
	if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("%s has the mode %v; want 0644, as the system reads it", name, info.Mode())
	}
	// Again: the file is left as it is.
	stamp, _ := os.Stat(name)
	time.Sleep(10 * time.Millisecond)
	if err := addToPath(program); err != nil {
		t.Errorf("addToPath again: %v", err)
	}
	if again, _ := os.Stat(name); !again.ModTime().Equal(stamp.ModTime()) {
		t.Error("the file of the PATH was written again although the folder is in it")
	}

	// Another folder in it too: not ours to take away.
	if err := os.WriteFile(name, []byte("/opt/tools\n"+program+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := removeFromPath(program); err != nil {
		t.Errorf("removeFromPath: %v", err)
	}
	if _, err := os.Stat(name); err != nil {
		t.Errorf("a file that names another folder too was taken away: %v", err)
	}
	// Ours alone: it goes.
	if err := os.WriteFile(name, []byte(program+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := removeFromPath(program); err != nil {
		t.Errorf("removeFromPath: %v", err)
	}
	if _, err := os.Stat(name); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the file of the PATH is still there: %v", err)
	}
	// Gone already: no error.
	if err := removeFromPath(program); err != nil {
		t.Errorf("removeFromPath of what is not there: %v, want no error", err)
	}
}

// TestAFileOfTheSystemIsWrittenWholeOrNotAtAll: the plist and the file of
// the PATH take the place of what was there at once, with the rights of a
// file of the system; when that cannot be, nothing is left behind.
func TestAFileOfTheSystemIsWrittenWholeOrNotAtAll(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "tuntap.plist")
	if err := os.WriteFile(name, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeSystemFile(name, []byte("new")); err != nil {
		t.Fatalf("writeSystemFile: %v", err)
	}
	content, _ := os.ReadFile(name)
	info, _ := os.Stat(name)
	if string(content) != "new" || info.Mode().Perm() != 0o644 {
		t.Errorf("%s holds %q with the mode %v; want the new text and 0644", name, content, info.Mode())
	}
	if left := temps(dir); len(left) != 0 {
		t.Errorf("temporary files are left: %v", left)
	}
	// What cannot take the place of what is there leaves nothing.
	if err := writeSystemFile(dir, []byte("new")); err == nil {
		t.Error("writing over a folder gave no error")
	}
	if left := temps(dir); len(left) != 0 {
		t.Errorf("temporary files are left behind a failure: %v", left)
	}
}

// temps is what is left in dir that a file of the system was written from.
func temps(dir string) []string {
	var left []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			left = append(left, e.Name())
		}
	}
	return left
}

// TestInstallAndUninstallWithLaunchdStandingIn: what install and
// uninstall do, in order, with launchd and what only root may do standing
// in.
func TestInstallAndUninstallWithLaunchdStandingIn(t *testing.T) {
	daemons, paths, program := places(t)
	exe := programFiles(t, program)
	store, secured, system := systemStandingIn(t)
	asRoot(t)
	lc := &launchctlFake{}
	lc.use(t)
	loaded, pid := false, 0
	lc.answer = func(args []string) (string, error) {
		switch args[0] {
		case "print":
			if !loaded {
				return notKnown()
			}
			if pid != 0 {
				return runningJob(pid), nil
			}
			return endedJob("1"), nil
		case "bootout":
			loaded, pid = false, 0
		case "bootstrap":
			loaded, pid = true, 4321
		}
		return "", nil
	}
	theServerAnswers(t, func() bool { return pid == 4321 })

	// Without the rights of root nothing is done.
	notRoot := admin
	admin = func() bool { return false }
	err := install(InstallOptions{ExePath: exe})
	if !errors.Is(err, state.ErrNotAdmin) || len(lc.asked()) != 0 {
		t.Errorf("install without the rights of root: %v, %v; want ErrNotAdmin, and nothing asked", err, lc.asked())
	}
	admin = notRoot

	if err := install(InstallOptions{ExePath: exe}); err != nil {
		t.Fatalf("install: %v", err)
	}
	// Nothing to take out the first time; and after the start the service
	// is asked twice whether it runs: before and after the server answered.
	want := []string{
		"print system/" + Label,
		"enable system/" + Label,
		"bootstrap system " + plistFile(),
		"print system/" + Label,
		"print system/" + Label,
	}
	if got := lc.asked(); !slices.Equal(got, want) {
		t.Errorf("launchctl was asked %v; want %v", got, want)
	}
	// The anchor of the lock is made known to pf, the plist is where
	// launchd reads it, the folder of the programs has its rights,
	// config.json is made, and the folder is in the PATH.
	if !slices.Equal(*system, []string{"lock installed", "account made", "group made"}) {
		t.Errorf("what was asked of the system at the install: %v", *system)
	}
	plist, err := os.ReadFile(filepath.Join(daemons, Label+".plist"))
	if err != nil || !strings.Contains(string(plist), "<string>"+exe+"</string>") {
		t.Errorf("the plist of the service: %v\n%s", err, plist)
	}
	if len(*secured) != 1 || (*secured)[0] != program {
		t.Errorf("the rights of the program folder were given to %v", *secured)
	}
	if len(store.saved) != 1 || store.loads != 1 {
		t.Errorf("config.json: saved %d times, read %d times; want once each", len(store.saved), store.loads)
	}
	if path, _ := os.ReadFile(filepath.Join(paths, pathsFile)); string(path) != program+"\n" {
		t.Errorf("the file of the PATH holds %q; want the folder of the programs", path)
	}

	// Installed again while the service runs: it is taken out, and handed
	// to launchd anew, with the plist written first.
	lc.calls = nil
	if err := install(InstallOptions{ExePath: exe}); err != nil {
		t.Fatalf("install again: %v", err)
	}
	want = []string{
		"print system/" + Label,
		"bootout system/" + Label,
		"print system/" + Label,
		"enable system/" + Label,
		"bootstrap system " + plistFile(),
		"print system/" + Label,
		"print system/" + Label,
	}
	if got := lc.asked(); !slices.Equal(got, want) {
		t.Errorf("install again: launchctl was asked %v; want %v", got, want)
	}

	// Uninstall: the service ends and goes, the plist goes, the rules of
	// the lock go, the adapter, and the folder out of the PATH.
	lc.calls = nil
	*system = nil
	if err := uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if got := lc.asked(); !slices.Equal(got, []string{"print system/" + Label, "bootout system/" + Label,
		"print system/" + Label}) {
		t.Errorf("uninstall: launchctl was asked %v", got)
	}
	if _, err := os.Stat(filepath.Join(daemons, Label+".plist")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the plist is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths, pathsFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the file of the PATH is still there: %v", err)
	}
	if !slices.Equal(*system, []string{"lock", "lock gone", "DNS gone", "CX ended", "account gone",
		"group gone", "adapter " + device.Name}) {
		t.Errorf("what was asked of the system at the uninstall: %v", *system)
	}
	if _, err := os.Stat(guardFile()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the file of the guard is still there: %v", err)
	}
	// What fails does not keep the rest, and is said.
	*system = nil
	disableLock = func() (bool, error) { return true, errors.New("pf is stuck") }
	deleteTheAccount = func() error { return errors.New("no directory") }
	if err := uninstall(); err == nil || !strings.Contains(err.Error(), "pf is stuck") ||
		!strings.Contains(err.Error(), "no directory") {
		t.Errorf("uninstall with two steps that fail: %v; want both said", err)
	}
	if !slices.Equal(*system, []string{"lock gone", "DNS gone", "CX ended", "group gone", "adapter " + device.Name}) {
		t.Errorf("after an error the uninstall did: %v; want every other step", *system)
	}
	disableLock = func() (bool, error) { return false, nil }
	deleteTheAccount = func() error { return nil }
	// Again: it is not installed, and no error.
	lc.calls = nil
	if err := uninstall(); err != nil {
		t.Errorf("uninstall of what is not installed: %v, want no error", err)
	}
	if got := lc.asked(); !slices.Equal(got, []string{"print system/" + Label}) {
		t.Errorf("launchctl was asked %v; want print alone", got)
	}

	// A service that ends before the server is ready: install says so,
	// and the folder is not put in the PATH.
	loaded = false
	lc.answer = func(args []string) (string, error) {
		switch args[0] {
		case "print":
			if !loaded {
				return notKnown()
			}
			return endedJob("1"), nil
		case "bootstrap":
			loaded = true
		}
		return "", nil
	}
	lc.calls = nil
	err = install(InstallOptions{ExePath: exe})
	if err == nil || !strings.Contains(err.Error(), "did not come up") ||
		!strings.Contains(err.Error(), "stopped again, with exit code 1") {
		t.Errorf("install of a service that ends at once: %v, want it said", err)
	}
	if _, err := os.Stat(filepath.Join(paths, pathsFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the folder was put in the PATH although the service did not come up: %v", err)
	}
}

// TestServiceStart: "service start" starts the service when it does not
// run, and returns at once when it does; one that is not installed is an
// error that says so.
func TestServiceStart(t *testing.T) {
	asRoot(t)
	lc := &launchctlFake{}
	lc.use(t)
	if err := startTheService(); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("service start without a service: %v, want ErrNotInstalled", err)
	}
	pid := 0
	lc.answer = func(args []string) (string, error) {
		switch args[0] {
		case "print":
			if pid != 0 {
				return runningJob(pid), nil
			}
			return endedJob("0"), nil
		case "kickstart":
			pid = 4321
		}
		return "", nil
	}
	theServerAnswers(t, func() bool { return pid == 4321 })
	lc.calls = nil
	if err := startTheService(); err != nil {
		t.Fatalf("service start: %v", err)
	}
	if got := lc.asked(); !slices.Equal(got, []string{"print system/" + Label,
		"kickstart system/" + Label, "print system/" + Label, "print system/" + Label}) {
		t.Errorf("launchctl was asked %v", got)
	}
	// It runs: nothing is started again.
	lc.calls = nil
	if err := startTheService(); err != nil {
		t.Fatalf("service start while it runs: %v", err)
	}
	for _, call := range lc.asked() {
		if strings.HasPrefix(call, "kickstart") {
			t.Errorf("the service was started again while it runs: %v", lc.asked())
		}
	}
	// Without the rights of root: the error says what to do.
	notRoot := admin
	admin = func() bool { return false }
	if err := startTheService(); !errors.Is(err, state.ErrNotAdmin) {
		t.Errorf("service start without the rights of root: %v, want ErrNotAdmin", err)
	}
	admin = notRoot
}

// TestTheServiceRunsOnlyWhenLaunchdStartedit: a program that launchd did
// not start says so; one it did runs the server, ends with 0 when it was
// asked to stop, and with 1 when the server failed.
func TestTheServiceRunsOnlyWhenLaunchdStartedit(t *testing.T) {
	t.Setenv("XPC_SERVICE_NAME", "application.dev.example.app.123")
	err := runService(func(context.Context, func()) error {
		t.Error("the server ran although launchd did not start the program")
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), `"tuntap run"`) {
		t.Errorf("runService without launchd: %v, want it to say to use tuntap run", err)
	}

	t.Setenv("XPC_SERVICE_NAME", Label)
	log.SetOutput(io.Discard) // the message for the event log goes to it
	defer log.SetOutput(os.Stderr)
	err = runService(func(context.Context, func()) error { return errors.New("it failed") })
	if err == nil || !strings.Contains(err.Error(), "exit code 1") || !strings.Contains(err.Error(), state.DefaultDir()) {
		t.Errorf("runService of a server that fails: %v, want exit code 1 and where the logs are", err)
	}
	// A stop that was asked for (SIGTERM, as launchd asks) ends it with 0.
	stopped := runService(func(ctx context.Context, ready func()) error {
		ready()
		// The signal is sent once the service listens for it, which it
		// does before it starts the server.
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			return err
		}
		<-ctx.Done()
		return nil
	})
	if stopped != nil {
		t.Errorf("runService after a stop that was asked for: %v, want no error", stopped)
	}
}

// TestTheConsoleSaysWhenTheServerIsReady: "tuntap run" says that it runs
// and when the server is ready.
func TestTheConsoleSaysWhenTheServerIsReady(t *testing.T) {
	var out strings.Builder
	var called bool
	err := runConsole(&out, func(_ context.Context, ready func()) error {
		if strings.Contains(out.String(), "runs in this console") {
			ready()
			called = true
		}
		return nil
	})
	if err != nil || !called {
		t.Fatalf("runConsole: %v, ready called %v", err, called)
	}
	if !strings.Contains(out.String(), "ready: commands can connect now") {
		t.Errorf("the console says %q; want it to say when the server is ready", out.String())
	}
}
