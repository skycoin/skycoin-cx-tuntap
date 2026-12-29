package svc

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The processes of the CX manager, started as this system needs it and
// looked after by the manager.
//
// cx is the test binary here: it is started with what the manager gives
// cx, and plays the program of its file (standIn). The real cx is in
// cx_test.go, when there is one for this system.

// TestMain lets the test binary stand in for cx. Started with what the
// manager gives cx, it is not running the tests: it is the program of its
// file (standIn).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "--cxpath=") {
		os.Exit(standIn(os.Args[1:]))
	}
	code := m.Run()
	if err := removeStandIn(); err != nil {
		fmt.Fprintln(os.Stderr, "removing the copy of the test binary:", err)
		code = 1
	}
	os.Exit(code)
}

// The times of the manager in a test: short. StopTimeout is 5 s on a
// server; cx_test.go stops a program of the real cx with the real number.
const (
	cxTestStopTimeout = 400 * time.Millisecond
	cxTestRestartMin  = 50 * time.Millisecond
	cxTestRestartMax  = 200 * time.Millisecond
	// cxTestStopLong is a stop timeout for a test that counts on a process
	// ending by itself. The binary of the test, which stands in for cx,
	// takes about a second to end when it is built with the race detector.
	cxTestStopLong = 5 * time.Second
)

// The programs the stand-in plays. Every one is a file in the folder of
// the programs of a test: the manager gives a process only a file from
// there, and the stand-in reads which program it is from its name, for it
// gets nothing else from the test.
//
//	hello.cx     prints "hello" and its arguments, and ends well
//	fail.cx      prints "it fails" on its errors and ends with the code 3
//	args.cx      prints each argument on a line
//	reader.cx    reads lines until its input ends, says so, and ends well;
//	             SIGTERM is ignored, so that the input is all it is told
//	ticker.cx    prints "tick" every 100 milliseconds, for ever
//	spin.cx      never reads its input and never ends; SIGTERM ends it
//	stubborn.cx  never ends, also not when asked: SIGTERM is ignored
//	tree.cx      starts leaf.cx, says with which process, and never ends;
//	             SIGTERM is ignored
//	spawner.cx   starts leaf.cx, says with which process, waits until the
//	             leaf printed, and ends well
//	leaf.cx      prints "leaf here", says so in a file, and never ends;
//	             SIGTERM is ignored
//	env.cx       prints its folder, how many variables its environment
//	             has, and the value of TUNTAP_TEST_SECRET in it
//	writer.cx    says whether the file of a run before is there, and
//	             makes it
//	flood.cx     prints lines as fast as it can, for ever
//	jobcheck.cx  reports whether it is in a Windows job at its first
//	             instruction, starts leaf.cx, and never ends
//	account.cx   says which account it runs as and what that account may
//	             do, then tries what its arguments name, says of each
//	             whether it was let, and ends well (S4-01; standInAccount)
//	holder.cx    makes a file in its folder, says so, and never ends
var standInPrograms = []string{"hello.cx", "fail.cx", "args.cx", "reader.cx",
	"ticker.cx", "spin.cx", "stubborn.cx", "tree.cx", "spawner.cx", "leaf.cx",
	"env.cx", "writer.cx", "flood.cx", "jobcheck.cx", "account.cx", "holder.cx"}

// standIn is what the test binary does for cx: it reads its arguments as
// cx does, and plays the program of its file (standInPrograms).
func standIn(args []string) int {
	var file string
	var program []string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch {
		case arg == "-output-mode":
			args = args[1:] // "instant", its value
		case strings.HasPrefix(arg, "-"):
		case file == "":
			file = filepath.Base(arg)
		default:
			// cx gives the program its arguments without the "++".
			program = append(program, strings.TrimPrefix(arg, "++"))
		}
	}
	switch file {
	case "hello.cx":
		fmt.Println("hello")
		for _, arg := range program {
			fmt.Println("arg " + arg)
		}
		return 0
	case "fail.cx":
		fmt.Fprintln(os.Stderr, "it fails")
		return 3
	case "args.cx":
		for _, arg := range program {
			fmt.Println(arg)
		}
		return 0
	case "reader.cx":
		ignoreSIGTERM()
		fmt.Println("reading")
		lines := bufio.NewScanner(os.Stdin)
		for lines.Scan() {
			fmt.Println("got a line")
		}
		fmt.Println("input ended")
		return 0
	case "ticker.cx":
		for {
			fmt.Println("tick")
			time.Sleep(100 * time.Millisecond)
		}
	case "spin.cx":
		fmt.Println("spinning")
		neverEnd()
	case "stubborn.cx":
		ignoreSIGTERM()
		fmt.Println("stubborn")
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			fmt.Println("the input could not be read: " + err.Error())
		}
		fmt.Println("the input ended, and here I am")
		neverEnd()
	case "tree.cx", "spawner.cx":
		ignoreSIGTERM()
		child, err := leaf()
		if err != nil {
			fmt.Println("the child could not be started: " + err.Error())
			return 4
		}
		fmt.Printf("child %d\n", child.Process.Pid)
		if file == "spawner.cx" {
			return leafPrinted()
		}
		neverEnd()
	case "leaf.cx":
		ignoreSIGTERM()
		fmt.Println("leaf here")
		if err := os.WriteFile("leaf-printed", nil, 0o600); err != nil {
			fmt.Println("the file could not be made: " + err.Error())
			return 7
		}
		neverEnd()
	case "env.cx":
		folder, err := os.Getwd()
		fmt.Printf("folder %s (%v)\n", folder, err)
		// Windows on ARM puts PROCESSOR_ARCHITECTURE into the environment of
		// every process, whatever it is given.
		given := slices.DeleteFunc(os.Environ(), func(v string) bool {
			return runtime.GOOS == "windows" && strings.HasPrefix(v, "PROCESSOR_ARCHITECTURE=")
		})
		fmt.Printf("variables %d\n", len(given))
		fmt.Printf("secret %q\n", os.Getenv("TUNTAP_TEST_SECRET"))
		return 0
	case "writer.cx":
		_, err := os.Stat("left.txt")
		fmt.Printf("left before %v\n", err)
		if err := os.WriteFile("left.txt", []byte("of the run\n"), 0o600); err != nil {
			fmt.Println("the file could not be made: " + err.Error())
			return 5
		}
		fmt.Println("made")
		return 0
	case "flood.cx":
		for i := 1; ; i++ {
			fmt.Printf("line %d\n", i)
		}
	case "jobcheck.cx":
		ignoreSIGTERM()
		fmt.Printf("injob %v\n", currentProcessInJob())
		child, err := leaf()
		if err != nil {
			fmt.Println("the child could not be started: " + err.Error())
			return 4
		}
		fmt.Printf("child %d\n", child.Process.Pid)
		neverEnd()
	case "account.cx":
		return standInAccount(program)
	case "holder.cx":
		ignoreSIGTERM()
		if err := os.WriteFile("held.txt", []byte("of the holder"), 0o600); err != nil {
			fmt.Println("the file could not be made: " + err.Error())
			return 5
		}
		fmt.Printf("holding %d\n", os.Getpid())
		neverEnd()
	}
	fmt.Println("the test binary knows no program " + file)
	return 6
}

// neverEnd is what a program does that never ends: it waits, and is not
// a deadlock.
func neverEnd() {
	for {
		time.Sleep(time.Hour)
	}
}

// leafPrinted waits until the leaf printed, as the starter of a helper
// waits until it is up, and ends well then.
func leafPrinted() int {
	for n := 0; n < 1000; n++ {
		if _, err := os.Stat("leaf-printed"); err == nil {
			return 0
		}
		time.Sleep(10 * time.Millisecond)
	}
	fmt.Println("the leaf did not say that it printed")
	return 8
}

// ignoreSIGTERM is what a program does that does not end when it is asked.
// Windows has no SIGTERM: there a process is ended when its time is over.
func ignoreSIGTERM() { signal.Ignore(syscall.SIGTERM) }

// leaf starts leaf.cx as this program was started: with what the manager
// gives cx, in the folder of the program. The leaf gets the output of its
// parent, as a process gets it from the one that started it.
func leaf() (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "--cxpath=.", "leaf.cx")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd, cmd.Start()
}

// cxTestFiles is what the manager keeps for an instance: the real log
// files of package state, in a folder of the test.
type cxTestFiles struct{ dir string }

func (f cxTestFiles) Dir() string { return f.dir }

func (f cxTestFiles) OpenLog(name string) (io.WriteCloser, error) {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return nil, err
	}
	return state.OpenLogFile(f.path(name))
}

func (f cxTestFiles) TailLog(name string, lines int) ([]string, error) {
	return state.TailLog(f.path(name), lines)
}

func (f cxTestFiles) RemoveLog(name string) error {
	for _, path := range []string{f.path(name), f.path(name) + ".1"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (f cxTestFiles) path(name string) string {
	return filepath.Join(f.dir, name+state.CXLogSuffix)
}

// cxTest is a manager with real processes: svc.CXProcesses starts them,
// with the program cx (the test binary, or the real cx).
type cxTest struct {
	t        testing.TB
	m        *cxmgr.Manager
	files    cxTestFiles
	programs string
	log      bytes.Buffer

	// control is what answers the commands of the processes, as the
	// engine does for the server; nil answers with an error.
	controlMu sync.Mutex
	control   func(cxmgr.Command) string
}

// answer gives a command of a process to what the test set.
func (ct *cxTest) answer(c cxmgr.Command) string {
	ct.controlMu.Lock()
	control := ct.control
	ct.controlMu.Unlock()
	if control == nil {
		return "error the test answers nothing"
	}
	return control(c)
}

// newCXTest makes the manager, with the times of a test unless times are
// given: the stop timeout, then the three of a restart.
func newCXTest(t testing.TB, program, programs string, times ...time.Duration) *cxTest {
	t.Helper()
	return newCXTestIn(t, program, programs, t.TempDir(), times...)
}

// newCXTestIn is newCXTest with the folder that has the folders and the
// logs of the instances: dir.
func newCXTestIn(t testing.TB, program, programs, dir string, times ...time.Duration) *cxTest {
	t.Helper()
	opts := cxmgr.Options{
		Program:     program,
		Programs:    programs,
		Files:       cxTestFiles{dir: dir},
		System:      CXProcesses{},
		StopTimeout: cxTestStopTimeout,
		RestartMin:  cxTestRestartMin,
		RestartMax:  cxTestRestartMax,
	}
	switch len(times) {
	case 0:
	case 4:
		opts.StopTimeout, opts.RestartMin = times[0], times[1]
		opts.RestartMax, opts.RestartRan = times[2], times[3]
	default:
		t.Fatal("the times are four, or none")
	}
	ct := &cxTest{t: t, files: opts.Files.(cxTestFiles), programs: programs}
	opts.Logger = log.New(&ct.log, "", 0)
	opts.Control = ct.answer
	m, err := cxmgr.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ct.m = m
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("closing the manager: %v", err)
		}
		if t.Failed() {
			t.Logf("the log of the manager:\n%s", ct.log.String())
		}
	})
	return ct
}

// newStandIn is a manager whose cx is the test binary, with a folder of
// programs that has each file the stand-in plays.
func newStandIn(t testing.TB) *cxTest {
	t.Helper()
	exe, programs := standInOf(t)
	return newCXTest(t, exe, programs)
}

// standInOf is the test binary, where a CX process can start it again
// (standInProgram), and a folder of programs that has each file the
// stand-in plays.
func standInOf(t testing.TB) (program, programs string) {
	t.Helper()
	exe := standInProgram(t)
	programs = t.TempDir()
	for _, name := range standInPrograms {
		if err := os.WriteFile(filepath.Join(programs, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return exe, programs
}

// instance is an instance as "cx add" saves it.
func instance(name, file string, change ...func(*state.CXInstance)) state.CXInstance {
	def := state.CXInstance{Name: name, File: file}.Filled()
	for _, c := range change {
		c(&def)
	}
	return def
}

func restartAlways(i *state.CXInstance) { i.Restart = state.RestartAlways }

// start adds the instance when the manager has it not, and starts it.
func (ct *cxTest) start(def state.CXInstance) cxmgr.Status {
	ct.t.Helper()
	if _, err := ct.m.Status(def.Name); errors.Is(err, cxmgr.ErrNotFound) {
		if err := ct.m.Add(def); err != nil {
			ct.t.Fatalf("adding %s: %v", def.Name, err)
		}
	}
	st, err := ct.m.Start(def.Name)
	if err != nil {
		ct.t.Fatalf("starting %s: %v", def.Name, err)
	}
	return st
}

// run starts the instance once, as "cx run" does.
func (ct *cxTest) run(def state.CXInstance) cxmgr.Status {
	ct.t.Helper()
	st, err := ct.m.Run(def)
	if err != nil {
		ct.t.Fatalf("running %s: %v", def.Name, err)
	}
	return st
}

func (ct *cxTest) status(name string) cxmgr.Status {
	ct.t.Helper()
	st, err := ct.m.Status(name)
	if err != nil {
		ct.t.Fatalf("the status of %s: %v", name, err)
	}
	return st
}

func (ct *cxTest) stop(name string) cxmgr.Status {
	ct.t.Helper()
	st, err := ct.m.Stop(name)
	if err != nil {
		ct.t.Fatalf("stopping %s: %v", name, err)
	}
	return st
}

// isState waits until the instance is in the state, and says what it is.
func (ct *cxTest) isState(name string, s cxmgr.State) cxmgr.Status {
	ct.t.Helper()
	waitFor(ct.t, fmt.Sprintf("%s to be %s", name, s), func() bool {
		st, err := ct.m.Status(name)
		return err == nil && st.State == s
	})
	return ct.status(name)
}

// isStateWhen waits until the instance is in the state and cond holds.
func (ct *cxTest) isStateWhen(name string, s cxmgr.State,
	cond func(cxmgr.Status) bool) cxmgr.Status {
	ct.t.Helper()
	waitFor(ct.t, fmt.Sprintf("%s to be %s", name, s), func() bool {
		st, err := ct.m.Status(name)
		return err == nil && st.State == s && cond(st)
	})
	return ct.status(name)
}

// isExited waits until the process of the instance ended by itself, and
// says how.
func (ct *cxTest) isExited(name string) cxmgr.Status {
	ct.t.Helper()
	st := ct.isState(name, cxmgr.StateExited)
	if st.Error != nil {
		ct.t.Fatalf("%s could not be started: %v", name, st.Error)
	}
	return st
}

// logs is what the instance printed, as "cx logs" gives it: the last
// 1000 lines.
func (ct *cxTest) logs(name string) []string {
	ct.t.Helper()
	log, err := ct.m.Logs(name, 1000)
	if err != nil {
		ct.t.Fatalf("the logs of %s: %v", name, err)
	}
	return log
}

// logHas waits until the instance printed a line with want in it, and
// says the whole line.
func (ct *cxTest) logHas(name, want string) string {
	ct.t.Helper()
	var found string
	waitFor(ct.t, fmt.Sprintf("%s to print %q", name, want), func() bool {
		for _, line := range ct.logs(name) {
			if strings.Contains(line, want) {
				found = line
				return true
			}
		}
		return false
	})
	return found
}

// waitFor waits up to 20 seconds for cond, and fails the test when it does
// not come. A process that ended can take a moment to be gone from the
// system.
func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("gave up waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// noProcessLeft fails the test when a process of pids is still there
// after a while. 0 is nothing.
func noProcessLeft(t testing.TB, pids ...int) {
	t.Helper()
	for _, pid := range pids {
		if pid == 0 {
			continue
		}
		waitFor(t, fmt.Sprintf("process %d to be gone", pid), func() bool {
			return processGone(pid)
		})
	}
}

// thePIDOf reads the process id that a line of the stand-in names:
// "child <pid>".
func thePIDOf(t testing.TB, line string) int {
	t.Helper()
	_, after, found := strings.Cut(line, "child ")
	pid, err := strconv.Atoi(strings.TrimSpace(after))
	if !found || err != nil {
		t.Fatalf("the line %q names no process", line)
	}
	return pid
}

// sameFolder says whether two paths are the same folder. A path is
// followed through its links, as /var of macOS leads to /private/var; and
// Windows does not say in which case the letters of a folder are.
func sameFolder(a, b string) bool {
	if real, err := filepath.EvalSymlinks(a); err == nil {
		a = real
	}
	if real, err := filepath.EvalSymlinks(b); err == nil {
		b = real
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func TestTheStandInIsTheProgramOfItsFile(t *testing.T) {
	// What the tests count on: started as cx is started, the binary of the
	// test says what its file says.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(exe, "--cxpath=.", "-output-mode", "instant",
		"hello.cx", "++one", "++two").Output()
	if err != nil || string(out) != "hello\narg one\narg two\n" {
		t.Fatalf("the stand-in gave %q, %v", out, err)
	}
}

func TestAProcessIsStartedAndItsEndIsSaidWithItsCode(t *testing.T) {
	ct := newStandIn(t)
	st := ct.start(instance("greeter", "hello.cx", func(i *state.CXInstance) {
		i.Args = []string{"one", "two"}
	}))
	if st.State != cxmgr.StateRunning || st.PID == 0 {
		t.Fatalf("the instance is %+v, want it running with a process", st)
	}
	if !processAlive(st.PID) {
		t.Fatalf("there is no process %d", st.PID)
	}
	pid := st.PID

	st = ct.isExited("greeter")
	if st.State != cxmgr.StateExited || st.PID != 0 || st.Exit.Code != 0 ||
		st.Exit.Signal != "" || st.Exit.Err != nil || st.Error != nil {
		t.Errorf("the instance is %+v, want it exited with the code 0", st)
	}
	if st.EndedAt.Before(st.StartedAt) || st.Warning != accountNote() {
		t.Errorf("the instance is %+v", st)
	}
	// The process is gone, and what it printed is in its log, in order.
	noProcessLeft(t, pid)
	if log := ct.logs("greeter"); !slices.Equal(log, []string{"hello", "arg one", "arg two"}) {
		t.Errorf("the log is %q", log)
	}
}

func TestWhatAProcessPrintsOnItsErrorsIsInTheSameLog(t *testing.T) {
	ct := newStandIn(t)
	ct.start(instance("failing", "fail.cx"))
	st := ct.isExited("failing")
	if st.Exit.Code != 3 {
		t.Errorf("the process ended %s, want with the code 3", st.Exit)
	}
	if log := ct.logs("failing"); !slices.Equal(log, []string{"it fails"}) {
		t.Errorf("the log is %q, want what the process printed on its errors", log)
	}
}

func TestAProcessThatDoesNotEndWhenAskedIsEndedAfterTheTimeout(t *testing.T) {
	ct := newStandIn(t)
	st := ct.start(instance("stubborn", "stubborn.cx"))
	pid := st.PID
	ct.logHas("stubborn", "stubborn")

	before := time.Now()
	st = ct.stop("stubborn")
	took := time.Since(before)
	if took < cxTestStopTimeout || took > cxTestStopTimeout+5*time.Second {
		t.Errorf("the stop took %v, want from %v (its time to end by itself) up",
			took, cxTestStopTimeout)
	}
	if st.State != cxmgr.StateStopped || st.PID != 0 || st.Error != nil {
		t.Errorf("after the stop the instance is %+v", st)
	}
	noProcessLeft(t, pid)
	// It was told first: its input ended, and it said so.
	if log := ct.logs("stubborn"); !slices.Contains(log, "the input ended, and here I am") {
		t.Errorf("the log is %q, want that the process was told before it was ended", log)
	}
}

func TestAProcessThatEndsWhenItsInputEndsIsNotWaitedFor(t *testing.T) {
	exe, programs := standInOf(t)
	ct := newCXTest(t, exe, programs, cxTestStopLong, cxTestRestartMin,
		cxTestRestartMax, time.Hour)
	st := ct.start(instance("reader", "reader.cx"))
	pid := st.PID
	ct.logHas("reader", "reading")

	before := time.Now()
	st = ct.stop("reader")
	if took := time.Since(before); took >= cxTestStopLong {
		t.Errorf("the stop took %v: the process ended by itself when its input ended, "+
			"so the %v of a stop were not needed", took, cxTestStopLong)
	}
	if st.State != cxmgr.StateStopped {
		t.Errorf("after the stop the instance is %+v", st)
	}
	noProcessLeft(t, pid)
	log := ct.logs("reader")
	if len(log) < 2 || log[len(log)-1] != "input ended" {
		t.Errorf("the log is %q, want that it ends with the input ending", log)
	}
}

func TestAProcessThatEndsWhenItIsAskedIsNotWaitedFor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no SIGTERM: there a process is told by its input only")
	}
	ct := newStandIn(t)
	st := ct.start(instance("spinner", "spin.cx"))
	pid := st.PID
	ct.logHas("spinner", "spinning")

	before := time.Now()
	st = ct.stop("spinner")
	if took := time.Since(before); took >= cxTestStopTimeout {
		t.Errorf("the stop took %v: SIGTERM ended the process, so the %v were not needed",
			took, cxTestStopTimeout)
	}
	if st.State != cxmgr.StateStopped || st.PID != 0 {
		t.Errorf("after the stop the instance is %+v", st)
	}
	noProcessLeft(t, pid)
}

func TestThreeInstancesRunAtOnceEachWithAProcessOfItsOwn(t *testing.T) {
	ct := newStandIn(t)
	for _, name := range []string{"gamma", "alpha", "beta"} {
		ct.start(instance(name, "ticker.cx"))
	}
	list := ct.m.List()
	var got []string
	pids := make(map[int]string)
	for _, st := range list {
		got = append(got, st.Instance.Name)
		if st.State != cxmgr.StateRunning || st.PID == 0 {
			t.Errorf("%s is %s with process %d, want running with a process",
				st.Instance.Name, st.State, st.PID)
			continue
		}
		if other, found := pids[st.PID]; found {
			t.Errorf("%s and %s have the same process, %d", other, st.Instance.Name, st.PID)
		}
		pids[st.PID] = st.Instance.Name
		if !processAlive(st.PID) {
			t.Errorf("there is no process %d for %s", st.PID, st.Instance.Name)
		}
	}
	if !slices.Equal(got, []string{"alpha", "beta", "gamma"}) {
		t.Errorf("the list has %q, want alpha, beta and gamma", got)
	}
	// Each prints to a log of its own, after a moment.
	for _, name := range got {
		ct.logHas(name, "tick")
		if log := ct.logs(name); log[0] != "tick" || len(log) > 20 {
			t.Errorf("the log of %s is %q, want its own lines only", name, log)
		}
	}

	// When the manager closes, every process is gone.
	if err := ct.m.Close(); err != nil {
		t.Fatal(err)
	}
	for pid := range pids {
		noProcessLeft(t, pid)
	}
	for _, st := range ct.m.List() {
		if st.State != cxmgr.StateStopped || st.PID != 0 {
			t.Errorf("after Close %s is %+v, want stopped with no process", st.Instance.Name, st)
		}
	}
}

func TestAProcessKilledFromOutsideIsExitedAndTheRestartPolicyIsFollowed(t *testing.T) {
	ct := newStandIn(t)
	st := ct.start(instance("ticker", "ticker.cx", restartAlways))
	first := st.PID
	ct.logHas("ticker", "tick")

	killFromOutside(t, first)
	st = ct.isExited("ticker")
	if st.PID != 0 {
		t.Errorf("the instance is %+v, want no process", st)
	}
	if runtime.GOOS != "windows" && st.Exit.Signal != "killed" {
		t.Errorf("the process ended %s, want with the signal killed", st.Exit)
	}
	if runtime.GOOS == "windows" && st.Exit.Code == 0 {
		t.Errorf("the process ended %s, want with a code that says it did not end well", st.Exit)
	}

	// The policy says always: it is started again, with another process,
	// and the log keeps what the one before printed.
	st = ct.isStateWhen("ticker", cxmgr.StateRunning, func(st cxmgr.Status) bool {
		return st.PID != 0 && st.PID != first
	})
	if st.Restarts != 1 || !st.RestartAt.IsZero() {
		t.Errorf("the instance is %+v, want one restart counted and none waiting", st)
	}
	// The log keeps what the one before printed, and what this one prints.
	waitFor(t, "the process that was started again to print", func() bool {
		return len(ct.logs("ticker")) >= 3
	})
	ct.stop("ticker")

	// With the policy "never" it stays as it ended.
	st = ct.start(instance("quiet", "ticker.cx"))
	second := st.PID
	ct.logHas("quiet", "tick")
	killFromOutside(t, second)
	st = ct.isExited("quiet")
	if st.Restarts != 0 || !st.RestartAt.IsZero() {
		t.Errorf("the instance is %+v, want no restart", st)
	}
	time.Sleep(4 * cxTestRestartMin)
	if ct.status("quiet").PID != 0 {
		t.Errorf("the process of quiet was started again, with the policy never")
	}
}

func TestAStopEndsWhatTheProcessStarted(t *testing.T) {
	ct := newStandIn(t)
	st := ct.start(instance("tree", "tree.cx"))
	pid := st.PID
	child := thePIDOf(t, ct.logHas("tree", "child "))
	if child == pid || !processAlive(child) {
		t.Fatalf("the child %d is not a process of its own (the process is %d)", child, pid)
	}

	before := time.Now()
	st = ct.stop("tree")
	took := time.Since(before)
	if st.State != cxmgr.StateStopped || st.PID != 0 {
		t.Errorf("after the stop the instance is %+v", st)
	}
	// Both ignored what they were told, so both were ended when the time
	// of the process was over: together, in one timeout.
	if took < cxTestStopTimeout || took > cxTestStopTimeout+5*time.Second {
		t.Errorf("the stop took %v, want from %v up", took, cxTestStopTimeout)
	}
	noProcessLeft(t, pid, child)
}

func TestAProcessThatEndedIsExitedWhileWhatItStartedHeldTheOutput(t *testing.T) {
	ct := newStandIn(t)
	ct.start(instance("spawner", "spawner.cx"))
	// The process ended well. What it started lives on, and holds the
	// output of the process: the manager hears the end all the same, and
	// what was left is ended.
	st := ct.isExited("spawner")
	child := thePIDOf(t, ct.logHas("spawner", "child "))
	if st.Exit.Code != 0 || st.Exit.Err != nil {
		t.Errorf("the process ended %s, want with the code 0", st.Exit)
	}
	noProcessLeft(t, child)
	// What both printed is in the log, to the last line. They are two
	// processes that write at the same time: neither line is the first by
	// right.
	log := ct.logs("spawner")
	slices.Sort(log)
	if want := []string{fmt.Sprintf("child %d", child), "leaf here"}; !slices.Equal(log, want) {
		t.Errorf("the log is %q, want the line of the process and the line of what it started: %q",
			log, want)
	}
}

func TestWhenTheManagerClosesNoProcessIsLeft(t *testing.T) {
	ct := newStandIn(t)
	var pids []int
	for _, file := range []string{"spin.cx", "ticker.cx", "stubborn.cx"} {
		st := ct.start(instance(strings.TrimSuffix(file, ".cx"), file))
		pids = append(pids, st.PID)
	}
	st := ct.start(instance("tree", "tree.cx"))
	pids = append(pids, st.PID, thePIDOf(t, ct.logHas("tree", "child ")))

	before := time.Now()
	if err := ct.m.Close(); err != nil {
		t.Fatal(err)
	}
	// All at once: about one stop timeout, and not one per instance.
	if took := time.Since(before); took > 3*cxTestStopTimeout {
		t.Errorf("Close took %v, want about %v", took, cxTestStopTimeout)
	}
	noProcessLeft(t, pids...)
	for _, st := range ct.m.List() {
		if st.State != cxmgr.StateStopped || st.PID != 0 {
			t.Errorf("%s is %+v after Close, want stopped with no process", st.Instance.Name, st)
		}
	}
}

func TestTheProcessGetsItsArgumentsAndNothingOfTheEnvironment(t *testing.T) {
	// A secret of the environment of the server is not for a CX process.
	t.Setenv("TUNTAP_TEST_SECRET", "s3cret of the server")
	ct := newStandIn(t)
	// What looks like a flag, what a shell would read, and spaces: the
	// program gets each as it was given.
	program := []string{"-two", "--three", "a b", "$(rm -rf /)", "++four"}
	ct.start(instance("with-args", "args.cx", func(i *state.CXInstance) {
		i.Args = program
	}))
	if st := ct.isExited("with-args"); st.Exit.Code != 0 {
		t.Fatalf("the process ended %s", st.Exit)
	}
	if log := ct.logs("with-args"); !slices.Equal(log, program) {
		t.Errorf("the program got %q, want %q", log, program)
	}

	ct.start(instance("in-env", "env.cx"))
	if st := ct.isExited("in-env"); st.Exit.Code != 0 {
		t.Fatalf("the process ended %s", st.Exit)
	}
	log := ct.logs("in-env")
	if len(log) != 3 || !strings.HasPrefix(log[0], "folder ") {
		t.Fatalf("the log is %q", log)
	}
	folder := strings.TrimSuffix(strings.TrimPrefix(log[0], "folder "), " (<nil>)")
	if !sameFolder(folder, filepath.Join(ct.files.dir, "in-env")) {
		t.Errorf("the process works in %q, want the folder of its instance, %q",
			folder, filepath.Join(ct.files.dir, "in-env"))
	}
	// Only what the system needs is in the environment: three variables at
	// the most, and the secret in none.
	variables, err := strconv.Atoi(strings.TrimPrefix(log[1], "variables "))
	if err != nil || variables < 1 || variables > 3 {
		t.Errorf("the environment of the process has %q variables", log[1])
	}
	if log[2] != `secret ""` {
		t.Errorf("the secret of the server is in the environment of the process: %q", log[2])
	}
	if slices.Contains(log, "s3cret") {
		t.Errorf("the secret of the server is in the log: %q", log)
	}
}

func TestASecondRunOfTheSameNameStartsAsTheFirstDid(t *testing.T) {
	ct := newStandIn(t)
	def := instance("writer", "writer.cx")
	ct.run(def)
	if st := ct.isExited("writer"); st.Exit.Code != 0 {
		t.Fatalf("the first run ended %s", st.Exit)
	}
	if log := ct.logs("writer"); len(log) != 2 ||
		!strings.HasPrefix(log[0], "left before ") || log[1] != "made" {
		t.Fatalf("the log of the first run is %q", log)
	}

	st := ct.run(def)
	if !st.Run || st.State != cxmgr.StateRunning || st.Exit != (cxmgr.Exit{}) {
		t.Errorf("the second run is %+v", st)
	}
	if st := ct.isExited("writer"); st.Exit.Code != 0 {
		t.Fatalf("the second run ended %s", st.Exit)
	}
	// The file of the run before is gone, and the log says of the second
	// run only.
	log := ct.logs("writer")
	if len(log) != 2 || !strings.HasPrefix(log[0], "left before ") || log[1] != "made" {
		t.Errorf("the log of the second run is %q, want that it began as the first did", log)
	}
	if left, err := os.ReadFile(filepath.Join(ct.files.dir, "writer", "left.txt")); err != nil ||
		string(left) != "of the run\n" {
		t.Errorf("what the second run made is %q, %v", left, err)
	}
}

func TestTheLogOfAnInstanceStaysUnderItsLimit(t *testing.T) {
	ct := newStandIn(t)
	st := ct.start(instance("flood", "flood.cx"))
	// It prints more than two logs full: the log is turned over, and the
	// one before it is full too.
	waitFor(t, "the log of the instance to be turned over", func() bool {
		_, err := os.Stat(ct.files.path("flood") + ".1")
		return err == nil
	})
	waitFor(t, "the file before the log to be nearly full", func() bool {
		info, err := os.Stat(ct.files.path("flood") + ".1")
		return err == nil && info.Size() >= state.MaxLogSize-1024
	})
	pid := st.PID
	ct.stop("flood")
	noProcessLeft(t, pid)

	// Two files, and neither is larger than the limit.
	var size int64
	for _, path := range []string{ct.files.path("flood"), ct.files.path("flood") + ".1"} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if info.Size() > state.MaxLogSize {
			t.Errorf("%s is %d bytes, and the limit is %d", path, info.Size(), state.MaxLogSize)
		}
		size += info.Size()
	}
	if size < state.MaxLogSize {
		t.Errorf("the log holds %d bytes in all: the program printed more than that", size)
	}
	// "cx logs" says what the program printed last, in order.
	log := ct.logs("flood")
	if len(log) != 1000 {
		t.Fatalf("the log has %d lines, want the last 1000", len(log))
	}
	last := 0
	for n, line := range log {
		var number int
		if _, err := fmt.Sscanf(line, "line %d", &number); err != nil ||
			line != fmt.Sprintf("line %d", number) {
			t.Fatalf("line %d of the log is %q", n, line)
		}
		// Each line follows the one before: nothing came between.
		if n > 0 && number != last+1 {
			t.Fatalf("the lines of the log are not in order: %q then %q", log[n-1], line)
		}
		last = number
	}
}
