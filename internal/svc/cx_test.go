package svc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The real cx, with the programs of testdata. cx is the one of the
// repository on Windows (third_party/cx), where the build puts it next to
// the server; on another system it is the one that TUNTAP_CX names, built
// as BUILD.md says. Without one, these tests are skipped.
//
// What cx is asked, and what it prints, is the documentation of cx for
// the version in third_party/cx (LanguageGuide.md of skycoin-cx):
//
//   - it ends with the code 0 when the program ended well, 1 when the
//     program could not be compiled or a flag was wrong, 12 when the
//     program reaches a system library that was not enabled, and with the
//     code the program gave os.Exit;
//   - the program gets its arguments without the "++" that cx reads;
//   - it works in the folder of --sandbox, and a program with the file
//     library reaches only that.

// cxVersionOfRepo is the version of cx in third_party/cx: the folder
// next to the programs that the build makes, and the one of these tests
// on Windows. tools/build says the same for the build.
const cxVersionOfRepo = "v0.9.0-alpha2"

// realCX says where the cx program is, and skips the test when there is
// none for this system.
func realCX(t testing.TB) string {
	t.Helper()
	if cx := os.Getenv("TUNTAP_CX"); cx != "" {
		info, err := os.Stat(cx)
		if err != nil || info.IsDir() {
			t.Fatalf("TUNTAP_CX names %s, which is no program: %v", cx, err)
		}
		return cx
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		cx := filepath.Join("..", "..", "third_party", "cx", cxVersionOfRepo,
			runtime.GOARCH, cxProgram)
		if info, err := os.Stat(cx); err == nil && !info.IsDir() {
			// From where it is: a process works in the folder of its
			// instance, so the path must not be one from the folder of
			// the tests.
			cx, err = filepath.Abs(cx)
			if err != nil {
				t.Fatal(err)
			}
			return cx
		}
	}
	t.Skip("there is no cx for this system: TUNTAP_CX does not say where one " +
		"is, and third_party/cx has none for it")
	return ""
}

// newRealCX is a manager with the real cx and the programs of testdata,
// with the times of a test or those given.
func newRealCX(t testing.TB, times ...time.Duration) *cxTest {
	t.Helper()
	cx := realCX(t)
	programs, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}
	return newCXTest(t, cx, programsFor(t, programs), times...)
}

// TestTheCXOfTheRepositoryIsTheVersionTheTestsName: third_party/cx has
// one version, and it is the one that newRealCX takes on Windows and on
// macOS.
func TestTheCXOfTheRepositoryIsTheVersionTheTestsName(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("..", "..", "third_party", "cx"))
	if err != nil {
		t.Fatal(err)
	}
	var versions []string
	for _, entry := range entries {
		if entry.IsDir() {
			versions = append(versions, entry.Name())
		}
	}
	if !slices.Equal(versions, []string{cxVersionOfRepo}) {
		t.Errorf("third_party/cx has the versions %q, want %q only: the tests "+
			"take that one, and tools/build copies it", versions, cxVersionOfRepo)
	}
}

func TestCXPrintsToTheLogOfTheInstanceAndItsEndIsSaidWithItsCode(t *testing.T) {
	ct := newRealCX(t)
	tests := []struct {
		name, file string
		code       int
		log        []string // what it printed
	}{
		{"ends-well", "hello.cx", 0, []string{"Hello World!"}},
		{"ends-with-a-code", "fail.cx", 3, []string{"it fails"}},
	}
	for _, tt := range tests {
		st := ct.start(instance(tt.name, tt.file))
		pid := st.PID
		st = ct.isExited(tt.name)
		if st.Exit.Code != tt.code || st.Exit.Signal != "" || st.Exit.Err != nil {
			t.Errorf("%s: the process ended %s, want with the code %d", tt.name,
				st.Exit, tt.code)
		}
		if st.Warning != accountNote() {
			t.Errorf("%s: the process says %q, want %q", tt.name, st.Warning, accountNote())
		}
		if log := ct.logs(tt.name); !slices.Equal(log, tt.log) {
			t.Errorf("%s: the log is %q, want %q", tt.name, log, tt.log)
		}
		noProcessLeft(t, pid)
	}
}

func TestAProgramThatDoesNotCompileIsExitedWithTheCodeOfCX(t *testing.T) {
	ct := newRealCX(t)
	pid := ct.start(instance("broken", "bad.cx")).PID
	st := ct.isExited("broken")
	if st.Exit.Code != 1 {
		t.Errorf("the process ended %s, want with the code 1: cx could not compile "+
			"the program", st.Exit)
	}
	// What cx said is in the log, with the place in the program.
	log := ct.logs("broken")
	if len(log) != 1 || !strings.Contains(log[0], "bad.cx:") ||
		!strings.Contains(log[0], "function 'undefinedThing' not found") {
		t.Errorf("the log is %q, want what cx said of the program", log)
	}
	noProcessLeft(t, pid)
}

func TestTheArgumentsOfAProgramReachTheProgramAsTheyWereGiven(t *testing.T) {
	ct := newRealCX(t)
	// What looks like a flag of cx, what a shell would read, and spaces.
	program := []string{"-two", "--three", "$(rm -rf /)", "a b", "++five"}
	pid := ct.start(instance("with-args", "args.cx", func(i *state.CXInstance) {
		i.Args = program
	})).PID
	if st := ct.isExited("with-args"); st.Exit.Code != 0 {
		t.Fatalf("the process ended %s, the log is %q", st.Exit, ct.logs("with-args"))
	}
	want := append([]string{fmt.Sprintf("args %d", len(program))}, program...)
	if log := ct.logs("with-args"); !slices.Equal(log, want) {
		t.Errorf("the program got %q, want %q", log, want)
	}
	noProcessLeft(t, pid)
}

func TestAProgramReachesOnlyWhatTheInstanceEnables(t *testing.T) {
	ct := newRealCX(t)
	tests := []struct {
		name   string
		enable []string
		code   int
		says   string // is in the log
	}{
		{"nothing", nil, 12, "library file is not enabled, enable it with --enable=file"},
		{"another-library", []string{"net"}, 12, "library file is not enabled"},
		{"a-name-cx-knows-not", []string{"nosuchlib"}, 1,
			`unknown library or operation "nosuchlib" in --enable`},
	}
	for _, tt := range tests {
		st := ct.start(instance("file-"+tt.name, "file.cx", func(i *state.CXInstance) {
			i.Enable = tt.enable
		}))
		pid := st.PID
		st = ct.isExited("file-" + tt.name)
		if st.Exit.Code != tt.code {
			t.Errorf("%s: the process ended %s, want with the code %d", tt.name, st.Exit, tt.code)
		}
		if log := ct.logs("file-" + tt.name); !slices.ContainsFunc(log,
			func(line string) bool { return strings.Contains(line, tt.says) }) {
			t.Errorf("%s: the log is %q, want a line with %q", tt.name, log, tt.says)
		}
		noProcessLeft(t, pid)
	}

	// With the file library the program works, in the folder of its
	// instance only: it says where it is, and what it makes is there.
	st := ct.start(instance("file-on", "file.cx", func(i *state.CXInstance) {
		i.Enable = []string{"file"}
	}))
	pid := st.PID
	if st := ct.isExited("file-on"); st.Exit.Code != 0 {
		t.Fatalf("the process ended %s, the log is %q", st.Exit, ct.logs("file-on"))
	}
	folder := filepath.Join(ct.files.dir, "file-on")
	log := ct.logs("file-on")
	if len(log) != 1 || !sameFolder(strings.TrimSuffix(log[0], "/"), folder) {
		t.Errorf("the log is %q, want the folder of the instance, %q", log, folder)
	}
	if made, err := os.ReadFile(filepath.Join(folder, "made-by-cx.txt")); err != nil ||
		string(made) != "A" {
		t.Errorf("what the program made is %q, %v, want \"A\" in its folder", made, err)
	}
	noProcessLeft(t, pid)
}

// TestAProgramCannotLeaveItsSandbox: a hostile program tries the
// folder above, an absolute path, a Windows drive, a UNC share and a
// backslash path, and every one of them is refused. What it makes outside
// the sandbox is not there afterwards (playbook, S4: a hostile .cx file
// and path against the CX manager).
func TestAProgramCannotLeaveItsSandbox(t *testing.T) {
	ct := newRealCX(t)
	outside := filepath.Join(ct.files.dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	def := instance("escape", "escape.cx", func(i *state.CXInstance) {
		i.Enable = []string{"file"}
	})
	if err := ct.m.Add(def); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(ct.files.dir, "escape")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "inside.txt"),
		[]byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An administrator put the file there, in a folder that only
	// administrators reach, as every folder in the state folder is before
	// its instance starts. The start gives it to the instance.
	closedAsOnAServer(t, folder)

	pid := ct.start(def).PID
	if st := ct.isExited("escape"); st.Exit.Code != 0 {
		t.Fatalf("the process ended %s, the log is %q", st.Exit, ct.logs("escape"))
	}
	want := []string{
		"open parent -1",
		"open grandparent -1",
		"open absolute -1",
		"open drive -1",
		"open drive relative -1",
		"open unc -1",
		"open backslash -1",
		"create parent -1",
		"create absolute -1",
		"remove parent false",
		"read parent  false",
		"read inside inside true",
	}
	got := ct.logs("escape")
	for _, line := range want {
		if !slices.Contains(got, line) {
			t.Errorf("the program printed %q,\nwant a line %q", got, line)
		}
	}
	if text, err := os.ReadFile(outside); err != nil || string(text) != "secret" {
		t.Errorf("the file outside the sandbox is %q, %v, want \"secret\"", text, err)
	}
	if _, err := os.Stat(filepath.Join(ct.files.dir, "escaped.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the program made a file outside its sandbox: %v", err)
	}
	noProcessLeft(t, pid)
}

func TestAnEndlessLoopOfCXIsStoppedWithinTheTimeoutOfTheServer(t *testing.T) {
	// The real times: a process gets cxmgr.StopTimeout to end.
	ct := newRealCX(t, cxmgr.StopTimeout, cxTestRestartMin, cxTestRestartMax, time.Hour)
	pid := ct.start(instance("spinner", "spin.cx")).PID
	ct.logHas("spinner", "spinning")

	before := time.Now()
	st := ct.stop("spinner")
	took := time.Since(before)
	if st.State != cxmgr.StateStopped || st.PID != 0 || st.Error != nil {
		t.Errorf("after the stop the instance is %+v", st)
	}
	if took >= cxmgr.StopTimeout+3*time.Second {
		t.Errorf("the stop took %v, want at most the %v of the server and a moment",
			took, cxmgr.StopTimeout)
	}
	if runtime.GOOS == "windows" && took < cxmgr.StopTimeout {
		t.Errorf("the stop took %v on Windows, where a process is ended only when its "+
			"time is over, %v", took, cxmgr.StopTimeout)
	}
	noProcessLeft(t, pid)
}

func TestACXProcessKilledFromOutsideIsExitedAndTheRestartPolicyIsFollowed(t *testing.T) {
	ct := newRealCX(t)
	st := ct.start(instance("ticker", "ticker.cx", restartAlways))
	first := st.PID
	ct.logHas("ticker", "tick")

	killFromOutside(t, first)
	st = ct.isExited("ticker")
	if st.PID != 0 {
		t.Errorf("the instance is %+v, want it exited with no process", st)
	}
	st = ct.isStateWhen("ticker", cxmgr.StateRunning, func(st cxmgr.Status) bool {
		return st.PID != 0 && st.PID != first
	})
	if st.Restarts != 1 {
		t.Errorf("the instance is %+v, want one restart counted", st)
	}
	ct.stop("ticker")
	noProcessLeft(t, first, st.PID)
}

func TestTheLogOfACXInstanceStaysUnderItsLimit(t *testing.T) {
	ct := newRealCX(t)
	pid := ct.start(instance("flood", "flood.cx")).PID
	waitFor(t, "the log of the instance to be turned over", func() bool {
		_, err := os.Stat(ct.files.path("flood") + ".1")
		return err == nil
	})
	waitFor(t, "the file before the log to be nearly full", func() bool {
		info, err := os.Stat(ct.files.path("flood") + ".1")
		return err == nil && info.Size() >= state.MaxLogSize-1024
	})
	ct.stop("flood")
	noProcessLeft(t, pid)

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
	for n, line := range log {
		var number int
		if _, err := fmt.Sscanf(line, "line %d", &number); err != nil ||
			line != fmt.Sprintf("line %d", number) {
			t.Fatalf("line %d of the log is %q", n, line)
		}
	}
}
