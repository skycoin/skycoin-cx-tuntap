package cxmgr

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The manager with a system that starts no process: it gives each instance
// a process of the test, and the test says how that ends. The real
// processes are in process_test.go.

// The times of the manager in a test: short, and in a ratio like the real
// ones (StopTimeout is 5 s, and a restart waits from 1 s to 1 min).
const (
	testStopTimeout = 120 * time.Millisecond
	testRestartMin  = 20 * time.Millisecond
	testRestartMax  = 80 * time.Millisecond
	testRestartRan  = 400 * time.Millisecond
	// slowRestart is a restart wait long enough for a test to look at an
	// instance that waits.
	slowRestart = 2 * time.Second
)

// testFiles is what the manager keeps for an instance: plain log files
// in a folder of the test, and what the test says of them.
type testFiles struct {
	dir string

	mu        sync.Mutex
	logs      map[string][]*testLog // what OpenLog gave, by instance
	refuseLog bool                  // OpenLog fails then
	removed   []string              // whose log RemoveLog was asked for
	// whenLogOpens is called when the manager opens a log: after it took
	// the program of the instance, and before it starts cx.
	whenLogOpens func()
	// held is given to every log that is opened: the close of such a log
	// waits until held is closed (holdLogs).
	held <-chan struct{}
}

// holdLogs makes the close of every log that is opened from now on wait
// until held is closed: a close that is slow, as under a virus scanner.
func (f *testFiles) holdLogs(held <-chan struct{}) {
	f.mu.Lock()
	f.held = held
	f.mu.Unlock()
}

// testLog is the log of an instance as the manager got it. It says whether
// the manager closed it.
type testLog struct {
	f      *os.File
	held   <-chan struct{} // the close waits for it; nil is no wait
	mu     sync.Mutex
	closed bool
}

func (l *testLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Write(p)
}

func (l *testLog) Close() error {
	if l.held != nil {
		<-l.held
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	return l.f.Close()
}

func (l *testLog) isClosed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closed
}

func (f *testFiles) Dir() string { return f.dir }

func (f *testFiles) OpenLog(name string) (io.WriteCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.whenLogOpens != nil {
		f.whenLogOpens()
	}
	if f.refuseLog {
		return nil, errors.New("the log cannot be opened")
	}
	file, err := os.OpenFile(f.path(name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	opened := &testLog{f: file, held: f.held}
	f.logs[name] = append(f.logs[name], opened)
	return opened, nil
}

func (f *testFiles) TailLog(name string, lines int) ([]string, error) {
	if lines <= 0 {
		return nil, errors.New("lines must be above 0")
	}
	data, err := os.ReadFile(f.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil, nil
	}
	all := strings.Split(text, "\n")
	if lines > 0 && len(all) > lines {
		all = all[len(all)-lines:]
	}
	return all, nil
}

func (f *testFiles) RemoveLog(name string) error {
	f.mu.Lock()
	f.removed = append(f.removed, name)
	f.mu.Unlock()
	for _, path := range []string{f.path(name), f.path(name) + ".1"} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (f *testFiles) path(name string) string {
	return filepath.Join(f.dir, name+".log")
}

// logsGiven is how many logs of the instance the manager was given: one
// for each start of its process.
func (f *testFiles) logsGiven(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.logs[name])
}

// closedLogs is how many of the logs of the instance the manager closed.
// A log is closed when the process that wrote to it ended.
func (f *testFiles) closedLogs(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, l := range f.logs[name] {
		if l.isClosed() {
			n++
		}
	}
	return n
}

// fakeSystem is a System that starts no process. It keeps what it was
// asked to start, and gives each instance a fakeTree.
type fakeSystem struct {
	mu       sync.Mutex
	runs     []Run
	trees    []*fakeTree
	next     int
	fail     error  // what Start gives
	failFrom int    // from that start on, counted from 1; 0 is every start
	output   string // what each process prints when it starts
	problem  string // what each process says is wrong with it
}

func (s *fakeSystem) Start(run Run) (Tree, error) {
	s.mu.Lock()
	s.runs = append(s.runs, run)
	n := len(s.runs)
	fail := s.fail != nil && (s.failFrom == 0 || n >= s.failFrom)
	problem := s.problem
	s.mu.Unlock()
	if fail {
		return nil, s.fail
	}
	if s.output != "" {
		fmt.Fprint(run.Stdout, s.output)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	t := &fakeTree{pid: s.next, run: run, problem: problem, end: make(chan Exit, 1)}
	s.trees = append(s.trees, t)
	return t, nil
}

// failFrom sets what Start gives from that start on. n is counted from 1.
func (s *fakeSystem) failing(n int, err error) {
	s.mu.Lock()
	s.fail, s.failFrom = err, n
	s.mu.Unlock()
}

// started is how many processes were started.
func (s *fakeSystem) started() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.trees)
}

// tree is the n-th process that was started, from 0.
func (s *fakeSystem) tree(n int) *fakeTree {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n >= len(s.trees) {
		return nil
	}
	return s.trees[n]
}

// last is the process that was started last.
func (s *fakeSystem) last() *fakeTree { return s.tree(s.started() - 1) }

// fakeTree is a process of the test. The test says how it ends: it makes
// the process end by itself, or it asks the manager to stop the instance,
// and the process ends by itself when it is asked (polite) or not.
type fakeTree struct {
	pid     int
	run     Run
	problem string

	mu      sync.Mutex
	asks    int // how often it was asked to end
	kills   int // how often it was killed
	askedAt time.Time
	polite  bool
	end     chan Exit
}

func (t *fakeTree) PID() int        { return t.pid }
func (t *fakeTree) Problem() string { return t.problem }
func (t *fakeTree) Wait() Exit      { return <-t.end }

func (t *fakeTree) Ask() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.asks++
	t.askedAt = time.Now()
	if t.polite {
		t.ends(Exit{}) // it ends by itself, as it was asked
	}
	return nil
}

func (t *fakeTree) Kill() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.kills++
	t.ends(Exit{Code: -1, Signal: "killed"})
	return nil
}

// ends says how the process ended. It is said once: the manager asks how
// the process ended once, and waits then.
func (t *fakeTree) ends(e Exit) {
	select {
	case t.end <- e:
	default:
	}
}

// endByItself makes the process end by itself.
func (t *fakeTree) endByItself(e Exit) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ends(e)
}

// asked and killed say how often the process was asked to end, and killed.
func (t *fakeTree) asked() int  { t.mu.Lock(); defer t.mu.Unlock(); return t.asks }
func (t *fakeTree) killed() int { t.mu.Lock(); defer t.mu.Unlock(); return t.kills }

func (t *fakeTree) setPolite() { t.mu.Lock(); t.polite = true; t.mu.Unlock() }

// testManager is a manager with the times of a test, the fake system, and
// a folder of CX programs with an empty file for each instance.
type testManager struct {
	t        testing.TB
	m        *Manager
	sys      *fakeSystem
	files    *testFiles
	programs string
	program  string
	log      bytes.Buffer
}

func newTestManager(t testing.TB) *testManager {
	t.Helper()
	return newTestManagerWith(t, testStopTimeout, testRestartMin, testRestartMax, testRestartRan)
}

// newTestManagerWith is a manager with the times of a test.
func newTestManagerWith(t testing.TB, stop, min, max, ran time.Duration) *testManager {
	t.Helper()
	tm := &testManager{
		t:        t,
		sys:      &fakeSystem{},
		files:    &testFiles{dir: t.TempDir(), logs: make(map[string][]*testLog)},
		programs: t.TempDir(),
		program:  filepath.Join(t.TempDir(), "cx"),
	}
	if err := os.WriteFile(tm.program, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	m, err := New(Options{
		Program:     tm.program,
		Programs:    tm.programs,
		Files:       tm.files,
		System:      tm.sys,
		Logger:      log.New(&tm.log, "", 0),
		StopTimeout: stop,
		RestartMin:  min,
		RestartMax:  max,
		RestartRan:  ran,
	})
	if err != nil {
		t.Fatal(err)
	}
	tm.m = m
	t.Cleanup(func() {
		if err := tm.m.Close(); err != nil {
			t.Errorf("closing the manager: %v", err)
		}
		if t.Failed() {
			t.Logf("the log of the manager:\n%s", tm.log.String())
		}
	})
	return tm
}

// newTestManagerSlowRestarts is a manager whose restart waits long: a
// test looks at an instance that waits, and it does not slip away.
func newTestManagerSlowRestarts(t testing.TB) *testManager {
	t.Helper()
	tm := newTestManager(t)
	m, err := New(Options{
		Program:     tm.program,
		Programs:    tm.programs,
		Files:       tm.files,
		System:      tm.sys,
		Logger:      log.New(&tm.log, "", 0),
		StopTimeout: testStopTimeout,
		RestartMin:  slowRestart,
		RestartMax:  slowRestart,
		RestartRan:  slowRestart,
	})
	if err != nil {
		t.Fatal(err)
	}
	tm.m = m
	return tm
}

// instance is an instance as "cx add" would save it, with its file in the
// folder of the CX programs.
func (tm *testManager) instance(name, file string,
	change ...func(*Instance)) Instance {
	tm.t.Helper()
	def := Instance{Name: name, File: file}.Filled()
	for _, c := range change {
		c(&def)
	}
	if file != "" {
		path := filepath.Join(tm.programs, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			tm.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("package main\n"), 0o600); err != nil {
			tm.t.Fatal(err)
		}
	}
	return def
}

func always(i *Instance) { i.Restart = RestartAlways }

// add gives the instance to the manager.
func (tm *testManager) add(def Instance) {
	tm.t.Helper()
	if err := tm.m.Add(def); err != nil {
		tm.t.Fatalf("adding %s: %v", def.Name, err)
	}
}

// start starts the instance and fails the test when it could not be.
func (tm *testManager) start(name string) Status {
	tm.t.Helper()
	st, err := tm.m.Start(name)
	if err != nil {
		tm.t.Fatalf("starting %s: %v", name, err)
	}
	return st
}

// status is what the manager says of the instance.
func (tm *testManager) status(name string) Status {
	tm.t.Helper()
	st, err := tm.m.Status(name)
	if err != nil {
		tm.t.Fatalf("the status of %s: %v", name, err)
	}
	return st
}

// isState waits until the instance is in the state.
func (tm *testManager) isState(name string, s State) Status {
	tm.t.Helper()
	waitFor(tm.t, fmt.Sprintf("%s to be %s", name, s), func() bool {
		return tm.status(name).State == s
	})
	return tm.status(name)
}

// isStateWhen waits until the instance is in the state and cond holds.
func (tm *testManager) isStateWhen(name string, s State, cond func(Status) bool) Status {
	tm.t.Helper()
	waitFor(tm.t, fmt.Sprintf("%s to be %s", name, s), func() bool {
		st := tm.status(name)
		return st.State == s && cond(st)
	})
	return tm.status(name)
}

// waitFor waits up to a few seconds for cond, and fails the test when it
// does not come.
func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("gave up waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// nothingHappens waits longer than a restart of the test takes, for what
// should not come.
func nothingHappens() { time.Sleep(8 * testRestartMin) }

// names is the list of the instances, by name and in order.
func names(list []Status) []string {
	out := make([]string, len(list))
	for n, st := range list {
		out[n] = st.Instance.Name
	}
	return out
}

func TestWhatIsAskedOfAnInstanceThatIsNotThereIsNotFound(t *testing.T) {
	tm := newTestManager(t)
	notFound := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s gave %v, want ErrNotFound", what, err)
		}
	}
	_, err := tm.m.Start("worker")
	notFound("start", err)
	_, err = tm.m.Stop("worker")
	notFound("stop", err)
	_, err = tm.m.Restart("worker")
	notFound("restart", err)
	_, err = tm.m.Status("worker")
	notFound("status", err)
	_, err = tm.m.Logs("worker", 10)
	notFound("logs", err)
	notFound("remove", tm.m.Remove("worker"))
	// A name that cannot be one leads nowhere: it is only not found.
	_, err = tm.m.Logs("../private.key", 10)
	notFound("logs of a name with a way back", err)
	if list := tm.m.List(); list == nil || len(list) != 0 {
		t.Errorf("the list is %#v, want an empty one", list)
	}
}

func TestTheProcessIsGivenToCXAsCXReadsIt(t *testing.T) {
	tm := newTestManager(t)
	def := tm.instance("worker", "jobs/worker.cx", func(i *Instance) {
		i.Args = []string{"-v", "3", "--file=x"}
		i.Enable = []string{"file", "cipher.HashStateNew"}
		i.Memory = 512 << 20
	})
	tm.add(def)
	st := tm.start("worker")

	run := tm.sys.runs[0]
	// The folder the instance works in is made. The process gets the
	// flags of cx, the file, and the arguments of the program behind
	// "++", so that none of them is taken for a flag of cx.
	dir := filepath.Join(tm.files.dir, "worker")
	wantArgs := []string{
		"--cxpath=" + tm.programs, "--sandbox=" + dir, "-output-mode", "instant",
		"--enable=file,cipher.HashStateNew", "--",
		filepath.Join(tm.programs, "jobs", "worker.cx"),
		"++-v", "++3", "++--file=x",
	}
	if run.Program != tm.program || !slices.Equal(run.Args, wantArgs) {
		t.Errorf("the process is started as\n%s %q\nwant\n%s %q",
			run.Program, run.Args, tm.program, wantArgs)
	}
	if run.Dir != dir {
		t.Errorf("the process works in %q, want %q", run.Dir, dir)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Errorf("the folder of the instance was not made: %v", err)
	}
	if run.Memory != 512<<20 {
		t.Errorf("the memory limit of the process is %d, want %d", run.Memory, 512<<20)
	}
	if run.Stdin == nil || run.Stdout == nil || run.Stderr == nil {
		t.Errorf("the process gets no input or no output: %+v", run)
	}
	if run.Stdout != run.Stderr {
		t.Error("the errors of the process do not go where its output goes")
	}
	if st.State != StateRunning || st.PID != 1 {
		t.Errorf("the instance is %+v", st)
	}
}

func TestAnInstanceWithNothingSaidGetsNoFlagOfCX(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("plain", "plain.cx"))
	tm.start("plain")
	run := tm.sys.runs[0]
	want := []string{"--cxpath=" + tm.programs,
		"--sandbox=" + filepath.Join(tm.files.dir, "plain"),
		"-output-mode", "instant", "--", filepath.Join(tm.programs, "plain.cx")}
	if !slices.Equal(run.Args, want) {
		t.Errorf("the arguments are %q, want %q", run.Args, want)
	}
	if run.Memory != DefaultMemory {
		t.Errorf("the memory limit is %d, want the default %d", run.Memory,
			DefaultMemory)
	}
}

// TestAFileThatBeginsWithADashIsTheProgramAndNotAFlag: cx reads its flags
// up to "--", so a file named "-worker.cx" is the program.
func TestAFileThatBeginsWithADashIsTheProgramAndNotAFlag(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("dash", "-worker.cx"))
	tm.start("dash")

	args := tm.sys.runs[0].Args
	at := slices.Index(args, "--")
	if at < 0 || at+1 >= len(args) {
		t.Fatalf("the arguments are %q, want \"--\" before the program", args)
	}
	if want := filepath.Join(tm.programs, "-worker.cx"); args[at+1] != want {
		t.Errorf("after \"--\" is %q, want the program %q", args[at+1], want)
	}
}

// TestTheLimitOfInstancesHoldsForRunsAndAdds: a run is an instance like
// those of config.json, so MaxInstances holds for both, and a run that is
// replaced does not grow the number.
func TestTheLimitOfInstancesHoldsForRunsAndAdds(t *testing.T) {
	tm := newTestManager(t)
	for n := 0; n < MaxInstances-1; n++ {
		name := fmt.Sprintf("saved%02d", n)
		tm.add(tm.instance(name, name+".cx"))
	}
	// The run takes the last place.
	tm.instance("extra", "extra.cx")
	st, err := tm.m.Run(Instance{Name: "extra", File: "extra.cx"}.Filled())
	if err != nil {
		t.Fatalf("the run that takes the last place: %v", err)
	}
	if !st.Run || st.State != StateRunning || st.PID == 0 {
		t.Fatalf("the run is %+v, want it running", st)
	}

	before := tm.sys.started()
	tm.instance("onemore", "onemore.cx")
	if _, err := tm.m.Run(Instance{Name: "onemore", File: "onemore.cx"}.Filled()); !errors.Is(err, ErrTooMany) {
		t.Errorf("a run over the limit gave %v, want ErrTooMany", err)
	}
	if tm.sys.started() != before {
		t.Errorf("%d processes were started over the limit, want none",
			tm.sys.started()-before)
	}
	if _, err := tm.m.Status("onemore"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the run over the limit is in the manager: %v", err)
	}

	// The run that holds the last place can begin again: it is replaced.
	tm.sys.last().endByItself(Exit{})
	tm.isState("extra", StateExited)
	if _, err := tm.m.Run(Instance{Name: "extra", File: "extra.cx"}.Filled()); err != nil {
		t.Errorf("the run of the name that holds the last place: %v", err)
	}

	// A saved instance is refused over the limit too.
	tm.instance("added", "added.cx")
	if err := tm.m.Add(tm.instance("added", "added.cx")); !errors.Is(err, ErrTooMany) {
		t.Errorf("an add over the limit gave %v, want ErrTooMany", err)
	}
	if _, err := tm.m.Status("added"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the instance over the limit is in the manager: %v", err)
	}
}

func TestWhatIsWrongWithAProcessIsSaidWithTheInstance(t *testing.T) {
	tm := newTestManager(t)
	tm.sys.problem = "the process is in no job object of its own (access is denied), so ..."
	tm.add(tm.instance("worker", "worker.cx"))
	st := tm.start("worker")
	// It is no error of the start: the process runs, and is looked after.
	if st.State != StateRunning || st.Warning != tm.sys.problem {
		t.Errorf("the instance is %+v, want it running and with what is wrong said", st)
	}
	if !strings.Contains(tm.log.String(), tm.sys.problem) {
		t.Errorf("what is wrong is not in the log:\n%s", tm.log.String())
	}
}

func TestAStopAsksTheProcessToEndAndEndsItAfterTheTimeout(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	tm.start("worker")
	tree := tm.sys.last()

	// The stop is in a goroutine: while it waits, the instance is
	// "stopping", and its process is still said.
	stopped := make(chan error, 1)
	before := time.Now()
	go func() {
		_, err := tm.m.Stop("worker")
		stopped <- err
	}()
	tm.isState("worker", StateStopping)
	if st := tm.status("worker"); st.PID != tree.pid {
		t.Errorf("while it is stopping the instance is %+v, want the process said", st)
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	took := time.Since(before)

	// It did not end when it was asked, so it was killed when its time
	// was over.
	if tree.asked() != 1 || tree.killed() != 1 {
		t.Errorf("the process was asked %d times and killed %d times, want 1 and 1",
			tree.asked(), tree.killed())
	}
	if took < testStopTimeout || took > testStopTimeout+2*time.Second {
		t.Errorf("the stop took %v, want from %v up", took, testStopTimeout)
	}
	st := tm.status("worker")
	if st.State != StateStopped || st.PID != 0 || st.Error != nil {
		t.Errorf("after the stop the instance is %+v", st)
	}
	// What was opened for the process is closed.
	if closed, given := tm.files.closedLogs("worker"), tm.files.logsGiven("worker"); closed != 1 || given != 1 {
		t.Errorf("%d of %d logs of the instance are closed, want the one given closed",
			closed, given)
	}
	if _, err := tree.run.Stdin.Write([]byte("more")); err == nil {
		t.Error("the input of the process can still be written to")
	}

	// The stop of an instance that does not run is done at once, and the
	// process that ended is not asked again.
	if _, err := tm.m.Stop("worker"); err != nil {
		t.Errorf("stopping an instance that does not run: %v", err)
	}
	if tree.asked() != 1 {
		t.Errorf("the process that ended was asked again: %d times", tree.asked())
	}
}

func TestAProcessThatEndsWhenItIsAskedIsNotKilled(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	tm.start("worker")
	tree := tm.sys.last()
	tree.setPolite()

	before := time.Now()
	st, err := tm.m.Stop("worker")
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(before); took >= testStopTimeout {
		t.Errorf("the stop took %v: the process ended by itself, so it should not "+
			"have waited for %v", took, testStopTimeout)
	}
	if tree.asked() != 1 || tree.killed() != 0 {
		t.Errorf("the process was asked %d times and killed %d times, want 1 and 0",
			tree.asked(), tree.killed())
	}
	if st.State != StateStopped || st.PID != 0 {
		t.Errorf("after the stop the instance is %+v", st)
	}
}

func TestAProcessThatEndedByItselfIsExitedAndThePolicySaysWhatFollows(t *testing.T) {
	tests := []struct {
		name    string
		restart Restart
		exit    Exit
		again   bool // the policy starts it again
	}{
		{"never, ended well", RestartNever, Exit{}, false},
		{"never, with a code", RestartNever, Exit{Code: 3}, false},
		{"on-failure, ended well", RestartOnFailure, Exit{}, false},
		{"on-failure, with a code", RestartOnFailure, Exit{Code: 3}, true},
		{"on-failure, by a signal", RestartOnFailure,
			Exit{Code: -1, Signal: "killed"}, true},
		{"always, ended well", RestartAlways, Exit{}, true},
		{"always, with a code", RestartAlways, Exit{Code: 3}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tm := newTestManager(t)
			tm.add(tm.instance("worker", "worker.cx", func(i *Instance) {
				i.Restart = tt.restart
			}))
			tm.start("worker")
			tree := tm.sys.last()

			tree.endByItself(tt.exit)
			if !tt.again {
				st := tm.isState("worker", StateExited)
				if st.PID != 0 || st.Exit != tt.exit || st.Error != nil {
					t.Errorf("the instance is %+v, want exited %s with no process",
						st, tt.exit)
				}
				if st.EndedAt.IsZero() || st.EndedAt.Before(st.StartedAt) {
					t.Errorf("the instance ended at %v and started at %v",
						st.EndedAt, st.StartedAt)
				}
				// What was opened for the process is closed.
				if closed, given := tm.files.closedLogs("worker"), tm.files.logsGiven("worker"); closed != 1 || given != 1 {
					t.Errorf("%d of %d logs of the instance are closed, want the one given closed",
						closed, given)
				}
				nothingHappens()
				if tm.sys.started() != 1 {
					t.Fatalf("the process was started %d times, want once: the policy "+
						"is %q", tm.sys.started(), tt.restart)
				}
				if st := tm.status("worker"); st.Restarts != 0 || !st.RestartAt.IsZero() {
					t.Errorf("the instance is %+v, want no restart", st)
				}
				return
			}
			// It is started again after the wait of the policy, with another
			// process. What was opened for the first is closed.
			tm.isStateWhen("worker", StateRunning, func(st Status) bool {
				return st.PID != 0 && st.PID != tree.pid
			})
			// The log of the first is closed, and the second process has one
			// of its own.
			if closed, given := tm.files.closedLogs("worker"), tm.files.logsGiven("worker"); closed != 1 || given != 2 {
				t.Errorf("%d of %d logs of the instance are closed, want 1 of 2",
					closed, given)
			}
			second := tm.sys.tree(1)
			if second == nil || tm.sys.started() != 2 {
				t.Fatalf("the process was started %d times, want twice, the second with "+
					"another process", tm.sys.started())
			}
			st := tm.status("worker")
			if st.Restarts != 1 || !st.RestartAt.IsZero() || st.Exit != (Exit{}) ||
				st.Error != nil || !st.EndedAt.IsZero() {
				t.Errorf("the instance is %+v, want the second process running, with one "+
					"restart counted and nothing said of how the first ended", st)
			}
		})
	}
}

func TestAnInstanceThatWaitsForItsRestartSaysWhenItComes(t *testing.T) {
	tm := newTestManagerSlowRestarts(t)
	tm.add(tm.instance("worker", "worker.cx", always))
	tm.start("worker")
	tm.sys.last().endByItself(Exit{Code: 3})

	st := tm.isState("worker", StateExited)
	left := time.Until(st.RestartAt)
	if st.Restarts != 1 || left < slowRestart/2 || left > slowRestart {
		t.Errorf("the instance is %+v, want a restart in about %v (%v left)",
			st, slowRestart, left)
	}
	if st.PID != 0 {
		t.Errorf("the instance says process %d while none runs", st.PID)
	}
	// The manager does not start it again before the time: the stop by
	// hand cancels the wait.
	if _, err := tm.m.Stop("worker"); err != nil {
		t.Fatal(err)
	}
	nothingHappens()
	if tm.sys.started() != 1 {
		t.Errorf("the process was started %d times, want once", tm.sys.started())
	}
}

func TestAStartByHandDoesNotWaitForTheRestart(t *testing.T) {
	tm := newTestManagerSlowRestarts(t)
	tm.add(tm.instance("worker", "worker.cx", always))
	tm.start("worker")
	first := tm.sys.last()
	first.endByItself(Exit{Code: 3})
	tm.isState("worker", StateExited)

	// A start by hand comes while the restart waits.
	st := tm.start("worker")
	if st.State != StateRunning || st.PID == first.pid || !st.RestartAt.IsZero() {
		t.Errorf("the instance is %+v, want the process running at once", st)
	}
	// The wait that was going on does not start a third process.
	nothingHappens()
	if tm.sys.started() != 2 {
		t.Errorf("the process was started %d times, want twice", tm.sys.started())
	}
	tm.isState("worker", StateRunning)
}

func TestAStopByHandCancelsTheRestart(t *testing.T) {
	tm := newTestManagerSlowRestarts(t)
	tm.add(tm.instance("worker", "worker.cx", always))
	tm.start("worker")
	tm.sys.last().endByItself(Exit{Code: 3})
	tm.isState("worker", StateExited)

	st, err := tm.m.Stop("worker")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateExited || !st.RestartAt.IsZero() {
		t.Errorf("after the stop the instance is %+v, want exited with no restart", st)
	}
	nothingHappens()
	if tm.sys.started() != 1 {
		t.Errorf("the process was started %d times, want once: the stop by hand says "+
			"that no restart comes", tm.sys.started())
	}
}

func TestARestartStopsTheProcessAndStartsItAgain(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	tm.start("worker")
	first := tm.sys.last()

	st, err := tm.m.Restart("worker")
	if err != nil {
		t.Fatal(err)
	}
	if first.asked() != 1 || first.killed() != 1 {
		t.Errorf("the first process was asked %d times and killed %d times, want 1 and 1",
			first.asked(), first.killed())
	}
	if st.State != StateRunning || st.PID == first.pid || tm.sys.started() != 2 {
		t.Errorf("after the restart the instance is %+v, started %d times", st, tm.sys.started())
	}
	// An instance that does not run is only started.
	tm.sys.last().endByItself(Exit{Code: 3})
	tm.isState("worker", StateExited)
	st, err = tm.m.Restart("worker")
	if err != nil || st.State != StateRunning || tm.sys.started() != 3 {
		t.Errorf("the restart of an instance that ended: %+v, %v, started %d times",
			st, err, tm.sys.started())
	}
}

func TestTheWaitBeforeARestartDoublesAndBeginsAgainAfterALongRun(t *testing.T) {
	tm := newTestManager(t)
	inst := &instance{}
	// The process ran for less than restartRan each time: the wait
	// doubles, up to restartMax.
	for n, want := range []time.Duration{testRestartMin, 2 * testRestartMin,
		testRestartMax, testRestartMax, testRestartMax} {
		inst.startedAt = time.Now()
		if got := tm.m.backoff(inst); got != want {
			t.Errorf("restart %d waits %v, want %v", n+1, got, want)
		}
	}
	if inst.restarts != 5 {
		t.Errorf("the instance counts %d restarts, want 5", inst.restarts)
	}
	// The one before ran for restartRan or longer: it begins again.
	inst.startedAt = time.Now().Add(-testRestartRan)
	if got := tm.m.backoff(inst); got != testRestartMin || inst.restarts != 1 {
		t.Errorf("after a long run the restart waits %v and counts %d, want %v and 1",
			got, inst.restarts, testRestartMin)
	}
}

// TestAProcessThatEndsAgainAndAgainIsWaitedForLongerEachTime: through the
// manager, not through backoff alone.
func TestAProcessThatEndsAgainAndAgainIsWaitedForLongerEachTime(t *testing.T) {
	// The first wait is long enough to be seen. The instance is "exited"
	// for exactly as long as the wait lasts, and the test has to look in
	// that time: with 30 ms it failed in the run of a whole suite, where
	// other packages of tests run at the same time on a machine with two
	// processors (R6).
	const first, longest = 200 * time.Millisecond, 1600 * time.Millisecond
	tm := newTestManagerWith(t, testStopTimeout, first, longest, testRestartRan)
	tm.add(tm.instance("worker", "worker.cx", always))
	tm.start("worker")
	// The wait of a restart is known between two moments: it is not
	// shorter than from the end of the process to the restart, and not
	// longer than from the moment the test saw the end to the restart.
	// Between those moments lies the time the manager and the test took,
	// which is a tick of the clock on a busy machine: on Windows a sleep
	// of the test can take 16 ms, more than the first wait is long.
	type waited struct{ shortest, longest time.Duration }
	var waits []waited
	for n := 1; n <= 4; n++ {
		// The process of the round runs, and ends by itself. Then the
		// instance is exited: the count of restarts says which end it is.
		tm.isStateWhen("worker", StateRunning, func(st Status) bool {
			return st.Restarts == n-1
		})
		ended := time.Now()
		tm.sys.last().endByItself(Exit{Code: 3})
		st := tm.isStateWhen("worker", StateExited, func(st Status) bool {
			return st.Restarts == n
		})
		saw := time.Now()
		waits = append(waits, waited{st.RestartAt.Sub(saw), st.RestartAt.Sub(ended)})
	}
	// Each wait is about twice the one before, up to restartMax.
	for n, w := range waits {
		want := min(first<<n, longest)
		if w.shortest > want || w.longest < want {
			t.Errorf("restart %d comes between %v and %v after the end, want %v (all: %v)",
				n+1, w.shortest, w.longest, want, waits)
		}
	}
	// The instance is running again, or waits to, and counts four.
	tm.isStateWhen("worker", StateRunning, func(st Status) bool { return st.Restarts >= 4 })
}

func TestAProcessThatCannotBeStartedAgainIsNotTriedAgain(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx", always))
	tm.start("worker")
	tm.sys.failing(2, errors.New("cx is gone"))
	tm.sys.last().endByItself(Exit{Code: 3})

	st := tm.isState("worker", StateStopped)
	if st.Error == nil || !strings.Contains(st.Error.Error(), "cx is gone") {
		t.Errorf("the instance says %v, want the error of the start", st.Error)
	}
	if st.PID != 0 {
		t.Errorf("the instance is %+v, want no process", st)
	}
	// An administrator has to look: it is not tried again. The start that
	// failed was asked for, and gave no process.
	nothingHappens()
	if tm.sys.started() != 1 || len(tm.sys.runs) != 2 {
		t.Errorf("%d processes were started in %d tries, want one in two: the second "+
			"in vain", tm.sys.started(), len(tm.sys.runs))
	}
	// Until it is started again by hand, and cx is back.
	tm.sys.failing(0, nil)
	if st := tm.start("worker"); st.State != StateRunning || st.Error != nil {
		t.Errorf("after a start by hand the instance is %+v, want it running with no "+
			"error", st)
	}
}

func TestAStartThatFailsLeavesTheInstanceStoppedWithTheReason(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	gone := errors.New("the system could not start it: the disk is full")
	tm.sys.failing(0, gone)
	_, err := tm.m.Start("worker")
	if !errors.Is(err, gone) {
		t.Fatalf("Start gave %v, want the error of the system", err)
	}
	st := tm.status("worker")
	if st.State != StateStopped || st.PID != 0 || !errors.Is(st.Error, gone) {
		t.Errorf("the instance is %+v, want stopped with the error", st)
	}
	if info, err := os.Stat(filepath.Join(tm.files.dir, "worker")); err != nil || !info.IsDir() {
		t.Errorf("the folder of the instance was not made before the start: %v", err)
	}
	// Nothing is left open that the start made.
	if closed, given := tm.files.closedLogs("worker"), tm.files.logsGiven("worker"); closed != 1 || given != 1 {
		t.Errorf("%d of %d logs of the instance are closed, want the one given closed",
			closed, given)
	}
	// The next start works, and says so no more.
	tm.sys.failing(0, nil)
	if st := tm.start("worker"); st.State != StateRunning || st.Error != nil {
		t.Errorf("the instance is %+v, want it running with no error", st)
	}
}

func TestThreeInstancesRunWithAProcessEach(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("gamma", "gamma.cx"))
	tm.add(tm.instance("alpha", "alpha.cx"))
	tm.add(tm.instance("beta", "beta.cx"))
	for _, name := range []string{"gamma", "alpha", "beta"} {
		tm.start(name)
	}
	list := tm.m.List()
	// The list is by name, and says each with its state and its process.
	if got := names(list); !slices.Equal(got, []string{"alpha", "beta", "gamma"}) {
		t.Errorf("the list has %q, want alpha, beta and gamma", got)
	}
	pids := make(map[int]bool)
	for _, st := range list {
		if st.State != StateRunning || st.PID == 0 ||
			st.Instance.File != st.Instance.Name+".cx" {
			t.Errorf("the list says %+v, want %s running with a process", st,
				st.Instance.Name)
		}
		pids[st.PID] = true
	}
	if len(pids) != 3 {
		t.Errorf("the processes are %d, want one for each instance", len(pids))
	}
	// Each keeps its own log.
	fmt.Fprint(tm.sys.tree(0).run.Stdout, "of gamma\n")
	fmt.Fprint(tm.sys.tree(2).run.Stdout, "of beta\n")
	if log, err := tm.m.Logs("gamma", 10); err != nil || !slices.Equal(log, []string{"of gamma"}) {
		t.Errorf("the log of gamma is %q, %v", log, err)
	}
	if log, err := tm.m.Logs("alpha", 10); err != nil || len(log) != 0 || log == nil {
		t.Errorf("the log of alpha is %#v, %v, want an empty list", log, err)
	}
}

func TestWhatAProcessPrintsIsInTheLogOfItsInstance(t *testing.T) {
	tm := newTestManager(t)
	tm.sys.output = "a line\nanother line\n"
	tm.add(tm.instance("talker", "talker.cx"))
	tm.start("talker")

	// The last lines, the last line last.
	log, err := tm.m.Logs("talker", 1)
	if err != nil || !slices.Equal(log, []string{"another line"}) {
		t.Errorf("the last line of the log is %q, %v", log, err)
	}
	if log, err = tm.m.Logs("talker", 50); err != nil ||
		!slices.Equal(log, []string{"a line", "another line"}) {
		t.Errorf("the log is %q, %v", log, err)
	}
	if _, err = tm.m.Logs("talker", 0); err == nil {
		t.Error("no line is asked for, and there is no error")
	}
}

func TestAnInstanceThatDoesNotRunHasNoLogAndNoError(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("quiet", "quiet.cx"))
	log, err := tm.m.Logs("quiet", 10)
	if err != nil || log == nil || len(log) != 0 {
		t.Errorf("the log of an instance that never ran is %#v, %v, want an empty list",
			log, err)
	}
}

func TestAProgramThatIsNotInTheFolderOfTheCXProgramsIsRefused(t *testing.T) {
	tm := newTestManager(t)
	tm.add(Instance{Name: "nowhere", File: "nowhere.cx"}.Filled())
	_, err := tm.m.Start("nowhere")
	if err == nil || !strings.Contains(err.Error(),
		"nowhere.cx is not in the folder of the CX programs") {
		t.Errorf("Start gave %v, want that the file is not in the folder", err)
	}
	if st := tm.status("nowhere"); st.State != StateStopped {
		t.Errorf("the instance is %+v, want stopped", st)
	}
	if tm.sys.started() != 0 {
		t.Errorf("a process was started for a program that is not there")
	}
}

func TestALinkThatLeadsOutOfTheFolderOfTheCXProgramsIsRefused(t *testing.T) {
	tm := newTestManager(t)
	outside := filepath.Join(t.TempDir(), "outside.cx")
	if err := os.WriteFile(outside, []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := os.Symlink(outside, filepath.Join(tm.programs, "link.cx"))
	if err != nil {
		t.Skipf("a link cannot be made on this system: %v", err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(tm.programs, "jobs")); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, file string }{
		{"linked", "link.cx"}, {"linked-jobs", "jobs/outside.cx"},
	} {
		tm.add(tm.instance(tt.name, tt.file))
		_, err := tm.m.Start(tt.name)
		if err == nil ||
			!strings.Contains(err.Error(), "cannot be taken from the folder of the CX programs") {
			t.Errorf("%s: Start gave %v, want that it cannot be taken from the folder",
				tt.file, err)
		}
	}
	if tm.sys.started() != 0 {
		t.Errorf("%d processes were started for links that lead out of the folder",
			tm.sys.started())
	}
}

// TestAProgramThatIsChangedWhileItIsStartedIsNotRun is S4-10. The manager
// looks at the program in the folder, and cx opens its path a moment
// later. What is put in its place in between is not run: the manager keeps
// the file open, and looks at the path once more immediately before it
// starts cx. The test makes the change when the manager opens the log,
// which is after it took the program.
func TestAProgramThatIsChangedWhileItIsStartedIsNotRun(t *testing.T) {
	if err := os.Symlink("nothing", filepath.Join(t.TempDir(), "link")); err != nil {
		t.Skipf("a link cannot be made on this system: %v", err)
	}
	const source = "package main\n"
	// put moves what is at path out of the way and puts the link in its
	// place. A file that is open can be renamed on every system we build
	// for; a folder that holds an open file cannot on Windows.
	link := func(to, path string) error {
		if err := os.Rename(path, path+".before"); err != nil {
			return err
		}
		return os.Symlink(to, path)
	}
	tests := []struct {
		name, file string
		// leadsOut says that what is there after the change is a link out
		// of the folder: a start after it is refused too.
		leadsOut bool
		change   func(programs, outside string) error
	}{
		{"a-link-to-a-file", "prog.cx", true, func(programs, outside string) error {
			return link(filepath.Join(outside, "prog.cx"), filepath.Join(programs, "prog.cx"))
		}},
		{"a-link-to-a-folder", "jobs/prog.cx", true, func(programs, outside string) error {
			return link(outside, filepath.Join(programs, "jobs"))
		}},
		{"another-file", "prog.cx", false, func(programs, _ string) error {
			path := filepath.Join(programs, "prog.cx")
			if err := os.Rename(path, path+".before"); err != nil {
				return err
			}
			return os.WriteFile(path, []byte(source), 0o600)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tm := newTestManager(t)
			outside := t.TempDir()
			for _, dir := range []string{tm.programs, outside} {
				path := filepath.Join(dir, filepath.FromSlash(tt.file))
				if dir == outside {
					path = filepath.Join(dir, "prog.cx")
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			tm.add(tm.instance(tt.name, tt.file))

			var changed error
			tm.files.whenLogOpens = func() { changed = tt.change(tm.programs, outside) }
			_, err := tm.m.Start(tt.name)
			tm.files.whenLogOpens = nil
			if changed != nil {
				// Windows does not let a folder be renamed while a file in
				// it is open, and the manager holds the program open: the
				// change cannot be made at all, and the program that was
				// looked at is the one that runs.
				if runtime.GOOS != "windows" {
					t.Fatalf("the change could not be made: %v", changed)
				}
				t.Logf("the system refused the change while the manager held the "+
					"program open: %v", changed)
				if err != nil || tm.sys.started() != 1 {
					t.Errorf("Start gave %v and %d processes, want the program that "+
						"was looked at started", err, tm.sys.started())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "was changed for another file, or for a link") {
				t.Fatalf("Start gave %v, want that the program was changed while "+
					"the instance was being started", err)
			}
			if tm.sys.started() != 0 {
				t.Errorf("%d processes were started with a program that was changed",
					tm.sys.started())
			}
			if st := tm.status(tt.name); st.State != StateStopped || st.Error == nil {
				t.Errorf("the instance is %+v, want stopped, with the reason", st)
			}
			if given, closed := tm.files.logsGiven(tt.name), tm.files.closedLogs(tt.name); given != 1 || closed != 1 {
				t.Errorf("%d logs were opened and %d closed, want 1 and 1: nothing "+
					"stays open after a start that was refused", given, closed)
			}

			// And a start after it takes what is there now: a link out of
			// the folder is refused when it is looked at, and another file
			// in the folder is run.
			_, err = tm.m.Start(tt.name)
			switch {
			case tt.leadsOut:
				if err == nil || !strings.Contains(err.Error(),
					"cannot be taken from the folder of the CX programs") || tm.sys.started() != 0 {
					t.Errorf("the start after it gave %v and %d processes, want the "+
						"link refused", err, tm.sys.started())
				}
			case err != nil || tm.sys.started() != 1:
				t.Errorf("the start after it gave %v and %d processes, want the "+
					"file that is in the folder now started", err, tm.sys.started())
			}
		})
	}
}

func TestAFolderIsNotAProgram(t *testing.T) {
	tm := newTestManager(t)
	if err := os.Mkdir(filepath.Join(tm.programs, "folder.cx"), 0o700); err != nil {
		t.Fatal(err)
	}
	tm.add(Instance{Name: "folder", File: "folder.cx"}.Filled())
	_, err := tm.m.Start("folder")
	if err == nil || !strings.Contains(err.Error(), "is not a file") {
		t.Errorf("Start gave %v, want that it is not a file", err)
	}
}

func TestWhenCXIsNotThereTheInstanceSaysSo(t *testing.T) {
	programs := t.TempDir()
	if err := os.WriteFile(filepath.Join(programs, "worker.cx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	def := Instance{Name: "worker", File: "worker.cx"}.Filled()
	tests := []struct {
		name     string
		opts     Options
		notThere string // is in the error
	}{
		{"no cx program", Options{Programs: programs, System: &fakeSystem{}},
			"it was not told where cx is"},
		{"no system", Options{Program: programs}, "it was not told where cx is"},
		{"a cx program that is not there",
			Options{Program: filepath.Join(programs, "cx"), Programs: programs,
				System: &fakeSystem{}},
			"the cx program is not next to the program of the server"},
	}
	for _, tt := range tests {
		files := &testFiles{dir: t.TempDir(), logs: make(map[string][]*testLog)}
		tt.opts.Files = files
		tt.opts.Logger = log.New(io.Discard, "", 0)
		m, err := New(tt.opts)
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if err := m.Add(def); err != nil {
			t.Fatal(err)
		}
		_, err = m.Start("worker")
		if err == nil || !strings.Contains(err.Error(), tt.notThere) {
			t.Errorf("%s: Start gave %v, want %q in it", tt.name, err, tt.notThere)
		}
		if st, _ := m.Status("worker"); st.State != StateStopped || st.Error == nil {
			t.Errorf("%s: the instance is %+v, want stopped with the error", tt.name, st)
		}
	}
}

func TestALogThatCannotBeOpenedKeepsTheInstanceFromStarting(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	tm.files.refuseLog = true
	_, err := tm.m.Start("worker")
	if err == nil || !strings.Contains(err.Error(), "opening the log of the instance") {
		t.Errorf("Start gave %v, want that the log cannot be opened", err)
	}
	if tm.sys.started() != 0 {
		t.Errorf("%d processes were started without a log", tm.sys.started())
	}
}

func TestAnInstanceThatCannotBeUsedIsRefusedAsConfigJSONRefusesIt(t *testing.T) {
	tm := newTestManager(t)
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s gave %v, want an error that says what is invalid", what, err)
		}
	}
	refused("add", tm.m.Add(tm.instance("Bad Name", "worker.cx")))
	refused("add, a file that leads out", tm.m.Add(tm.instance("worker", "../worker.cx")))
	refused("set", tm.m.SetInstances([]Instance{
		Instance{Name: "worker", File: "worker.cx", Restart: "sometimes"}.Filled()}))
	_, err := tm.m.Run(Instance{Name: "run", File: "worker.cx"}.Filled())
	refused("a run with the name run", err)
	_, err = tm.m.Run(Instance{Name: "x", File: "../worker.cx"}.Filled())
	refused("a run of a file that leads out", err)
	if list := tm.m.List(); len(list) != 0 {
		t.Errorf("the manager has %q, want nothing", names(list))
	}
}

func TestAddRefusesANameThatAnInstanceHasAndRemoveNeedsItStopped(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	err := tm.m.Add(tm.instance("worker", "other.cx"))
	if !errors.Is(err, ErrThere) {
		t.Errorf("adding an instance twice gave %v, want ErrThere", err)
	}
	if tm.m.List()[0].Instance.File != "worker.cx" {
		t.Error("the instance that was there was changed")
	}

	tm.start("worker")
	if err := tm.m.Remove("worker"); !errors.Is(err, ErrRunning) {
		t.Errorf("removing a running instance gave %v, want ErrRunning", err)
	}
	if _, err := tm.m.Stop("worker"); err != nil {
		t.Fatal(err)
	}
	if err := tm.m.Remove("worker"); err != nil {
		t.Fatalf("removing a stopped instance: %v", err)
	}
	if err := tm.m.Remove("worker"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing it twice gave %v, want ErrNotFound", err)
	}
	// Its log stays where it is.
	if _, err := os.Stat(filepath.Join(tm.files.dir, "worker.log")); err != nil {
		t.Errorf("the log of the instance is gone after the remove: %v", err)
	}
}

func TestReplaceChangesAnInstanceThatDoesNotRunAndKeepsItsLog(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	other := tm.instance("worker", "worker.cx")
	other.Args = []string{"10.0.0.1", "80"}

	tm.start("worker")
	if err := tm.m.Replace(other); !errors.Is(err, ErrRunning) {
		t.Errorf("replacing a running instance gave %v, want ErrRunning", err)
	}
	if _, err := tm.m.Stop("worker"); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(tm.files.dir, "worker.log")
	before, err := os.Stat(log)
	if err != nil {
		t.Fatal(err)
	}
	bad := other
	bad.File = "../worker.cx"
	if err := tm.m.Replace(bad); err == nil {
		t.Error("an instance with a file outside of the folder was taken")
	}
	if err := tm.m.Replace(other); err != nil {
		t.Fatal(err)
	}
	if got := tm.m.List()[0].Instance.Args; !slices.Equal(got, other.Args) {
		t.Errorf("the arguments are %q, want %q", got, other.Args)
	}
	if after, err := os.Stat(log); err != nil || !os.SameFile(before, after) {
		t.Errorf("the log is another one after the replace: %v", err)
	}
	if err := tm.m.Replace(tm.instance("nobody", "worker.cx")); !errors.Is(err, ErrNotFound) {
		t.Errorf("replacing one that is not there gave %v, want ErrNotFound", err)
	}
}

// TestAddingARemovedNameStartsWithAFreshSandboxAndLog verifies S4-09:
// removing an instance leaves its log and sandbox on disk, and adding a
// new definition with the same name cleans both so the new instance does
// not inherit old files or logs.
func TestAddingARemovedNameStartsWithAFreshSandboxAndLog(t *testing.T) {
	tm := newTestManager(t)
	tm.sys.output = "from the old instance\n"
	tm.add(tm.instance("worker", "worker.cx"))
	tm.start("worker")
	dir := filepath.Join(tm.files.dir, "worker")
	if err := os.WriteFile(filepath.Join(dir, "old.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tm.m.Stop("worker"); err != nil {
		t.Fatal(err)
	}
	if err := tm.m.Remove("worker"); err != nil {
		t.Fatal(err)
	}
	// After remove, the old log and file still exist on disk.
	if _, err := os.Stat(filepath.Join(dir, "old.txt")); err != nil {
		t.Fatalf("old sandbox file missing after remove: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tm.files.dir, "worker.log")); err != nil {
		t.Fatalf("old log missing after remove: %v", err)
	}

	// Adding a new definition with the same name wipes both.
	tm.sys.output = "from the new instance\n"
	tm.add(tm.instance("worker", "other.cx"))
	if _, err := os.Stat(filepath.Join(dir, "old.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("old sandbox file survived re-adding worker: %v", err)
	}
	if log, err := tm.m.Logs("worker", 10); err != nil || len(log) != 0 {
		t.Errorf("old log survived re-adding worker: %q, %v", log, err)
	}
	tm.start("worker")
	if log, err := tm.m.Logs("worker", 10); err != nil || !slices.Equal(log, []string{"from the new instance"}) {
		t.Errorf("log after fresh start is %q, %v", log, err)
	}
}

func TestRemoveOfAnInstanceThatWaitsToBeStartedAgainEndsItsWait(t *testing.T) {
	tm := newTestManagerSlowRestarts(t)
	tm.add(tm.instance("worker", "worker.cx", always))
	tm.start("worker")
	tm.sys.last().endByItself(Exit{Code: 3})
	tm.isState("worker", StateExited)
	if err := tm.m.Remove("worker"); err != nil {
		t.Fatal(err)
	}
	nothingHappens()
	if tm.sys.started() != 1 {
		t.Errorf("the process was started %d times, want once: the instance is gone",
			tm.sys.started())
	}
}

func TestSetInstancesRefusesToReplaceWhatRuns(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	tm.start("worker")
	err := tm.m.SetInstances(nil)
	if !errors.Is(err, ErrRunning) {
		t.Errorf("SetInstances gave %v while an instance runs, want ErrRunning", err)
	}
	tm.sys.last().endByItself(Exit{Code: 3})
	tm.isState("worker", StateExited)
	if err := tm.m.SetInstances(nil); err != nil {
		t.Fatal(err)
	}
	if list := tm.m.List(); len(list) != 0 {
		t.Errorf("the manager has %q, want nothing", names(list))
	}
}

func TestARunIsNamedAfterItsFileAndIsNotSaved(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("saved", "saved.cx"))
	tm.instance("once", "once.cx") // its file, which the run needs

	// A run does not take the name of a saved instance.
	_, err := tm.m.Run(Instance{Name: "saved", File: "saved.cx"}.Filled())
	if !errors.Is(err, ErrThere) {
		t.Errorf("a run with the name of a saved instance gave %v, want ErrThere", err)
	}
	st, err := tm.m.Run(Instance{Name: "once", File: "once.cx",
		Args: []string{"x"}, Memory: 128 << 20}.Filled())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Run || st.State != StateRunning || st.Restarts != 0 ||
		st.Instance.Restart != RestartNever || st.Instance.Autostart {
		t.Errorf("the run is %+v, want a run that runs, with no restart and no autostart",
			st)
	}
	first := tm.sys.last()
	if run := tm.sys.runs[0]; run.Memory != 128<<20 || !slices.Equal(run.Args[len(run.Args)-2:],
		[]string{filepath.Join(tm.programs, "once.cx"), "++x"}) {
		t.Errorf("the run is started as %q", run.Args)
	}
	if got := names(tm.m.List()); !slices.Equal(got, []string{"once", "saved"}) {
		t.Errorf("the list has %q", got)
	}
	if st := tm.status("saved"); st.State != StateStopped {
		t.Errorf("the saved instance is %+v, want untouched", st)
	}

	// While it runs, it is not started again.
	_, err = tm.m.Run(Instance{Name: "once", File: "once.cx"}.Filled())
	if !errors.Is(err, ErrRunning) {
		t.Errorf("a run again while it runs gave %v, want ErrRunning", err)
	}
	first.endByItself(Exit{Code: 3})
	tm.isState("once", StateExited)

	// Ended, it is replaced: the log and the folder of the one before go,
	// so that the program starts as it did the first time.
	dir := filepath.Join(tm.files.dir, "once")
	if err := os.WriteFile(filepath.Join(dir, "what it made.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = tm.m.Run(Instance{Name: "once", File: "once.cx"}.Filled())
	if err != nil {
		t.Fatal(err)
	}
	second := tm.sys.last()
	if st.State != StateRunning || st.PID != second.pid || second.pid == first.pid ||
		st.Restarts != 0 || st.Exit != (Exit{}) {
		t.Errorf("the new run is %+v, want it running, with a process of its own and "+
			"nothing said of the one before", st)
	}
	if !slices.Equal(tm.files.removed, []string{"saved", "once", "once"}) {
		t.Errorf("the logs taken away are %q, want saved and the two runs of once", tm.files.removed)
	}
	if _, err := os.Stat(filepath.Join(dir, "what it made.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("what the run before made is still there: %v", err)
	}
}

func TestCloseStopsEveryInstanceAndEndsEveryGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()
	tm := newTestManagerSlowRestarts(t)
	for _, name := range []string{"one", "two", "three"} {
		tm.add(tm.instance(name, name+".cx", always))
		tm.start(name)
	}
	trees := []*fakeTree{tm.sys.tree(0), tm.sys.tree(1), tm.sys.tree(2)}
	// One ended by itself and waits to be started again.
	trees[0].endByItself(Exit{Code: 3})
	tm.isStateWhen("one", StateExited, func(st Status) bool {
		return !st.RestartAt.IsZero()
	})

	started := time.Now()
	if err := tm.m.Close(); err != nil {
		t.Fatal(err)
	}
	// All at once: about one stop timeout, and not two.
	if took := time.Since(started); took >= 2*testStopTimeout {
		t.Errorf("Close took %v, want about one stop timeout (%v)", took, testStopTimeout)
	}
	for n, tree := range trees {
		asks, kills := tree.asked(), tree.killed()
		// The first process ended by itself: it was not asked any more.
		if want := []int{0, 1, 1}[n]; asks != want {
			t.Errorf("process %d was asked %d times, want %d", n, asks, want)
		}
		if n > 0 && kills != 1 {
			t.Errorf("process %d was killed %d times, want once", n, kills)
		}
	}
	for _, st := range tm.m.List() {
		want := StateStopped
		if st.Instance.Name == "one" {
			want = StateExited // it ended by itself, and its restart was cancelled
		}
		if st.State != want || st.PID != 0 {
			t.Errorf("%s is %+v, want %s with no process", st.Instance.Name, st, want)
		}
	}
	// Nothing is started any more, and no goroutine is left (rule C3).
	if _, err := tm.m.Start("two"); !errors.Is(err, ErrClosed) {
		t.Errorf("Start after Close gave %v, want ErrClosed", err)
	}
	if err := tm.m.Add(tm.instance("four", "four.cx")); !errors.Is(err, ErrClosed) {
		t.Errorf("Add after Close gave %v, want ErrClosed", err)
	}
	if _, err := tm.m.Run(Instance{Name: "five", File: "five.cx"}.Filled()); !errors.Is(err, ErrClosed) {
		t.Errorf("Run after Close gave %v, want ErrClosed", err)
	}
	nothingHappens()
	if tm.sys.started() != 3 {
		t.Errorf("after Close %d processes were started in all, want 3", tm.sys.started())
	}
	waitFor(t, "the goroutines of the manager to end", func() bool {
		return runtime.NumGoroutine() <= before
	})
	// Closing again changes nothing.
	if err := tm.m.Close(); err != nil {
		t.Errorf("closing the manager again: %v", err)
	}
}

func TestNewRefusesWhatCannotBeUsed(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("New made a manager with nothing to keep the instances in")
	}
	files := &testFiles{dir: t.TempDir(), logs: make(map[string][]*testLog)}
	bad := Options{Files: files, StopTimeout: testStopTimeout, RestartMin: testRestartMin,
		RestartMax: testRestartMax, RestartRan: testRestartRan}
	for _, tt := range []struct {
		name string
		set  func(*Options)
	}{
		{"a negative stop timeout", func(o *Options) { o.StopTimeout = -time.Second }},
		{"a longest wait below the first", func(o *Options) { o.RestartMax = testRestartMin / 2 }},
		{"a negative long run", func(o *Options) { o.RestartRan = -time.Second }},
	} {
		opts := bad
		tt.set(&opts)
		if _, err := New(opts); err == nil {
			t.Errorf("%s: New made a manager", tt.name)
		}
	}
	// Left out, the times are those of a server.
	m, err := New(Options{Files: files})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.stopTimeout != StopTimeout || m.restartMin != restartMin ||
		m.restartMax != restartMax || m.restartRan != restartRan {
		t.Errorf("the times are %v, %v, %v and %v, want %v, %v, %v and %v",
			m.stopTimeout, m.restartMin, m.restartMax, m.restartRan,
			StopTimeout, restartMin, restartMax, restartRan)
	}
}
