package cxmgr

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The events (docs/design/CX-and-the-tunnel.md, section 4): what a process
// is told on its standard input.
//
// The processes of these tests are real ones, as the lines go through a
// real pipe: the test binary itself, which reads its input as a program
// would (TestMain). The system that starts them is of this file, and of
// the standard library: the manager imports nothing else (rule C2).

// helperEnv says to the test binary that it is the process of an
// instance, and what it does with its input. askEnv has the commands that
// a process which asks prints, with "|" between them.
const (
	helperEnv = "TUNTAP_CXMGR_TEST_PROCESS"
	askEnv    = "TUNTAP_CXMGR_TEST_ASK"
)

func TestMain(m *testing.M) {
	switch os.Getenv(helperEnv) {
	case "":
		os.Exit(m.Run())
	case "deaf":
		// It never reads its input, and ends when it is killed.
		time.Sleep(time.Hour)
		os.Exit(7)
	case "late":
		// It begins to read when the file "read" is in its folder.
		for {
			if _, err := os.Stat("read"); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	case "ask":
		// It asks the server each command of askEnv, one after another,
		// and prints what it reads in between.
		lines := bufio.NewScanner(os.Stdin)
		for _, command := range strings.Split(os.Getenv(askEnv), "|") {
			fmt.Println(CommandPrefix + command)
			if !lines.Scan() {
				fmt.Println("the input ended before the answer")
				os.Exit(3)
			}
			fmt.Println("answer: " + lines.Text())
		}
		fmt.Println("asked all")
	}
	// It prints every line that it reads, and ends with its input.
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		fmt.Println("read: " + lines.Text())
	}
	fmt.Println("the input ended")
	os.Exit(0)
}

// procSystem starts the test binary as the process of an instance.
type procSystem struct {
	how string // what the process does with its input
	ask string // the commands it asks, for "ask"
}

func (s procSystem) Start(run Run) (Tree, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), helperEnv+"="+s.how, askEnv+"="+s.ask)
	cmd.Dir = run.Dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = run.Stdin, run.Stdout, run.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &procTree{cmd: cmd}, nil
}

type procTree struct {
	cmd *exec.Cmd
}

func (t *procTree) PID() int        { return t.cmd.Process.Pid }
func (t *procTree) Problem() string { return "" }
func (t *procTree) Ask() error      { return nil } // the end of its input says it

// Kill ends the process. For one that has ended there is nothing to do,
// and that is no error, as in the service (cxTree of internal/svc). Wait
// may still be writing the last output of such a process to a slow disk.
// Go says of it os.ErrProcessDone, and on Windows syscall.EINVAL.
func (t *procTree) Kill() error {
	err := t.cmd.Process.Kill()
	if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.EINVAL) {
		return nil
	}
	return err
}

func (t *procTree) Wait() Exit {
	if err := t.cmd.Wait(); err != nil {
		if code := t.cmd.ProcessState.ExitCode(); code >= 0 {
			return Exit{Code: code}
		}
		return Exit{Code: -1, Signal: "killed"}
	}
	return Exit{}
}

// newProcManager is a manager of a test whose processes are real: each
// does with its input what how says.
func newProcManager(t testing.TB, how string) *testManager {
	t.Helper()
	return newProcManagerWith(t, procSystem{how: how}, nil)
}

// newProcManagerWith is newProcManager with the system, and with what
// answers the commands of the processes.
func newProcManagerWith(t testing.TB, system procSystem, control func(Command) string) *testManager {
	t.Helper()
	tm := newTestManager(t)
	m, err := New(Options{
		Program:     tm.program,
		Programs:    tm.programs,
		Files:       tm.files,
		System:      system,
		Control:     control,
		Logger:      log.New(&tm.log, "", 0),
		StopTimeout: 2 * time.Second, // a real process needs a moment to end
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

// TestAProcessOfATestThatEndedIsKilledWithoutAnError: the kill of a
// process that has ended is no error, as it is none in the service.
func TestAProcessOfATestThatEndedIsKilledWithoutAnError(t *testing.T) {
	tree, err := procSystem{how: "echo"}.Start(Run{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if exit := tree.Wait(); exit != (Exit{}) {
		t.Fatalf("the process ended with %+v; want the code 0", exit)
	}
	if err := tree.Kill(); err != nil {
		t.Errorf("the kill of a process that has ended: %v", err)
	}
}

// toldOf names the events of an instance.
func toldOf(kinds ...string) func(*Instance) {
	return func(i *Instance) { i.Events = kinds }
}

// read is what the process of the instance read so far, line by line, as
// its log has it.
func (tm *testManager) read(name string) []string {
	tm.t.Helper()
	lines, err := tm.files.TailLog(name, 1<<20)
	if err != nil {
		tm.t.Fatal(err)
	}
	var out []string
	for _, line := range lines {
		if text, ok := strings.CutPrefix(line, "read: "); ok {
			out = append(out, text)
		}
	}
	return out
}

// hasRead waits until the process of the instance read exactly these
// lines, and fails the test with what it read when it does not come.
func (tm *testManager) hasRead(name string, want ...string) {
	tm.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !slices.Equal(tm.read(name), want) {
		if time.Now().After(deadline) {
			tm.t.Fatalf("%s read\n %q\nwant\n %q", name, tm.read(name), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func ev(kind, line string) Event { return Event{Kind: kind, Line: line} }

// all are the kinds, as the engine gets them from EventKinds.
var all = []string{EventTunnel, EventConns}

// TestAProcessIsToldTheEventsOfItsKinds: a process reads first how things
// are, and then what changed, each line of a kind that its instance names
// and no other. An instance that names none is told nothing.
func TestAProcessIsToldTheEventsOfItsKinds(t *testing.T) {
	tm := newProcManager(t, "echo")
	tm.add(tm.instance("watch", "watch.cx", toldOf(EventTunnel)))
	tm.add(tm.instance("table", "table.cx", toldOf(EventConns)))
	tm.add(tm.instance("plain", "plain.cx"))
	if got := tm.m.EventKinds(); len(got) != 0 {
		t.Fatalf("with no process the kinds are %q, want none: nothing is looked at", got)
	}
	for _, name := range []string{"watch", "table", "plain"} {
		tm.start(name)
	}
	if got := tm.m.EventKinds(); !slices.Equal(got, all) {
		t.Fatalf("the kinds are %q, want %q", got, all)
	}

	state := []Event{
		ev(EventTunnel, "event tunnel up"),
	}
	conn := "allow in tcp 10.10.0.2 51691 10.10.0.1 7007"
	// The first time, each process is told how things are. What changed
	// is of before it was there.
	tm.m.Events(all, state, []Event{ev(EventConns, "event conn open "+conn)})
	tm.hasRead("watch", "event tunnel up")
	// After that, what changed.
	tm.m.Events(all, []Event{ev(EventTunnel, "event tunnel down")}, []Event{
		ev(EventTunnel, "event tunnel down"),
		ev(EventConns, "event conn close "+conn),
	})
	tm.hasRead("watch", "event tunnel up", "event tunnel down")
	tm.hasRead("table", "event conn close "+conn)

	// A process that is started again is told how things are, as the
	// first one was.
	if _, err := tm.m.Restart("watch"); err != nil {
		t.Fatal(err)
	}
	tm.m.Events(all, []Event{ev(EventTunnel, "event tunnel down")},
		[]Event{ev(EventConns, "event conn close "+conn)})
	tm.hasRead("watch", "event tunnel up", "event tunnel down", "event tunnel down")

	// A line that is no line is told to nobody, and said.
	tm.m.Events(all, nil, []Event{
		ev(EventTunnel, "event tunnel up\nevent tunnel down"),
		ev(EventTunnel, "event "+strings.Repeat("x", MaxLine)),
		ev(EventTunnel, ""),
		ev(EventTunnel, "event tunnel up"),
	})
	tm.hasRead("watch", "event tunnel up", "event tunnel down", "event tunnel down",
		"event tunnel up")
	if said := strings.Count(tm.log.String(), "is no line of at most 512 bytes"); said != 3 {
		t.Errorf("the log says %d times that an event is no line, want 3:\n%s", said, tm.log.String())
	}

	// Nothing came to the instance that names no kind, and its process
	// has no queue.
	if got := tm.read("plain"); len(got) != 0 {
		t.Errorf("the instance without events read %q", got)
	}
	// When the processes are stopped, nothing is looked at any more.
	for _, name := range []string{"watch", "table"} {
		if _, err := tm.m.Stop(name); err != nil {
			t.Fatal(err)
		}
	}
	if got := tm.m.EventKinds(); len(got) != 0 {
		t.Errorf("after the stops the kinds are %q, want none", got)
	}
	// A stop is the end of the input, and the program saw it.
	if lines, _ := tm.files.TailLog("watch", 5); !slices.Contains(lines, "the input ended") {
		t.Errorf("the log of watch does not say that the input ended: %q", lines)
	}
}

// TestAProcessIsToldHowThingsAreOnlyWhenAllOfItWasLookedAt: a process
// that was started after the kinds were asked for may name one that was
// not looked at. What it reads first is whole, so it waits for the next
// time.
func TestAProcessIsToldHowThingsAreOnlyWhenAllOfItWasLookedAt(t *testing.T) {
	tm := newProcManager(t, "echo")
	tm.add(tm.instance("late", "late.cx", toldOf(EventTunnel, EventConns)))
	tm.start("late")

	tunnel := ev(EventTunnel, "event tunnel up")
	conn := ev(EventConns, "event conn open allow in tcp 10.10.0.2 51691 10.10.0.1 7007")
	// Only the tunnel was looked at: before this process was there.
	tm.m.Events([]string{EventTunnel}, []Event{tunnel}, []Event{tunnel})
	time.Sleep(100 * time.Millisecond)
	if got := tm.read("late"); len(got) != 0 {
		t.Fatalf("the process read %q of a look that had no connections, want nothing yet", got)
	}
	tm.m.Events([]string{EventTunnel, EventConns}, []Event{tunnel, conn}, nil)
	tm.hasRead("late", "event tunnel up", "event conn open allow in tcp 10.10.0.2 51691 10.10.0.1 7007")
}

// TestTheQueueOfAProcessNeverWaitsAndSaysWhatWasLost: a full queue drops
// the line and counts it, and the count goes in front of the next line
// that fits.
func TestTheQueueOfAProcessNeverWaitsAndSaysWhatWasLost(t *testing.T) {
	in := newInput()
	for n := 0; n < queueLines+10; n++ {
		in.event("event " + strconv.Itoa(n)) // never waits: nobody reads
	}
	if len(in.events) != queueLines || in.lost != 10 {
		t.Fatalf("the queue has %d lines and %d are lost, want %d and 10",
			len(in.events), in.lost, queueLines)
	}
	// Room for one line is not enough: the count needs a line too.
	if got := <-in.events; got != "event 0" {
		t.Fatalf("the first line is %q", got)
	}
	in.event("event a")
	if len(in.events) != queueLines-1 || in.lost != 11 {
		t.Fatalf("with room for one line the queue has %d lines and %d are lost, "+
			"want %d and 11", len(in.events), in.lost, queueLines-1)
	}
	<-in.events
	in.event("event b")
	if in.lost != 0 {
		t.Fatalf("%d lines are still counted as lost after the count was said", in.lost)
	}
	var got []string
	for len(in.events) > 0 {
		got = append(got, <-in.events)
	}
	if n := len(got); n != queueLines || got[0] != "event 2" ||
		got[n-2] != "event lost 11" || got[n-1] != "event b" {
		t.Errorf("the queue had %d lines, from %q to %q and %q; want %d, from "+
			"\"event 2\" to \"event lost 11\" and \"event b\"", n, got[0], got[n-2], got[n-1], queueLines)
	}
	// After the end nothing is taken, and the end may be said again.
	in.end()
	in.end()
	in.event("event c")
	in.answer("ok")
	if len(in.events) != 0 || len(in.answers) != 0 {
		t.Error("a line was taken after the end")
	}
}

// TestAProgramThatDoesNotReadKeepsNobodyWaiting: the server never waits
// for a program. Its lines are dropped, its stop is a stop like every
// other, and no goroutine is left (rule C3).
func TestAProgramThatDoesNotReadKeepsNobodyWaiting(t *testing.T) {
	before := runtime.NumGoroutine()
	tm := newProcManager(t, "deaf")
	tm.add(tm.instance("deaf", "deaf.cx", toldOf(EventTunnel)))
	tm.start("deaf")

	line := ev(EventTunnel, "event tunnel up, and some more words to fill the pipe with")
	tell := func(lines int) {
		for n := 0; n < lines; n++ {
			tm.m.Events(all, nil, []Event{line})
		}
	}
	// lost is how many lines did not fit since the last one that did.
	lost := func() uint64 {
		tm.m.mu.Lock()
		defer tm.m.mu.Unlock()
		return tm.m.instances["deaf"].proc.input.lost
	}
	started := time.Now()
	tm.m.Events(all, []Event{line}, nil)

	// First the pipe of the system fills. Until it is full a line fits
	// now and then, when the goroutine that writes took lines from the
	// queue, and the count begins again: how often is a matter of when
	// that goroutine runs (with one processor the count was a quarter of
	// the lines, and the test failed on it). The pipe is full when every
	// line of a row is lost twice over, though the goroutine had the
	// time between the two rows to write.
	const row = 2000
	full := 0
	for rows := 0; full < 2; rows++ {
		if rows == 1000 {
			t.Fatalf("after %d lines a line still fits: the program reads, or its pipe has no end", rows*row)
		}
		had := lost()
		tell(row)
		if lost() == had+row {
			full++
		} else {
			full = 0
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Now far more than the queue and the pipe hold together: every one
	// is dropped and counted, and none is waited for.
	const lines = 200000
	had := lost()
	tell(lines)
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("telling %d lines to a program that does not read took %v", lines, took)
	}
	if got := lost() - had; got != lines {
		t.Errorf("%d of %d lines are counted as lost, want every one", got, lines)
	}

	// The goroutine that writes is in its write now. The stop ends it.
	started = time.Now()
	st, err := tm.m.Stop("deaf")
	if err != nil {
		t.Fatalf("the stop gave %v", err)
	}
	if took := time.Since(started); st.State != StateStopped || st.PID != 0 || took > 4*time.Second {
		t.Errorf("after %v the instance is %+v, want stopped within the stop timeout", took, st)
	}
	if err := tm.m.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the goroutines of the manager to end", func() bool {
		return runtime.NumGoroutine() <= before
	})
}

// TestAProgramThatReadsLateIsToldHowManyLinesItLost: what did not fit is
// counted, and the program reads the count where the lines are missing.
// No line is told twice, and none is lost without being counted.
func TestAProgramThatReadsLateIsToldHowManyLinesItLost(t *testing.T) {
	tm := newProcManager(t, "late")
	tm.add(tm.instance("late", "late.cx", toldOf(EventConns)))
	tm.start("late")

	// Far more than the queue and the pipe of the system hold together,
	// while the program does not read.
	const lines = 50000
	tm.m.Events(all, nil, nil) // it was told how things are: nothing, for conns
	for n := 0; n < lines; n++ {
		tm.m.Events(all, nil, []Event{ev(EventConns, "event conn open "+strconv.Itoa(n))})
	}
	// Now the program reads, until the queue is empty.
	dir := filepath.Join(tm.files.Dir(), "late")
	if err := os.WriteFile(filepath.Join(dir, "read"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tm.m.mu.Lock()
	in := tm.m.instances["late"].proc.input
	tm.m.mu.Unlock()
	waitFor(t, "the program to read what waited", func() bool { return len(in.events) == 0 })
	// The line after the last: the count of what was lost at the end
	// goes in front of it.
	tm.m.Events(all, nil, []Event{ev(EventConns, "event conn open "+strconv.Itoa(lines))})
	last := "event conn open " + strconv.Itoa(lines)
	waitFor(t, "the program to read the last line", func() bool {
		return slices.Contains(tm.read("late"), last)
	})

	// Each line has the number after the one before, and where numbers
	// are missing a line says how many.
	var (
		next    int    // the number of the line that comes next
		lost    uint64 // what the line before said was lost
		allLost uint64
	)
	for n, line := range tm.read("late") {
		if number, isLost := strings.CutPrefix(line, lostLine); isLost {
			count, err := strconv.ParseUint(number, 10, 64)
			if err != nil || count == 0 || lost != 0 {
				t.Fatalf("line %d is %q", n, line)
			}
			lost, allLost = count, allLost+count
			continue
		}
		number, err := strconv.Atoi(strings.TrimPrefix(line, "event conn open "))
		if err != nil || number != next+int(lost) {
			t.Fatalf("line %d is %q, want the number %d after %d lost lines",
				n, line, next+int(lost), lost)
		}
		next, lost = number+1, 0
	}
	if next != lines+1 || allLost == 0 {
		t.Errorf("the program read up to the line %d and was told of %d lost lines; "+
			"want up to %d, with some lost", next-1, allLost, lines)
	}
}

// TestAnInstanceNamesTheEventsItIsToldOf: the kinds, none twice, and
// nothing else.
func TestAnInstanceNamesTheEventsItIsToldOf(t *testing.T) {
	good := Instance{Name: "watch", File: "watch.cx"}.Filled()
	if good.Events == nil || len(good.Events) != 0 {
		t.Fatalf("an instance that says nothing is told %#v, want an empty list", good.Events)
	}
	for _, events := range [][]string{{}, {EventConns}, {EventTunnel, EventConns}} {
		good.Events = events
		if err := good.Validate(); err != nil {
			t.Errorf("the events %q are refused: %v", events, err)
		}
	}
	for _, tt := range []struct {
		events []string
		want   string
	}{
		{[]string{"packets"}, `instance "watch" is told the events "packets": it is one of tunnel, conns`},
		{[]string{EventTunnel, ""}, `is told the events "": it is one of`},
		{[]string{EventTunnel, EventConns, EventTunnel}, `is told the events "tunnel" twice`},
		{[]string{"peers"}, `is told the events "peers"`},
	} {
		bad := good
		bad.Events = tt.events
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("the events %q gave %v, want an error with %q", tt.events, err, tt.want)
		}
	}
}

// TestAProgramThatReadsItsInputGetsAMomentBeforeItIsAsked: the stop closes
// the input of a process first. A program that is told events, or that
// may ask, reads its input, so it gets a moment to end by itself before
// the signal: a CX program cannot catch one. The moment is part of the
// time of the stop. Every other program is asked at once, as before.
//
// How long the whole stop took is not looked at: it has the close of the
// log of the instance in it, a file, and on a runner of Windows that
// close once took longer than the stop gives a process
// (TestAProcessThatEndedIsNotKilledWhileItsLogIsClosed).
func TestAProgramThatReadsItsInputGetsAMomentBeforeItIsAsked(t *testing.T) {
	const stop = 2 * time.Second // so the moment is the 500 ms of a server
	tm := newTestManagerWith(t, stop, testRestartMin, testRestartMax, testRestartRan)
	tm.add(tm.instance("plain", "plain.cx"))
	tm.add(tm.instance("told", "told.cx", toldOf(EventTunnel)))
	tm.add(tm.instance("asks", "asks.cx", mayAsk(ControlStatus)))
	tm.add(tm.instance("ends", "ends.cx", toldOf(EventTunnel)))
	trees := map[string]*fakeTree{}
	for _, name := range []string{"plain", "told", "asks", "ends"} {
		tm.start(name)
		trees[name] = tm.sys.last()
		trees[name].setPolite() // it ends when it is asked
	}

	for _, name := range []string{"plain", "told", "asks"} {
		before := time.Now()
		if _, err := tm.m.Stop(name); err != nil {
			t.Fatal(err)
		}
		tree := trees[name]
		tree.mu.Lock()
		waited := tree.askedAt.Sub(before)
		tree.mu.Unlock()
		switch {
		case tree.asked() != 1 || tree.killed() != 0:
			t.Errorf("%s was asked %d times and killed %d times, want asked once", name,
				tree.asked(), tree.killed())
		case name == "plain" && waited >= inputGrace/2:
			t.Errorf("a program that reads no input was asked after %v, want at once", waited)
		case name != "plain" && (waited < inputGrace || waited >= stop):
			t.Errorf("%s was asked after %v; want asked after the %v of the moment, "+
				"within the %v of a stop", name, waited, inputGrace, stop)
		}
	}

	// One that ends by itself in that moment is never asked.
	done := make(chan error, 1)
	before := time.Now()
	go func() {
		_, err := tm.m.Stop("ends")
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	trees["ends"].endByItself(Exit{})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if took := time.Since(before); trees["ends"].asked() != 0 || took >= inputGrace {
		t.Errorf("a program that ended with its input was asked %d times, and its stop "+
			"took %v", trees["ends"].asked(), took)
	}
	if st := tm.status("ends"); st.State != StateStopped {
		t.Errorf("after the stop the instance is %+v", st)
	}
}

// TestAProcessThatEndedIsNotKilledWhileItsLogIsClosed: the time of a stop
// is the time of the process. When the process has ended and the close of
// its log is slow, the stop waits for the close and kills nothing.
//
// It was otherwise: the stop waited for the record of the end, which is
// made after the log is closed. On a runner of Windows the close of a log
// took longer than the stop gives a process, and a process that had ended
// when it was asked was killed.
func TestAProcessThatEndedIsNotKilledWhileItsLogIsClosed(t *testing.T) {
	const stop = 300 * time.Millisecond
	tm := newTestManagerWith(t, stop, testRestartMin, testRestartMax, testRestartRan)
	held := make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	defer release() // or the close of the manager waits for the log for good
	tm.files.holdLogs(held)
	tm.add(tm.instance("plain", "plain.cx"))
	tm.start("plain")
	tree := tm.sys.last()
	tree.setPolite() // it ends when it is asked

	done := make(chan error, 1)
	go func() {
		_, err := tm.m.Stop("plain")
		done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); tree.asked() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the process was not asked to end")
		}
	}
	// The process has ended, and its log is being closed for longer than
	// a stop gives a process.
	select {
	case err := <-done:
		t.Fatalf("the stop returned while the log was being closed: %v", err)
	case <-time.After(3 * stop):
	}
	if got := tree.killed(); got != 0 {
		t.Errorf("a process that had ended was killed %d times while its log was "+
			"being closed", got)
	}

	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if tree.asked() != 1 || tree.killed() != 0 {
		t.Errorf("the process was asked %d times and killed %d times, want asked once",
			tree.asked(), tree.killed())
	}
	if st := tm.status("plain"); st.State != StateStopped {
		t.Errorf("after the stop the instance is %+v", st)
	}
	if got := tm.files.closedLogs("plain"); got != 1 {
		t.Errorf("%d logs of the instance are closed after the stop, want 1", got)
	}
}
