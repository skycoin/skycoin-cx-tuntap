package cxmgr

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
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
// instance, and what it does with its input.
const helperEnv = "TUNTAP_CXMGR_TEST_PROCESS"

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
}

func (s procSystem) Start(run Run) (Tree, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), helperEnv+"="+s.how)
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
func (t *procTree) Kill() error     { return t.cmd.Process.Kill() }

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
	tm := newTestManager(t)
	m, err := New(Options{
		Program:     tm.program,
		Programs:    tm.programs,
		Files:       tm.files,
		System:      procSystem{how: how},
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

// all are the three kinds, as the engine gets them from EventKinds.
var all = []string{EventTunnel, EventPeers, EventConns}

// TestAProcessIsToldTheEventsOfItsKinds: a process reads first how things
// are, and then what changed, each line of a kind that its instance names
// and no other. An instance that names none is told nothing.
func TestAProcessIsToldTheEventsOfItsKinds(t *testing.T) {
	tm := newProcManager(t, "echo")
	tm.add(tm.instance("watch", "watch.cx", toldOf(EventTunnel, EventPeers)))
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
		ev(EventPeers, "event peer online 10.10.0.2"),
	}
	conn := "allow in tcp 10.10.0.2 51691 10.10.0.1 7007"
	// The first time, each process is told how things are. What changed
	// is of before it was there.
	tm.m.Events(all, state, []Event{ev(EventConns, "event conn open "+conn)})
	tm.hasRead("watch", "event tunnel up", "event peer online 10.10.0.2")

	// After that, what changed.
	tm.m.Events(all, []Event{ev(EventTunnel, "event tunnel down")}, []Event{
		ev(EventTunnel, "event tunnel down"),
		ev(EventPeers, "event peer offline 10.10.0.2"),
		ev(EventConns, "event conn close "+conn),
	})
	tm.hasRead("watch", "event tunnel up", "event peer online 10.10.0.2",
		"event tunnel down", "event peer offline 10.10.0.2")
	tm.hasRead("table", "event conn close "+conn)

	// A process that is started again is told how things are, as the
	// first one was.
	if _, err := tm.m.Restart("watch"); err != nil {
		t.Fatal(err)
	}
	tm.m.Events(all, []Event{ev(EventTunnel, "event tunnel down")},
		[]Event{ev(EventPeers, "event peer online 10.10.0.3")})
	tm.hasRead("watch", "event tunnel up", "event peer online 10.10.0.2",
		"event tunnel down", "event peer offline 10.10.0.2", "event tunnel down")

	// A line that is no line is told to nobody, and said.
	tm.m.Events(all, nil, []Event{
		ev(EventTunnel, "event tunnel up\nevent tunnel down"),
		ev(EventTunnel, "event "+strings.Repeat("x", MaxLine)),
		ev(EventTunnel, ""),
		ev(EventTunnel, "event tunnel up"),
	})
	tm.hasRead("watch", "event tunnel up", "event peer online 10.10.0.2",
		"event tunnel down", "event peer offline 10.10.0.2", "event tunnel down",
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
	tm.add(tm.instance("late", "late.cx", toldOf(EventTunnel, EventPeers)))
	tm.start("late")

	tunnel := ev(EventTunnel, "event tunnel up")
	peer := ev(EventPeers, "event peer online 10.10.0.2")
	// Only the tunnel was looked at: before this process was there.
	tm.m.Events([]string{EventTunnel}, []Event{tunnel}, []Event{tunnel})
	time.Sleep(100 * time.Millisecond)
	if got := tm.read("late"); len(got) != 0 {
		t.Fatalf("the process read %q of a look that had no peers, want nothing yet", got)
	}
	tm.m.Events([]string{EventTunnel, EventPeers}, []Event{tunnel, peer}, nil)
	tm.hasRead("late", "event tunnel up", "event peer online 10.10.0.2")
}

// TestTheQueueOfAProcessNeverWaitsAndSaysWhatWasLost: a full queue drops
// the line and counts it, and the count goes in front of the next line
// that fits.
func TestTheQueueOfAProcessNeverWaitsAndSaysWhatWasLost(t *testing.T) {
	in := newInput()
	for n := 0; n < queueLines+10; n++ {
		in.event("event " + strconv.Itoa(n)) // never waits: nobody reads
	}
	if len(in.queue) != queueLines || in.lost != 10 {
		t.Fatalf("the queue has %d lines and %d are lost, want %d and 10",
			len(in.queue), in.lost, queueLines)
	}
	// Room for one line is not enough: the count needs a line too.
	if got := <-in.queue; got != "event 0" {
		t.Fatalf("the first line is %q", got)
	}
	in.event("event a")
	if len(in.queue) != queueLines-1 || in.lost != 11 {
		t.Fatalf("with room for one line the queue has %d lines and %d are lost, "+
			"want %d and 11", len(in.queue), in.lost, queueLines-1)
	}
	<-in.queue
	in.event("event b")
	if in.lost != 0 {
		t.Fatalf("%d lines are still counted as lost after the count was said", in.lost)
	}
	var got []string
	for len(in.queue) > 0 {
		got = append(got, <-in.queue)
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
	if _, open := <-in.queue; open {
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

	// Far more than its queue and the pipe of the system hold together.
	const lines = 200000
	line := ev(EventTunnel, "event tunnel up, and some more words to fill the pipe with")
	started := time.Now()
	tm.m.Events(all, []Event{line}, nil)
	for n := 1; n < lines; n++ {
		tm.m.Events(all, nil, []Event{line})
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("telling %d lines to a program that does not read took %v", lines, took)
	}
	tm.m.mu.Lock()
	lost := tm.m.instances["deaf"].proc.input.lost
	tm.m.mu.Unlock()
	if lost < lines/2 {
		t.Errorf("%d of %d lines are counted as lost, want most of them", lost, lines)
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
	waitFor(t, "the program to read what waited", func() bool { return len(in.queue) == 0 })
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
	for _, events := range [][]string{{}, {EventConns}, {EventPeers, EventTunnel, EventConns}} {
		good.Events = events
		if err := good.Validate(); err != nil {
			t.Errorf("the events %q are refused: %v", events, err)
		}
	}
	for _, tt := range []struct {
		events []string
		want   string
	}{
		{[]string{"packets"}, `instance "watch" is told the events "packets": it is one of tunnel, peers, conns`},
		{[]string{EventTunnel, ""}, `is told the events "": it is one of`},
		{[]string{EventTunnel, EventPeers, EventTunnel}, `is told the events "tunnel" twice`},
		{[]string{"tunnel,peers"}, `is told the events "tunnel,peers"`},
	} {
		bad := good
		bad.Events = tt.events
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("the events %q gave %v, want an error with %q", tt.events, err, tt.want)
		}
	}
}
