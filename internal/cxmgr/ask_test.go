package cxmgr

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The questions and the answers of the instance that decides (M-Fixing,
// part 3, sections 4.3 to 4.5).

// TestTheQueueOfTheQuestionsHolds64: the queue of the questions is a queue
// of its own, of 64 lines, and what does not fit is no lost event (section
// 4.4).
func TestTheQueueOfTheQuestionsHolds64(t *testing.T) {
	in := newInput()
	for n := 0; n < queueQuestions; n++ {
		if !in.question("ask " + strconv.Itoa(n) + " out tcp 10.10.0.2 40000 203.0.113.5 80") {
			t.Fatalf("the %dth question did not fit; want room for %d", n+1, queueQuestions)
		}
	}
	if in.question("ask x out tcp 10.10.0.2 40000 203.0.113.5 80") {
		t.Errorf("a question beyond %d was taken", queueQuestions)
	}
	if in.lost != 0 {
		t.Errorf("%d events were counted lost; a question is no event", in.lost)
	}
}

// TestTheAnswersGoBeforeTheQuestionsAndTheQuestionsBeforeTheEvents: the
// order of the input of a program that waits for all three (section 4.4).
func TestTheAnswersGoBeforeTheQuestionsAndTheQuestionsBeforeTheEvents(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, c := range []*os.File{reader, writer} {
			c.Close()
		}
	}()
	in := newInput()
	for n := 0; n < 3; n++ {
		in.event("event " + strconv.Itoa(n))
	}
	for n := 0; n < 3; n++ {
		in.question("ask " + strconv.Itoa(n) + " out tcp 10.10.0.2 40000 203.0.113.5 80")
	}
	in.answer("ok")
	proc := &process{stdin: writer, input: in}
	tm := newTestManager(t)
	tm.m.runners.Add(1)
	go tm.m.tell(proc)

	lines := bufio.NewScanner(reader)
	var got []string
	for len(got) < 7 && lines.Scan() {
		got = append(got, lines.Text())
	}
	want := []string{
		"ok",
		"ask 0 out tcp 10.10.0.2 40000 203.0.113.5 80",
		"ask 1 out tcp 10.10.0.2 40000 203.0.113.5 80",
		"ask 2 out tcp 10.10.0.2 40000 203.0.113.5 80",
		"event 0", "event 1", "event 2",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the process read %q, want %q", got, want)
	}
	in.end()
}

// askOf starts an instance that decides, with the system of no process, and
// asks it. It gives the channel of the answer, and the lines that the
// manager writes for the program (quietStdin).
func askOf(t *testing.T, tm *testManager, name string) (<-chan string, <-chan string) {
	t.Helper()
	tm.add(tm.instance(name, name+".cx", func(i *Instance) {
		i.Control = []string{ControlDecide}
	}))
	if _, err := tm.m.Start(name); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the instance to run", func() bool {
		st, err := tm.m.Status(name)
		return err == nil && st.State == StateRunning
	})
	// What the manager writes for the program is read from here on, before
	// the first ask goes out (R-Fixing-12).
	lines := quietStdin(t, tm, name)
	got, _, _, answers := tm.m.Ask("out tcp 10.10.0.2 40000 203.0.113.5 80")
	if got != name {
		t.Fatalf("the ask was given to %q; want %q", got, name)
	}
	return answers, lines
}

// quietStdin replaces the stdin of the process of the instance with a
// pipe that the test reads: what the manager writes for the program is
// read as it was written, and not looked for in a queue that the one who
// tells the process empties in its own time (R-Fixing-12). The writer of
// the launch is left open: the goroutine that tells the process may still
// hold a line for it, and a closed pipe would end the telling. The pipe
// is closed when the test is over, and at the stop of the instance, where
// the manager closes what it writes to.
func quietStdin(t *testing.T, tm *testManager, name string) <-chan string {
	t.Helper()
	tm.m.mu.Lock()
	reader, writer, err := os.Pipe()
	if err != nil {
		tm.m.mu.Unlock()
		t.Fatal(err)
	}
	tm.m.instances[name].proc.stdin = writer
	tm.m.mu.Unlock()
	lines := make(chan string, 64)
	go func() {
		s := bufio.NewScanner(reader)
		for s.Scan() {
			lines <- s.Text()
		}
		reader.Close()
	}()
	t.Cleanup(func() { reader.Close() })
	return lines
}

// TestAnAnswerIsGivenOnce: the answer of the program goes to who waits for
// its number, and once; what it answers for a number that no question
// waits for fills neither its queue nor the log (section 4.4).
func TestAnAnswerIsGivenOnce(t *testing.T) {
	tm := newTestManager(t)
	answers, stdin := askOf(t, tm, "one")

	// The ask itself is what the program read first.
	if said := <-stdin; !strings.HasPrefix(said, "ask 1 ") {
		t.Fatalf("the program read %q; want the ask", said)
	}

	answered(tm, "one", 1, "accept", false)
	select {
	case said := <-answers:
		if said != "accept" {
			t.Fatalf("the answer is %q; want accept", said)
		}
	default:
		t.Fatal("the answer did not come")
	}

	// The same number again: no question of it waits any more. The
	// program gets its error line once, and the log says how many. The
	// one who counts is the one that the process has, so it is taken from
	// the launch, and not made anew. What it was written is read as it
	// was written, and not in the queue that the one who tells the
	// process empties in its own time (R-Fixing-12).
	a := answeringOf(tm, "one")
	a.got(1, "accept", false)
	a.got(2, "block", false)
	select {
	case said := <-stdin:
		if !strings.HasPrefix(said, "error answer 1 ") {
			t.Fatalf("the program read %q; want the error of the number", said)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no error line was written to the program")
	}
	// The second number came within the second of the rate limit: no
	// line of it, and none comes in a short window. The window stays
	// inside the second of the rate limit, for the number that follows
	// is to be counted into the same one.
	select {
	case said := <-stdin:
		t.Fatalf("a second line was written to the program: %q", said)
	case <-time.After(100 * time.Millisecond):
	}
	// What comes within the second is counted, and no line is written.
	a.got(3, "block", false)
	select {
	case said := <-stdin:
		t.Fatalf("a third line was written to the program: %q", said)
	case <-time.After(100 * time.Millisecond):
	}
	if a.missed != 2 {
		t.Errorf("%d answers were counted; want 2", a.missed)
	}
}

// TestAnAnswerThatIsRefused: the program is told why its answer is not
// done, and the connection gets the default (section 4.4).
func TestAnAnswerThatIsRefused(t *testing.T) {
	tm := newTestManager(t)
	answers, stdin := askOf(t, tm, "one")

	// The ask itself is what the program read first.
	if said := <-stdin; !strings.HasPrefix(said, "ask 1 ") {
		t.Fatalf("the program read %q; want the ask", said)
	}

	// No instance has the words of part 4, so a forward is refused.
	answered(tm, "one", 1, "forward 192.0.2.7 8443", false)
	select {
	case said := <-answers:
		if said == "accept" {
			t.Fatal("the refused answer was taken as an accept")
		}
	default:
		t.Fatal("who waited was not told")
	}
	select {
	case said := <-stdin:
		if !strings.HasPrefix(said, "refused answer 1 ") {
			t.Fatalf("the program read %q; want the refusal", said)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no refusal line was written to the program")
	}
}

// TestALineThatIsNoAnswerIsNoAnswer: an answer with a number that cannot
// be read, or with no place in it, is counted for what it is (section 4.4).
func TestALineThatIsNoAnswerIsNoAnswer(t *testing.T) {
	var log bytes.Buffer
	tm := newTestManager(t)
	in := newInput()
	a := &answering{m: tm.m, logf: func(format string, args ...any) {
		log.WriteString(fmt.Sprintf(format, args...) + "\n")
	}, in: in}
	// The writer of the output, as the process has it.
	w := &asks{log: io.Discard, answers: a,
		asker: newAsker("one", 1, []string{ControlDecide}, in, a.logf)}
	w.Write([]byte("@tuntap answer no-number accept\n"))
	w.Write([]byte("@tuntap answer 2 \n"))
	w.Write([]byte("@tuntap answer 3 what ever\n"))
	if got := len(in.answers); got != 1 {
		t.Fatalf("%d lines were written for three answers; want the one error "+
			"line of a second (the others were counted)", got)
	}
	said := <-in.answers
	if !strings.Contains(said, "no number") {
		t.Errorf("the program read %q; want the error of the number", said)
	}
}

// TestTheEndOfTheProcessAnswersTheQuestions: the questions that wait get
// none, at once (section 4.4).
func TestTheEndOfTheProcessAnswersTheQuestions(t *testing.T) {
	tm := newTestManagerSlowRestarts(t)
	answers, _ := askOf(t, tm, "one")

	tree := tm.sys.last()
	tree.endByItself(Exit{})
	select {
	case _, ok := <-answers:
		if ok {
			t.Fatal("the process that ended answered")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the question of a process that ended was never answered none")
	}
}

// TestOneInstanceThatDecidesRunsAtATime: the start of a second one is
// refused, by hand, as a run, and where it is started again after an exit
// (section 4.3).
func TestOneInstanceThatDecidesRunsAtATime(t *testing.T) {
	tm := newTestManagerSlowRestarts(t)
	tm.add(tm.instance("one", "one.cx", func(i *Instance) {
		i.Control = []string{ControlDecide}
	}))
	tm.add(tm.instance("two", "two.cx", func(i *Instance) {
		i.Control = []string{ControlDecide}
		i.Restart = RestartAlways
	}))
	if _, err := tm.m.Start("one"); err != nil {
		t.Fatal(err)
	}

	if _, err := tm.m.Start("two"); err == nil {
		t.Fatal("the second instance that decides was started")
	} else if !strings.Contains(err.Error(), "decides already") {
		t.Fatalf("the start of the second says %v", err)
	}
	if _, err := tm.m.Run(tm.instance("two", "two.cx", func(i *Instance) {
		i.Control = []string{ControlDecide}
	})); err == nil {
		t.Fatal("a run that decides was started next to one that decides")
	}

	// The start again after an exit: the first is stopped, the second
	// runs and ends by itself, and waits to be started again. The first
	// runs again, and the start again of the second is refused: it stays
	// stopped, with the reason.
	if _, err := tm.m.Stop("one"); err != nil {
		t.Fatal(err)
	}
	if _, err := tm.m.Start("two"); err != nil {
		t.Fatal(err)
	}
	tree := tm.sys.last()
	tree.endByItself(Exit{})
	waitFor(t, "the second to wait for its start again", func() bool {
		st, err := tm.m.Status("two")
		return err == nil && st.RestartAt.After(time.Now().Add(-time.Second))
	})
	if _, err := tm.m.Start("one"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the start again of the second to be refused", func() bool {
		st, err := tm.m.Status("two")
		return err == nil && st.State == StateStopped && st.Error != nil &&
			strings.Contains(st.Error.Error(), "decides already")
	})
}

// TestAskNeedsAnInstanceThatDecides: without one, the ask is none, and the
// connection gets the default (section 4.4).
func TestAskNeedsAnInstanceThatDecides(t *testing.T) {
	tm := newTestManager(t)
	if name, _, _, answers := tm.m.Ask("out tcp 10.10.0.2 40000 203.0.113.5 80"); name != "" || answers != nil {
		t.Fatal("an ask was taken while no instance decides")
	}
	// An instance that has not the word decides of nothing.
	tm.add(tm.instance("plain", "plain.cx"))
	if _, err := tm.m.Start("plain"); err != nil {
		t.Fatal(err)
	}
	if name, _, _, _ := tm.m.Ask("out tcp 10.10.0.2 40000 203.0.113.5 80"); name != "" {
		t.Fatal("an ask was given to an instance that may not decide")
	}
	if tm.m.AnswerIsDecide() {
		t.Error("the manager says that an instance decides, and none does")
	}
}

// answeringOf is the one who takes the answers of the process of the
// instance, as launch made it.
func answeringOf(tm *testManager, name string) *answering {
	return &answering{m: tm.m, name: name,
		in:   tm.m.instances[name].proc.input,
		logf: tm.m.log.Printf}
}

// answered gives an answer of the program of the instance on.
func answered(tm *testManager, name string, number uint64, answer string, long bool) {
	answeringOf(tm, name).got(number, answer, long)
}

// FuzzAnswerLine: whatever the program writes after the prefix, the one who
// takes the answers does not wait, does not give a question twice, and
// fills neither the queue of the process nor the log.
func FuzzAnswerLine(f *testing.F) {
	f.Add("@tuntap answer 1 accept\n")
	f.Add("@tuntap answer 18446744073709551616 block\n")
	f.Add("@tuntap answer -1 accept\n")
	f.Add("@tuntap answer forward\n")
	f.Add("@tuntap answer\n")
	f.Add("@tuntap answer 1 forward 192.0.2.7 8443\n")
	f.Add("@tuntap answer 99999999999999999999 process 7007\n")
	f.Add("@tuntap answer 0 \n\n\n")
	f.Add("@tuntap answer 1 accept\r\n")

	f.Fuzz(func(t *testing.T, output string) {
		var log bytes.Buffer
		tm := newTestManager(t)
		in := newInput()
		a := &answering{m: tm.m, in: in, logf: func(format string, args ...any) {
			log.WriteString(fmt.Sprintf(format, args...))
		}}
		w := &asks{log: io.Discard, answers: a,
			asker: newAsker("one", 1, []string{ControlDecide}, in, a.logf)}
		// In pieces, as the output of a process comes.
		for n := 0; n < len(output); {
			end := n + 1 + n%7
			if end > len(output) {
				end = len(output)
			}
			w.Write([]byte(output[n:end]))
			n = end
		}
		// Nothing waits: no line beyond the one of a second, and no count
		// of lost events. The answers are no commands.
		if len(in.answers) > answerLines {
			t.Fatalf("%d lines were written for the answers", len(in.answers))
		}
		if in.lost != 0 {
			t.Fatalf("%d events were counted lost", in.lost)
		}
		for len(in.answers) > 0 {
			<-in.answers
		}
	})
}

// TestARetiredQuestionIsNotWaitedFor: the engine takes its question back
// when the time limit ended (R-Fixing-04), so that what waits is also
// what is remembered, and a late answer is one to a number that no
// question of it waits for.
func TestARetiredQuestionIsNotWaitedFor(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("one", "one.cx", func(i *Instance) {
		i.Control = []string{ControlDecide}
	}))
	if _, err := tm.m.Start("one"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the instance to run", func() bool {
		st, err := tm.m.Status("one")
		return err == nil && st.State == StateRunning
	})
	// What the manager writes for the program is read from here on, before
	// the ask goes out (R-Fixing-12).
	stdin := quietStdin(t, tm, "one")
	name, procID, number, _ := tm.m.Ask("out tcp 10.10.0.2 40000 203.0.113.5 80")
	if name == "" {
		t.Fatal("the question was not asked")
	}
	// The ask itself is what the program read first.
	if said := <-stdin; !strings.HasPrefix(said, "ask 1 ") {
		t.Fatalf("the program read %q; want the ask", said)
	}
	if !tm.m.RetireQuestion(name, procID, number) {
		t.Fatal("the question was not taken back")
	}
	// Taking it back twice says so, and does nothing.
	if tm.m.RetireQuestion(name, procID, number) {
		t.Fatal("the question was taken back twice")
	}
	// A late answer is one to a number that no question of the instance
	// waits for: the program is told so, and it is counted. What it was
	// written is read as it was written (R-Fixing-12).
	a := answeringOf(tm, "one")
	a.got(number, "accept", false)
	select {
	case said := <-stdin:
		if !strings.HasPrefix(said, "error answer ") ||
			!strings.Contains(said, "no question of that number waits") {
			t.Fatalf("the program read %q; want the error of the number", said)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no error line was written to the program")
	}
	// A question of another process is not the one to take back.
	_, _, number2, answers2 := tm.m.Ask("out tcp 10.10.0.2 40001 203.0.113.5 80")
	if tm.m.RetireQuestion(name, procID+12345, number2) {
		t.Fatal("a question was taken back for another process")
	}
	// What the engine retired is not remembered any more, and the one
	// question that was asked for another process waits still: the
	// sequence of numbers goes on from where it was, and its answer is
	// taken.
	_, _, number3, answers3 := tm.m.Ask("out tcp 10.10.0.2 40100 203.0.113.5 80")
	if number3 <= number2 {
		t.Fatalf("the question after the retired one is %d; want one past %d",
			number3, number2)
	}
	answered(tm, "one", number2, "accept", false)
	select {
	case <-answers2:
		// The answer of the question that was never retired is delivered
		// to who asked it.
	case <-time.After(2 * time.Second):
		t.Fatal("the answer of the unretired question was not given")
	}
	answered(tm, "one", number3, "accept", false)
	select {
	case <-answers3:
	case <-time.After(2 * time.Second):
		t.Fatal("the answer of the question after the retired ones was not given")
	}
}
