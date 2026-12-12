package cxmgr

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The control (docs/design/CX-and-the-tunnel.md, section 5): what a
// process asks with a line of its output, and the answer it reads.

// taken is an asker of a test, and what it was given: nothing does the
// commands, so they stay in its queue.
func taken() (*asker, *bytes.Buffer) {
	var log bytes.Buffer
	a := newAsker("ask", []string{ControlStatus}, newInput(), func(format string, args ...any) {
		fmt.Fprintf(&log, format+"\n", args...)
	})
	return a, &log
}

// waiting are the commands that wait in the queue of the asker, and
// answers what it answered by itself.
func waiting(a *asker) (commands, answers []string) {
	for len(a.commands) > 0 {
		commands = append(commands, <-a.commands)
	}
	for len(a.in.answers) > 0 {
		answers = append(answers, <-a.in.answers)
	}
	return commands, answers
}

// TestACommandIsAWholeLineOfTheOutputThatBeginsWithThePrefix: every byte
// of the output goes to the log as it is, and each whole line that begins
// with "@tuntap " is a command besides, however the output is cut into
// writes.
func TestACommandIsAWholeLineOfTheOutputThatBeginsWithThePrefix(t *testing.T) {
	output := "hello\n" +
		"@tuntap status\n" +
		"  @tuntap deny add 10.10.0.1\n" + // not at the start of the line
		"say @tuntap up\n" +
		"@tuntapdown\n" + // no space after the word
		"@tuntap\n" + // nothing asked
		"@tuntap deny add 10.10.0.9\r\n" + // a line as Windows ends it
		"@TUNTAP up\n" +
		"\n" +
		"@tuntap allow list\n" +
		"@tuntap down" // not a whole line
	want := []string{"status", "deny add 10.10.0.9", "allow list"}
	for _, size := range []int{1, 2, 3, 7, 16, len(output)} {
		a, _ := taken()
		var log bytes.Buffer
		w := &asks{log: &log, asker: a}
		for at := 0; at < len(output); at += size {
			piece := output[at:min(at+size, len(output))]
			if n, err := w.Write([]byte(piece)); n != len(piece) || err != nil {
				t.Fatalf("Write gave %d, %v", n, err)
			}
		}
		if log.String() != output {
			t.Errorf("in writes of %d bytes the log got\n%q\nwant the output as it is", size, log.String())
		}
		commands, answers := waiting(a)
		if !slices.Equal(commands, want) || len(answers) != 0 {
			t.Errorf("in writes of %d bytes the commands are %q and the answers %q, want %q and none",
				size, commands, answers, want)
		}
	}
}

// TestACommandThatIsTooLongOrNoTextIsAnsweredAndNotDone: the longest
// command is taken, one byte more is not, and neither is one with a
// character that is no text. A long line of output that is no command
// costs nothing.
func TestACommandThatIsTooLongOrNoTextIsAnsweredAndNotDone(t *testing.T) {
	a, log := taken()
	w := &asks{log: &bytes.Buffer{}, asker: a}
	longest := strings.Repeat("a", MaxCommand)
	for _, line := range []string{
		CommandPrefix + longest,
		CommandPrefix + longest + "b",
		CommandPrefix + strings.Repeat("c", 100*MaxCommand),
		strings.Repeat("d", 100*MaxCommand),
		CommandPrefix + "deny add 10.10.0.9\x1b[31m",
		CommandPrefix + "   ",
		CommandPrefix + "status",
	} {
		if _, err := w.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		if len(w.line) > len(CommandPrefix)+MaxCommand+1 {
			t.Fatalf("%d bytes of a line are kept, more than a command has", len(w.line))
		}
	}
	commands, answers := waiting(a)
	if !slices.Equal(commands, []string{longest, "status"}) {
		t.Errorf("%d commands are taken, want the longest one and \"status\"", len(commands))
	}
	wantAnswers := []string{answerTooLong, answerTooLong, answerNoText, answerNoText}
	if !slices.Equal(answers, wantAnswers) {
		t.Errorf("the answers are %q, want %q", answers, wantAnswers)
	}
	if answerTooLong != "error the command is longer than 1024 bytes" {
		t.Errorf("the answer to a long command is %q", answerTooLong)
	}
	for _, want := range []string{"asked a command of more than 1024 bytes",
		`asked "deny add 10.10.0.9\x1b[31m", which is no plain text`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log does not say %q:\n%s", want, log.String())
		}
	}
	if strings.Contains(log.String(), "\x1b") {
		t.Errorf("an escape sequence of the program is in the log of the server: %q", log.String())
	}
}

// TestTheCommandsOfAProcessAreHeldToTheLimits: 16 wait while one is done,
// 20 may be asked at once and 10 a second after that. What is over the
// limits is answered at once, and the log says it once a second and not
// for each.
func TestTheCommandsOfAProcessAreHeldToTheLimits(t *testing.T) {
	a, log := taken()
	for n := 0; n < 500; n++ {
		a.asked("status "+strconv.Itoa(n), false)
	}
	commands, answers := waiting(a)
	if len(commands) != commandsWaiting || commands[0] != "status 0" ||
		commands[commandsWaiting-1] != "status "+strconv.Itoa(commandsWaiting-1) {
		t.Errorf("%d commands wait, want the first %d", len(commands), commandsWaiting)
	}
	// Of the 20 that may be asked at once, 16 wait and 4 are refused
	// because 16 wait. The rest is refused as too fast. The queue of the
	// answers held what fits in it, and the rest is counted as lost.
	var many, fast int
	for _, answer := range answers {
		switch answer {
		case answerTooMany:
			many++
		case answerTooFast:
			fast++
		default:
			t.Fatalf("an answer is %q", answer)
		}
	}
	if many != commandsAtOnce-commandsWaiting || fast == 0 ||
		uint64(len(answers))+a.in.lost != 500-commandsWaiting {
		t.Errorf("%d are refused because others wait and %d as too fast, and %d answers "+
			"are lost; want %d, some, and %d in all", many, fast, a.in.lost,
			commandsAtOnce-commandsWaiting, 500-commandsWaiting)
	}
	if said := strings.Count(log.String(), "commands were refused for the limits"); said != 1 {
		t.Errorf("the log says %d times that commands were refused, want once for all:\n%s",
			said, log.String())
	}
	if answerTooFast != "refused more than 10 commands a second" ||
		answerTooMany != "refused 16 commands wait already" {
		t.Errorf("the answers are %q and %q", answerTooFast, answerTooMany)
	}

	// A second later 10 more may be asked, and no more.
	a.in.mu.Lock()
	a.in.lost = 0
	a.in.mu.Unlock()
	a.last = a.last.Add(-time.Second)
	for n := 0; n < 30; n++ {
		a.asked("status", false)
	}
	commands, answers = waiting(a)
	if len(commands) != commandsASecond || len(answers) != 30-commandsASecond {
		t.Errorf("a second later %d commands are taken and %d refused, want %d and %d",
			len(commands), len(answers), commandsASecond, 30-commandsASecond)
	}
}

// TestAnAnswerGoesBeforeTheEventsThatWait: answers and events share the
// input of a process, and many events do not keep an answer waiting.
func TestAnAnswerGoesBeforeTheEventsThatWait(t *testing.T) {
	tm := newTestManager(t)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	in := newInput()
	for n := 0; n < 5; n++ {
		in.event("event " + strconv.Itoa(n))
	}
	in.answer("ok")
	proc := &process{stdin: writer, input: in}
	tm.m.runners.Add(1)
	go tm.m.tell(proc)

	lines := bufio.NewScanner(reader)
	var got []string
	for len(got) < 6 && lines.Scan() {
		got = append(got, lines.Text())
	}
	want := []string{"ok", "event 0", "event 1", "event 2", "event 3", "event 4"}
	if !slices.Equal(got, want) {
		t.Errorf("the process read %q, want %q", got, want)
	}
	in.end()
	for _, c := range []*os.File{reader, writer} {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	}
}

// asked keeps what the processes of a test asked, and answers.
type asked struct {
	mu       sync.Mutex
	commands []Command
	answer   func(Command) string
}

func (a *asked) control(c Command) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.commands = append(a.commands, c)
	return a.answer(c)
}

func (a *asked) all() []Command {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.commands)
}

// mayAsk names the control of an instance.
func mayAsk(words ...string) func(*Instance) {
	return func(i *Instance) { i.Control = words }
}

// TestWhatAProcessAsksIsDoneAndAnsweredOnItsInput: a process of an
// instance with a control prints a command, the one who does the commands
// gets it with the name of the instance and its words, and the process
// reads the answer. The commands of a process are done one after another,
// and each is in the log of the server.
func TestWhatAProcessAsksIsDoneAndAnsweredOnItsInput(t *testing.T) {
	got := &asked{answer: func(c Command) string {
		switch c.Text {
		case "status":
			return "ok state=up role=hub address=10.10.0.1 peers=1 online=1"
		case "up":
			return "refused the instance may not ask \"up\": its control has not the word tunnel"
		}
		return "error \"" + c.Text + "\" is no command"
	}}
	tm := newProcManagerWith(t, procSystem{how: "ask",
		ask: "status|up|deny  add 10.10.0.9"}, got.control)
	tm.add(tm.instance("ask", "ask.cx", mayAsk(ControlStatus, ControlLists)))
	tm.start("ask")

	want := []string{
		"@tuntap status",
		"answer: ok state=up role=hub address=10.10.0.1 peers=1 online=1",
		"@tuntap up",
		"answer: refused the instance may not ask \"up\": its control has not the word tunnel",
		"@tuntap deny  add 10.10.0.9",
		"answer: error \"deny  add 10.10.0.9\" is no command",
		"asked all",
	}
	waitFor(t, "the process to ask all", func() bool {
		lines, err := tm.files.TailLog("ask", 100)
		return err == nil && slices.Contains(lines, "asked all")
	})
	// What it asked is in its log, as every line of its output.
	if lines, _ := tm.files.TailLog("ask", 100); !slices.Equal(lines, want) {
		t.Errorf("the log of the instance is\n %q\nwant\n %q", lines, want)
	}
	commands := got.all()
	if len(commands) != 3 || commands[0].Text != "status" || commands[1].Text != "up" ||
		commands[2].Text != "deny  add 10.10.0.9" {
		t.Fatalf("the commands are %+v", commands)
	}
	for _, c := range commands {
		if c.Instance != "ask" || !slices.Equal(c.May, []string{ControlStatus, ControlLists}) {
			t.Errorf("a command came as %+v, want the name of the instance and its words", c)
		}
	}
	for _, said := range []string{
		`cx ask: asked "status": ok state=up role=hub address=10.10.0.1 peers=1 online=1`,
		`cx ask: asked "up": refused the instance may not ask`,
		`cx ask: asked "deny  add 10.10.0.9": error`,
	} {
		if !strings.Contains(tm.log.String(), said) {
			t.Errorf("the log of the server does not say %q:\n%s", said, tm.log.String())
		}
	}
	if st, err := tm.m.Stop("ask"); err != nil || st.State != StateStopped {
		t.Errorf("the stop gave %+v, %v", st, err)
	}
}

// TestAnInstanceWithoutAControlAsksNothing: for it a line that begins
// with "@tuntap " is a line of output and no more. Nothing is done, and
// nothing is answered.
func TestAnInstanceWithoutAControlAsksNothing(t *testing.T) {
	got := &asked{answer: func(Command) string { return "ok" }}
	tm := newProcManagerWith(t, procSystem{how: "ask", ask: "down"}, got.control)
	tm.add(tm.instance("plain", "plain.cx"))
	tm.add(tm.instance("told", "told.cx", toldOf(EventTunnel)))
	tm.start("plain")
	tm.start("told")
	waitFor(t, "the two processes to print what they ask", func() bool {
		a, _ := tm.files.TailLog("plain", 10)
		b, _ := tm.files.TailLog("told", 10)
		return slices.Contains(a, "@tuntap down") && slices.Contains(b, "@tuntap down")
	})
	// The one that is told events reads an event, and takes it for its
	// answer: nothing else came.
	tm.m.Events(all, []Event{ev(EventTunnel, "event tunnel up")}, nil)
	waitFor(t, "the process that is told events to read one", func() bool {
		lines, _ := tm.files.TailLog("told", 10)
		return slices.Contains(lines, "answer: event tunnel up")
	})
	time.Sleep(100 * time.Millisecond)
	if commands := got.all(); len(commands) != 0 {
		t.Errorf("a command of an instance without a control was done: %+v", commands)
	}
	if lines, _ := tm.files.TailLog("plain", 10); !slices.Equal(lines, []string{"@tuntap down"}) {
		t.Errorf("the log of the instance without a control is %q", lines)
	}
	if strings.Contains(tm.log.String(), "asked") {
		t.Errorf("the log of the server says that something was asked:\n%s", tm.log.String())
	}
}

// TestAnAnswerThatIsNoLineIsNotGivenOn: what the server answers is one
// line that begins with "ok", "refused" or "error". Anything else, as
// what looks like an event, is not written to the program.
func TestAnAnswerThatIsNoLineIsNotGivenOn(t *testing.T) {
	bad := []string{
		"event tunnel down",
		"ok\nevent tunnel down",
		"",
		"okay",
		"ok " + strings.Repeat("x", MaxAnswer),
	}
	for _, answer := range bad {
		if validAnswer(answer) {
			t.Errorf("the answer %q is taken for a line", short(answer))
		}
	}
	for _, answer := range []string{"ok", "ok 2 10.10.0.0/24 fd00::/64", "refused it may not",
		"error it failed", "ok " + strings.Repeat("x", MaxAnswer-3)} {
		if !validAnswer(answer) {
			t.Errorf("the answer %q is refused", short(answer))
		}
	}
	var n int
	var mu sync.Mutex
	tm := newProcManagerWith(t, procSystem{how: "ask", ask: "a|b"}, func(Command) string {
		mu.Lock()
		defer mu.Unlock()
		n++
		return bad[n-1]
	})
	tm.add(tm.instance("ask", "ask.cx", mayAsk(ControlStatus)))
	tm.start("ask")
	waitFor(t, "the process to ask all", func() bool {
		lines, _ := tm.files.TailLog("ask", 100)
		return slices.Contains(lines, "asked all")
	})
	lines, _ := tm.files.TailLog("ask", 100)
	want := []string{"@tuntap a", "answer: " + answerNoLine, "@tuntap b", "answer: " + answerNoLine, "asked all"}
	if !slices.Equal(lines, want) {
		t.Errorf("the log of the instance is %q, want %q", lines, want)
	}
	if said := strings.Count(tm.log.String(), "was no line of at most 4096 bytes"); said != 2 {
		t.Errorf("the log says %d times that an answer was no line, want 2:\n%s", said, tm.log.String())
	}
}

// TestAnInstanceNamesWhatItMayAsk: the words, none twice, and nothing
// else.
func TestAnInstanceNamesWhatItMayAsk(t *testing.T) {
	good := Instance{Name: "ask", File: "ask.cx"}.Filled()
	if good.Control == nil || len(good.Control) != 0 {
		t.Fatalf("an instance that says nothing has the control %#v, want an empty list", good.Control)
	}
	for _, control := range [][]string{{}, {ControlStatus}, {ControlTunnel, ControlPeers, ControlLists, ControlStatus}} {
		good.Control = control
		if err := good.Validate(); err != nil {
			t.Errorf("the control %q is refused: %v", control, err)
		}
	}
	for _, tt := range []struct {
		control []string
		want    string
	}{
		{[]string{"cx"}, `instance "ask" has the control "cx": it is one of status, lists, peers, tunnel`},
		{[]string{"kill-switch"}, `has the control "kill-switch"`},
		{[]string{ControlStatus, ""}, `has the control "": it is one of`},
		{[]string{ControlLists, ControlLists}, `has the control "lists" twice`},
		{[]string{"status,lists"}, `has the control "status,lists"`},
	} {
		bad := good
		bad.Control = tt.control
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("the control %q gave %v, want an error with %q", tt.control, err, tt.want)
		}
	}
}

// TestACommandThatWaitsIsNotDoneAfterTheStop (CXT-02 of the security
// review of 2026-12-13): when a process is told nothing more, a command of
// it that still waits is not begun. The goroutine of the commands looks at
// the end first: with both there, a select takes one of them by chance.
func TestACommandThatWaitsIsNotDoneAfterTheStop(t *testing.T) {
	for round := 0; round < 200; round++ {
		a, _ := taken()
		done := 0
		m := &Manager{log: log.New(io.Discard, "", 0), opts: Options{Control: func(Command) string {
			done++
			return "ok"
		}}}
		a.asked("status", false)
		a.in.end()
		m.runners.Add(1)
		m.serve(a) // it returns: the process is told nothing more
		if done != 0 {
			t.Fatalf("round %d: a command that waited was done after the stop", round)
		}
	}
}
