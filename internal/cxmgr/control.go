package cxmgr

import (
	"io"
	"strconv"
	"strings"
	"time"
)

// The control (docs/design/CX-and-the-tunnel.md, section 5).
//
// A CX program may ask the server for a few things: what an administrator
// gave its instance with the words of "control", and nothing else. It asks
// with a line on its standard output that begins with "@tuntap ". The
// manager reads the output of every process already; it takes these
// lines out of it, holds them to the limits, and gives each to the engine
// (Options.Control), which checks the words and does what was asked. The
// answer is one line on the standard input of the program.
//
// The local API stays closed to the process (S4-01). No packet goes
// through here (rule C2).

// The words that an instance may name in "control".
const (
	// ControlStatus: the program may read the status and the two lists.
	ControlStatus = "status"
	// ControlLists: the program may change the allow list and the deny
	// list.
	ControlLists = "lists"
	// ControlTunnel: the program may bring the tunnel up and down.
	ControlTunnel = "tunnel"
	// ControlDecide: the program decides of every connection that the
	// lists do not name (M-Fixing, part 3, section 4.3). One instance
	// that has it runs at a time.
	ControlDecide = "decide"
	// ControlForward: the program that decides may answer "forward
	// <address> <port>" (M-Fixing, part 4, section 5.2). Requires decide.
	ControlForward = "forward"
	// ControlProcess: the program that decides may answer "process <own
	// port>" (M-Fixing, part 4, section 5.1). Requires decide.
	ControlProcess = "process"
	// ControlPorts: the program may open, close and list ports at the
	// address of tuntap (M-Fixing, part 4, section 5.3). Needs no decide.
	ControlPorts = "ports"
)

// controlWords are the words, in the order in which they are said.
var controlWords = []string{
	ControlStatus, ControlLists, ControlTunnel, ControlDecide,
	ControlForward, ControlProcess, ControlPorts,
}

// The limits of the commands.
const (
	// CommandPrefix begins a line of the output that is a command.
	CommandPrefix = "@tuntap "
	// MaxCommand is how long a command may be, without the prefix.
	MaxCommand = 1024
	// MaxAnswer is how long an answer may be, without the end of the
	// line.
	MaxAnswer = 4096
	// commandsWaiting is how many commands of a process wait while one
	// is done.
	commandsWaiting = 16
	// A process may ask commandsASecond times a second, and
	// commandsAtOnce at once.
	commandsASecond = 10
	commandsAtOnce  = 20
	// answerLines is how many answers wait for a process at the most:
	// those of the commands that wait, and those of a burst that was
	// refused.
	answerLines = 2 * (commandsWaiting + commandsAtOnce)
)

// Command is what a process asked.
type Command struct {
	// Instance is the name of the instance that asked.
	Instance string
	// ProcID identifies the running process of the instance that asked, so
	// what it opens is tied to that process alone and closes when it ends.
	ProcID uint64
	// May are the words of the control of the instance: what it may ask.
	May []string
	// Text is the command, without the prefix: plain text of at most
	// MaxCommand bytes.
	Text string
}

// What the manager answers by itself, without asking the engine.
var (
	answerTooLong = "error the command is longer than " + strconv.Itoa(MaxCommand) + " bytes"
	answerNoText  = "error the command is empty, or has a character in it that is no plain text"
	answerTooFast = "refused more than " + strconv.Itoa(commandsASecond) + " commands a second"
	answerTooMany = "refused " + strconv.Itoa(commandsWaiting) + " commands wait already"
)

const (
	answerNoControl = "error this server takes no commands of a program"
	answerNoLine    = "error the answer of the server was no line"
)

// asker takes the commands of one process: it finds them in the output,
// holds them to the limits, and gives them to the goroutine that does them
// (serve).
type asker struct {
	name     string
	procID   uint64
	may      []string
	in       *input
	commands chan string
	logf     func(format string, args ...any)

	// What follows is of the goroutine that copies the output, and of no
	// other.
	tokens float64   // how many commands may be asked now
	last   time.Time // when the tokens were counted
	// refused counts what the limits refused since it was said last, at
	// saidAt: a program that asks without end does not fill the log.
	refused int
	saidAt  time.Time
}

func newAsker(name string, procID uint64, may []string, in *input, logf func(string, ...any)) *asker {
	return &asker{name: name, procID: procID, may: may, in: in, logf: logf,
		commands: make(chan string, commandsWaiting),
		tokens:   commandsAtOnce, last: time.Now()}
}

// asked takes one line of the output that began with the prefix. command
// is what came after it; long says that it was longer than a command may
// be. It never waits: what cannot be taken is answered at once.
func (a *asker) asked(command string, long bool) {
	now := time.Now()
	a.tokens = min(commandsAtOnce, a.tokens+now.Sub(a.last).Seconds()*commandsASecond)
	a.last = now
	switch {
	case a.tokens < 1:
		a.limit(now, answerTooFast)
		return
	case long:
		a.tokens--
		a.logf("cx %s: asked a command of more than %d bytes: it is not done",
			a.name, MaxCommand)
		a.in.answer(answerTooLong)
		return
	case !plainText(command):
		a.tokens--
		a.logf("cx %s: asked %q, which is no plain text: it is not done", a.name, command)
		a.in.answer(answerNoText)
		return
	}
	a.tokens--
	select {
	case a.commands <- command:
	default:
		a.limit(now, answerTooMany)
	}
}

// limit answers a command that a limit refused, and says it in the log:
// the first one, and then once a second with how many there were.
func (a *asker) limit(now time.Time, answer string) {
	a.in.answer(answer)
	a.refused++
	if now.Sub(a.saidAt) < time.Second {
		return
	}
	a.logf("cx %s: %d commands were refused for the limits (at most %d a second "+
		"and %d at once, and %d that wait): %s", a.name, a.refused,
		commandsASecond, commandsAtOnce, commandsWaiting, answer)
	a.refused, a.saidAt = 0, now
}

// plainText says whether a command is text that can be given on: not
// empty, and with no control character in it.
func plainText(command string) bool {
	return strings.TrimSpace(command) != "" && !hasControl(command)
}

// serve does the commands of a process, one after another. It is the one
// goroutine that does; it ends when the process is told nothing more
// (input.end). A command that is being done then is done to its end, and
// one that waits is not begun: the end is looked at first, in every turn,
// because a select that has both takes one of them by chance (CXT-02).
func (m *Manager) serve(a *asker) {
	defer m.runners.Done()
	for {
		select {
		case <-a.in.done:
			return
		default:
		}
		select {
		case <-a.in.done:
			return
		case command := <-a.commands:
			select {
			case <-a.in.done:
				return
			default:
			}
			answer := answerNoControl
			if m.opts.Control != nil {
				answer = m.opts.Control(Command{Instance: a.name, ProcID: a.procID, May: a.may, Text: command})
			}
			if !validAnswer(answer) {
				m.log.Printf("cx %s: the answer to %q was no line of at most %d bytes "+
					"of plain text, and is not given on", a.name, command, MaxAnswer)
				answer = answerNoLine
			}
			// Every command is in the log, with what came of it.
			m.log.Printf("cx %s: asked %q: %s", a.name, command, short(answer))
			a.in.answer(answer)
		}
	}
}

// validAnswer says whether an answer can be given to a process as one
// line: it begins with "ok", "refused" or "error", so never as an event
// does, and it is plain text of at most MaxAnswer bytes.
func validAnswer(answer string) bool {
	word, _, _ := strings.Cut(answer, " ")
	if word != "ok" && word != "refused" && word != "error" {
		return false
	}
	return len(answer) <= MaxAnswer && !hasControl(answer)
}

// short is an answer as the log says it: its beginning, when it is long.
func short(answer string) string {
	const most = 200
	if len(answer) <= most {
		return answer
	}
	return answer[:most] + " ... (" + strconv.Itoa(len(answer)) + " bytes)"
}

// asks is the writer that the output of a process goes through when its
// instance has a control. Every byte goes on to the log of the instance
// as it is. Each whole line that begins with the prefix is a command
// besides, or an answer of the one that decides (ask.go).
//
// One goroutine writes here: the one that copies the output of the
// process.
type asks struct {
	log   io.Writer
	asker *asker
	// answers takes the answers of the program, for the instance that
	// decides. It is never nil when asker is not.
	answers *answering
	// line is the line that is not whole yet, as far as it may be a
	// command: no more than the prefix and the longest command.
	line []byte
	// skip says that the rest of the line is not looked at: it does not
	// begin with the prefix. long says that it does, and is longer than
	// a command may be.
	skip, long bool
}

func (w *asks) Write(p []byte) (int, error) {
	n, err := w.log.Write(p)
	// What is asked is done also when the log could not take it: the log
	// says so by itself.
	for _, c := range p {
		switch {
		case c == '\n':
			w.whole()
		case w.skip || w.long:
		case len(w.line) < len(CommandPrefix) && c != CommandPrefix[len(w.line)]:
			w.skip = true
		case len(w.line) >= len(CommandPrefix)+MaxCommand+1:
			// One more than the longest: a carriage return may end it.
			w.long = true
		default:
			w.line = append(w.line, c)
		}
	}
	return n, err
}

// whole is called at the end of a line: a line that began with the prefix
// is a command, or an answer of the one that decides. An answer does not
// go through the queue of the commands, which takes ten a second: it goes
// to who waits for its number (section 4.4).
func (w *asks) whole() {
	line, skip, long := w.line, w.skip, w.long
	w.line, w.skip, w.long = w.line[:0], false, false
	if skip || len(line) < len(CommandPrefix) {
		return
	}
	command := strings.TrimSuffix(string(line[len(CommandPrefix):]), "\r")
	tooLong := long || len(command) > MaxCommand
	if rest, is := strings.CutPrefix(command, answerWord); is {
		// "answer <number> <place> ..." (section 4.4). A number that
		// cannot be read is an answer for none.
		word, rest2, _ := strings.Cut(rest, " ")
		number, err := strconv.ParseUint(word, 10, 64)
		if err != nil {
			w.answers.unknown(time.Now(),
				"error answer "+strconv.Quote(word)+" is no number")
			return
		}
		w.answers.got(number, rest2, tooLong)
		return
	}
	w.asker.asked(command, tooLong)
}
