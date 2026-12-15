package cxmgr

import (
	"io"
	"slices"
	"strconv"
	"sync"
)

// The events (docs/design/CX-and-the-tunnel.md, section 4).
//
// A CX program may be told what happens to the tunnel: as lines on its
// standard input, which the manager holds already. The manager makes none
// of them: the engine says how things are and what changed (Events), and
// the manager gives each running process the lines of the kinds that its
// instance names. No packet goes through here, and no content of one
// (rule C2).
//
// The server never waits for a program. Each process has a queue of
// lines and one goroutine that writes them (tell). A program that reads
// too slowly, or not at all, loses lines: they are counted, and the next
// line that fits says how many were lost.

// The kinds of events that an instance may name.
const (
	// EventTunnel: the tunnel came up, or went down.
	EventTunnel = "tunnel"
	// EventConns: a connection was first seen, or left the table.
	EventConns = "conns"
)

const (
	// MaxLine is how long a line may be that a process is told, without
	// the end of the line.
	MaxLine = 512
	// queueLines is how many events wait for a process at the most.
	queueLines = 256
	// queueQuestions is how many questions wait to be written to a
	// process, at the most (M-Fixing, part 3, section 4.4). The answers
	// to commands go first, then the questions, then the events. When the
	// queue is full, the connection that asked gets the default at once,
	// and it is not counted as a lost event.
	queueQuestions = 64
	// lostLine begins the line that says how many lines were lost.
	lostLine = "event lost "
)

// eventKinds are the kinds, in the order in which they are said.
var eventKinds = []string{EventTunnel, EventConns}

// Event is one line for the processes that are told of its kind.
type Event struct {
	// Kind is the kind of the event: EventTunnel or EventConns.
	Kind string
	// Line is what the process reads, without the end of the line: plain
	// text of at most MaxLine bytes.
	Line string
}

// validLine says whether line can be told to a process as one line: not
// empty, not too long, and with no character in it that ends a line or
// that a terminal would act on.
func validLine(line string) bool {
	if line == "" || len(line) > MaxLine {
		return false
	}
	return !hasControl(line)
}

// input is what a process is still to be told on its standard input:
// the lines that wait, and how many did not fit. The events have a queue
// and the answers to what the process asked (control.go) have another, so
// that many events do not keep an answer waiting. The questions of the
// one that decides (ask.go) have one between the two.
type input struct {
	mu sync.Mutex
	// events, questions and answers have the lines that wait. Only tell
	// takes from them.
	events    chan string
	questions chan string
	answers   chan string
	// lost counts the lines that did not fit since the last one that did.
	lost uint64
	// over says that the process is told nothing more: it ended, or its
	// input is closed. done is closed then.
	over bool
	done chan struct{}
}

func newInput() *input {
	return &input{
		events:    make(chan string, queueLines),
		questions: make(chan string, queueQuestions),
		answers:   make(chan string, answerLines),
		done:      make(chan struct{}),
	}
}

// event puts the line of an event in its queue, and answer the line of an
// answer in its own. Neither ever waits.
func (in *input) event(line string)  { in.put(in.events, line) }
func (in *input) answer(line string) { in.put(in.answers, line) }

// question puts the line of a question in its queue, and says whether it
// fits. A question is no event: what does not fit is not counted as a
// lost one, and the connection that asked gets the default at once
// (section 4.4).
func (in *input) question(line string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.over {
		return false
	}
	select {
	case in.questions <- line:
		return true
	default:
		return false
	}
}

// put puts line in the queue, and never waits. When the queue is full the
// line is dropped and counted; the count goes in front of the next line
// that fits.
func (in *input) put(queue chan string, line string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.over {
		return
	}
	// Nothing but this puts lines in while the mutex is held, so what
	// has room now has room below.
	room := cap(queue) - len(queue)
	if in.lost > 0 {
		if room < 2 {
			in.lost++
			return
		}
		queue <- lostLine + strconv.FormatUint(in.lost, 10)
		in.lost = 0
	} else if room < 1 {
		in.lost++
		return
	}
	queue <- line
}

// end says that the process is told nothing more: the goroutines that
// work for its input end. It may be said more than once.
func (in *input) end() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if !in.over {
		in.over = true
		close(in.done)
	}
}

// tell writes the lines that wait to the input of the process, one after
// another: an answer before a question, and a question before an event
// (section 4.4). It is the one goroutine that writes there. It ends when
// the process ended (ended says so), or when a line cannot be written:
// the input is closed then, at a stop, or the process is gone.
//
// A program that does not read keeps this goroutine in its write. The
// close of the input ends that, and so does the end of the process; the
// stop of an instance does the first and then the second.
func (m *Manager) tell(proc *process) {
	defer m.runners.Done()
	in := proc.input
	for {
		var line string
		select {
		case line = <-in.answers:
		default:
			select {
			case line = <-in.questions:
			default:
				select {
				case <-in.done:
					return
				case line = <-in.answers:
				case line = <-in.questions:
				case line = <-in.events:
				}
			}
		}
		if _, err := io.WriteString(proc.stdin, line+"\n"); err != nil {
			// Not said in the log: it is how every stop looks from
			// here.
			in.end()
			return
		}
	}
}

// EventKinds are the kinds of events that a process which runs now is
// told of, in the order tunnel, conns. None when no such process
// runs: the engine looks at nothing then.
func (m *Manager) EventKinds() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var kinds []string
	for _, kind := range eventKinds {
		for _, inst := range m.instances {
			if told(inst) && slices.Contains(inst.def.Events, kind) {
				kinds = append(kinds, kind)
				break
			}
		}
	}
	return kinds
}

// told says whether the instance has a process that is told events now.
// The mutex is held.
func told(inst *instance) bool {
	return inst.proc != nil && inst.proc.input != nil && !inst.proc.stop &&
		len(inst.def.Events) > 0
}

// Events tells the processes what is new. kinds are the kinds that were
// looked at, as EventKinds gave them. state says how things are now, as
// the lines that a process reads first; changes are what changed since
// the call before. A process that was started since then is told state,
// and every other one is told changes: each only the lines of the kinds
// that its instance names.
//
// A process that was started after kinds were asked for may name a kind
// that was not looked at. It is told nothing this time, and state the
// next time: what a process reads first is whole.
//
// It never waits for a program. A line that is no line (validLine) is
// told to nobody, and said in the log.
func (m *Manager) Events(kinds []string, state, changes []Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, list := range [][]Event{state, changes} {
		for _, ev := range list {
			if !validLine(ev.Line) {
				m.log.Printf("cx: an event of the kind %q is no line of at most "+
					"%d bytes of plain text, and is told to no program", ev.Kind, MaxLine)
			}
		}
	}
	for _, inst := range m.instances {
		if !told(inst) {
			continue
		}
		proc, lines := inst.proc, changes
		if !proc.first {
			if slices.ContainsFunc(inst.def.Events, func(kind string) bool {
				return !slices.Contains(kinds, kind)
			}) {
				continue
			}
			proc.first, lines = true, state
		}
		for _, ev := range lines {
			if validLine(ev.Line) && slices.Contains(inst.def.Events, ev.Kind) {
				proc.input.event(ev.Line)
			}
		}
	}
}
