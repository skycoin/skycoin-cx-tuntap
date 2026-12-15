package cxmgr

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// The questions and the answers of the instance that decides (M-Fixing,
// part 3; docs/design/M-Fixing.md, sections 4.3 to 4.5).
//
// The engine asks (Options.Decide of the stack is its asking): the manager
// finds the instance that decides, gives the question its number, writes
// the line in the queue of the questions, and gives the engine a channel
// that the answer comes on. The manager takes the answers out of the
// output of the process before the words of control are looked at, and
// gives each to who waits for its number. No packet goes through here
// (rule C2): a question names the ends of a connection, as an event does.

// askPrefix begins the line of a question on the input of the program.
const askPrefix = "ask "

// answerWord begins the line of an answer on the output of the program,
// after the prefix of a command: "@tuntap answer <number> <place> ...".
const answerWord = "answer "

// The places that an answer names. What an instance may give is checked
// against the words of its control: accept and block need decide, and
// forward and process their own words (section 4.3).
const (
	placeAccept  = "accept"
	placeBlock   = "block"
	placeForward = "forward"
	placeProcess = "process"
)

// Who decided of a connection, as "conns" and the kind "conns" of the
// events say it: the allow list, the deny list, the default, or the name
// of the instance that decides (section 4.6). The words are ours, for the
// manager imports the standard library alone (rule C2); the filter and the
// engine say the same.
const (
	ByAllow   = "allow"
	ByDeny    = "deny"
	ByDefault = "default"
)

// Ask asks the instance that decides about a connection. line is what
// follows "ask <number> " on the input of the program, as "out tcp
// 10.10.0.2 50123 93.184.216.34 443". It gives the name of the instance
// that decides, the running process identifier, the question number written
// to the program, and the channel that the answer comes on, which has room
// for one. The channel is closed when the process ended: the answer is
// none then, and the connection gets the default at once (section 4.4).
//
// "", 0, 0, nil when there is no instance that decides, when the line is
// longer than a line may be, or when the queue of the questions is full:
// the connection gets the default at once then, and it is not counted as a
// lost event.
func (m *Manager) Ask(line string) (string, uint64, uint64, <-chan string) {
	if len(askPrefix)+len(line)+1 > MaxLine {
		return "", 0, 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", 0, 0, nil
	}
	inst, found := m.theDecider()
	if !found {
		return "", 0, 0, nil
	}
	if inst.proc == nil || inst.proc.input == nil {
		return "", 0, 0, nil
	}
	inst.nextAsk++
	number := inst.nextAsk
	whole := askPrefix + strconv.FormatUint(number, 10) + " " + line
	if !inst.proc.input.question(whole) {
		// The queue of the questions is full: the connection gets the
		// default at once (section 4.4). It is not counted as a lost
		// event; it is said in the log at most once a second.
		inst.refusedQuestions++
		if now := time.Now(); now.Sub(inst.saidRefusedAt) >= time.Second {
			m.log.Printf("cx %s: %d connections got the default, for the queue of "+
				"the questions was full", inst.def.Name, inst.refusedQuestions)
			inst.refusedQuestions, inst.saidRefusedAt = 0, now
		}
		return "", 0, 0, nil
	}
	answers := make(chan string, 1)
	if inst.pending == nil {
		inst.pending = map[uint64]chan string{}
	}
	inst.pending[number] = answers
	return inst.def.Name, inst.proc.id, number, answers
}

// RetireQuestion takes the question of the number back, when the one who
// asked has stopped waiting for it: the time limit of the engine ended
// (section 4.5). The question leaves what is waited for, so that the
// bound of what waits is also the bound of what is remembered, and a
// late answer is then an answer to a question of that number that no one
// waits for (R-Fixing-04). It says whether the question was still there.
func (m *Manager) RetireQuestion(name string, procID uint64, number uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, found := m.instances[name]
	if !found || inst.proc == nil || (procID != 0 && inst.proc.id != procID) {
		return false
	}
	if _, waiting := inst.pending[number]; !waiting {
		return false
	}
	delete(inst.pending, number)
	return true
}

// AnswerFeedback tells a deciding program that its answer to question number
// was not taken by the engine (for example, a forbidden forward destination
// or an own port that does not belong to the instance; section 4.4). kind is
// "refused" or "error". It never waits.
func (m *Manager) AnswerFeedback(name string, procID uint64, kind string, number uint64, why string) {
	if kind != "refused" && kind != "error" {
		kind = "error"
	}
	clean := cleanFeedback(why)
	line := kind + " answer " + strconv.FormatUint(number, 10)
	if clean != "" {
		line += " " + clean
	}
	if len(line) > MaxAnswer {
		line = strings.ToValidUTF8(line[:MaxAnswer], "")
	}
	m.mu.Lock()
	inst, found := m.instances[name]
	if found && inst.proc != nil && (procID == 0 || inst.proc.id == procID) && inst.proc.input != nil {
		inst.proc.input.answer(line)
	}
	m.mu.Unlock()
}

// cleanFeedback makes s one line of plain text for an answer line.
func cleanFeedback(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)), " ")
}

// NotifyProcess writes "process <number> <port>" to the deciding instance's
// standard input once tuntap has connected to its loopback port (section 5.1).
// It uses the bounded questions queue (never waits, not counted as a lost
// event); when that queue is full the notice is dropped and logged at most
// once a second.
func (m *Manager) NotifyProcess(name string, procID uint64, number uint64, localPort uint16) {
	line := "process " + strconv.FormatUint(number, 10) + " " + strconv.Itoa(int(localPort))
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, found := m.instances[name]
	if !found || inst.proc == nil || inst.proc.stop || (procID != 0 && inst.proc.id != procID) || inst.proc.input == nil {
		return
	}
	if !inst.proc.input.question(line) {
		inst.droppedProcess++
		if now := time.Now(); now.Sub(inst.saidDroppedAt) >= time.Second {
			m.log.Printf("cx %s: %d process notices were dropped, for the queue of "+
				"the questions was full", inst.def.Name, inst.droppedProcess)
			inst.droppedProcess, inst.saidDroppedAt = 0, now
		}
	}
}

// IsProcess reports whether name currently has a running (non-stopping)
// process with identifier procID.
func (m *Manager) IsProcess(name string, procID uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, found := m.instances[name]
	return found && inst.proc != nil && !inst.proc.stop && inst.proc.id == procID
}

// OwnsListener reports whether 127.0.0.1:<port> for proto ("tcp" or "udp")
// is owned exclusively by a process in the running tree of instance name
// (with procID when non-zero). Where the system cannot check ownership, it
// fails closed and returns ErrPortCheckUnsupported (M-Fixing, section 5.1).
func (m *Manager) OwnsListener(name string, procID uint64, proto string, port uint16) (bool, error) {
	tree := m.runningTree(name, procID)
	if tree == nil {
		return false, nil
	}
	owner, ok := tree.(PortOwner)
	if !ok {
		return false, ErrPortCheckUnsupported
	}
	return owner.OwnsListener(proto, port)
}

// OwnsTCPPeer reports whether the established loopback TCP peer socket
// (local 127.0.0.1:<ownPort>, remote 127.0.0.1:<clientPort>) belongs to the
// running tree of instance name (with procID when non-zero).
func (m *Manager) OwnsTCPPeer(name string, procID uint64, ownPort, clientPort uint16) (bool, error) {
	tree := m.runningTree(name, procID)
	if tree == nil {
		return false, nil
	}
	owner, ok := tree.(PortOwner)
	if !ok {
		return false, ErrPortCheckUnsupported
	}
	return owner.OwnsTCPPeer(ownPort, clientPort)
}

// runningTree returns the Tree of the running (non-stopping) process of name,
// matching procID when non-zero, or nil.
func (m *Manager) runningTree(name string, procID uint64) Tree {
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, found := m.instances[name]
	if !found || inst.proc == nil || inst.proc.stop || (procID != 0 && inst.proc.id != procID) {
		return nil
	}
	return inst.proc.tree
}

// theDecider is the instance that decides, while its process runs. The
// mutex is held.
func (m *Manager) theDecider() (*instance, bool) {
	for _, inst := range m.instances {
		if slices.Contains(inst.def.Control, ControlDecide) &&
			inst.proc != nil && !inst.proc.stop && inst.proc.input != nil {
			return inst, true
		}
	}
	return nil, false
}

// AnswerIsDecide says whether the instance of the name has the word
// decide, while its process runs: it is the one that is asked about the
// connections. The engine asks, before it asks a question.
func (m *Manager) AnswerIsDecide() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, found := m.theDecider()
	return found
}

// Decider is the name of the instance that decides, while its process
// runs, and "" when none does (M-Fixing, part 5, section 6): what
// "status" says of who decides.
func (m *Manager) Decider() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if inst, found := m.theDecider(); found {
		return inst.def.Name
	}
	return ""
}

// answered is what the program answered. number is the number of the
// question, answer what came after "answer <number> ", and long says that
// the line was longer than a line may be. It is the goroutine of the
// output, and never waits.
func (m *Manager) answered(a *answering, number uint64, answer string, long bool) {
	now := time.Now()
	m.mu.Lock()
	inst, found := m.instances[a.name]
	if found && inst.proc != nil {
		if ch, waiting := inst.pending[number]; waiting {
			delete(inst.pending, number)
			place, _, _ := strings.Cut(answer, " ")
			switch {
			case long:
				m.answerRefused(inst, ch, number,
					"the answer is longer than a line")
			case hasControl(answer):
				m.answerRefused(inst, ch, number,
					"the answer has a control character in it")
			case place != placeAccept && place != placeBlock &&
				place != placeForward && place != placeProcess:
				m.answerRefused(inst, ch, number,
					"the place is not accept, block, forward or process")
			case !slices.Contains(inst.def.Control, ControlDecide):
				m.answerRefused(inst, ch, number,
					"the instance has not the word "+ControlDecide)
			case place == placeForward && !slices.Contains(inst.def.Control, ControlForward):
				m.answerRefused(inst, ch, number,
					"the instance has not the word "+ControlForward)
			case place == placeProcess && !slices.Contains(inst.def.Control, ControlProcess):
				m.answerRefused(inst, ch, number,
					"the instance has not the word "+ControlProcess)
			default:
				// The answer is given to who waits, and once. It gets no
				// line (section 4.4). The one who asked may have stopped
				// waiting: the answer is dropped then, and the
				// connection had the default already.
				select {
				case ch <- answer:
				default:
				}
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()
			return
		}
	}
	m.mu.Unlock()
	// No question of that number waits: it was answered once already, or
	// it was never asked. Neither the queue of the process nor the log is
	// filled with it (section 4.4).
	a.unknown(now, "error answer "+strconv.FormatUint(number, 10)+
		" no question of that number waits")
}

// answerRefused says the program why its answer is not done, and lets who
// waits go on: the connection gets the default. The mutex is held. The
// channel has room for one, and who asked may be gone.
func (m *Manager) answerRefused(inst *instance, ch chan string,
	number uint64, why string) {
	inst.proc.input.answer("refused answer " + strconv.FormatUint(number, 10) +
		" " + why)
	select {
	case ch <- "refused":
	default:
	}
}

// asking is what the answers of one process go through. It counts the
// answers for numbers that no question waits for, and says them at most
// once a second. It is of the goroutine that copies the output, and of no
// other.
type answering struct {
	m    *Manager
	name string
	in   *input
	logf func(format string, args ...any)

	// missed counts the answers for numbers that no question waits for
	// since saidAt, and saidAt is when the last one was said.
	missed int
	saidAt time.Time
}

// got gives an answer of the program on: the number of the question it
// answers, and what came after the number. long says that the line was
// longer than a line may be. It never waits.
func (a *answering) got(number uint64, answer string, long bool) {
	a.m.answered(a, number, answer, long)
}

// unknown counts an answer for a number that no question waits for. The
// program gets its error line at most once a second, and the log says how
// many there were, at most once a second: answers for numbers the program
// was never asked fill neither its queue nor the log (section 4.4).
func (a *answering) unknown(now time.Time, line string) {
	a.missed++
	if now.Sub(a.saidAt) < time.Second {
		return
	}
	a.saidAt = now
	a.in.answer(line)
	a.logf("cx %s: %d answers were for numbers that no question of it waits for",
		a.name, a.missed)
	a.missed = 0
}

// resolvePendingAnswers closes the questions that wait, at the end of the
// process: their answers are none, and the connections get the default at
// once (section 4.4). The mutex is held.
func (m *Manager) resolvePendingAnswers(inst *instance) {
	for number, ch := range inst.pending {
		delete(inst.pending, number)
		close(ch)
	}
}
