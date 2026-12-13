package engine

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/skycoin/tuntap/internal/cxmgr"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/forward"
	"github.com/skycoin/tuntap/internal/state"
)

// The decision of a connection (M-Fixing, part 3; docs/design/M-Fixing.md,
// sections 4 and 9). The stack asks once about each connection it takes,
// and this is what answers: the deny list, the allow list, the instance
// that decides, and the default, in the order of section 4.2. The question
// is carried to the CX manager, which asks the program of the instance
// that decides. No packet comes here: the first packet of the connection
// waits, and no other one.
//
// The engine keeps what it decided, with the closing of the connection
// that the question carries: when the lists change, the open connections
// are asked of them again (section 4.1), and the table of the connections
// ("conns") has one entry for a connection, with what was decided and by
// whom.

// Who decided, as "conns" and the events say it.
const (
	byAllow   = cxmgr.ByAllow
	byDeny    = cxmgr.ByDeny
	byDefault = cxmgr.ByDefault
)

// askTimeoutFloor and askTimeoutMost are the limits of cx.ask_ms in
// config.json, and askTimeout the default (section 4.5).
const (
	askTimeoutFloor = 100 * time.Millisecond
	askTimeoutMost  = 10 * time.Second
	askTimeout      = 2 * time.Second
)

// askWait is how long the answer of a connection may wait: cx.ask_ms of
// config.json (section 4.5). The value of the file is read at every ask.
func (e *Engine) askWait() time.Duration {
	ms := e.config().CX.AskMs
	if ms == 0 {
		return askTimeout
	}
	return time.Duration(ms) * time.Millisecond
}

// connKey is a connection as what is decided keeps it: the question names
// it, and the filter keeps its entry by it.
type connKey = filter.Key

// live is a connection that the engine answered, until it ends. The
// closing of it is what the stack gave the question: it is how the lists
// close a connection that is open (section 4.1).
type live struct {
	q     forward.Question
	by    string
	allow bool
	// answered says that the question was answered, and that nothing that
	// comes late says anything any more: the lists may have changed and
	// closed the connection while the answer of the program was on its
	// way.
	answered bool
}

// decide is what the stack asks. It never waits longer than the time
// limit, and it does not wait at all for a bounded question (Question.
// Bounded): the place of what waits was full, and the lists and the
// default answer alone (section 4.5).
func (e *Engine) decide(q forward.Question) forward.Answer {
	flt := e.filter()
	denied, allowed := false, false
	if flt != nil {
		denied, allowed = flt.Verdicts(q.Dst, q.Proto, q.DstPort)
	}
	answer := forward.Answer{By: byDefault}
	switch {
	case denied:
		answer.Allow, answer.By = false, byDeny
	case allowed:
		answer.Allow, answer.By = true, byAllow
	case q.Bounded:
		// No place to wait: the default, and no program is asked
		// (section 4.5).
		answer.Allow = e.defaultAllows(flt)
	default:
		if e.askProgram(q, &answer) {
			// The program answered, or its answer was refused: what the
			// answer said is done.
		} else {
			answer.By = byDefault
			answer.Allow = e.defaultAllows(flt)
		}
	}
	// What the lists closed while the answer waited says nothing: the
	// connection was closed, and is closed still (section 4.1).
	if !e.answerStands(q) {
		answer.Allow, answer.By = false, byDeny
	}
	e.took(q, answer)
	return answer
}

// defaultAllows is the default of the lists: what a connection that no
// rule names does. Without the lists of the filter there is nothing to
// read: the default of the file, which the filter was made with, allows.
func (e *Engine) defaultAllows(flt *filter.Device) bool {
	if flt == nil {
		cfg := e.config()
		return cfg.Filter.Default == state.DefaultAllow
	}
	return flt.Default() == filter.Allow
}

// askProgram asks the instance that decides, and waits for the answer, for
// the time limit. It says whether the answer is the program's: the
// connection gets the default when it is not, and says so in the log at
// most once a second (section 4.5).
func (e *Engine) askProgram(q forward.Question, answer *forward.Answer) bool {
	if !e.cx.AnswerIsDecide() {
		return false
	}
	wait := e.askWait()
	name, answers := e.cx.Ask(questionLine(q))
	if name == "" {
		// No instance that decides, or the queue of the questions was
		// full: the default (section 4.4).
		e.limitedAskLog("questions", "got the default at once, for no instance "+
			"that decides runs, or the queue of its questions was full")
		return false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		e.limitedAskLog("questions", "were not answered in "+waitString(wait))
		return false
	case said, ok := <-answers:
		if !ok {
			// The process that decides ended: the default at once
			// (section 4.4).
			e.limitedAskLog("questions", "were open when the process that "+
				"decides ended, and got the default")
			return false
		}
		place, rest, _ := strings.Cut(said, " ")
		switch place {
		case "accept":
			answer.Allow, answer.By = true, name
			return true
		case "block":
			answer.Allow, answer.By = false, name
			return true
		default:
			// forward or process, which no instance may give in part 3, or
			// what is no place: refused, and the default (section 4.4).
			// The manager has told the program so.
			e.limitedAskLog("answers", "were refused, and the connection "+
				"got the default: "+strings.TrimSpace(place+" "+rest))
			return false
		}
	}
}

// took notes what was decided: the filter keeps one entry for the
// connection, and the engine keeps it until it ends, with the closing of
// it, for the lists to close it (section 4.1).
func (e *Engine) took(q forward.Question, answer forward.Answer) {
	key := connKey{
		Proto: q.Proto, Src: q.Src.Unmap(), Dst: q.Dst.Unmap(),
		SrcPort: q.SrcPort, DstPort: q.DstPort,
	}
	e.decidedMu.Lock()
	if e.decided == nil {
		e.decided = map[uint64]*live{}
	}
	e.decided[q.ID] = &live{q: q, by: answer.By, allow: answer.Allow}
	e.decidedMu.Unlock()
	if flt := e.filter(); flt != nil {
		flt.Decided(key, answer.Allow, answer.By)
	}
}

// forgot says that the connection of the question ended (Options.Ended of
// the stack): the engine keeps it no more. Its entry of the table stays, as
// the entry of every connection does: what was decided of a connection
// that was blocked is in the table for a while, and "conns" says who
// closed it. It goes when nothing was seen of the connection for the
// timeout of the table.
func (e *Engine) forgot(q forward.Question) {
	e.decidedMu.Lock()
	if e.decided == nil {
		// The adapter went down, and what was decided went with it: the
		// connection that ends here is of no table any more.
		e.decidedMu.Unlock()
		return
	}
	delete(e.decided, q.ID)
	e.decidedMu.Unlock()
}

// reask asks the open connections of the lists again, after the lists
// changed (section 4.1): what the deny list names now is closed; what the
// allow list had accepted, and that no rule names any more, is closed too;
// what a program or the default accepted stays, unless the deny list names
// it. The caller has given the new rules to the filter.
func (e *Engine) reask() {
	flt := e.filter()
	if flt == nil {
		return
	}
	e.decidedMu.Lock()
	alive := make([]*live, 0, len(e.decided))
	for _, one := range e.decided {
		alive = append(alive, one)
	}
	e.decidedMu.Unlock()
	for _, one := range alive {
		denied, allowed := flt.Verdicts(one.q.Dst, one.q.Proto, one.q.DstPort)
		if !denied && !(one.by == byAllow && !allowed) {
			continue // it stays, as section 4.1 has it
		}
		e.decidedMu.Lock()
		// Still there, and not answered late: what the answer of the
		// program would have said says nothing any more.
		if now, found := e.decided[one.q.ID]; found && now == one {
			now.answered = true
			now.by, now.allow = byDeny, false
		}
		e.decidedMu.Unlock()
		if one.q.Cancel != nil {
			one.q.Cancel()
		}
		key := connKey{
			Proto: one.q.Proto, Src: one.q.Src.Unmap(), Dst: one.q.Dst.Unmap(),
			SrcPort: one.q.SrcPort, DstPort: one.q.DstPort,
		}
		if flt2 := e.filter(); flt2 != nil {
			flt2.Decided(key, false, byDeny)
		}
		e.log.Printf("the lists closed the connection to %s, for a rule of the "+
			"deny list names it, or the rule of the allow list that had it is gone",
			endOf(one.q))
	}
}

// lateAnswers says what an answer of the program says of a connection that
// the lists closed while it waited: nothing. It is asked where the answer
// is applied, by the one who asked.
func (e *Engine) answerStands(q forward.Question) bool {
	e.decidedMu.Lock()
	defer e.decidedMu.Unlock()
	one, found := e.decided[q.ID]
	return !found || !one.answered
}

// limitedAskLog says how many questions or answers were what is said, at
// most once a second (sections 4.4 and 4.5).
func (e *Engine) limitedAskLog(what, said string) {
	e.askLogMu.Lock()
	defer e.askLogMu.Unlock()
	e.askCount++
	now := time.Now()
	if now.Sub(e.askSaidAt) < time.Second {
		return
	}
	e.askSaidAt = now
	e.log.Printf("%d %s of the connections %s", e.askCount, what, said)
	e.askCount = 0
}

// endOf is a connection as the log names it.
func endOf(q forward.Question) string {
	return filter.ProtocolName(q.Proto) + " " + endText(q.Src, q.SrcPort) +
		" to " + endText(q.Dst, q.DstPort)
}

func endText(a netip.Addr, port uint16) string {
	if port == 0 {
		return a.String()
	}
	return a.String() + ":" + strconv.Itoa(int(port))
}

// waitString is a time as the log says it: in milliseconds, as the setting
// is.
func waitString(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10) + " ms"
}

// questionLine is the question as the input of the program reads it, after
// "ask <number> " (section 4.4): the direction, the protocol, and the two
// ends with their ports. The direction is always out in M-Fixing.
func questionLine(q forward.Question) string {
	return strings.Join([]string{
		"out", filter.ProtocolName(q.Proto),
		q.Src.String(), strconv.Itoa(int(q.SrcPort)),
		q.Dst.String(), strconv.Itoa(int(q.DstPort)),
	}, " ")
}
