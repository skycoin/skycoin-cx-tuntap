package engine

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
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
// close a connection that is open (section 4.1). For a forwarded connection,
// fwdDst and fwdPort record where it actually went so reask checks the lists
// against the new place as well as the original one.
type live struct {
	q       forward.Question
	by      string
	allow   bool
	to      string
	fwdDst  netip.Addr
	fwdPort uint16
	// process is the process that an answer "process" gave the connection
	// to (forward.Answer.Process), and 0 for every other connection.
	process uint64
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
		answer.Allow, answer.Action, answer.By = false, forward.ActionBlock, byDeny
	case allowed:
		answer.Allow, answer.Action, answer.By = true, forward.ActionAccept, byAllow
	case q.Bounded:
		// No place to wait: the default, and no program is asked
		// (section 4.5).
		e.applyDefault(flt, &answer)
	default:
		if !e.askProgram(q, flt, &answer) {
			e.applyDefault(flt, &answer)
		}
	}
	if isOver(q) {
		// The stack is being closed, and takes no answer any more: nothing
		// was decided, and nothing is noted.
		return forward.Answer{Allow: false, Action: forward.ActionBlock, By: answer.By}
	}
	if e.atVerdict != nil {
		e.atVerdict(q)
	}
	// What the lists closed while the answer waited says nothing: the
	// connection was closed, and is closed still (section 4.1).
	if !e.answerStands(q) {
		answer = forward.Answer{Allow: false, Action: forward.ActionBlock, By: byDeny}
	}
	// An "accept" to an address in the network of the adapter has nowhere to
	// go (S6-01: nothing is dialed into the adapter network). Refuse it here
	// so conns does not record it as allowed.
	if answer.Action == forward.ActionAccept && e.inAdapter(q.Dst) {
		answer.Allow = false
		answer.Action = forward.ActionBlock
	}
	e.took(q, answer)
	// Re-check the lists after q.ID is visible to reask() so a list
	// update racing with the decision cannot slip past: a new deny
	// closes, and an allow rule that was taken away in the window
	// between the verdict and this registration closes too — reask
	// cannot see a connection that is not registered yet (R-Fixing-05).
	if answer.Allow {
		if fltNow := e.filter(); fltNow != nil {
			denied, allowed := fltNow.Verdicts(q.Dst, q.Proto, q.DstPort)
			if !denied && answer.Action == forward.ActionForward && answer.Target.IsValid() {
				denied, _ = fltNow.Verdicts(answer.Target.Addr(), q.Proto, answer.Target.Port())
			}
			lost := denied
			if !lost && answer.By == byAllow && !allowed {
				lost = true
			}
			if lost {
				answer = forward.Answer{Allow: false, Action: forward.ActionBlock, By: byDeny}
				e.took(q, answer)
			}
		}
	}
	return answer
}

// isOver says whether the stack that asked waits for the answer no more
// (Question.Done).
func isOver(q forward.Question) bool {
	select {
	case <-q.Done:
		return true
	default:
		return false
	}
}

// applyDefault sets answer to the default verdict of the lists.
func (e *Engine) applyDefault(flt *filter.Device, answer *forward.Answer) {
	allow := e.defaultAllows(flt)
	act := forward.ActionBlock
	if allow {
		act = forward.ActionAccept
	}
	*answer = forward.Answer{Allow: allow, Action: act, By: byDefault}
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
func (e *Engine) askProgram(q forward.Question, flt *filter.Device, answer *forward.Answer) bool {
	if !e.cx.AnswerIsDecide() {
		return false
	}
	wait := e.askWait()
	name, procID, number, answers := e.cx.Ask(questionLine(q))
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
		// The question is taken back: what waits is bounded by what the
		// engine still waits for, and a late answer is one to a question
		// of that number that no one waits for (R-Fixing-04).
		e.cx.RetireQuestion(name, procID, number)
		e.limitedAskLog("questions", "were not answered in "+waitString(wait))
		return false
	case <-q.Done:
		// The stack is being closed: nobody waits for the answer any more,
		// and the time limit is not waited out (R-Fixing-09).
		e.cx.RetireQuestion(name, procID, number)
		return false
	case said, ok := <-answers:
		if !ok {
			// The process that decides ended: the default at once
			// (section 4.4).
			e.limitedAskLog("questions", "were open when the process that "+
				"decides ended, and got the default")
			return false
		}
		if said == "refused" {
			// cxmgr already sent "refused answer <number> <why>" to the program.
			e.limitedAskLog("answers", "were refused by the manager, and the connection got the default")
			return false
		}
		return e.applyProgramAnswer(q, flt, name, procID, number, said, answer)
	}
}

// applyProgramAnswer parses and validates an answer line from the deciding
// program (accept, block, forward <addr> <port>, process <own port>). On any
// error or refusal it informs the program via AnswerFeedback and returns
// false so the connection gets the default of the lists (sections 4.4, 5).
func (e *Engine) applyProgramAnswer(q forward.Question, flt *filter.Device,
	name string, procID, number uint64, said string, answer *forward.Answer) bool {
	reject := func(kind, why string) bool {
		e.cx.AnswerFeedback(name, procID, kind, number, why)
		e.limitedAskLog("answers", "were refused, and the connection got the default: "+sanitizeReason(why))
		return false
	}
	words := strings.Fields(said)
	if len(words) == 0 {
		return reject("error", "the answer is empty")
	}
	switch words[0] {
	case "accept":
		if len(words) != 1 {
			return reject("error", "accept takes nothing after it")
		}
		if e.inAdapter(q.Dst) {
			return reject("refused", "accept has nowhere to go in the network of the adapter")
		}
		*answer = forward.Answer{Allow: true, Action: forward.ActionAccept, By: name}
		return true
	case "block":
		if len(words) != 1 {
			return reject("error", "block takes nothing after it")
		}
		*answer = forward.Answer{Allow: false, Action: forward.ActionBlock, By: name}
		return true
	case "forward":
		if q.Proto == forward.ProtoICMP {
			return reject("refused", "a ping cannot be forwarded")
		}
		addr, port, kind, why := parseForwardArgs(words[1:])
		if why != "" {
			return reject(kind, why)
		}
		if q.CanForward != nil && !q.CanForward(addr) {
			return reject("refused", addr.String()+" is refused as a forward destination")
		}
		// The deny list stands over the new place (section 5.2).
		if flt != nil {
			if denied, _ := flt.Verdicts(addr, q.Proto, port); denied {
				return reject("refused", "the deny list names "+netip.AddrPortFrom(addr, port).String())
			}
		}
		*answer = forward.Answer{
			Allow:  true,
			Action: forward.ActionForward,
			By:     name,
			Target: netip.AddrPortFrom(addr, port),
		}
		return true
	case "process":
		if q.Proto == forward.ProtoICMP {
			return reject("refused", "a ping cannot be processed")
		}
		ownPort, kind, why := parseProcessArgs(words[1:])
		if why != "" {
			return reject(kind, why)
		}
		protoName := filter.ProtocolName(q.Proto)
		owned, err := e.ownsListener(name, procID, protoName, ownPort)
		if err != nil {
			if errors.Is(err, cxmgr.ErrPortCheckUnsupported) {
				return reject("refused", err.Error())
			}
			e.log.Printf("cx %s: checking ownership of %s port %d failed: %v", name, protoName, ownPort, err)
			return reject("refused", "could not verify ownership of "+protoName+" port "+strconv.Itoa(int(ownPort))+" on 127.0.0.1")
		}
		if !owned {
			return reject("refused", protoName+" port "+strconv.Itoa(int(ownPort))+" on 127.0.0.1 is not owned by this instance")
		}
		key := ownerKey{instance: name, procID: procID, proto: protoName, port: ownPort}
		*answer = forward.Answer{
			Allow:   true,
			Action:  forward.ActionProcess,
			By:      name,
			Target:  netip.AddrPortFrom(loopbackV4, ownPort),
			Process: procID,
			// The connection is known here by its process when this is asked
			// (took). A process that ended before that ended nothing of it:
			// it is not there any more, and that is seen now. One that ends
			// after that ends the flow (endFlowsOf).
			VerifyListener: func() bool {
				return e.cx.IsProcess(name, procID) && e.ownsNow(key)
			},
			VerifyDatagram: func() bool { return e.stillOwns(key) },
			VerifyTCPPeer: func(localPort uint16) bool {
				ok, err := e.ownsTCPPeer(name, procID, ownPort, localPort)
				return err == nil && ok
			},
			OnProcess: func(localPort uint16) {
				e.cx.NotifyProcess(name, procID, number, localPort)
			},
		}
		return true
	default:
		return reject("refused", "the place is not accept, block, forward or process")
	}
}

// connKeyOf is the connection that is asked of, as the filter names it.
func connKeyOf(q forward.Question) connKey {
	return connKey{
		Proto: q.Proto, Src: q.Src.Unmap(), Dst: q.Dst.Unmap(),
		SrcPort: q.SrcPort, DstPort: q.DstPort,
	}
}

// took notes what was decided: the filter keeps one entry for the
// connection, and the engine keeps it until it ends, with the closing of
// it, for the lists to close it (section 4.1).
func (e *Engine) took(q forward.Question, answer forward.Answer) {
	key := connKeyOf(q)
	to := ""
	var fwdDst netip.Addr
	var fwdPort uint16
	if answer.Allow && answer.Target.IsValid() {
		switch answer.Action {
		case forward.ActionForward:
			to = answer.Target.String()
			fwdDst = answer.Target.Addr().Unmap()
			fwdPort = answer.Target.Port()
		case forward.ActionProcess:
			to = answer.Target.String()
		}
	}
	e.decidedMu.Lock()
	if e.decided == nil {
		e.decided = map[uint64]*live{}
	}
	e.decided[q.ID] = &live{
		q: q, by: answer.By, allow: answer.Allow,
		to: to, fwdDst: fwdDst, fwdPort: fwdPort, process: answer.Process,
	}
	e.decidedMu.Unlock()
	if flt := e.filter(); flt != nil {
		flt.DecidedTo(key, answer.Allow, answer.By, to)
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

// endFlowsOf ends the flows of UDP that an answer "process" gave to the
// process procID, which ended (section 5.1). They are known by the process:
// the flows of the next process of the same instance go on. A connection of
// TCP needs none of it, for it ends with the socket of the program.
//
// A flow that is being made and is not noted yet (took) is not found here.
// It finds that its process is gone, when it looks whose port it is after
// that (VerifyListener of the answer).
func (e *Engine) endFlowsOf(procID uint64) {
	if procID == 0 {
		return
	}
	var cancels []func()
	e.decidedMu.Lock()
	for _, one := range e.decided {
		if one.process == procID && one.q.Proto == forward.ProtoUDP && one.q.Cancel != nil {
			cancels = append(cancels, one.q.Cancel)
		}
	}
	e.decidedMu.Unlock()
	// Cancel waits for the datagram that is being sent, and the end of the
	// flow comes back here (forgot): no mutex is held.
	for _, cancel := range cancels {
		cancel()
	}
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
		// For a forwarded connection, the filter on the adapter sees only
		// the original destination: ask the deny list of the new place too
		// (M-Fixing, part 4, section 4.1).
		if !denied && one.fwdDst.IsValid() {
			denied, _ = flt.Verdicts(one.fwdDst, one.q.Proto, one.fwdPort)
		}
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
			flt2.DecidedTo(key, false, byDeny, one.to)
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

// inAdapter reports whether addr lies inside any adapter network of the
// current config (excluding default routes).
func (e *Engine) inAdapter(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, n := range e.config().AdapterNetworks() {
		if n.Contains(addr) {
			return true
		}
	}
	return false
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
