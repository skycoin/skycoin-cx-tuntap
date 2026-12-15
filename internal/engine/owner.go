package engine

import (
	"sync"
	"time"
)

// Whose port it is, for every datagram (docs/design/M-Fixing.md, sections 5.1
// and 5.3).
//
// A flow of UDP that goes to a CX program is asked of for every datagram that
// crosses, in both ways: is the port on the loopback still the program's?
// Windows answers with the whole table of its sockets each time. So a "yes"
// is good for a moment (ownerFor), for a process, a protocol and a port of
// its own, and for every flow that goes there. A "no" and an error are not
// remembered.
//
// This is for the datagrams of a flow that is made, and for nothing else.
// What makes a flow or a connection asks Windows each time (ownsListener):
// the opening of a port, the answer "process", the two looks of a new flow,
// and everything of TCP. That an open port is still open by its opening is
// asked each time too (stillOpen), and is no question to Windows.

const (
	// ownerFor is how old a "yes" may be at the most, from before Windows was
	// asked.
	ownerFor = 100 * time.Millisecond
	// clockStep is the step of the clock on Windows, rounded up: a time that
	// is measured with it may be one step longer than it says. A "yes" is
	// taken for that much less, so that none is older than ownerFor.
	clockStep = 16 * time.Millisecond
)

// ownerKey is a port on the loopback that a process of an instance says is
// its own. procID is the process, and not the instance: the next process of
// the same instance is asked of anew.
type ownerKey struct {
	instance string
	procID   uint64
	proto    string
	port     uint16
}

// ownerAsk is one question to Windows, and the "yes" that it gave.
type ownerAsk struct {
	at       time.Time     // when Windows began to be asked
	done     chan struct{} // closed once it answered
	answered bool          // under the mutex of owners
	yes      bool          // what it said; read after done is closed
}

// owners is what is remembered. Its mutex is held for no question, and no
// other mutex is taken under it.
type owners struct {
	mu    sync.Mutex
	known map[ownerKey]*ownerAsk
	// now is the clock. nil is time.Now; a test has one of its own.
	now func() time.Time
}

func (o *owners) clock() time.Time {
	if o.now != nil {
		return o.now()
	}
	return time.Now()
}

// good says whether a "yes" of a question that began at at may be taken at
// now.
func (a *ownerAsk) good(now time.Time) bool { return now.Sub(a.at) < ownerFor-clockStep }

// still says whether the port is the program's: by a "yes" that is fresh, or
// by asking. Two that ask at the same moment make one question, and the
// second waits for its answer.
func (o *owners) still(key ownerKey, ask func() bool) bool {
	came := o.clock()
	for {
		o.mu.Lock()
		one := o.known[key]
		now := o.clock()
		if one == nil || one.answered && !one.good(now) {
			one = &ownerAsk{at: now, done: make(chan struct{})}
			o.beginLocked(key, one, now)
			o.mu.Unlock()
			one.yes = ask()
			o.answer(key, one)
			return one.yes
		}
		answered := one.answered
		o.mu.Unlock()
		if answered {
			return true // only a "yes" stays
		}
		<-one.done
		// A "yes" that Windows took long for may be too old for the one who
		// waited, when it was asked before they came.
		if !one.yes || one.at.After(came) || one.good(o.clock()) {
			return one.yes
		}
	}
}

// beginLocked notes a question that begins, and lets go of every "yes" that
// is too old to be taken: what is remembered is what was asked in the last
// moment, however many ports a program names. The caller has the mutex.
func (o *owners) beginLocked(key ownerKey, one *ownerAsk, now time.Time) {
	for k, old := range o.known {
		if old.answered && !old.good(now) {
			delete(o.known, k)
		}
	}
	if o.known == nil {
		o.known = map[ownerKey]*ownerAsk{}
	}
	o.known[key] = one
}

// answer notes what Windows said, and lets go on who waits for it. A "no" is
// not kept. Neither is an answer to a question that was forgotten while it
// was being asked: the process ended, or the port was closed.
func (o *owners) answer(key ownerKey, one *ownerAsk) {
	o.mu.Lock()
	one.answered = true
	if !one.yes && o.known[key] == one {
		delete(o.known, key)
	}
	o.mu.Unlock()
	close(one.done)
}

// forgetPort lets go of what is remembered of one port of a process: the
// program closed the port that went there.
func (o *owners) forgetPort(key ownerKey) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.known, key)
}

// forgetProcess lets go of what is remembered of a process that ended. procID
// 0 is every process of the instance.
func (o *owners) forgetProcess(instance string, procID uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for k := range o.known {
		if k.instance == instance && (procID == 0 || k.procID == procID) {
			delete(o.known, k)
		}
	}
}

// ownsNow asks Windows whether the port is the program's. What cannot be
// asked is a "no".
func (e *Engine) ownsNow(key ownerKey) bool {
	ok, err := e.ownsListener(key.instance, key.procID, key.proto, key.port)
	return err == nil && ok
}

// stillOwns is ownsNow for a datagram of a flow that is made: a "yes" of the
// last moment is good enough (ownerFor).
func (e *Engine) stillOwns(key ownerKey) bool {
	return e.owners.still(key, func() bool { return e.ownsNow(key) })
}
