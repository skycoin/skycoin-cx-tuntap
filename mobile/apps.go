package mobile

import (
	"slices"
	"sync"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/pagedata"
)

// Which app made a connection is known to Android alone, and only while the
// connection has its socket. So the app is asked when the stack asks what to
// do with a connection. One that passes does not wait for the name, which
// comes a moment later, or not at all. One that is refused waits a little:
// its socket is gone with the refusal, and whose it was is what the user
// wants to know of it most.

// who asks the app whose a connection is.
type who struct {
	ID uint64 `json:"id"`
	ends
}

// ends are the two ends of a connection from the phone.
type ends struct {
	Protocol string `json:"protocol"` // "tcp" or "udp": Android says it of no other
	Src      string `json:"src"`
	SrcPort  uint16 `json:"src_port"`
	Dst      string `json:"dst"`
	DstPort  uint16 `json:"dst_port"`
}

// named is what the app says: the name of the app that made the connection
// ID, and "" when Android does not know it.
type named struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
}

const (
	// maxNames is how many names are kept. The oldest ones go first; one
	// that is still looked at is asked for again.
	maxNames = 2048
	// maxWaiting is how many questions may wait to be sent, and maxAsked
	// how many may be without an answer.
	maxWaiting = 256
	maxAsked   = 1024
	// nameWithin is how long a refusal waits for the name. The app says it
	// in a few milliseconds.
	nameWithin = 100 * time.Millisecond
	// maxNameLength is the longest name that is kept.
	maxNameLength = 64
)

// apps keeps the names of the apps by their connections. The zero value is
// not to be used: see newApps.
type apps struct {
	// questions go to the app from here, for a question must not make a
	// connection wait. One that finds no place is not asked.
	questions chan who

	mu    sync.Mutex
	last  uint64
	asked map[uint64]asked
	names map[ends]string
	order []ends // of names, the oldest first
}

// asked is a question without an answer yet. done is closed with the answer,
// or when none is waited for any more.
type asked struct {
	ends
	done chan struct{}
}

func newApps() *apps {
	return &apps{questions: make(chan who, maxWaiting), asked: map[uint64]asked{},
		names: map[ends]string{}}
}

// watch asks about each connection that the stack asks about.
func (a *apps) watch(o *forward.Options) {
	decide := o.Decide
	if decide == nil {
		return
	}
	o.Decide = func(q forward.Question) forward.Answer {
		var done <-chan struct{}
		protocol := map[uint8]string{forward.ProtoTCP: "tcp", forward.ProtoUDP: "udp"}[q.Proto]
		if protocol != "" {
			done = a.ask(ends{Protocol: protocol, Src: q.Src.String(), SrcPort: q.SrcPort,
				Dst: q.Dst.String(), DstPort: q.DstPort}, true)
		}
		answer := decide(q)
		if done != nil && !answer.Allow && !q.Bounded {
			select {
			case <-done:
			case <-q.Done:
			case <-time.After(nameWithin):
			}
		}
		return answer
	}
}

// ask asks whose the connection is. A new connection is asked about also
// when its ends have a name: that is the name of one before it. What it
// returns is closed when the answer is there, and nil when nothing was asked.
func (a *apps) ask(e ends, isNew bool) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, known := a.names[e]; known && !isNew {
		return nil
	}
	select {
	case a.questions <- who{ID: a.last + 1, ends: e}:
	default:
		return nil
	}
	if len(a.asked) >= maxAsked {
		// The app answers at once: what it did not answer by now, it will
		// not.
		for _, one := range a.asked {
			close(one.done)
		}
		clear(a.asked)
	}
	a.last++
	one := asked{ends: e, done: make(chan struct{})}
	a.asked[a.last] = one
	return one.done
}

// answered keeps what the app said.
func (a *apps) answered(n named) {
	a.mu.Lock()
	defer a.mu.Unlock()
	one, there := a.asked[n.ID]
	if !there {
		return
	}
	defer close(one.done)
	delete(a.asked, n.ID)
	e := one.ends
	if _, known := a.names[e]; !known {
		if len(a.order) >= maxNames {
			delete(a.names, a.order[0])
			a.order = slices.Delete(a.order, 0, 1)
		}
		a.order = append(a.order, e)
	}
	name := []rune(n.Name)
	a.names[e] = string(name[:min(len(name), maxNameLength)])
}

// fill puts the names to the connections. What the deny list drops comes to
// no question of the stack, so the app is asked here about those without a
// name.
func (a *apps) fill(conns []pagedata.Conn) {
	for i := range conns {
		c := &conns[i]
		if c.Direction != "out" || (c.Protocol != "tcp" && c.Protocol != "udp") {
			continue
		}
		e := ends{Protocol: c.Protocol, Src: c.Src, SrcPort: c.SrcPort, Dst: c.Dst, DstPort: c.DstPort}
		a.mu.Lock()
		name, known := a.names[e]
		a.mu.Unlock()
		if c.App = name; !known {
			a.ask(e, false)
		}
	}
}
