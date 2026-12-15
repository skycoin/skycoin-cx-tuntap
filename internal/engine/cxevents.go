package engine

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
)

// The events of the CX programs (docs/design/CX-and-the-tunnel.md,
// section 4).
//
// A CX program may be told what happens to the adapter: that it goes up
// and down (the kind "tunnel", which keeps its name), and what comes and
// goes in the table of the connections. Nothing of that comes from the
// packet path (rule C2): one goroutine of the engine looks from time to
// time at what "status" and "conns" read, and says what is different from
// the time before. The CX manager gives the lines to the programs. While
// no program that runs is told anything, nothing is looked at.

// tellEvery is how often the engine looks. An event is told up to that
// long after the fact.
const tellEvery = time.Second

// picture is what the engine saw of the adapter when it looked, for the
// kinds of events that were asked for.
type picture struct {
	// kinds are the kinds that were looked at. What is said below of
	// another kind says nothing.
	kinds []string
	// up says whether the adapter is up.
	up bool
	// conns are the entries of the connection table, each as its event
	// says it, sorted.
	conns []string
}

func (p picture) has(kind string) bool { return slices.Contains(p.kinds, kind) }

// watchEvents looks every tellEvery at what the programs are told of, and
// gives the manager what is new. It is one goroutine; it ends when the
// server stops, and Run waits for it (rule C3).
func (e *Engine) watchEvents(ctx context.Context) {
	defer e.watchers.Done()
	ticker := time.NewTicker(e.tellEvery)
	defer ticker.Stop()
	var before picture
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		before = e.tellEvents(before)
	}
}

// tellEvents looks once, and gives the manager what is new since before.
// It returns what it saw, for the next time.
func (e *Engine) tellEvents(before picture) picture {
	kinds := e.cx.EventKinds()
	if len(kinds) == 0 {
		// No program is told anything: nothing is looked at, and what was
		// seen before says nothing to the program that starts next.
		return picture{}
	}
	now := e.look(kinds)
	state, changes := eventLines(before, now)
	e.cx.Events(kinds, state, changes)
	return now
}

// look is the picture of now, for the kinds. It reads what "status" and
// "conns" read, and asks the firewall nothing.
func (e *Engine) look(kinds []string) picture {
	e.mu.Lock()
	dev, flt, stack := e.dev, e.flt, e.stack
	e.mu.Unlock()

	now := picture{kinds: kinds}
	// As "status" says it: a stack that stopped by itself took the
	// adapter with it.
	now.up = dev != nil && stack != nil && !stopped(stack)
	if now.has(cxmgr.EventConns) && flt != nil {
		for _, c := range flt.Conns() {
			now.conns = append(now.conns, connWords(c))
		}
		// Two entries may read the same, as two kinds of ICMP between two
		// addresses: for a program they are one connection.
		slices.Sort(now.conns)
		now.conns = slices.Compact(now.conns)
	}
	return now
}

// connWords is an entry of the connection table as an event says it: who
// decided, the direction, the protocol, and the two ends with their ports.
// It is what "conns" shows, and no content of a packet. A port is 0 where
// the protocol has none. The fields and their order are what they were;
// the word of the verdict says who decided (M-Fixing, section 4.6): the
// allow list, the deny list, the default, or the name of the instance.
func connWords(c filter.Conn) string {
	verdict := c.Verdict.String()
	if c.By != "" {
		verdict = c.By
	}
	return strings.Join([]string{
		verdict, c.Direction.String(), filter.ProtocolName(c.Proto),
		c.Src.String(), strconv.Itoa(int(c.SrcPort)),
		c.Dst.String(), strconv.Itoa(int(c.DstPort)),
	}, " ")
}

// eventLines makes the lines of the events from two pictures. state says
// how things are now, for a program that was just started: whether the
// adapter is up. The connections that are there already are not told.
// changes say what is different from before, for each kind that both
// pictures have: what was not looked at before has no change.
func eventLines(before, now picture) (state, changes []cxmgr.Event) {
	tunnel := func(up bool) cxmgr.Event {
		word := "down"
		if up {
			word = "up"
		}
		return cxmgr.Event{Kind: cxmgr.EventTunnel, Line: "event tunnel " + word}
	}
	conn := func(word, conn string) cxmgr.Event {
		return cxmgr.Event{Kind: cxmgr.EventConns,
			Line: "event conn " + word + " " + conn}
	}

	if now.has(cxmgr.EventTunnel) {
		state = append(state, tunnel(now.up))
		if before.has(cxmgr.EventTunnel) && before.up != now.up {
			changes = append(changes, tunnel(now.up))
		}
	}
	if now.has(cxmgr.EventConns) && before.has(cxmgr.EventConns) {
		// Both are sorted: what left the table first, then what is new.
		for _, c := range before.conns {
			if _, found := slices.BinarySearch(now.conns, c); !found {
				changes = append(changes, conn("close", c))
			}
		}
		for _, c := range now.conns {
			if _, found := slices.BinarySearch(before.conns, c); !found {
				changes = append(changes, conn("open", c))
			}
		}
	}
	return state, changes
}
