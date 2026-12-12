package engine

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skycoin/tuntap/internal/cxmgr"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/transport"
)

// The events of the CX programs (docs/design/CX-and-the-tunnel.md,
// section 4).
//
// A CX program may be told what happens to the tunnel. Nothing of that
// comes from the packet path (rule C2): one goroutine of the engine looks
// from time to time at what "status" and "conns" read, and says what is
// different from the time before. The CX manager gives the lines to the
// programs. While no program that runs is told anything, nothing is
// looked at.

// tellEvery is how often the engine looks. An event is told up to that
// long after the fact.
const tellEvery = time.Second

// picture is what the engine saw of the tunnel when it looked, for the
// kinds of events that were asked for.
type picture struct {
	// kinds are the kinds that were looked at. What is said below of
	// another kind says nothing.
	kinds []string
	// up says whether the tunnel is up.
	up bool
	// online are the peers that are online, by their address in the
	// tunnel, in the order of the addresses.
	online []netip.Addr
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
	cfg, dev, flt, tr := e.cfg, e.dev, e.flt, e.tr
	e.mu.Unlock()

	now := picture{kinds: kinds}
	// As "status" says it: a transport that stopped by itself took the
	// adapter with it.
	now.up = dev != nil && tr != nil && !stopped(tr)
	if now.has(cxmgr.EventPeers) && now.up {
		now.online = onlinePeers(cfg, tr.Status().Peers, time.Now())
	}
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

// onlinePeers are the peers of config.json that are online at the time
// now, as "status" says it, by their address in the tunnel and in the
// order of the addresses.
func onlinePeers(cfg state.Config, live []transport.PeerStatus, now time.Time) []netip.Addr {
	known := make(map[string]transport.PeerStatus, len(live))
	for _, p := range live {
		known[p.PublicKey] = p
	}
	var online []netip.Addr
	for _, p := range cfg.Peers {
		if p.Address.IsValid() && peerStatus(p, known[p.PublicKey], now).Online {
			online = append(online, p.Address)
		}
	}
	slices.SortFunc(online, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(online)
}

// connWords is an entry of the connection table as an event says it: the
// verdict, the direction, the protocol, and the two ends with their
// ports. It is what "conns" shows, and no content of a packet. A port is
// 0 where the protocol has none.
func connWords(c filter.Conn) string {
	return strings.Join([]string{
		c.Verdict.String(), c.Direction.String(), filter.ProtocolName(c.Proto),
		c.Src.String(), strconv.Itoa(int(c.SrcPort)),
		c.Dst.String(), strconv.Itoa(int(c.DstPort)),
	}, " ")
}

// eventLines makes the lines of the events from two pictures. state says
// how things are now, for a program that was just started: the tunnel, and
// each peer that is online. The connections that are there already are
// not told. changes say what is different from before, for each kind that
// both pictures have: what was not looked at before has no change.
func eventLines(before, now picture) (state, changes []cxmgr.Event) {
	tunnel := func(up bool) cxmgr.Event {
		word := "down"
		if up {
			word = "up"
		}
		return cxmgr.Event{Kind: cxmgr.EventTunnel, Line: "event tunnel " + word}
	}
	peer := func(word string, addr netip.Addr) cxmgr.Event {
		return cxmgr.Event{Kind: cxmgr.EventPeers,
			Line: "event peer " + word + " " + addr.String()}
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
	if now.has(cxmgr.EventPeers) {
		for _, addr := range now.online {
			state = append(state, peer("online", addr))
		}
		if before.has(cxmgr.EventPeers) {
			for _, addr := range before.online {
				if !slices.Contains(now.online, addr) {
					changes = append(changes, peer("offline", addr))
				}
			}
			for _, addr := range now.online {
				if !slices.Contains(before.online, addr) {
					changes = append(changes, peer("online", addr))
				}
			}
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
