package forward

import (
	"errors"
	"os"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
)

// How the stack is joined to the adapter (playbook, M-Fixing, part 1;
// docs/design/M-Fixing.md, sections 1 and 2.2).
//
// What a program of the machine sends into the adapter comes here, through
// the read of the lists, and is given to the stack: each connection ends
// in the stack, which answers in the name of the address the program
// called, and sends on by a socket of its own. What the stack answers
// goes back to the adapter, through the write of the lists. Two
// goroutines, one for each way: pump and write. The owner starts them
// (Start) and ends them (Close; rule C3).
//
// The lists are asked in the read and in the write of the filter, once for
// each packet, as for a packet of a program of the machine. They are not
// asked again in toInternet: that would count each packet twice.
//
// The sockets that send on are the options Dial, ListenPacket and
// ListenEcho. The engine gives ones that are bound to the network card
// (package netcfg, Bound): by the routes alone a socket would go into the
// adapter again, and come back to the stack that sent it.

// errStarted says that Start was asked for twice.
var errStarted = errors.New("the stack behind the adapter is started already")

// Start begins the two ways: from the adapter to the stack (pump), and
// from the stack to the adapter (write). It is asked once; asked again it
// says so. Close ends both (rule C3).
func (l *Local) Start() error {
	if !l.started.CompareAndSwap(false, true) {
		return errStarted
	}
	l.workers.Add(2)
	go l.pump()
	go l.write()
	return nil
}

// Done returns a channel that is closed once the adapter can be read no
// more: the adapter is gone, or is going. The owner must learn of it: Err
// says why, and Close takes the rest away. It is closed when Close is
// asked too.
func (l *Local) Done() <-chan struct{} { return l.lost }

// Err says why the adapter can be read no more, once Done is closed.
func (l *Local) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.readErr
}

// Carried says whether the stack takes a packet on that leaves the machine:
// it sends it on, or answers it itself. These are the checks that
// toInternet makes before it gives a packet to the stack or to the relay.
// The filter asks this before it asks the lists (filter.Carrier), so that
// what crosses nothing is not in the table of the connections.
func (l *Local) Carried(packet []byte) bool {
	dst, protocol, ok := destinationOf(packet)
	if !ok || !dst.IsGlobalUnicast() || broadcast(dst, nil) {
		return false // for nobody in particular, or for nowhere
	}
	if fragment, udp := fragmentOf(packet); fragment && !udp {
		return !l.inAdapter(dst) && isPing(protocol, packet) && isEchoPiece(packet)
	}
	if l.inAdapter(dst) {
		return l.adapterPacketOK(dst, protocol, packet)
	}
	ping := isPing(protocol, packet)
	return ping && isEchoRequest(packet) || !ping && isTCPOrUDP(protocol, packet)
}

// Own says whether a packet that the stack sends is its own answer, and not
// one from anywhere: "no route to destination" of ICMPv6, which it writes
// for the machine when it has no way to the IPv6 internet (unreachable6).
// The stack has no ICMPv6, and nothing of the internet comes back as one:
// what crosses is TCP, UDP and an echo reply of IPv4.
func (l *Local) Own(packet []byte) bool {
	return len(packet) >= 48 && packet[0]>>4 == 6 && packet[6] == protoICMP6
}

// A Local is what the filter asks of what stands behind the adapter.
var _ filter.Carrier = (*Local)(nil)

// write is the way back: it takes what the stack sends (give), and the
// answers the stack makes itself, and writes it to the adapter, through
// the lists. One packet at a time: the lists judge each one. It ends when
// Close is asked, or when the adapter can be read no more (pump closes
// lost, see lostAdapter). The queue is never closed, and nothing gives a
// packet that is nil.
func (l *Local) write() {
	defer l.workers.Done()
	for {
		select {
		case <-l.lost:
			return
		case packet := <-l.back:
			// The packet has the room of the adapter before it (give).
			if _, err := l.lists.Write([][]byte{packet}, l.ahead); err != nil &&
				!errors.Is(err, os.ErrClosed) && !l.isClosed() {
				l.opts.Logf("forward: writing to the adapter what the internet answered: %v", err)
			}
		case <-l.ctx.Done():
			return
		}
	}
}
