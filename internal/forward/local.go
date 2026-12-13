package forward

import (
	"errors"
	"os"
	"sync/atomic"

	"github.com/skycoin/tuntap/internal/filter"
)

// The stack behind the adapter of the machine itself (playbook, M-Fixing,
// part 1; docs/design/M-Fixing.md, sections 1 and 2.2).
//
// There is no tunnel between machines and no hub. What a program of the
// machine sends into the adapter comes here, through the read of the
// lists, and is given to the stack: each connection ends in the stack,
// which answers in the name of the address the program called, and sends
// on by a socket of its own. What the stack answers goes back to the
// adapter, through the write of the lists.
//
// The stack and its connections are those of a hub (forward.go, echo.go).
// Three things differ:
//
//   - Where the packets come from and go: pump gives what the lists
//     passed to the stack at once, and write takes what the stack sends to
//     the adapter.
//   - The lists are asked in the read and in the write of the filter, once
//     for each packet, as for a packet of a program of the machine. They
//     are not asked again in toInternet and toPeer, where the forwarder of
//     a hub asks them: that would count each packet twice.
//   - The limits for one client are not asked. There is one source, the
//     machine, and with 16 connections being made for one client a machine
//     with a browser would stand still. The limits for all stay.
//
// What is not sent on to is Options.Tunnel. The engine gives the network
// of the adapter there, and not the routes of the file: under capture they
// have the route to everything, and nothing would go on.
//
// The sockets that send on are the options Dial, ListenPacket and
// ListenEcho. The engine gives ones that are bound to the network card
// (package netcfg, Bound): by the routes alone a socket would go into the
// adapter again, and come back to the stack that sent it.

// errStarted says that Start was asked for twice.
var errStarted = errors.New("the stack behind the adapter is started already")

// Local is the stack behind the adapter of the machine itself. The engine
// has it in the place of a transport: it starts it at "up", watches Done,
// and closes it at "down".
type Local struct {
	d       *Device
	started atomic.Bool
}

// NewLocal makes the stack behind the adapter of the machine itself, over
// the adapter and its lists. Nothing runs until Start.
func NewLocal(lists Lists, o Options) (*Local, error) {
	d, err := newDevice(lists, o, true)
	if err != nil {
		return nil, err
	}
	return &Local{d: d}, nil
}

// Start begins the two ways: from the adapter to the stack (pump), and
// from the stack to the adapter (write). It is asked once; asked again it
// says so. Close ends both (rule C3).
func (l *Local) Start() error {
	if !l.started.CompareAndSwap(false, true) {
		return errStarted
	}
	l.d.workers.Add(2)
	go l.d.pump()
	go l.d.write()
	return nil
}

// Done returns a channel that is closed once the adapter can be read no
// more: the adapter is gone, or is going. As with a transport that stops by
// itself, the owner must learn of it: Err says why, and Close takes the
// rest away. It is closed when Close is asked too, as the channel of a
// transport is (package transport, Done).
func (l *Local) Done() <-chan struct{} { return l.d.lost }

// Err says why the adapter can be read no more, once Done is closed.
func (l *Local) Err() error {
	l.d.mu.Lock()
	defer l.d.mu.Unlock()
	return l.d.readErr
}

// Close ends the two ways, every connection and flow, the stack, and then
// closes the adapter. It returns when every goroutine has ended (rule
// C3). Asked again, it does nothing.
func (l *Local) Close() error { return l.d.Close() }

// Carried says whether the stack takes a packet on that leaves the machine:
// it sends it on, or answers it itself. These are the checks that toInternet
// makes before it asks anything of the lists on a hub. The filter asks this
// before it asks the lists (filter.Carrier), so that what crosses nothing is
// not in the table of the connections: on a hub such a packet never reaches
// the lists.
func (d *Device) Carried(packet []byte) bool {
	dst, protocol, ok := destinationOf(packet)
	if !ok || !dst.IsGlobalUnicast() || broadcast(dst, nil) || d.inTunnel(dst) {
		return false // for nobody in particular, for nowhere, or for the network of the adapter
	}
	if fragment, udp := fragmentOf(packet); fragment && !udp {
		return false
	}
	ping := isPing(protocol, packet)
	return ping && isEchoRequest(packet) || !ping && isTCPOrUDP(protocol, packet)
}

// Own says whether a packet that the stack sends is its own answer, and not
// one from anywhere: "no route to destination" of ICMPv6, which it writes
// for the machine when it has no way to the IPv6 internet (unreachable6).
// The stack has no ICMPv6, and nothing of the internet comes back as one:
// what crosses is TCP, UDP and an echo reply of IPv4.
func (d *Device) Own(packet []byte) bool {
	return len(packet) >= 48 && packet[0]>>4 == 6 && packet[6] == protoICMP6
}

// Carried and Own are what the filter asks of what stands behind the
// adapter, once for each packet (filter.Carrier).
func (l *Local) Carried(packet []byte) bool { return l.d.Carried(packet) }
func (l *Local) Own(packet []byte) bool     { return l.d.Own(packet) }

// A Local is what the filter asks of what stands behind the adapter.
var _ filter.Carrier = (*Local)(nil)

// write is the way back: it takes what the stack sends (toPeer, and the
// answers the stack makes itself) and writes it to the adapter, through
// the lists. One packet at a time: the lists judge each one. It ends when
// Close is asked, when the adapter can be read no more (pump closes it,
// see lostAdapter), or when a packet is nil (the queue is closed with the
// device).
func (d *Device) write() {
	defer d.workers.Done()
	for {
		select {
		case <-d.lost:
			return
		case packet := <-d.toPeers:
			if packet == nil {
				return
			}
			if _, err := d.lists.Write([][]byte{packet}, 0); err != nil &&
				!errors.Is(err, os.ErrClosed) && !d.isClosed() {
				d.opts.Logf("forward: writing to the adapter what the internet answered: %v", err)
			}
		case <-d.ctx.Done():
			return
		}
	}
}
