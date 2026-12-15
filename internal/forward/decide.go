package forward

import (
	"io"
	"net/netip"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// The question of a connection (M-Fixing, part 3; docs/design/M-Fixing.md,
// sections 4 and 9). The stack asks once about each connection it takes,
// while its first packet waits: about a connection of TCP before the
// handshake is answered, about a flow of UDP in the goroutine of the flow,
// and about a ping from a goroutine of the relay, so that the read of the
// adapter waits for nothing. The answer is kept with the connection, and
// no other packet waits for a program.
//
// The engine gives Decide and Ended (Options), and carries the question to
// the CX manager, which asks the program that decides. This file has no
// word of CX in it: rule C2 puts the manager out of the way of the packet
// path, and the engine between the two.

// The protocols of a question, as the header of IP has them.
const (
	ProtoICMP uint8 = 1
	ProtoTCP  uint8 = 6
	ProtoUDP  uint8 = 17
)

// Action says what the stack does with a connection (M-Fixing, parts 3 and 4).
type Action uint8

const (
	// ActionBlock refuses the connection (TCP reset; UDP and ping dropped).
	ActionBlock Action = iota
	// ActionAccept dials where the connection was going, by the network card.
	ActionAccept
	// ActionForward dials Answer.Target in place of where the connection was
	// going (section 5.2).
	ActionForward
	// ActionProcess joins the connection to Answer.Target on 127.0.0.1, after
	// verifying that the port belongs to the CX instance (sections 5.1, 5.3).
	ActionProcess
)

// Question is a connection that the stack asks about. The stack makes one
// for each connection, and uses the same value for Decide and Ended: ID
// says which connection it is, for the one who keeps the answers.
type Question struct {
	// ID is the connection: a number of the stack that no other
	// connection has while it is asked about.
	ID uint64
	// Proto is the protocol of the connection: ProtoTCP, ProtoUDP or
	// ProtoICMP. A ping is ProtoICMP.
	Proto uint8
	// Src is the end of the machine, and Dst the end that the connection
	// goes to. The ports are 0 for a ping.
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	// Bounded says that the place of what waits is full (section 4.5: 128
	// connections of TCP, 64 flows of UDP, 16 pings): the engine answers
	// from the lists and the default alone, and asks no program. It
	// answers at once, so the one who asks may ask in its own turn.
	Bounded bool
	// CanForward reports whether addr is permitted as the target of a
	// "forward" answer: not unspecified, multicast, link-local, broadcast,
	// in the network of the adapter, or an address of this machine outside
	// loopback (loopback is permitted; section 5.2). Set by the stack so the
	// engine can refuse forbidden destinations before falling back to the
	// default of the lists.
	CanForward func(netip.Addr) bool
	// Cancel closes the connection: one of TCP is reset, a flow of UDP
	// and a ping are dropped. It may be called twice, and after the
	// connection ended by itself it does nothing. It is what the engine
	// calls when the lists changed and the connection is not allowed any
	// more (section 4.1).
	Cancel func()
	// Done is closed when the stack waits for the answer no more: it is
	// being closed, and whatever is answered then says nothing. Who waits
	// for a program to answer stops waiting. nil is never closed.
	Done <-chan struct{}
}

// Answer is what was decided of a connection.
type Answer struct {
	// Allow says whether the connection passes. An Answer with Allow==true
	// and Action==ActionBlock is treated as ActionAccept.
	Allow bool
	// Action says what happens to the connection: block, accept, forward or
	// process (M-Fixing, part 4, section 5).
	Action Action
	// By says who decided: the allow list, the deny list, the default, or
	// the name of the instance that decides or opened the port.
	By string
	// Target is where the connection goes for ActionForward or ActionProcess.
	// For ActionProcess it is 127.0.0.1:<ownPort>.
	Target netip.AddrPort
	// Opening is the opening of the port that the connection came to, for a
	// port that a CX program opened (section 5.3): a number that no other
	// opening has, of this port or of another, so that the flows of one
	// opening end with it and those of the next do not (ForgetUDPPort). 0
	// for every other connection.
	Opening uint64
	// Process is the process that a connection was given to by an answer
	// "process", for the one who answers: a number that no other process has,
	// also not the next one of the same instance. The flows of UDP that were
	// given to it are ended with it, by their Cancel. The stack does nothing
	// with it. 0 for every other connection, and for one of an open port,
	// which has its Opening.
	Process uint64
	// VerifyListener checks before connecting or sending on an ActionProcess
	// connection that 127.0.0.1:<ownPort> is owned by the instance's process
	// tree, and that what the connection came by stands: the opening of the
	// port, or the process. The system is asked each time. Required for
	// ActionProcess; nil fails closed.
	VerifyListener func() bool
	// VerifyDatagram is VerifyListener for one datagram of a flow of UDP that
	// is made, in either way. The system may have been asked a moment before,
	// for this flow or for another to the same port. nil: VerifyListener is
	// asked for every datagram.
	VerifyDatagram func() bool
	// VerifyTCPPeer checks after TCP Dial succeeds and before any byte is
	// copied that the established peer socket (local 127.0.0.1:<ownPort>,
	// remote 127.0.0.1:<localPort>) is owned by the instance's process tree
	// (section 5.1). Required for ActionProcess TCP; nil fails closed.
	VerifyTCPPeer func(localPort uint16) bool
	// OnProcess is called once an ActionProcess socket is connected and
	// verified (TCP) or bound and verified (UDP), with tuntap's local
	// ephemeral port, so the engine can write "process <number> <port>" to
	// the program (section 5.1). nil for open-port connections.
	OnProcess func(localPort uint16)
}

// action is the effective action of a.
func (a Answer) action() Action {
	if a.Action != ActionBlock {
		return a.Action
	}
	if a.Allow {
		return ActionAccept
	}
	return ActionBlock
}

// idOfConnection numbers the connections of a stack.
type idOfConnection struct{ next atomic.Uint64 }

func (i *idOfConnection) new() uint64 { return i.next.Add(1) }

// tcpCloser closes a connection of TCP for the one who decided, in
// whatever state it is: while the handshake is waited for, it is refused
// with a reset; after, its two ends are closed. Cancel is asked at most
// once, by the one who keeps the question, and does nothing after the
// connection ended by itself.
type tcpCloser struct {
	mu sync.Mutex
	// local is the stack, for refuseRequest: a reset whose sequence the
	// peer of the machine takes (see refuseRequest).
	local    *Local
	req      *tcp.ForwarderRequest
	conn     *gonet.TCPConn
	upstream io.Closer
	done     bool
	// taking says that makeTCP has taken the request over, and will see
	// to its completion whatever happens: CreateEndpoint succeeded or
	// failed, and the request is completed by the maker, or is being
	// made, while this is true. Cancel does not touch the request then
	// (R-Fixing-01): a Complete from both sides panics the stack.
	taking bool
}

// claim says that the maker takes the request over, and that Cancel is
// to leave it to the maker from here on. It says false when the
// connection was cancelled before, and was refused by the Cancel
// itself.
func (c *tcpCloser) claim() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return false
	}
	c.taking = true
	return true
}

// Cancel closes the connection, once.
func (c *tcpCloser) Cancel() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	c.done = true
	// The end to the internet or loopback is closed first: an end of the
	// machine that reads on would ask for more of it, and an ActionProcess
	// upstream may already be open while the client request is still pending.
	if c.upstream != nil {
		c.upstream.Close()
	}
	if c.conn != nil {
		c.conn.Close()
		return
	}
	if c.taking {
		// The maker owns the request, and completes it however its
		// handshake ends (R-Fixing-01).
		return
	}
	if c.req != nil {
		refuseRequest(c.local, c.req) // says no with a reset
	}
}

// canceled says whether Cancel was called.
func (c *tcpCloser) canceled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.done
}

// made says that the handshake was answered: the request is of no use any
// more, and Cancel closes the client end from here on.
func (c *tcpCloser) made(conn *gonet.TCPConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.req = nil
	c.conn = conn
}

// dialing gives what the stack dialled for the connection, so that Cancel
// closes it too. It is asked once, from pipe. When the connection was
// closed while the dial was on its way, the end to the internet closes
// here: nobody asks Cancel again.
func (c *tcpCloser) dialing(upstream io.Closer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.upstream = upstream
	if c.done {
		upstream.Close()
	}
}

// gone says that the connection ended by itself: Cancel does nothing any
// more.
func (c *tcpCloser) gone() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.done = true
}
