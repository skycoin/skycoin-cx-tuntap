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
	// Cancel closes the connection: one of TCP is reset, a flow of UDP
	// and a ping are dropped. It may be called twice, and after the
	// connection ended by itself it does nothing. It is what the engine
	// calls when the lists changed and the connection is not allowed any
	// more (section 4.1).
	Cancel func()
}

// Answer is what was decided of a connection.
type Answer struct {
	// Allow says whether the connection passes.
	Allow bool
	// By says who decided: the allow list, the deny list, the default, or
	// the name of the instance that decides.
	By string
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
	mu       sync.Mutex
	req      *tcp.ForwarderRequest
	conn     *gonet.TCPConn
	upstream io.Closer
	done     bool
}

// Cancel closes the connection, once.
func (c *tcpCloser) Cancel() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	c.done = true
	if c.req != nil {
		c.req.Complete(true) // says no with a reset
		return
	}
	// The end to the internet is closed first: an end of the machine that
	// reads on would ask for more of it.
	if c.upstream != nil {
		c.upstream.Close()
	}
	if c.conn != nil {
		c.conn.Close()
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
