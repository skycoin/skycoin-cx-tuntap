package forward

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// flowOfUDP is a flow of UDP, from its first datagram to its end: the end
// of the program, and the socket that its datagrams are sent on by. It is
// ended from both sides: by the relay, when either way ends or nothing
// crosses, and from outside (cancel), when the lists changed or the port of
// a CX program closed.
type flowOfUDP struct {
	l        *Local
	src, dst netip.AddrPort
	client   *gonet.UDPConn

	// over says that the flow is ending, and done is closed with it.
	// Nothing is sent on from then on (send), and a read or a write that
	// fails after it failed because its socket was closed here, and is no
	// error (failed).
	over atomic.Bool
	done chan struct{}
	once sync.Once

	// mu is over backend, which is there once the relay has its socket.
	mu      sync.Mutex
	backend net.PacketConn

	// sending is held while a datagram goes to the backend, so that a
	// cancel and a send are one step each (cancel).
	sending sync.Mutex

	// decided says that the question of the flow was answered, and that the
	// relay takes every datagram from here on (readFlow).
	decided atomic.Bool
	// reader is the goroutine that reads the end of the program, when there
	// is one. The relay waits for it.
	reader sync.WaitGroup
}

// newFlowOfUDP makes the flow from the program at src to dst, which the
// stack took on client.
func newFlowOfUDP(l *Local, client *gonet.UDPConn, src, dst netip.AddrPort) *flowOfUDP {
	return &flowOfUDP{l: l, client: client, src: src, dst: dst, done: make(chan struct{})}
}

// keep starts the reader of the flow, and gives what it hands over (see
// readFlow).
func (f *flowOfUDP) keep() chan datagramOfFlow {
	kept := make(chan datagramOfFlow, keptDatagrams)
	f.reader.Add(1)
	go func() {
		defer f.reader.Done()
		f.readFlow(kept)
	}()
	return kept
}

// use gives the flow the socket that its datagrams are sent on by. It is
// false when the flow ended before: the socket is closed then.
func (f *flowOfUDP) use(backend net.PacketConn) bool {
	f.mu.Lock()
	f.backend = backend
	f.mu.Unlock()
	if f.over.Load() {
		// end may have come too early to see the socket. Closed twice, the
		// second close says that it was closed, and that is no error.
		f.closed("closing the socket of a flow that was cancelled", backend.Close())
		return false
	}
	return true
}

// end ends the flow: it closes both its ends, once, and so ends whoever
// reads or writes them, and the reader that hands a datagram over.
func (f *flowOfUDP) end() {
	f.once.Do(func() {
		f.over.Store(true)
		close(f.done)
		f.closed("closing the end of the program", f.client.Close())
		f.mu.Lock()
		backend := f.backend
		f.mu.Unlock()
		if backend != nil {
			f.closed("closing the socket", backend.Close())
		}
	})
}

// cancel ends the flow for the one who decided. When it comes back, no
// datagram of the flow is sent on any more: the one that was being sent is
// through, or failed because its socket was closed, and what the flow had
// kept is dropped (R-Fixing-05).
func (f *flowOfUDP) cancel() {
	f.end() // send sends nothing more from here on
	// And the one that was being sent is waited for: send has the mutex
	// for as long as that takes.
	f.sending.Lock()
	defer f.sending.Unlock()
}

// send sends a datagram of the program on, and says whether it went. It
// sends nothing once the flow is ending.
func (f *flowOfUDP) send(data []byte, to net.Addr) bool {
	f.sending.Lock()
	defer f.sending.Unlock()
	if f.over.Load() {
		return false
	}
	if _, err := f.backend.WriteTo(data, to); err != nil {
		f.failed("sending a datagram on", err)
		return false
	}
	return true
}

// failed says what went wrong with a read or a write of the flow. It is
// none once the flow is ending, or the stack: the socket was closed here,
// which is how the one who read or wrote learns of the end.
func (f *flowOfUDP) failed(doing string, err error) {
	if f.over.Load() || f.l.isClosed() {
		return
	}
	f.closed(doing, err)
}

// closed says what went wrong with a close of an end of the flow. A socket
// that is closed already is no error: Close of the stack closes the sockets
// too.
func (f *flowOfUDP) closed(doing string, err error) {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return
	}
	f.l.limitedLog("forward: the flow of UDP from %s to %s: %s: %v", f.src, f.dst, doing, err)
}

// readFlow reads what the program sends into the flow, and hands it over in
// kept. Until the question is answered (decided), it keeps at most what
// kept takes, and drops what comes beyond; after, it waits for room, as the
// relay is the one that takes then. It ends when the flow does, whether or
// not anybody takes from kept, and closes kept.
func (f *flowOfUDP) readFlow(kept chan<- datagramOfFlow) {
	defer close(kept)
	buf := make([]byte, udpMost)
	for {
		n, addr, err := f.client.ReadFrom(buf)
		if err != nil {
			f.failed("reading what the program sends", err)
			return
		}
		// The buffer of the read is used again: the datagram is copied.
		dg := datagramOfFlow{data: append([]byte(nil), buf[:n]...), addr: addr}
		if f.decided.Load() {
			select {
			case kept <- dg:
			case <-f.done:
				// The relay takes no more: it was refused after the answer,
				// its socket failed, or it ended.
				return
			}
			continue
		}
		select {
		case kept <- dg:
		case <-f.done:
			return
		default:
			// What comes beyond the kept datagrams is dropped, while the
			// question waits (section 4.5).
		}
	}
}
