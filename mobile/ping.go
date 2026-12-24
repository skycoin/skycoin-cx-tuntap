package mobile

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// pings is the socket of the pings of IPv4 for the stack (forward,
// Options.ListenEcho). The stack wants one raw socket of ICMP, which an app
// may not open. It may open a "ping socket" (SOCK_DGRAM of ICMP): that one
// sends echo requests alone, all with the id that the socket is bound to,
// and gets the answers to them. So each id of the stack gets a socket of
// its own here, which goes when it was not used for a while.
type pings struct {
	open func(id uint16) (net.PacketConn, error) // makes the socket of an id

	mu      sync.Mutex
	closed  bool
	sockets map[uint16]*pingSocket
	readers sync.WaitGroup

	got  chan pong
	done chan struct{}
}

// pingSocket is the socket of one id. used is when a request went out on it
// last, under the lock of the pings.
type pingSocket struct {
	net.PacketConn
	used time.Time
}

// pong is one message that came back.
type pong struct {
	message []byte
	from    net.Addr
}

const (
	// pingIdle is how long a socket lives without a request. The stack
	// forgets the id after 10 s (forward, echoIdle).
	pingIdle = 15 * time.Second
	// maxPings is how many sockets there are at once. Each has a goroutine
	// that reads, and that one a buffer of pingMessage.
	maxPings = 256
	// waitingPongs is how many answers wait for the stack.
	waitingPongs = 64
	pingMessage  = 65536
)

func newPings(open func(id uint16) (net.PacketConn, error)) *pings {
	return &pings{open: open, sockets: map[uint16]*pingSocket{},
		got: make(chan pong, waitingPongs), done: make(chan struct{})}
}

// WriteTo sends an echo request, from the socket of its id.
func (p *pings) WriteTo(b []byte, to net.Addr) (int, error) {
	ip, ok := to.(*net.IPAddr)
	if !ok || len(b) < 8 {
		return 0, errors.New("not an echo request to an address of IPv4")
	}
	c, err := p.socket(binary.BigEndian.Uint16(b[4:6]))
	if err != nil {
		return 0, err
	}
	return c.WriteTo(b, &net.UDPAddr{IP: ip.IP})
}

// socket is the socket of id, and makes it when there is none.
func (p *pings) socket(id uint16) (*pingSocket, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	now := time.Now()
	if c, ok := p.sockets[id]; ok {
		if err := c.SetReadDeadline(now.Add(pingIdle)); err != nil {
			return nil, err
		}
		c.used = now
		return c, nil
	}
	if len(p.sockets) >= maxPings {
		p.closeOldest()
	}
	opened, err := p.open(id)
	if err != nil {
		return nil, err
	}
	c := &pingSocket{PacketConn: opened, used: now}
	if err := c.SetReadDeadline(now.Add(pingIdle)); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	p.sockets[id] = c
	p.readers.Add(1)
	go p.read(id, c)
	return c, nil
}

// closeOldest closes the socket that was used the longest ago: its answer
// came by now, or is the least likely to come. The caller has the lock.
func (p *pings) closeOldest() {
	var (
		id     uint16
		oldest *pingSocket
	)
	for i, c := range p.sockets {
		if oldest == nil || c.used.Before(oldest.used) {
			id, oldest = i, c
		}
	}
	if oldest != nil {
		delete(p.sockets, id)
		_ = oldest.Close() // It ends the one that reads it.
	}
}

// read gives what comes back to the stack, until the socket was idle for
// too long, or failed, or was closed.
func (p *pings) read(id uint16, c *pingSocket) {
	defer p.readers.Done()
	b := make([]byte, pingMessage)
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil && p.usedAgain(id, c, err) {
			continue
		}
		if err != nil {
			return
		}
		udp, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		select {
		case p.got <- pong{append([]byte(nil), b[:n]...), &net.IPAddr{IP: udp.IP}}:
		case <-p.done:
		default: // The stack does not follow: a ping may be lost.
		}
	}
}

// usedAgain says whether the socket goes on after err, and takes it away
// when it does not. A socket reads the errors of the network too (a host
// that is not reached), and goes on after one. It goes on as well when a
// request took it just as its time was over.
func (p *pings) usedAgain(id uint16, c *pingSocket, err error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sockets[id] != c {
		return false // It was closed, and another one may have its id.
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) {
		return true
	}
	if errors.Is(err, os.ErrDeadlineExceeded) && time.Since(c.used) < pingIdle {
		return true
	}
	delete(p.sockets, id)
	_ = c.Close()
	return false
}

// ReadFrom waits for the next answer to any of the pings.
func (p *pings) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case m := <-p.got:
		return copy(b, m.message), m.from, nil
	case <-p.done:
		return 0, nil, net.ErrClosed
	}
}

// Close closes every socket, and returns when nothing reads them any more.
func (p *pings) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	close(p.done)
	var errs []error
	for _, c := range p.sockets {
		errs = append(errs, c.Close())
	}
	p.sockets = nil
	p.mu.Unlock()
	p.readers.Wait()
	return errors.Join(errs...)
}

// LocalAddr and the deadlines are of net.PacketConn. The stack uses none.
func (p *pings) LocalAddr() net.Addr              { return &net.IPAddr{IP: net.IPv4zero} }
func (p *pings) SetDeadline(time.Time) error      { return os.ErrNoDeadline }
func (p *pings) SetReadDeadline(time.Time) error  { return os.ErrNoDeadline }
func (p *pings) SetWriteDeadline(time.Time) error { return os.ErrNoDeadline }
