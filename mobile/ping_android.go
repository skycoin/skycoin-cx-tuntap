package mobile

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// pings is the socket of the pings of IPv4 for the stack (forward,
// Options.ListenEcho). The stack wants one raw socket of ICMP, which an app
// may not open. It may open a "ping socket" (SOCK_DGRAM of ICMP): that one
// sends echo requests alone, all with the id that the socket is bound to,
// and gets the answers to them. So each id of the stack gets a socket of
// its own here, which goes when it was not used for a while.
type pings struct {
	mu      sync.Mutex
	closed  bool
	sockets map[uint16]net.PacketConn
	readers sync.WaitGroup

	got  chan pong
	done chan struct{}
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
	// waitingPongs is how many answers wait for the stack.
	waitingPongs = 64
	pingMessage  = 65536
)

func listenEcho(string, string) (net.PacketConn, error) {
	return &pings{sockets: map[uint16]net.PacketConn{},
		got: make(chan pong, waitingPongs), done: make(chan struct{})}, nil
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
func (p *pings) socket(id uint16) (net.PacketConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	if c, ok := p.sockets[id]; ok {
		if err := c.SetReadDeadline(time.Now().Add(pingIdle)); err != nil {
			return nil, err
		}
		return c, nil
	}
	c, err := pingSocket(id)
	if err != nil {
		return nil, err
	}
	if err := c.SetReadDeadline(time.Now().Add(pingIdle)); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	p.sockets[id] = c
	p.readers.Add(1)
	go p.read(id, c)
	return c, nil
}

// pingSocket opens a ping socket that is bound to id.
func pingSocket(id uint16) (net.PacketConn, error) {
	fd, err := unix.Socket(unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	f := os.NewFile(uintptr(fd), "ping")
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: int(id)}); err != nil {
		return nil, errors.Join(os.NewSyscallError("bind", err), f.Close())
	}
	// It takes a copy of the descriptor.
	c, err := net.FilePacketConn(f)
	return c, errors.Join(err, f.Close())
}

// read gives what comes back to the stack, until the socket was idle for
// too long, or failed, or was closed.
func (p *pings) read(id uint16, c net.PacketConn) {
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
// that is not reached), and goes on after one.
func (p *pings) usedAgain(id uint16, c net.PacketConn, err error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.EHOSTUNREACH) ||
		errors.Is(err, unix.ENETUNREACH) {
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
