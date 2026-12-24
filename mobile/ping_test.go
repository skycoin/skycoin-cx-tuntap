package mobile

import (
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
)

// pingFake is the socket of one id. What its reader gets is said by the
// test: an answer, or an error.
type pingFake struct {
	net.PacketConn // the rest is not asked for
	says           chan any
	closed         chan struct{}
	once           sync.Once
}

func (f *pingFake) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case said := <-f.says:
		if err, ok := said.(error); ok {
			return 0, nil, err
		}
		return copy(b, said.(string)), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)}, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *pingFake) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (f *pingFake) SetReadDeadline(time.Time) error           { return nil }

func (f *pingFake) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *pingFake) isClosed() bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}

// pinging is pings on fakes, and the fakes in the order they were opened.
type pinging struct {
	*pings
	t      *testing.T
	opened []*pingFake
}

func newPinging(t *testing.T) *pinging {
	p := &pinging{t: t}
	p.pings = newPings(func(uint16) (net.PacketConn, error) {
		// The channel has no room: what is said was read when it is sent.
		f := &pingFake{says: make(chan any), closed: make(chan struct{})}
		p.opened = append(p.opened, f)
		return f, nil
	})
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	return p
}

func (p *pinging) ping(id uint16) {
	p.t.Helper()
	message := []byte{8, 0, 0, 0, byte(id >> 8), byte(id), 0, 1}
	if _, err := p.WriteTo(message, &net.IPAddr{IP: net.IPv4(192, 0, 2, 1)}); err != nil {
		p.t.Fatalf("the ping %d: %v", id, err)
	}
}

// ids are those that have a socket.
func (p *pinging) ids() (ids []uint16) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id := range p.sockets {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// The time of a socket is over, and a request takes it before its reader
// says so: the socket stays, and gives the answer.
func TestPingTakenAsItsTimeIsOver(t *testing.T) {
	p := newPinging(t)
	p.ping(1)
	f := p.opened[0]
	f.says <- os.ErrDeadlineExceeded
	f.says <- "answer" // read only when the socket went on
	b := make([]byte, 16)
	if n, _, err := p.ReadFrom(b); err != nil || string(b[:n]) != "answer" {
		t.Errorf("read %q, %v", b[:n], err)
	}
	p.ping(1)
	if len(p.opened) != 1 || f.isClosed() {
		t.Errorf("%d sockets were opened for one id, the first closed: %v", len(p.opened), f.isClosed())
	}
}

func TestPingIdleGoes(t *testing.T) {
	p := newPinging(t)
	p.ping(1)
	p.mu.Lock()
	p.sockets[1].used = time.Now().Add(-pingIdle)
	p.mu.Unlock()
	p.opened[0].says <- os.ErrDeadlineExceeded
	<-p.opened[0].closed
	if ids := p.ids(); len(ids) != 0 {
		t.Errorf("the ids %v still have a socket", ids)
	}
}

// There is a most of sockets, and the one used the longest ago makes room.
// The end of its reader takes nothing from the socket that has its id next.
func TestPingsHaveAMost(t *testing.T) {
	p := newPinging(t)
	for id := range uint16(maxPings) {
		p.ping(id)
	}
	// Each a second after the one before, whatever the clock can tell apart.
	p.mu.Lock()
	for id, c := range p.sockets {
		c.used = time.Now().Add(time.Duration(int(id)-maxPings) * time.Second)
	}
	p.mu.Unlock()
	p.ping(0)
	p.ping(maxPings) // in the place of 1
	p.ping(1)        // in the place of 2
	for i, f := range p.opened {
		if want := i == 1 || i == 2; f.isClosed() != want {
			t.Errorf("the socket %d is closed: %v, want %v", i, !want, want)
		}
	}
	ids := p.ids()
	if len(ids) != maxPings || !slices.Contains(ids, 0) || !slices.Contains(ids, 1) || slices.Contains(ids, 2) {
		t.Errorf("%d ids have a socket: %v", len(ids), ids)
	}

	p.mu.Lock()
	again := p.sockets[1]
	p.mu.Unlock()
	former := &pingSocket{PacketConn: p.opened[1]}
	if p.usedAgain(1, former, net.ErrClosed) {
		t.Error("a socket that was closed goes on")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sockets[1] != again {
		t.Error("the end of the former socket took the one after it")
	}
}

func TestPingsClosed(t *testing.T) {
	p := newPinging(t)
	p.ping(1)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if !p.opened[0].isClosed() {
		t.Error("the socket is still open")
	}
	if _, _, err := p.ReadFrom(make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("reading: %v", err)
	}
	if _, err := p.socket(2); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a new socket: %v", err)
	}
}
