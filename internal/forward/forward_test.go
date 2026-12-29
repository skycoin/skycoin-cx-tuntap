package forward

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// The stack on the desk: the adapter of a test stands for the adapter of
// the machine, and the internet side is a server on this machine, or one
// that only writes down what it is asked.

var (
	// machine is the machine itself in these tests: the one address the
	// stack answers for on the adapter. It is also the address of a new
	// installation.
	machine = netip.MustParseAddr("10.10.0.2")
	// The same of IPv6: the second address of the machine on the adapter
	// (R6-02), and a DNS server.
	machine6 = netip.MustParseAddr("fd00::2")
	web      = netip.MustParseAddr("203.0.113.5")
	dns      = netip.MustParseAddr("198.51.100.53")
	dns6     = netip.MustParseAddr("2606:4700:4700::1111")
	// mine is an address of the machine outside the adapter.
	mine = netip.MustParseAddr("192.0.2.99")
	// Another machine of the network of the adapter, of each family.
	other  = netip.MustParseAddr("10.10.0.3")
	other6 = netip.MustParseAddr("fd00::3")
	// adapterNet is the network of the adapter, as the routes of the file
	// have it next to the route to everything.
	adapterNet = []netip.Prefix{
		netip.MustParsePrefix("10.10.0.0/24"),
		netip.MustParsePrefix("fd00::/64"),
	}
)

const (
	syn    = 0x02
	ack    = 0x10
	psh    = 0x08
	fin    = 0x01
	rst    = 0x04
	seqOne = 1000 // where the connection of the machine starts
)

// adapter is the adapter of the machine as a test makes it: what a program
// of the machine sends into the adapter is given to it from fromHost. err
// ends it with an error, as an adapter that dies does.
type adapter struct {
	fromHost chan []byte
	err      chan error
	dead     chan struct{}
	events   chan tun.Event
	once     sync.Once
	// ahead is the room before the packet that the adapter needs, and
	// short says that Read or Write was asked with less than that.
	ahead int
	short atomic.Bool
	// closing is called first when the adapter is closed, if it is set.
	closing func()
}

func newAdapter() *adapter {
	a := &adapter{fromHost: make(chan []byte), err: make(chan error, 1),
		dead: make(chan struct{}), events: make(chan tun.Event, 1)}
	a.events <- tun.EventUp
	return a
}

func (a *adapter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < a.ahead {
		a.short.Store(true)
		return 0, io.ErrShortBuffer // as utun answers
	}
	select {
	case p := <-a.fromHost:
		n := copy(bufs[0][offset:], p)
		sizes[0] = n
		return 1, nil
	case err := <-a.err:
		return 0, err
	case <-a.dead:
		return 0, os.ErrClosed
	}
}

func (a *adapter) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }
func (a *adapter) Close() error {
	a.once.Do(func() {
		if a.closing != nil {
			a.closing()
		}
		close(a.dead)
	})
	return nil
}
func (a *adapter) File() *os.File           { return nil }
func (a *adapter) MTU() (int, error)        { return 1420, nil }
func (a *adapter) Name() (string, error)    { return "fake0", nil }
func (a *adapter) Events() <-chan tun.Event { return a.events }
func (a *adapter) BatchSize() int           { return 1 }

// ahead is the room the adapter keeps before its packet, as a test says
// (utun of macOS has 4). short says that Read or Write was asked with less.
func (a *adapter) Ahead() int { return a.ahead }

func (a *adapter) shortSaid() bool { return a.short.Load() }

// lists is the adapter as its lists leave it, as a test makes them: they
// let everything pass, and keep what was written to the adapter.
type lists struct {
	tun.Device
	mu      sync.Mutex
	written [][]byte
}

// Ahead is the room the adapter keeps before the packet, as the filter
// says it (filter.Device.Ahead).
func (l *lists) Ahead() int { return tun.Ahead(l.Device) }

func (l *lists) Write(bufs [][]byte, offset int) (int, error) {
	if offset < tun.Ahead(l.Device) {
		if a, ok := l.Device.(*adapter); ok {
			a.short.Store(true)
		}
		return 0, io.ErrShortBuffer // as utun answers
	}
	l.mu.Lock()
	for _, buf := range bufs {
		l.written = append(l.written, append([]byte(nil), buf[offset:]...))
	}
	l.mu.Unlock()
	return len(bufs), nil
}

// toAdapter is what was written to the adapter: what the stack answered.
func (l *lists) toAdapter() [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([][]byte(nil), l.written...)
}

// sourceOf is where an IPv4 packet says it comes from.
func sourceOf(packet []byte) netip.Addr {
	return netip.AddrFrom4([4]byte(packet[12:16]))
}

// packet is an IPv4 packet with TCP or UDP in it, as a test reads it.
type packet struct {
	src, dst netip.Addr
	srcPort  uint16
	dstPort  uint16
	seq, ack uint32 // of TCP
	flags    byte
	payload  []byte
}

// seqOf is where the internet starts in what it sent: the sequence number
// of its first segment.
func seqOf(p packet) uint32 { return p.seq }

// parseOf reads an IPv4 packet with TCP or UDP in it, or an IPv6 packet
// without extension headers with UDP in it.
func parseOf(b []byte) packet {
	var p packet
	if len(b) >= 48 && b[0]>>4 == 6 && b[6] == 17 {
		p.src, p.dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		p.srcPort, p.dstPort = binary.BigEndian.Uint16(b[40:42]), binary.BigEndian.Uint16(b[42:44])
		p.payload = append([]byte(nil), b[48:]...)
		return p
	}
	if len(b) < 20 || b[0]>>4 != 4 {
		return p
	}
	p.src = sourceOf(b)
	p.dst = netip.AddrFrom4([4]byte(b[16:20]))
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total > len(b) {
		total = len(b)
	}
	b = b[:total]
	switch b[9] {
	case 6:
		if len(b) < 40 {
			return p
		}
		hdr := int(b[32]>>4) * 4 // the length of the header, with its options
		p.srcPort, p.dstPort = binary.BigEndian.Uint16(b[20:22]), binary.BigEndian.Uint16(b[22:24])
		p.seq, p.ack = binary.BigEndian.Uint32(b[24:28]), binary.BigEndian.Uint32(b[28:32])
		p.flags = b[33]
		if 20+hdr <= len(b) {
			p.payload = append([]byte(nil), b[20+hdr:]...)
		}
	case 17:
		if len(b) < 28 {
			return p
		}
		p.srcPort, p.dstPort = binary.BigEndian.Uint16(b[20:22]), binary.BigEndian.Uint16(b[22:24])
		p.payload = append([]byte(nil), b[28:]...)
	}
	return p
}

// parse is parseOf, and fails the test when the packet is none of these.
func parse(t *testing.T, b []byte) packet {
	t.Helper()
	if len(b) < 20 || b[0]>>4 != 4 || (b[9] != 6 && b[9] != 17) {
		t.Fatalf("not an IPv4 packet with TCP or UDP: % x", b)
	}
	return parseOf(b)
}

// ip makes an IPv4 packet, with the checksum of its header.
func ip(src, dst netip.Addr, proto byte, payload []byte) []byte {
	b := make([]byte, 20, 20+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(20+len(payload)))
	b[8], b[9] = 64, proto
	copy(b[12:16], bytes4(src))
	copy(b[16:20], bytes4(dst))
	binary.BigEndian.PutUint16(b[10:12], checksumOf(b))
	return append(b, payload...)
}

// csumParts is the internet checksum (RFC 1071) over the parts in order,
// as a machine checks it: the sum of a header with its checksum in it
// is 0xffff.
func csumParts(parts ...[]byte) uint16 {
	var sum uint32
	for _, part := range parts {
		sum = foldedSum(part, sum)
	}
	return ^uint16(sum)
}

// pseudo is the header of IPv4 that a checksum of TCP or UDP is made
// over and that is never sent (RFC 793, section 3.1): where the packet
// comes from, where it goes, its protocol, and how long the segment is.
func pseudo(src, dst netip.Addr, proto byte, length int) []byte {
	b := make([]byte, 12)
	copy(b[0:4], bytes4(src))
	copy(b[4:8], bytes4(dst))
	b[9] = proto
	binary.BigEndian.PutUint16(b[10:12], uint16(length))
	return b
}

// tcpSeg is one segment of TCP in IPv4, with its checksum.
func tcpSeg(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32,
	flags byte, payload []byte) []byte {
	segment := tcpHeader(srcPort, dstPort, seq, ack, flags, payload)
	binary.BigEndian.PutUint16(segment[14:16], csumParts(pseudo(src, dst, 6, len(segment)), segment))
	return ip(src, dst, 6, segment)
}

// udpSeg is one datagram of UDP in IPv4, with its checksum.
func udpSeg(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	datagram := udpHeader(srcPort, dstPort, payload)
	return ip(src, dst, 17, udpChecksum(datagram, pseudo(src, dst, 17, len(datagram))))
}

// tcp6Seg is one segment of TCP in IPv6, with its checksum.
func tcp6Seg(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32,
	flags byte, payload []byte) []byte {
	segment := tcpHeader(srcPort, dstPort, seq, ack, flags, payload)
	binary.BigEndian.PutUint16(segment[14:16], csumParts(pseudo6(src, dst, 6, len(segment)), segment))
	return ip6(src, dst, 6, segment)
}

// noRoute reads what the stack answers to a packet of IPv6 that cannot go
// on, as a router without a route does: ICMPv6 "no route to destination"
// from the address of the machine on the adapter, with the start of the
// packet in it. right says whether the checksum of the message is right.
func noRoute(raw []byte) (from, to netip.Addr, carried []byte, right bool, ok bool) {
	if len(raw) < 48 || raw[0]>>4 != 6 || raw[6] != 58 || raw[40] != 1 || raw[41] != 0 {
		return netip.Addr{}, netip.Addr{}, nil, false, false
	}
	from, to = netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40]))
	message := raw[40:]
	sum := csumParts(pseudo6(from, to, 58, len(message)), message)
	return from, to, message[8:], sum == 0, true
}

// noRouteWithin waits until one of the packets that came to the adapter
// after the n-th is the stack's own answer "no route to destination", and
// gives where it says it comes from and where it answers. It fails the
// test when none comes in the time.
func noRouteWithin(t *testing.T, r *rig, after int, within time.Duration) (from, to netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		for _, raw := range r.lists.toAdapter()[after:] {
			if f, to2, _, right, ok := noRoute(raw); ok && right {
				return f, to2
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no packet after the %dth answers \"no route to destination\"", after)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// udp6Seg is one datagram of UDP in IPv6, with its checksum.
func udp6Seg(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	datagram := udpHeader(srcPort, dstPort, payload)
	return ip6(src, dst, 17, udpChecksum(datagram, pseudo6(src, dst, 17, len(datagram))))
}

// pseudo6 is the header of IPv6 that a checksum is made over and that
// is never sent (RFC 8200, section 8.1).
func pseudo6(src, dst netip.Addr, nextHeader byte, length int) []byte {
	b := make([]byte, 40)
	copy(b[0:16], of16(src))
	copy(b[16:32], of16(dst))
	binary.BigEndian.PutUint32(b[32:36], uint32(length))
	b[39] = nextHeader
	return b
}

// tcpHeader is a segment of TCP before its checksum.
func tcpHeader(srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	b := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint32(b[4:8], seq)
	binary.BigEndian.PutUint32(b[8:12], ack)
	b[12] = 5 << 4 // no options
	b[13] = flags
	return append(b, payload...)
}

// udpHeader is the header of UDP before payload, without its checksum.
func udpHeader(srcPort, dstPort uint16, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:2], srcPort)
	binary.BigEndian.PutUint16(b[2:4], dstPort)
	binary.BigEndian.PutUint16(b[4:6], uint16(8+len(payload)))
	return append(b, payload...)
}

// udpChecksum puts the checksum of UDP in datagram, over before: the
// header of IPv4 or of IPv6 that is not sent. A checksum that comes out
// as 0 is sent as 0xffff: 0 says that there is none.
func udpChecksum(datagram, before []byte) []byte {
	sum := csumParts(before, datagram)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(datagram[6:8], sum)
	return datagram
}

// ip6 makes an IPv6 packet without extension headers. IPv6 has no
// checksum of its own.
func ip6(src, dst netip.Addr, nextHeader byte, payload []byte) []byte {
	b := make([]byte, 40, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(payload)))
	b[6], b[7] = nextHeader, 64
	copy(b[8:24], of16(src))
	copy(b[24:40], of16(dst))
	return append(b, payload...)
}

// of16 is an address of IPv6 as its 16 bytes.
func of16(a netip.Addr) []byte {
	v := a.As16()
	return v[:]
}

// fakeUDP is the socket of a UDP flow as a test makes it: it writes down
// where it is told to send, and the test gives it what the internet answers.
type fakeUDP struct {
	mu     sync.Mutex
	sentTo []string
	at     []netip.AddrPort
	given  chan reply
	closed chan struct{}
	once   sync.Once
}

// reply is a datagram the test gives as coming from the internet.
type reply struct {
	from netip.AddrPort
	data []byte
}

func (f *fakeUDP) WriteTo(b []byte, addr net.Addr) (int, error) {
	if u, ok := addr.(*net.UDPAddr); ok {
		f.mu.Lock()
		f.sentTo = append(f.sentTo, string(b))
		f.at = append(f.at, u.AddrPort())
		f.mu.Unlock()
	}
	return len(b), nil
}

func (f *fakeUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case r := <-f.given:
		n := copy(b, r.data)
		return n, net.UDPAddrFromAddrPort(r.from), nil
	case <-f.closed:
		return 0, nil, io.EOF
	}
}

func (f *fakeUDP) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *fakeUDP) LocalAddr() net.Addr               { return &net.UDPAddr{} }
func (f *fakeUDP) SetDeadline(t time.Time) error     { return nil }
func (f *fakeUDP) SetReadDeadline(t time.Time) error { return nil }
func (f *fakeUDP) SetWriteDeadline(t time.Time) error {
	return nil
}

// wrote is what the socket sent and where.
func (f *fakeUDP) wrote() ([]string, []netip.AddrPort) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sentTo...), append([]netip.AddrPort(nil), f.at...)
}

// waitWrote waits until the socket sent something, and says whether it did.
func (f *fakeUDP) waitWrote() bool {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if sentTo, _ := f.wrote(); len(sentTo) > 0 {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// rig is everything a test of the stack needs.
type rig struct {
	adapt *adapter
	lists *lists
	// l is the stack behind the adapter of the machine.
	l   *Local
	udp *fakeUDP
	// real is the filter of package filter around the adapter, where a
	// test has it in place of lists.
	real   *filter.Device
	dialMu sync.Mutex
	dials  []netip.AddrPort
	logMu  sync.Mutex
	logs   []string
	// The socket of the pings (R6-04), and how often it was asked for.
	raw    *fakeRaw
	opens  int
	noEcho bool // the system gives no socket of ICMP
	// listens is where the sockets of the flows of UDP were asked to
	// listen (S6-16).
	listens []net.UDPAddr
}

func newRig(t *testing.T) *rig {
	return &rig{adapt: newAdapter(),
		udp: &fakeUDP{given: make(chan reply, 16), closed: make(chan struct{})},
		raw: &fakeRaw{given: make(chan rawReply, 16), closed: make(chan struct{})}}
}

// options is what a test gives the stack: the sockets of a test, which
// write down what they are asked, and dial for the internet. The addresses
// and the networks are those of the test that calls (startLocal).
func (r *rig) options(dial func(netip.AddrPort) (net.Conn, error)) Options {
	return Options{
		ListenEcho: func(string, string) (net.PacketConn, error) {
			r.opens++
			if r.noEcho {
				return nil, errors.New("An attempt was made to access a socket in a way forbidden by its access permissions")
			}
			return r.raw, nil
		},
		Dial: func(ctx context.Context, _ string, addr netip.AddrPort) (net.Conn, error) {
			r.dialMu.Lock()
			r.dials = append(r.dials, addr)
			r.dialMu.Unlock()
			if dial == nil {
				return nil, errors.New("no internet in this test")
			}
			return dial(addr)
		},
		ListenPacket: func(_ string, at *net.UDPAddr, _ netip.Addr) (net.PacketConn, error) {
			r.dialMu.Lock()
			r.listens = append(r.listens, *at)
			r.dialMu.Unlock()
			return r.udp, nil
		},
		Own: func() ([]netip.Addr, error) { return []netip.Addr{mine}, nil },
		// The machine of a test is in no network with more than 24 bits
		// of mask.
		Broadcasts: func() ([]netip.Addr, error) { return nil, nil },
		// The machine of a test has a way to the IPv6 internet.
		Way6: func() error { return nil },
		// The machine of a test is in no network of IPv6.
		Networks: func() ([]netip.Prefix, error) { return nil, nil },
		Logf: func(format string, args ...any) {
			r.logMu.Lock()
			defer r.logMu.Unlock()
			r.logs = append(r.logs, strings.TrimSpace(fmt.Sprintf(format, args...)))
		},
	}
}

// own keeps the stack l for the test and closes it with it.
func (r *rig) own(t *testing.T, l *Local) {
	t.Helper()
	r.l = l
	t.Cleanup(func() {
		if err := l.Close(); err != nil {
			t.Errorf("closing the stack behind the adapter: %v", err)
		}
	})
}

func (r *rig) dialed() []netip.AddrPort {
	r.dialMu.Lock()
	defer r.dialMu.Unlock()
	return append([]netip.AddrPort(nil), r.dials...)
}

func (r *rig) logged() []string {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	return append([]string(nil), r.logs...)
}

// TestTCPGoesToTheInternetAndBack: a program of the machine makes a
// connection to the internet through the adapter, they talk both ways, and
// each side sees the other end.
func TestTCPGoesToTheInternetAndBack(t *testing.T) {
	heard := make(chan net.Conn, 1)
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		c, err := server.Accept()
		if err != nil {
			return
		}
		heard <- c
	}()
	r := makeLocalRig(t, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", server.Addr().String())
	})
	// at is how many packets the stack wrote to the adapter so far; next
	// reads the one after.
	at := 0
	next := func() packet {
		at++
		return parse(t, r.written(t, at)[at-1])
	}

	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	// The stack answers for the internet, and dials it only when the
	// program has made the connection.
	synAck := next()
	if synAck.src != web || synAck.srcPort != 80 || synAck.dst != machine ||
		synAck.dstPort != 40000 || synAck.flags&syn == 0 || synAck.flags&ack == 0 ||
		len(synAck.payload) != 0 || synAck.ack != seqOne+1 {
		t.Fatalf("the answer to the connection is %+v; want %s:80 to %s:40000, "+
			"SYN and ACK for %d", synAck, web, machine, seqOne+1)
	}
	start := seqOf(synAck)
	r.send(tcpSeg(machine, web, 40000, 80, seqOne+1, start+1, ack, nil))
	upstream := <-heard
	r.send(tcpSeg(machine, web, 40000, 80, seqOne+1, start+1, psh|ack, []byte("ping\n")))

	got := make([]byte, 5)
	if _, err := io.ReadFull(upstream, got); err != nil || string(got) != "ping\n" {
		t.Fatalf("the internet got %q, %v; want \"ping\\n\"", got, err)
	}
	if _, err := upstream.Write([]byte("pong\n")); err != nil {
		t.Fatal(err)
	}
	// What comes first may be an acknowledgement alone: read to the data.
	var data packet
	for i := 0; i < 10; i++ {
		data = next()
		if len(data.payload) > 0 {
			break
		}
	}
	if string(data.payload) != "pong\n" || data.src != web || data.dst != machine ||
		data.seq != start+1 {
		t.Fatalf("the machine got %+v; want \"pong\\n\" from %s", data, web)
	}
	r.send(tcpSeg(machine, web, 40000, 80, seqOne+6, start+1, fin|ack, nil))
	if _, err := upstream.Read(got[:1]); !errors.Is(err, io.EOF) {
		t.Fatalf("the internet did not see the end of what the machine sends: %v", err)
	}
	upstream.Close()
	sawFin := false
	for i := 0; i < 10 && !sawFin; i++ {
		sawFin = next().flags&fin != 0
	}
	if !sawFin {
		t.Errorf("the machine did not get the end of the connection")
	}
}

// TestUDPGoesToTheInternetAndBack, and only what the flow was made to
// comes back.
func TestUDPGoesToTheInternetAndBack(t *testing.T) {
	r := makeLocalRig(t, nil)
	r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatalf("the internet was not asked anything")
	}
	if sentTo, at := r.udp.wrote(); len(sentTo) != 1 || sentTo[0] != "query?" ||
		at[0] != netip.AddrPortFrom(dns, 53) {
		t.Fatalf("the internet was asked %q at %v; want \"query?\" at %s:53", sentTo, at, dns)
	}
	r.udp.given <- reply{netip.AddrPortFrom(dns, 53), []byte("answer")}
	got := parseOf(r.written(t, 1)[0])
	if string(got.payload) != "answer" || got.src != dns || got.srcPort != 53 ||
		got.dst != machine || got.dstPort != 53001 {
		t.Fatalf("the machine got %+v; want \"answer\" from %s:53", got, dns)
	}
	// From anywhere else nothing comes back.
	r.udp.given <- reply{netip.AddrPortFrom(netip.MustParseAddr("198.51.100.54"), 53), []byte("no")}
	r.udp.given <- reply{netip.AddrPortFrom(dns, 54), []byte("no")}
	r.noMore(t, 1, 300*time.Millisecond)
}

// TestUDPOfIPv6GoesToTheInternetAndBack (R6-02): a program with an address
// of IPv6 reaches a DNS server of IPv6, and only what the flow was made to
// comes back.
func TestUDPOfIPv6GoesToTheInternetAndBack(t *testing.T) {
	r := makeLocalRig(t, nil)
	r.send(udp6Seg(machine6, dns6, 53001, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatalf("the internet was not asked anything")
	}
	if sentTo, at := r.udp.wrote(); len(sentTo) != 1 || sentTo[0] != "query?" ||
		at[0] != netip.AddrPortFrom(dns6, 53) {
		t.Fatalf("the internet was asked %q at %v; want \"query?\" at %s:53", sentTo, at, dns6)
	}
	r.udp.given <- reply{netip.AddrPortFrom(dns6, 53), []byte("answer")}
	got := parseOf(r.written(t, 1)[0])
	if string(got.payload) != "answer" || got.src != dns6 || got.srcPort != 53 ||
		got.dst != machine6 || got.dstPort != 53001 {
		t.Fatalf("the machine got %+v; want \"answer\" from %s:53", got, dns6)
	}
	// From anywhere else nothing comes back.
	r.udp.given <- reply{netip.AddrPortFrom(netip.MustParseAddr("2001:db8::54"), 53), []byte("no")}
	r.udp.given <- reply{netip.AddrPortFrom(dns6, 54), []byte("no")}
	r.noMore(t, 1, 300*time.Millisecond)
}

// TestTheWayToIPv6IsRememberedAndSaidWhenItIsBack (found on a machine at
// R6, with the stack on a hub): with no way to the IPv6 internet, what a
// program sends there is answered "no route to destination" at once, and
// the program takes its address of IPv4. Every site with an address of
// IPv6 failed. The system is asked once in way6For. When the way is back,
// the stack makes the connection, as the internet would, and says so.
func TestTheWayToIPv6IsRememberedAndSaidWhenItIsBack(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	internet6 := netip.MustParseAddr("2606:4700:4700::1111")
	unreachable := errors.New("A socket operation was attempted to an unreachable network")
	asked := 0
	r.startLocal(t, r.lists, nil, []netip.Addr{machine, machine6}, adapterNet)
	r.l.opts.Way6 = func() error { asked++; return unreachable }
	first := tcp6Seg(machine6, internet6, 40000, 443, seqOne, 0, syn, nil)
	r.send(first)
	raw := r.written(t, 1)[0]
	if most := minimumMTU6 - 48; len(first) > most {
		t.Fatalf("the packet of the test is longer than what the answer carries")
	}
	from, to, carried, right, ok := noRoute(raw)
	if !ok || !right || from != machine6 || to != machine6 || !bytes.Equal(carried, first) {
		t.Fatalf("the machine got % x (a message of no route: %v, checksum right: %v, from %s to %s); "+
			"want \"no route to destination\" from %s to %s with its packet",
			raw, ok, right, from, to, machine6, machine6)
	}
	sentTo, _ := r.udp.wrote()
	if len(r.dialed()) != 0 || len(sentTo) != 0 {
		t.Fatalf("the internet was dialed for %v and asked %q; want neither", r.dialed(), sentTo)
	}
	if logs := r.logged(); len(logs) != 1 || !strings.Contains(logs[0], "no way to the IPv6 internet") {
		t.Errorf("the log is %q; want one line that says there is no way to the IPv6 internet", logs)
	}
	// A datagram of UDP is answered the same way.
	r.send(udp6Seg(machine6, dns6, 53001, 53, []byte("query?")))
	if _, _, _, right, ok := noRoute(r.written(t, 2)[1]); !ok || !right {
		t.Errorf("a datagram of UDP for %s got no answer of ICMPv6 with a right checksum", dns6)
	}
	// The system is not asked again for the way in way6For.
	r.send(tcp6Seg(machine6, internet6, 40001, 443, seqOne, 0, syn, nil))
	if _, _, _, _, ok := noRoute(r.written(t, 3)[2]); !ok {
		t.Fatal("the second connection of IPv6 got no answer")
	}
	if asked != 1 {
		t.Errorf("the system was asked %d times for the way to the IPv6 internet; want once", asked)
	}
	// IPv4 goes on as before.
	r.send(udpSeg(machine, dns, 53002, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatal("a datagram of IPv4 was not sent on")
	}
	// With a way again, the stack answers nothing itself: it makes the
	// connection, as the internet would.
	r.l.opts.Way6 = func() error { return nil }
	r.l.mu.Lock()
	r.l.way6At = time.Time{} // the way is asked anew
	r.l.mu.Unlock()
	r.send(tcp6Seg(machine6, internet6, 40003, 443, seqOne, 0, syn, nil))
	answer := r.written(t, 4)[3]
	if len(answer) < 60 || answer[6] != 6 ||
		netip.AddrFrom16([16]byte(answer[8:24])) != internet6 || answer[53]&syn == 0 {
		t.Fatalf("the machine got % x; want the start of a connection from %s", answer, internet6)
	}
	if logs := r.logged(); len(logs) != 2 || !strings.Contains(logs[1], "a way to the IPv6 internet again") {
		t.Errorf("the log is %q; want a second line that says the way is back", logs)
	}
}

// TestAWayToIPv6ThatFailedIsNotTriedForAMoment: the machine has a route
// and nothing behind it, or one address of the internet is down over IPv6
// and up over IPv4. After a connection of IPv6 is not made, the next ones
// are answered "no route" for a while, and the program takes IPv4.
func TestAWayToIPv6ThatFailedIsNotTriedForAMoment(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	r.startLocal(t, r.lists, func(netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("i/o timeout")
	}, []netip.Addr{machine, machine6}, adapterNet)
	internet6 := netip.MustParseAddr("2606:4700:4700::1111")
	r.send(tcp6Seg(machine6, internet6, 40000, 443, seqOne, 0, syn, nil))
	answer := r.written(t, 1)[0]
	if len(answer) < 60 || answer[6] != 6 || answer[53]&syn == 0 {
		t.Fatalf("with a way, the machine got % x; want the start of a connection from the internet", answer)
	}
	r.send(tcp6Seg(machine6, internet6, 40000, 443, seqOne+1, binary.BigEndian.Uint32(answer[44:48])+1, ack, nil))
	deadline := time.Now().Add(5 * time.Second)
	for len(r.dialed()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.dialed(); len(got) != 1 || got[0].Addr() != internet6 {
		t.Fatalf("the internet was dialed for %v; want once, for %s", got, internet6)
	}
	// What the stack still says of the connection that ended comes first.
	at := 1
	r.send(tcp6Seg(machine6, internet6, 40001, 443, seqOne, 0, syn, nil))
	if from, _ := noRouteWithin(t, r, at, 5*time.Second); from != machine6 {
		t.Fatalf("after a connection of IPv6 was not made, the machine got no \"no route\" from %s", machine6)
	}
	if got := r.dialed(); len(got) != 1 {
		t.Fatalf("the internet was dialed for %v; want no more", got)
	}
}

// TestAPacketWithAWrongChecksumIsDropped: the stack checks the checksums
// of what a program of the machine sends, as the stack of a system does
// with a packet from an adapter. A packet with a wrong one is dropped:
// nothing is asked of the internet and nothing comes back.
func TestAPacketWithAWrongChecksumIsDropped(t *testing.T) {
	r := makeLocalRig(t, nil)
	badUDP := udpSeg(machine, dns, 53001, 53, []byte("query?"))
	badUDP[26] ^= 0xff // the checksum of UDP
	badTCP := tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil)
	badTCP[20+16] ^= 0xff // the checksum of TCP
	badIP := udpSeg(machine, dns, 53002, 53, []byte("query?"))
	badIP[10] ^= 0xff // the checksum of the header of IPv4
	for name, bad := range map[string][]byte{"UDP": badUDP, "TCP": badTCP, "IPv4": badIP} {
		r.send(bad)
		r.noMore(t, 0, 300*time.Millisecond)
		if sentTo, _ := r.udp.wrote(); len(sentTo) != 0 {
			t.Errorf("%s: the internet was asked %q for a packet with a wrong checksum; want not", name, sentTo)
		}
		if len(r.dialed()) != 0 {
			t.Errorf("%s: the internet was dialed for %v; want not", name, r.dialed())
		}
	}
	// The same packets with their checksums right go on.
	r.send(udpSeg(machine, dns, 53003, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Errorf("a datagram with its checksum right was not sent on")
	}
}

// TestTheStackAnswersInNoNameButItsOwn (found on a machine at R6): the
// stack is set to take every packet, whoever it is for, and it answered
// an echo request of ICMPv6 for an address of the internet in the name
// of that address. So only TCP and UDP go to it: a ping of IPv6 to the
// internet, and every other protocol, gets no answer at all.
func TestTheStackAnswersInNoNameButItsOwn(t *testing.T) {
	r := makeLocalRig(t, nil)
	internet6 := netip.MustParseAddr("2606:4700:4700::1111")
	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	// An echo request of ICMPv6 with its checksum right.
	message := make([]byte, 8+len(payload))
	message[0] = 128
	copy(message[8:], payload)
	binary.BigEndian.PutUint16(message[2:4], csumParts(pseudo6(machine6, internet6, 58, len(message)), message))
	packets := map[string][]byte{
		"an echo request of ICMPv6 for an internet address":  ip6(machine6, internet6, 58, message),
		"a segment of TCP over an extension header of IPv6":  ip6(machine6, internet6, 0, []byte{59, 2, 0, 0, 0, 0, 0, 0}),
		"a packet of IPv4 with a protocol the stack has not": ip(machine, web, 2, []byte("igmp?")),
	}
	for _, p := range packets {
		r.send(p)
		r.noMore(t, 0, 300*time.Millisecond)
	}
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not", r.dialed())
	}
	// UDP over IPv6 still crosses, with the same addresses.
	r.send(udp6Seg(machine6, internet6, 40000, 443, []byte("hello?")))
	if !r.udp.waitWrote() {
		t.Fatalf("the datagram of IPv6 was not sent on")
	}
	if sentTo, at := r.udp.wrote(); sentTo[0] != "hello?" || at[0] != netip.AddrPortFrom(internet6, 443) {
		t.Errorf("the internet was asked %q at %v; want `hello?` at %s:443", sentTo, at, internet6)
	}
}

// TestWhatIsForNowhereIsNotSentOn: a packet for nobody in particular, or
// for nowhere, is not sent on, and the filter does not count it as passed.
func TestWhatIsForNowhereIsNotSentOn(t *testing.T) {
	r := makeLocalRig(t, nil)
	for _, dst := range []string{"224.0.0.251", "239.255.255.250",
		"255.255.255.255", "127.0.0.1", "0.0.0.0"} {
		r.send(udpSeg(machine, netip.MustParseAddr(dst), 5353, 5353, nil))
	}
	r.noMore(t, 0, 300*time.Millisecond)
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not", r.dialed())
	}
}

// TestTheMachineItselfIsNotReachedByThisWay: a program of the machine is
// told no for the machine itself by another way than the adapter: neither
// its loopback, nor the addresses of the machine outside the adapter.
func TestTheMachineItselfIsNotReachedByThisWay(t *testing.T) {
	r := makeLocalRig(t, nil)
	for _, dst := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), mine,
		netip.MustParseAddr("169.254.1.1"), netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("255.255.255.255")} {
		r.send(tcpSeg(machine, dst, 40000, 80, seqOne, 0, syn, nil))
	}
	// The machine is told no where that can be said: every answer is a
	// reset, and nothing else comes.
	time.Sleep(300 * time.Millisecond)
	resets := 0
	for i, raw := range r.lists.toAdapter() {
		p := parse(t, raw)
		if p.flags&rst == 0 || p.dst != machine {
			t.Errorf("packet %d is %s:%d to %s:%d with flags %#x; want a reset",
				i, p.src, p.srcPort, p.dst, p.dstPort, p.flags)
		}
		resets++
	}
	if resets == 0 {
		t.Errorf("the machine was told no nowhere")
	}
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not", r.dialed())
	}
	if len(r.logged()) == 0 {
		t.Errorf("nothing was logged about what was refused")
	}
}

// TestCloseEndsEverything (rule C3): after Close nothing of the stack
// runs, the socket of a flow is closed, and the adapter with it.
func TestCloseEndsEverything(t *testing.T) {
	r := makeLocalRig(t, nil)
	r.send(udpSeg(machine, dns, 53002, 53, []byte("q")))
	if !r.udp.waitWrote() {
		t.Fatalf("the UDP flow was not made")
	}
	before := runtime.NumGoroutine()
	if err := r.l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines run after Close; want at most %d", n, before)
	}
	// The socket of the flow is closed: nothing more comes from it.
	if _, _, err := r.udp.ReadFrom(make([]byte, 8)); err == nil {
		t.Errorf("reading the socket of the flow after Close gave no error")
	}
	select {
	case <-r.adapt.dead:
	default:
		t.Errorf("the adapter is open after Close")
	}
}

// TestNewNeedsTheLists: the stack is made over the adapter as its lists
// leave it; without them there is none.
func TestNewNeedsTheLists(t *testing.T) {
	if _, err := New(nil, Options{}); err == nil {
		t.Errorf("the stack was made without the adapter")
	}
}

// TestAForwardGoesToNoAddressInsideAnother: an address of IPv6 that a gateway
// turns into one of IPv4 is refused as that one is, and as a loopback, which
// would be the one of the gateway. A machine of the internet is reached so.
func TestAForwardGoesToNoAddressInsideAnother(t *testing.T) {
	l := &Local{opts: Options{Local: []netip.Addr{machine}, Adapter: adapterNet,
		Own: func() ([]netip.Addr, error) { return []netip.Addr{mine}, nil }}}
	for _, a := range []string{"64:ff9b::127.0.0.1", "64:ff9b::10.10.0.3", "64:ff9b::169.254.169.254",
		"64:ff9b:1::10.10.0.3", "64:ff9b:1:a0a:0:300::", "2002:a0a:3::1", "2002:7f00:1::1"} {
		if l.canForward(netip.MustParseAddr(a)) {
			t.Errorf("a forward to %s is permitted; want it refused", a)
		}
	}
	for _, a := range []string{"64:ff9b::203.0.113.5", "64:ff9b:1::203.0.113.5", "2002:cb00:7105::1",
		"2001:db8::5", "::1", "127.0.0.1"} {
		if !l.canForward(netip.MustParseAddr(a)) {
			t.Errorf("a forward to %s is refused; want it permitted", a)
		}
	}
}

// TestForbiddenIsForNowhere: the addresses nothing is sent to, as
// destinationOf and forbidden see them.
func TestForbiddenIsForNowhere(t *testing.T) {
	l := &Local{opts: Options{Local: []netip.Addr{machine}, Adapter: adapterNet,
		Own: func() ([]netip.Addr, error) { return []netip.Addr{mine}, nil }}}
	// The machines of the network of the adapter are not reached by this
	// way, whatever family the address is written in (S6-01).
	for _, a := range []string{"127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1",
		"169.254.1.1", "fe80::1", "255.255.255.255", "192.0.2.99",
		"192.168.1.255", "10.255.255.255", "::ffff:192.168.1.255",
		"10.10.0.2", "10.10.0.3", "10.10.0.255", "::ffff:10.10.0.3", "fd00::3"} {
		if !l.forbidden(netip.MustParseAddr(a)) {
			t.Errorf("%s is not forbidden; want it", a)
		}
	}
	if !l.forbidden(netip.Addr{}) {
		t.Errorf("no address is not forbidden; want it")
	}
	for _, a := range []string{"203.0.113.5", "2001:db8::5", "192.168.1.10", "10.10.1.2"} {
		if l.forbidden(netip.MustParseAddr(a)) {
			t.Errorf("%s is forbidden; want it allowed", a)
		}
	}
	if dst, protocol, ok := destinationOf(udpSeg(machine, other, 1, 2, nil)); !ok ||
		dst != other || protocol != 0x0800 {
		t.Errorf("destinationOf gives %v, %#x, %v", dst, protocol, ok)
	}
	if _, _, ok := destinationOf([]byte{1, 2, 3}); ok {
		t.Errorf("destinationOf says that a short packet is IP")
	}
}
