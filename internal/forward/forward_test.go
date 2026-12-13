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
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/filter"
)

// The forwarder on the desk: the hub side is an adapter of a test with
// lists that write down what is asked of them, and the internet side is a
// server on this machine, or one that only writes down what it is asked.

var (
	hub    = netip.MustParseAddr("10.10.0.1")
	client = netip.MustParseAddr("10.10.0.2")
	web    = netip.MustParseAddr("203.0.113.5")
	dns    = netip.MustParseAddr("198.51.100.53")
	mine   = netip.MustParseAddr("192.0.2.99") // an address of the hub's machine
	// The same of IPv6: the second address of the hub and of a client
	// (R6-02), and a DNS server.
	hub6    = netip.MustParseAddr("fd00::1")
	client6 = netip.MustParseAddr("fd00::2")
	dns6    = netip.MustParseAddr("2606:4700:4700::1111")
	// Another client of the hub, of each family (S6-01).
	other  = netip.MustParseAddr("10.10.0.3")
	other6 = netip.MustParseAddr("fd00::3")
	// tunnel is the networks of the tunnel: the routes of the hub.
	tunnel = []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24"), netip.MustParsePrefix("fd00::/64")}
)

const (
	syn    = 0x02
	ack    = 0x10
	psh    = 0x08
	fin    = 0x01
	rst    = 0x04
	seqOne = 1000 // where the client's connection starts
)

// adapter is the adapter of the tunnel as a test makes it: what the hub's
// machine sends into the tunnel is given to it from fromHost. err ends it
// with an error, as an adapter that dies does.
type adapter struct {
	fromHost chan []byte
	err      chan error
	dead     chan struct{}
	events   chan tun.Event
	once     sync.Once
}

func newAdapter() *adapter {
	a := &adapter{fromHost: make(chan []byte), err: make(chan error, 1),
		dead: make(chan struct{}), events: make(chan tun.Event, 1)}
	a.events <- tun.EventUp
	return a
}

func (a *adapter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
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
	a.once.Do(func() { close(a.dead) })
	return nil
}
func (a *adapter) File() *os.File           { return nil }
func (a *adapter) MTU() (int, error)        { return 1420, nil }
func (a *adapter) Name() (string, error)    { return "fake0", nil }
func (a *adapter) Events() <-chan tun.Event { return a.events }
func (a *adapter) BatchSize() int           { return 1 }

// lists is the filter around the adapter, as a test needs it: what was
// written to the adapter, what the lists were asked, and what they refuse.
type lists struct {
	tun.Device
	mu        sync.Mutex
	toAdapter [][]byte
	asked     []string // "out 203.0.113.5": what the lists said of a packet
	deny      []netip.Addr
}

func (l *lists) Write(bufs [][]byte, offset int) (int, error) {
	l.mu.Lock()
	for _, buf := range bufs {
		l.toAdapter = append(l.toAdapter, append([]byte(nil), buf[offset:]...))
	}
	l.mu.Unlock()
	return len(bufs), nil
}

func (l *lists) Forwarded(packet []byte, dir filter.Direction) bool {
	dst, _, _ := destinationOf(packet)
	way, remote := "out", dst
	if dir == filter.In {
		way, remote = "in", sourceOf(packet)
	}
	l.mu.Lock()
	l.asked = append(l.asked, way+" "+remote.String())
	refused := false
	for _, d := range l.deny {
		refused = refused || d == remote
	}
	l.mu.Unlock()
	return !refused
}

// sourceOf is where an IPv4 packet says it comes from.
func sourceOf(packet []byte) netip.Addr {
	return netip.AddrFrom4([4]byte(packet[12:16]))
}

// ofTheHub is what was written to the adapter: for the hub itself.
func (l *lists) ofTheHub() [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([][]byte(nil), l.toAdapter...)
}

// askedBy is what the lists were asked, as one text.
func (l *lists) askedBy() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.asked, "; ")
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

// readWithin takes one packet the device gives WireGuard, and says false
// when none comes in the time.
func readWithin(d *Device, within time.Duration) (packet, bool) {
	bufs, sizes := [][]byte{make([]byte, 2000)}, []int{0}
	type answer struct {
		n   int
		err error
	}
	got := make(chan answer, 1)
	go func() {
		n, err := d.Read(bufs, sizes, 0)
		got <- answer{n, err}
	}()
	select {
	case a := <-got:
		if a.n == 1 && a.err == nil {
			return parseOf(bufs[0][:sizes[0]]), true
		}
		return packet{}, false
	case <-time.After(within):
		return packet{}, false // the goroutine of the read ends with the device
	}
}

// read takes what the device gives WireGuard: one packet.
func read(t *testing.T, d *Device) packet {
	t.Helper()
	p, ok := readWithin(d, 5*time.Second)
	if !ok {
		t.Fatalf("nothing came for WireGuard")
	}
	return p
}

// readNone says that nothing comes for a while.
func readNone(t *testing.T, d *Device) {
	t.Helper()
	if p, ok := readWithin(d, 300*time.Millisecond); ok {
		t.Fatalf("a packet came for WireGuard: %s:%d to %s:%d %q", p.src, p.srcPort,
			p.dst, p.dstPort, p.payload)
	}
}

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

// noRoute reads what the hub answers to a packet of IPv6 that cannot go on,
// as a router without a route does: ICMPv6 "no route to destination" from
// its address in the tunnel, with the start of the packet in it. right says
// whether the checksum of the message is right.
func noRoute(raw []byte) (from, to netip.Addr, carried []byte, right bool, ok bool) {
	if len(raw) < 48 || raw[0]>>4 != 6 || raw[6] != 58 || raw[40] != 1 || raw[41] != 0 {
		return netip.Addr{}, netip.Addr{}, nil, false, false
	}
	from, to = netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40]))
	message := raw[40:]
	sum := csumParts(pseudo6(from, to, 58, len(message)), message)
	return from, to, message[8:], sum == 0, true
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

// rig is everything a test of the forwarder needs.
type rig struct {
	t     *testing.T
	adapt *adapter
	lists *lists
	d     *Device
	udp   *fakeUDP
	// l is the stack behind the adapter of the machine itself, where a
	// test has it in place of the forwarder of a hub (local_test.go).
	l *Local
	// real is the filter of package filter around the adapter, where a
	// test has it in place of lists (makeRigFiltered).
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

// makeRig builds the forwarder over the adapter of a test. dial is what
// reaches the internet for a client: nil refuses every connection. The
// hub has one address; makeRigLocal gives it more.
func makeRig(t *testing.T, dial func(netip.AddrPort) (net.Conn, error)) *rig {
	t.Helper()
	return makeRigLocal(t, dial, []netip.Addr{hub})
}

// makeRigLocal is makeRig with the addresses of the hub in the tunnel.
func makeRigLocal(t *testing.T, dial func(netip.AddrPort) (net.Conn, error),
	local []netip.Addr) *rig {
	t.Helper()
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	r.start(t, r.lists, dial, local)
	return r
}

// makeRigFiltered is makeRig with the filter of package filter around the
// adapter, as on a hub, with rules as its lists. The lists of a test write
// down what they are asked; these are the real ones (S6-05).
func makeRigFiltered(t *testing.T, rules filter.Rules) *rig {
	t.Helper()
	r := newRig(t)
	real, err := filter.New(r.adapt, rules)
	if err != nil {
		t.Fatalf("making the filter: %v", err)
	}
	r.real = real
	r.start(t, real, nil, []netip.Addr{hub})
	return r
}

func newRig(t *testing.T) *rig {
	return &rig{t: t, adapt: newAdapter(),
		udp: &fakeUDP{given: make(chan reply, 16), closed: make(chan struct{})},
		raw: &fakeRaw{given: make(chan rawReply, 16), closed: make(chan struct{})}}
}

// start makes the forwarder over lists, and closes it with the test.
func (r *rig) start(t *testing.T, lists Lists, dial func(netip.AddrPort) (net.Conn, error),
	local []netip.Addr) {
	t.Helper()
	o := r.options(dial)
	o.Local, o.Tunnel = local, tunnel
	d, err := New(lists, o)
	if err != nil {
		t.Fatalf("making the forwarder: %v", err)
	}
	r.own(t, d)
}

// options is what a test gives the stack, on a hub or behind the adapter of
// a machine (makeLocalRig): the sockets of a test, which write down what
// they are asked, and dial for the internet. The addresses and the networks
// are those of the test that calls.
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
		// The hub of a test is in no network with more than 24 bits of mask.
		Broadcasts: func() ([]netip.Addr, error) { return nil, nil },
		// The hub of a test has a way to the IPv6 internet.
		Way6: func() error { return nil },
		// The machine of the hub of a test is in no network of IPv6.
		Networks: func() ([]netip.Prefix, error) { return nil, nil },
		Logf: func(format string, args ...any) {
			r.logMu.Lock()
			defer r.logMu.Unlock()
			r.logs = append(r.logs, strings.TrimSpace(fmt.Sprintf(format, args...)))
		},
	}
}

// own keeps the stack d for the test and closes it with it.
func (r *rig) own(t *testing.T, d *Device) {
	t.Helper()
	r.d = d
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("closing the forwarder: %v", err)
		}
	})
}

// from writes what came from a client.
func (r *rig) from(packets ...[]byte) {
	r.t.Helper()
	if _, err := r.d.Write(packets, 0); err != nil {
		r.t.Fatalf("writing what came from a client: %v", err)
	}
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

// TestTCPGoesToTheInternetAndBack: a client makes a connection to the
// internet through the hub, they talk both ways, and each side sees the
// other end.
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
	r := makeRig(t, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", server.Addr().String())
	})

	r.from(tcpSeg(client, web, 40000, 80, seqOne, 0, syn, nil))
	// The stack of the hub answers for the internet, and dials it only
	// when the client has made the connection.
	synAck := read(t, r.d)
	if synAck.src != web || synAck.srcPort != 80 || synAck.dst != client ||
		synAck.dstPort != 40000 || synAck.flags&syn == 0 || synAck.flags&ack == 0 ||
		len(synAck.payload) != 0 || synAck.ack != seqOne+1 {
		t.Fatalf("the answer to the connection is %+v; want %s:80 to %s:40000, "+
			"SYN and ACK for %d", synAck, web, client, seqOne+1)
	}
	start := seqOf(synAck)
	r.from(tcpSeg(client, web, 40000, 80, seqOne+1, start+1, ack, nil))
	upstream := <-heard
	r.from(tcpSeg(client, web, 40000, 80, seqOne+1, start+1, psh|ack, []byte("ping\n")))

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
		data = read(t, r.d)
		if len(data.payload) > 0 {
			break
		}
	}
	if string(data.payload) != "pong\n" || data.src != web || data.dst != client ||
		data.seq != start+1 {
		t.Fatalf("the client got %+v; want \"pong\\n\" from %s", data, web)
	}
	r.from(tcpSeg(client, web, 40000, 80, seqOne+6, start+1, fin|ack, nil))
	if _, err := upstream.Read(got[:1]); !errors.Is(err, io.EOF) {
		t.Fatalf("the internet did not see the end of what the client sends: %v", err)
	}
	upstream.Close()
	sawFin := false
	for i := 0; i < 10 && !sawFin; i++ {
		sawFin = read(t, r.d).flags&fin != 0
	}
	if !sawFin {
		t.Errorf("the client did not get the end of the connection")
	}
	if asked := r.lists.askedBy(); !strings.HasPrefix(asked, "out 203.0.113.5; in 203.0.113.5") {
		t.Errorf("the lists were asked %q; want first about the packet going out, "+
			"then about the answer coming back", asked)
	}
	if got := r.lists.ofTheHub(); len(got) != 0 {
		t.Errorf("%d packets went to the adapter of the hub; want none", len(got))
	}
}

// TestUDPGoesToTheInternetAndBack, and only what the flow was made to
// comes back.
func TestUDPGoesToTheInternetAndBack(t *testing.T) {
	r := makeRig(t, nil)
	r.from(udpSeg(client, dns, 53001, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatalf("the internet was not asked anything")
	}
	if sentTo, at := r.udp.wrote(); len(sentTo) != 1 || sentTo[0] != "query?" ||
		at[0] != netip.AddrPortFrom(dns, 53) {
		t.Fatalf("the internet was asked %q at %v; want \"query?\" at %s:53", sentTo, at, dns)
	}
	r.udp.given <- reply{netip.AddrPortFrom(dns, 53), []byte("answer")}
	got := read(t, r.d)
	if string(got.payload) != "answer" || got.src != dns || got.srcPort != 53 ||
		got.dst != client || got.dstPort != 53001 {
		t.Fatalf("the client got %+v; want \"answer\" from %s:53", got, dns)
	}
	// From anywhere else nothing comes back.
	r.udp.given <- reply{netip.AddrPortFrom(netip.MustParseAddr("198.51.100.54"), 53), []byte("no")}
	r.udp.given <- reply{netip.AddrPortFrom(dns, 54), []byte("no")}
	readNone(t, r.d)
}

// TestWhatIsForTheHubGoesToTheAdapter.
func TestWhatIsForTheHubGoesToTheAdapter(t *testing.T) {
	r := makeRig(t, nil)
	r.from(udpSeg(client, hub, 40000, 22, []byte("ssh?")))
	deadline := time.Now().Add(5 * time.Second)
	for len(r.lists.ofTheHub()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.lists.ofTheHub(); len(got) != 1 || parse(t, got[0]).dst != hub {
		t.Fatalf("%d packets went to the adapter; want one, for %s", len(got), hub)
	}
	if asked := r.lists.askedBy(); asked != "" {
		t.Errorf("the lists were asked %q about a packet for the hub; want not "+
			"asked: the filter itself sees that packet", asked)
	}
}

// TestWhatIsForTheSecondAddressOfTheHubGoesToTheAdapter (R6-02): a hub
// with two addresses is reached at both, in the family of each.
func TestWhatIsForTheSecondAddressOfTheHubGoesToTheAdapter(t *testing.T) {
	r := makeRigLocal(t, nil, []netip.Addr{hub, hub6})
	r.from(udp6Seg(client6, hub6, 40000, 22, []byte("ssh?")))
	deadline := time.Now().Add(5 * time.Second)
	for len(r.lists.ofTheHub()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.lists.ofTheHub(); len(got) != 1 || parseOf(got[0]).dst != hub6 ||
		parseOf(got[0]).src != client6 || string(parseOf(got[0]).payload) != "ssh?" {
		t.Fatalf("%v went to the adapter; want one packet from %s for %s", got, client6, hub6)
	}
	if asked := r.lists.askedBy(); asked != "" {
		t.Errorf("the lists were asked %q about a packet for the hub; want not "+
			"asked: the filter itself sees that packet", asked)
	}
}

// TestUDPOfIPv6GoesToTheInternetAndBack (R6-02): a client with an address
// of IPv6 reaches a DNS server of IPv6 through the hub, and only what the
// flow was made to comes back.
func TestUDPOfIPv6GoesToTheInternetAndBack(t *testing.T) {
	r := makeRig(t, nil)
	r.from(udp6Seg(client6, dns6, 53001, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatalf("the internet was not asked anything")
	}
	if sentTo, at := r.udp.wrote(); len(sentTo) != 1 || sentTo[0] != "query?" ||
		at[0] != netip.AddrPortFrom(dns6, 53) {
		t.Fatalf("the internet was asked %q at %v; want \"query?\" at %s:53", sentTo, at, dns6)
	}
	r.udp.given <- reply{netip.AddrPortFrom(dns6, 53), []byte("answer")}
	got := read(t, r.d)
	if string(got.payload) != "answer" || got.src != dns6 || got.srcPort != 53 ||
		got.dst != client6 || got.dstPort != 53001 {
		t.Fatalf("the client got %+v; want \"answer\" from %s:53", got, dns6)
	}
	// From anywhere else nothing comes back.
	r.udp.given <- reply{netip.AddrPortFrom(netip.MustParseAddr("2001:db8::54"), 53), []byte("no")}
	r.udp.given <- reply{netip.AddrPortFrom(dns6, 54), []byte("no")}
	readNone(t, r.d)
}

// TestWithoutAWayToIPv6TheClientIsToldAtOnce (found on a machine at R6):
// a hub that has no way to the IPv6 internet does not make a connection of
// IPv6 with the client and end it when the internet is not reached: the
// program of the client saw a connection, and did not take its address of
// IPv4. Every site with an address of IPv6 failed. It is answered "no
// route to destination" at once, as on a network without IPv6.
func TestWithoutAWayToIPv6TheClientIsToldAtOnce(t *testing.T) {
	r := makeRigLocal(t, nil, []netip.Addr{hub, hub6})
	internet6 := netip.MustParseAddr("2606:4700:4700::1111")
	unreachable := errors.New("A socket operation was attempted to an unreachable network")
	asked := 0
	r.d.opts.Way6 = func() error { asked++; return unreachable }
	first := tcp6Seg(client6, internet6, 40000, 443, seqOne, 0, syn, nil)
	r.from(first)
	raw := readRaw(t, r.d)
	from, to, carried, right, ok := noRoute(raw)
	if most := minimumMTU6 - 48; len(first) > most {
		t.Fatalf("the packet of the test is longer than what the answer carries")
	}
	if !ok || !right || from != hub6 || to != client6 || !bytes.Equal(carried, first) {
		t.Fatalf("the client got % x (a message of no route: %v, checksum right: %v, from %s to %s); "+
			"want \"no route to destination\" from %s to %s with its packet",
			raw, ok, right, from, to, hub6, client6)
	}
	sentTo, _ := r.udp.wrote()
	if len(r.dialed()) != 0 || len(sentTo) != 0 {
		t.Fatalf("the internet was dialed for %v and asked %q; want neither", r.dialed(), sentTo)
	}
	if askedBy := r.lists.askedBy(); askedBy != "" {
		t.Errorf("the lists were asked %q; want nothing: nothing goes to the internet", askedBy)
	}
	if logs := r.logged(); len(logs) != 1 || !strings.Contains(logs[0], "no way to the IPv6 internet") {
		t.Errorf("the log is %q; want one line that says there is no way to the IPv6 internet", logs)
	}
	// A datagram of UDP and a ping of IPv6 are answered the same way.
	r.from(udp6Seg(client6, dns6, 53001, 53, []byte("query?")))
	if _, _, _, right, ok := noRoute(readRaw(t, r.d)); !ok || !right {
		t.Errorf("a datagram of UDP for %s got no answer of ICMPv6 with a right checksum", dns6)
	}
	// The system is not asked again for the way in way6For.
	r.from(tcp6Seg(client6, internet6, 40001, 443, seqOne, 0, syn, nil))
	if _, _, _, _, ok := noRoute(readRaw(t, r.d)); !ok {
		t.Fatal("the second connection of IPv6 got no answer")
	}
	if asked != 1 {
		t.Errorf("the system was asked %d times for the way to the IPv6 internet; want once", asked)
	}
	// IPv4 goes on as before.
	r.from(udpSeg(client, dns, 53002, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatal("a datagram of IPv4 was not sent on")
	}
	// With a way again, the hub answers nothing itself: the stack makes
	// the connection, as the internet would.
	r.d.opts.Way6 = func() error { return nil }
	r.d.mu.Lock()
	r.d.way6At = time.Time{} // the way is asked anew
	r.d.mu.Unlock()
	r.from(tcp6Seg(client6, internet6, 40003, 443, seqOne, 0, syn, nil))
	answer := readRaw(t, r.d)
	if len(answer) < 60 || answer[6] != 6 ||
		netip.AddrFrom16([16]byte(answer[8:24])) != internet6 || answer[53]&syn == 0 {
		t.Fatalf("the client got % x; want the start of a connection from %s", answer, internet6)
	}
	if logs := r.logged(); len(logs) != 2 || !strings.Contains(logs[1], "a way to the IPv6 internet again") {
		t.Errorf("the log is %q; want a second line that says the way is back", logs)
	}
}

// TestAWayToIPv6ThatFailedIsNotTriedForAMoment: the hub has a route and
// nothing behind it, or one address of the internet is down over IPv6 and
// up over IPv4. After a connection of IPv6 is not made, the next ones are
// answered "no route" for a while, and the client takes IPv4.
func TestAWayToIPv6ThatFailedIsNotTriedForAMoment(t *testing.T) {
	r := makeRigLocal(t, func(netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("i/o timeout")
	}, []netip.Addr{hub, hub6})
	internet6 := netip.MustParseAddr("2606:4700:4700::1111")
	r.from(tcp6Seg(client6, internet6, 40000, 443, seqOne, 0, syn, nil))
	answer := readRaw(t, r.d)
	if len(answer) < 60 || answer[6] != 6 || answer[53]&syn == 0 {
		t.Fatalf("with a way, the client got % x; want the start of a connection from the internet", answer)
	}
	r.from(tcp6Seg(client6, internet6, 40000, 443, seqOne+1, binary.BigEndian.Uint32(answer[44:48])+1, ack, nil))
	deadline := time.Now().Add(5 * time.Second)
	for len(r.dialed()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.dialed(); len(got) != 1 || got[0].Addr() != internet6 {
		t.Fatalf("the internet was dialed for %v; want once, for %s", got, internet6)
	}
	// What the stack still says of the connection that ended comes first.
	r.from(tcp6Seg(client6, internet6, 40001, 443, seqOne, 0, syn, nil))
	told := false
	for i := 0; i < 6 && !told; i++ {
		from, _, _, right, ok := noRoute(readRaw(t, r.d))
		told = ok && right && from == hub6
	}
	if !told {
		t.Fatal("after a connection of IPv6 was not made, the client got nothing that says there is no route")
	}
	if got := r.dialed(); len(got) != 1 {
		t.Fatalf("the internet was dialed for %v; want no more", got)
	}
}

// TestAPacketWithAWrongChecksumIsDropped: the stack of the hub checks the
// checksums of what a client sends, as the stack of a system does. A
// packet with a wrong one is dropped: nothing is asked of the internet
// and nothing comes back.
func TestAPacketWithAWrongChecksumIsDropped(t *testing.T) {
	r := makeRig(t, nil)
	badUDP := udpSeg(client, dns, 53001, 53, []byte("query?"))
	badUDP[26] ^= 0xff // the checksum of UDP
	badTCP := tcpSeg(client, web, 40000, 80, seqOne, 0, syn, nil)
	badTCP[20+16] ^= 0xff // the checksum of TCP
	badIP := udpSeg(client, dns, 53002, 53, []byte("query?"))
	badIP[10] ^= 0xff // the checksum of the header of IPv4
	for name, bad := range map[string][]byte{"UDP": badUDP, "TCP": badTCP, "IPv4": badIP} {
		r.from(bad)
		readNoneRaw(t, r.d)
		if sentTo, _ := r.udp.wrote(); len(sentTo) != 0 {
			t.Errorf("%s: the internet was asked %q for a packet with a wrong checksum; want not", name, sentTo)
		}
		if len(r.dialed()) != 0 {
			t.Errorf("%s: the internet was dialed for %v; want not", name, r.dialed())
		}
	}
	// The same packets with their checksums right go on.
	r.from(udpSeg(client, dns, 53003, 53, []byte("query?")))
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
	r := makeRigLocal(t, nil, []netip.Addr{hub, hub6})
	client6 := netip.MustParseAddr("fd00::2")
	internet6 := netip.MustParseAddr("2606:4700:4700::1111")
	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	// An echo request of ICMPv6 with its checksum right.
	message := make([]byte, 8+len(payload))
	message[0] = 128
	copy(message[8:], payload)
	binary.BigEndian.PutUint16(message[2:4], csumParts(pseudo6(client6, internet6, 58, len(message)), message))
	packets := map[string][]byte{
		"an echo request of ICMPv6 for an internet address":  ip6(client6, internet6, 58, message),
		"a segment of TCP over an extension header of IPv6":  ip6(client6, internet6, 0, []byte{59, 2, 0, 0, 0, 0, 0, 0}),
		"a packet of IPv4 with a protocol the stack has not": ip(client, web, 2, []byte("igmp?")),
	}
	for name, packet := range packets {
		r.from(packet)
		bufs, sizes := [][]byte{make([]byte, 2000)}, []int{0}
		if got, ok := readBytesWithin(r.d, bufs, sizes, 300*time.Millisecond); ok {
			t.Errorf("%s: something came back for WireGuard: % x", name, got)
		}
	}
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not", r.dialed())
	}
	// UDP over IPv6 still crosses, with the same addresses.
	r.from(udp6Seg(client6, internet6, 40000, 443, []byte("hello?")))
	if !r.udp.waitWrote() {
		t.Fatalf("the datagram of IPv6 was not sent on")
	}
	if sentTo, at := r.udp.wrote(); sentTo[0] != "hello?" || at[0] != netip.AddrPortFrom(internet6, 443) {
		t.Errorf("the internet was asked %q at %v; want `hello?` at %s:443", sentTo, at, internet6)
	}
}

// TestWhatTheListsRefuseIsNotForwarded.
func TestWhatTheListsRefuseIsNotForwarded(t *testing.T) {
	r := makeRig(t, nil)
	other := netip.MustParseAddr("203.0.113.9")
	r.lists.deny = []netip.Addr{other}
	r.from(tcpSeg(client, other, 40000, 80, seqOne, 0, syn, nil))
	readNone(t, r.d)
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not: the lists refuse it", r.dialed())
	}
}

// TestWhatIsForNowhereIsNotAskedOfTheLists: a packet for nobody in
// particular, or for nowhere, is not asked of the lists, so that the table
// does not show it as passed.
func TestWhatIsForNowhereIsNotAskedOfTheLists(t *testing.T) {
	r := makeRig(t, nil)
	for _, dst := range []string{"224.0.0.251", "239.255.255.250",
		"255.255.255.255", "127.0.0.1", "0.0.0.0"} {
		r.from(udpSeg(client, netip.MustParseAddr(dst), 5353, 5353, nil))
	}
	if asked := r.lists.askedBy(); asked != "" {
		t.Errorf("the lists were asked %q; want not", asked)
	}
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not", r.dialed())
	}
}

// TestAClientDoesNotReachTheHubByThisWay: neither its loopback, nor the
// other addresses of its machine.
func TestAClientDoesNotReachTheHubByThisWay(t *testing.T) {
	r := makeRig(t, nil)
	for _, dst := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), mine,
		netip.MustParseAddr("169.254.1.1"), netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("255.255.255.255")} {
		r.from(tcpSeg(client, dst, 40000, 80, seqOne, 0, syn, nil))
	}
	// The client is told no where that can be said: every answer is a
	// reset, and nothing else comes.
	resets := 0
	for {
		p, ok := readWithin(r.d, 300*time.Millisecond)
		if !ok {
			break
		}
		if p.flags&rst == 0 || p.dst != client {
			t.Errorf("the client got %s:%d to %s:%d with flags %#x; want a reset",
				p.src, p.srcPort, p.dst, p.dstPort, p.flags)
		}
		resets++
	}
	if resets == 0 {
		t.Errorf("the client was told no nowhere")
	}
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not", r.dialed())
	}
	if len(r.logged()) == 0 {
		t.Errorf("nothing was logged about what was refused")
	}
}

// TestTheHubsOwnPacketsReachWireGuard: what the hub's machine sends into
// the tunnel comes out of the device.
func TestTheHubsOwnPacketsReachWireGuard(t *testing.T) {
	r := makeRig(t, nil)
	go func() { r.adapt.fromHost <- udpSeg(hub, client, 22, 40000, []byte("from the hub")) }()
	got := read(t, r.d)
	if string(got.payload) != "from the hub" || got.dst != client {
		t.Fatalf("WireGuard got %+v; want \"from the hub\" for %s", got, client)
	}
}

// TestCloseEndsEverything (rule C3): after Close nothing of the device runs.
func TestCloseEndsEverything(t *testing.T) {
	r := makeRig(t, nil)
	r.from(udpSeg(client, dns, 53002, 53, []byte("q")))
	if !r.udp.waitWrote() {
		t.Fatalf("the UDP flow was not made")
	}
	before := runtime.NumGoroutine()
	r.d.Close()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines run after Close; want at most %d", n, before)
	}
	if _, err := r.d.Read([][]byte{make([]byte, 100)}, []int{0}, 0); err == nil {
		t.Errorf("reading a closed device gave no error")
	}
	if _, err := r.d.Write([][]byte{udpSeg(client, dns, 1, 53, []byte("q"))}, 0); err != nil {
		t.Errorf("writing to a closed device gave %v", err)
	}
}

// TestTheAdapterSaysItIsGone: what the adapter gives as an error is given
// to WireGuard.
func TestTheAdapterSaysItIsGone(t *testing.T) {
	r := makeRig(t, nil)
	gone := errors.New("the adapter is gone")
	r.adapt.err <- gone
	bufs, sizes := [][]byte{make([]byte, 100)}, []int{0}
	deadline := time.Now().Add(5 * time.Second)
	var err error
	for time.Now().Before(deadline) {
		_, err = r.d.Read(bufs, sizes, 0)
		if err != nil {
			break
		}
	}
	if !errors.Is(err, gone) {
		t.Errorf("reading after the adapter died gave %v; want its error", err)
	}
}

// TestNewNeedsTheLists.
// TestReadReturnsWithTheFirstPacketHoweverManyBuffersItIsGiven: WireGuard
// asks for as many packets as it handles at once, 128 where its socket takes
// them in batches (Linux). It needs the first, and Read must not wait for
// the others: on the runner of Linux the tests of the engine over the real
// WireGuard stopped here, with no packet of a hub coming out of its tunnel.
func TestReadReturnsWithTheFirstPacketHoweverManyBuffersItIsGiven(t *testing.T) {
	r := makeRig(t, nil)
	outside := netip.MustParseAddr("203.0.113.5")
	r.adapt.fromHost <- udpSeg(client, outside, 40000, 80, []byte("one"))
	r.adapt.fromHost <- udpSeg(client, outside, 40001, 80, []byte("two"))

	const buffers = 128
	bufs, sizes := make([][]byte, buffers), make([]int, buffers)
	for i := range bufs {
		bufs[i] = make([]byte, 2000)
	}
	got := 0
	for got < 2 {
		type answer struct {
			n   int
			err error
		}
		read := make(chan answer, 1)
		go func() {
			n, err := r.d.Read(bufs, sizes, 0)
			read <- answer{n, err}
		}()
		select {
		case a := <-read:
			if a.err != nil || a.n < 1 || got+a.n > 2 {
				t.Fatalf("Read says %d, %v after %d packets; want one or two and no error", a.n, a.err, got)
			}
			got += a.n
		case <-time.After(3 * time.Second):
			t.Fatalf("Read did not return after %d packets: it waited for all %d buffers", got, buffers)
		}
	}
}

func TestNewNeedsTheLists(t *testing.T) {
	if _, err := New(nil, Options{}); err == nil {
		t.Errorf("a forwarder was made without the adapter")
	}
	var _ tun.Device = (*Device)(nil)
}

// TestForbiddenIsForNowhere: the addresses no client is sent to, as
// destinationOf and forbidden see them.
func TestForbiddenIsForNowhere(t *testing.T) {
	d := &Device{opts: Options{Local: []netip.Addr{hub}, Tunnel: tunnel,
		Own: func() ([]netip.Addr, error) { return []netip.Addr{mine}, nil }}}
	// The machines of the tunnel are not reached by this way, whatever
	// family the address is written in (S6-01).
	for _, a := range []string{"127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1",
		"169.254.1.1", "fe80::1", "255.255.255.255", "192.0.2.99",
		"192.168.1.255", "10.255.255.255", "::ffff:192.168.1.255",
		"10.10.0.2", "10.10.0.3", "10.10.0.255", "::ffff:10.10.0.3", "fd00::3"} {
		if !d.forbidden(netip.MustParseAddr(a)) {
			t.Errorf("%s is not forbidden; want it", a)
		}
	}
	if !d.forbidden(netip.Addr{}) {
		t.Errorf("no address is not forbidden; want it")
	}
	for _, a := range []string{"203.0.113.5", "2001:db8::5", "192.168.1.10", "10.10.1.2"} {
		if d.forbidden(netip.MustParseAddr(a)) {
			t.Errorf("%s is forbidden; want it allowed", a)
		}
	}
	if dst, protocol, ok := destinationOf(udpSeg(hub, client, 1, 2, nil)); !ok ||
		dst != client || protocol != 0x0800 {
		t.Errorf("destinationOf gives %v, %#x, %v", dst, protocol, ok)
	}
	if _, _, ok := destinationOf([]byte{1, 2, 3}); ok {
		t.Errorf("destinationOf says that a short packet is IP")
	}
}
