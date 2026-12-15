package forward

// The relay of ping (R6-04), on the desk: the socket of ICMP is one of a
// test, which writes down what it is told to send and is given what the
// internet answers.

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
)

// rawReply is an echo reply the test gives as coming from the internet.
type rawReply struct {
	from netip.Addr
	data []byte
}

// fakeRaw is the raw socket of ICMP as a test makes it.
type fakeRaw struct {
	mu     sync.Mutex
	sent   [][]byte
	to     []netip.Addr
	given  chan rawReply
	closed chan struct{}
	once   sync.Once
}

func (f *fakeRaw) WriteTo(b []byte, addr net.Addr) (int, error) {
	if ip, ok := addr.(*net.IPAddr); ok {
		f.mu.Lock()
		f.sent = append(f.sent, append([]byte(nil), b...))
		f.to = append(f.to, ipAddrOf(ip.IP))
		f.mu.Unlock()
	}
	return len(b), nil
}

func (f *fakeRaw) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case r := <-f.given:
		n := copy(b, r.data)
		return n, &net.IPAddr{IP: net.IP(r.from.AsSlice())}, nil
	case <-f.closed:
		return 0, nil, errSocketClosed
	}
}

// errSocketClosed is what a socket says when it is closed.
var errSocketClosed = errors.New("use of closed network connection")

func (f *fakeRaw) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}
func (f *fakeRaw) LocalAddr() net.Addr              { return &net.IPAddr{} }
func (f *fakeRaw) SetDeadline(time.Time) error      { return nil }
func (f *fakeRaw) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeRaw) SetWriteDeadline(time.Time) error { return nil }

// ipAddrOf is a net.IP as the relay names an address.
func ipAddrOf(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

// wrote is what the socket sent, and where, once something was sent:
// false when nothing was in the time.
func (f *fakeRaw) wrote() ([][]byte, []netip.Addr, bool) {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		n := len(f.sent)
		sent, to := append([][]byte(nil), f.sent...), append([]netip.Addr(nil), f.to...)
		f.mu.Unlock()
		if n > 0 {
			return sent, to, true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil, nil, false
}

// waitSent waits until the socket sent n messages, and says whether it did.
func (f *fakeRaw) waitSent(n int) bool {
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		got := len(f.sent)
		f.mu.Unlock()
		if got >= n {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// countSent is how many messages the socket sent, after a moment.
func (f *fakeRaw) countSent(after time.Duration) int {
	time.Sleep(after)
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

// pingPacket is an echo request of a program of the machine, as ping.exe
// makes it: the payload of Windows, 32 bytes.
func pingPacket(src, dst netip.Addr, id, seq uint16, payload []byte) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[1] = 0x45, 0
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8], packet[9] = 128, protoICMP
	copy(packet[12:16], bytes4(src))
	copy(packet[16:20], bytes4(dst))
	message := packet[20:]
	message[0] = echoRequest
	binary.BigEndian.PutUint16(message[4:6], id)
	binary.BigEndian.PutUint16(message[6:8], seq)
	copy(message[8:], payload)
	binary.BigEndian.PutUint16(message[2:4], checksumOf(message))
	binary.BigEndian.PutUint16(packet[10:12], checksumOf(packet[:20]))
	return packet
}

// echo is an echo message out of a packet the machine got.
type echo struct {
	src, dst   netip.Addr
	typ        byte
	id, seq    uint16
	payload    []byte
	headerSum  uint16 // the folded sum of the header of IPv4: 0xffff when it is right
	messageSum uint16 // the same of the message of ICMP
}

// echoOutOf reads what the machine got as an echo reply. It fails the
// test when it is none.
func echoOutOf(t *testing.T, b []byte) echo {
	t.Helper()
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != protoICMP || b[20] != echoReply {
		t.Fatalf("not an echo reply of IPv4: % x", b)
	}
	header := int(b[0]&0x0f) * 4
	return echo{
		src: netip.AddrFrom4([4]byte(b[12:16])), dst: netip.AddrFrom4([4]byte(b[16:20])),
		typ: b[header], id: binary.BigEndian.Uint16(b[header+4 : header+6]),
		seq:        binary.BigEndian.Uint16(b[header+6 : header+8]),
		payload:    append([]byte(nil), b[header+8:]...),
		headerSum:  uint16(foldedSum(b[:header], 0)),
		messageSum: uint16(foldedSum(b[header:], 0)),
	}
}

// TestPingGoesToTheInternetAndBack (R6-04): the stack sends the ping of a
// program in its own name, with an id of its own, and the answer comes to
// the machine with its id and from where it pinged.
func TestPingGoesToTheInternetAndBack(t *testing.T) {
	r := makeLocalRig(t, nil)
	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	r.send(pingPacket(machine, web, 0x1234, 1, payload))
	sent, to, ok := r.raw.wrote()
	if !ok || len(sent) != 1 || to[0] != web {
		t.Fatalf("the socket sent %d messages to %v; want one echo request to %s", len(sent), to, web)
	}
	ours := binary.BigEndian.Uint16(sent[0][4:6])
	if sent[0][0] != echoRequest || ours < echoIDFirst || ours > echoIDLast ||
		binary.BigEndian.Uint16(sent[0][6:8]) != 1 || string(sent[0][8:]) != string(payload) ||
		uint16(foldedSum(sent[0], 0)) != 0xffff {
		t.Errorf("the stack sent % x; want an echo request with an id of its own in %d to %d, "+
			"sequence 1, the payload of the machine, and a right checksum", sent[0], echoIDFirst, echoIDLast)
	}

	// The answer goes back with the id of the ping, from where it pinged,
	// and with checksums that the machine checks.
	r.raw.given <- rawReply{web, append([]byte{echoReply, 0}, sent[0][2:]...)}
	got := echoOutOf(t, r.written(t, 1)[0])
	if got.src != web || got.dst != machine || got.id != 0x1234 || got.seq != 1 ||
		string(got.payload) != string(payload) || got.headerSum != 0xffff || got.messageSum != 0xffff {
		t.Errorf("the machine got %+v; want an echo reply from %s to %s with id 0x1234, sequence 1, "+
			"the payload, and checksums that are right", got, web, machine)
	}

	// The same ping again keeps the id of the stack.
	r.send(pingPacket(machine, web, 0x1234, 2, payload))
	if !r.raw.waitSent(2) {
		t.Fatal("the second request of one ping was not sent on")
	}
	if sent, _, _ := r.raw.wrote(); len(sent) != 2 ||
		binary.BigEndian.Uint16(sent[1][4:6]) != ours {
		t.Errorf("the second request of one ping gave %d messages; want a second with the id the stack gave the ping", len(sent))
	}

	// With the header of IPv4 in front, as Windows gives it.
	withHeader := append(pingPacket(web, machine, ours, 3, payload)[:20], []byte{echoReply, 0, 0, 0, byte(ours >> 8), byte(ours), 0, 3, 'y'}...)
	binary.BigEndian.PutUint16(withHeader[2:4], uint16(len(withHeader)))
	binary.BigEndian.PutUint16(withHeader[10:12], 0)
	binary.BigEndian.PutUint16(withHeader[10:12], checksumOf(withHeader[:20]))
	withHeader[22], withHeader[23] = 0, 0
	binary.BigEndian.PutUint16(withHeader[22:24], checksumOf(withHeader[20:]))
	r.raw.given <- rawReply{web, withHeader}
	if got := echoOutOf(t, r.written(t, 2)[1]); got.id != 0x1234 || got.seq != 3 || got.src != web {
		t.Errorf("an answer with the header of IPv4 in front gave %+v; want sequence 3 for the machine", got)
	}

	// An answer from somewhere the ping did not go is not given on, and
	// neither is one with the id of no ping.
	r.raw.given <- rawReply{dns, append([]byte{echoReply, 0}, sent[0][2:]...)}
	r.raw.given <- rawReply{web, []byte{echoReply, 0, 0, 0, 0x34, 0x12, 0, 9, 'x'}}
	r.noMore(t, 2, 300*time.Millisecond)
}

// TestNoSocketForPingSaysItOnce: where the system gives no socket of
// ICMP, a ping is dropped as before M6, and it is said once.
func TestNoSocketForPingSaysItOnce(t *testing.T) {
	r := makeLocalRig(t, nil)
	r.noEcho = true
	for seq := uint16(1); seq <= 3; seq++ {
		r.send(pingPacket(machine, web, 1, seq, []byte("x")))
	}
	r.noMore(t, 0, 300*time.Millisecond)
	if n := len(r.logged()); n != 1 || !strings.Contains(r.logged()[0], "no socket of ICMP") {
		t.Errorf("the log has %d lines about it (%v); want one, saying that there is no socket", n, r.logged())
	}
	if r.opens != 1 {
		t.Errorf("the system was asked for the socket %d times; want once", r.opens)
	}
}

// TestPingsHaveARoomOfTheirOwn: a ping lives echoIdle without a request,
// and no more than maxEchoFlows are open at once.
func TestPingsHaveARoomOfTheirOwn(t *testing.T) {
	r := makeLocalRig(t, nil)
	r.send(pingPacket(machine, web, 1, 1, []byte("x")))
	if _, _, ok := r.raw.wrote(); !ok {
		t.Fatal("the ping was not sent on")
	}
	// The ping is idle for longer than it lives: the next one forgets it.
	r.l.mu.Lock()
	for _, flow := range r.l.echo.flows {
		flow.at = time.Now().Add(-echoIdle - time.Second)
	}
	r.l.echo.swept = time.Now().Add(-echoSweepEvery - time.Second)
	r.l.mu.Unlock()
	r.send(pingPacket(machine, dns, 1, 1, []byte("x")))
	if !r.raw.waitSent(2) {
		t.Fatalf("the socket sent fewer than two messages; want two")
	}
	if sent, _, ok := r.raw.wrote(); !ok || len(sent) != 2 {
		t.Fatalf("the socket sent %d messages; want two", len(sent))
	}
	// An answer to the first ping comes: it is for nobody now.
	r.raw.given <- rawReply{web, []byte{echoReply, 0, 0, 0, byte(echoIDFirst >> 8), byte(echoIDFirst & 0xff), 0, 1, 'x'}}
	r.noMore(t, 0, 300*time.Millisecond)

	// Full: the pings beyond the room are not sent.
	r.l.mu.Lock()
	r.l.echo.flows = map[uint16]*echoFlow{}
	r.l.echo.ids = map[echoKey]uint16{}
	for i := 0; i < maxEchoFlows; i++ {
		r.l.echo.flows[uint16(echoIDFirst+i)] = &echoFlow{client: machine, id: uint16(i), dst: web, at: time.Now()}
	}
	r.l.mu.Unlock()
	r.send(pingPacket(machine, web, 0xfffe, 1, []byte("x")))
	if n := r.raw.countSent(100 * time.Millisecond); n != 2 {
		t.Errorf("the socket sent %d messages; want two: the room of the pings is full", n)
	}
}

// TestCloseEndsTheOneThatReadsThePings: Close takes the socket off, and
// waits for the one that reads it.
func TestCloseEndsTheOneThatReadsThePings(t *testing.T) {
	r := makeLocalRig(t, nil)
	r.send(pingPacket(machine, web, 1, 1, []byte("x")))
	if _, _, ok := r.raw.wrote(); !ok {
		t.Fatal("the ping was not sent on")
	}
	before := runtime.NumGoroutine()
	closed := make(chan error, 1)
	go func() { closed <- r.l.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close gave %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end: the one that reads the socket of the pings is still there")
	}
	// Nothing is opened again on a stack that is closed: a ping that was
	// still on its way opens nothing.
	r.l.echoRequest(pingPacket(machine, web, 1, 2, []byte("x")))
	if n := r.raw.countSent(100 * time.Millisecond); n != 1 {
		t.Errorf("after Close the socket sent %d messages; want none more", n)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines run after Close; want at most %d", n, before)
	}
}

// TestWhatIsNoPingIsDropped: the stack has no ICMP, so what is not an
// echo request is dropped, and the socket is not asked for it.
func TestWhatIsNoPingIsDropped(t *testing.T) {
	r := makeLocalRig(t, nil)
	// An echo reply that a program sends, and a message of another type.
	for _, typ := range []byte{echoReply, 3, 11} {
		packet := pingPacket(machine, web, 1, 1, []byte("x"))
		packet[20] = typ
		r.send(packet)
	}
	r.noMore(t, 0, 300*time.Millisecond)
	if r.opens != 0 {
		t.Errorf("the socket of ICMP was asked for %d times; want not: none of it is an echo request", r.opens)
	}
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not", r.dialed())
	}
}

// icmp6Packet is a message of ICMPv6, with its checksum.
func icmp6Packet(src, dst netip.Addr, typ byte, rest []byte) []byte {
	message := make([]byte, 8+len(rest))
	message[0] = typ
	copy(message[8:], rest)
	binary.BigEndian.PutUint16(message[2:4], csumParts(pseudo6(src, dst, protoICMP6, len(message)), message))
	return ip6(src, dst, protoICMP6, message)
}

// notSentOn is packets of a program for the internet, of each kind that
// the stack does not send on.
func notSentOn() map[string][]byte {
	// A message of ICMP of IPv4 that is no echo request, with its checksum.
	icmp4 := func(typ byte) []byte {
		packet := pingPacket(machine, web, 1, 1, []byte("x"))
		message := packet[20:]
		message[0], message[2], message[3] = typ, 0, 0
		binary.BigEndian.PutUint16(message[2:4], checksumOf(message))
		return packet
	}
	// TCP behind an extension header of IPv6 (the options of the
	// destination, 8 bytes): the stack has TCP right after the header only.
	behind := append([]byte{6, 0, 1, 4, 0, 0, 0, 0}, tcpHeader(40000, 443, seqOne, 0, syn, nil)...)
	return map[string][]byte{
		"an echo request of ICMPv6":           icmp6Packet(machine6, dns6, 128, make([]byte, 32)),
		"a neighbour solicitation of ICMPv6":  icmp6Packet(machine6, dns6, 135, make([]byte, 20)),
		"GRE in IPv6":                         ip6(machine6, dns6, 47, make([]byte, 8)),
		"TCP behind an extension header":      ip6(machine6, dns6, 60, behind),
		"an echo reply of ICMP":               icmp4(echoReply),
		"\"destination unreachable\" of ICMP": icmp4(3),
		"GRE in IPv4":                         ip(machine, web, 47, make([]byte, 8)),
	}
}

// TestWhatTheStackDoesNotCarryIsInNoTable (found on the pair on
// 2026-12-12, with the stack on a hub): the lists were asked about every
// packet for the internet, and counted it as passed, before the stack
// dropped what it does not send on. "conns" showed the pings of IPv6 as
// allowed, and they went nowhere. The filter asks the stack what it
// carries first (Carried): the lists are asked only about what crosses,
// TCP, UDP, and an echo request of IPv4.
func TestWhatTheStackDoesNotCarryIsInNoTable(t *testing.T) {
	r := newRig(t)
	record := &recorder{Device: r.adapt}
	flt, err := filter.New(record, filter.Rules{Default: filter.Allow})
	if err != nil {
		t.Fatal(err)
	}
	r.real = flt
	o := r.options(nil)
	o.Local, o.Adapter = []netip.Addr{machine}, adapterNet
	l, err := New(flt, o)
	if err != nil {
		t.Fatal(err)
	}
	r.own(t, l)
	flt.Carry(l)
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	for _, p := range notSentOn() {
		r.send(p)
	}
	time.Sleep(300 * time.Millisecond)
	if got := flt.Conns(); len(got) != 0 {
		t.Fatalf("the table has %v; want nothing: what the stack does not carry crosses nothing", got)
	}
	if sentTo, _ := r.udp.wrote(); r.opens != 0 || len(r.dialed()) != 0 || len(sentTo) != 0 {
		t.Errorf("the socket of ICMP was asked for %d times, the internet dialed for %v and sent %q; want none of it",
			r.opens, r.dialed(), sentTo)
	}

	// What crosses is in the table, once in each way it goes: a ping of
	// IPv4, and a datagram of each family.
	r.send(pingPacket(machine, web, 7, 1, []byte("x")))
	if _, _, ok := r.raw.wrote(); !ok {
		t.Fatal("a ping of IPv4 was not sent on")
	}
	r.send(udpSeg(machine, dns, 53001, 53, []byte("four?")))
	r.send(udp6Seg(machine6, dns6, 53002, 53, []byte("six?")))
	deadline := time.Now().Add(5 * time.Second)
	for r.sentUDP("four?")+r.sentUDP("six?") < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.sentUDP("four?") != 1 || r.sentUDP("six?") != 1 {
		t.Fatalf("the datagrams were sent on %d and %d times; want once each", r.sentUDP("four?"), r.sentUDP("six?"))
	}
	var pings, fours, sixes int
	for _, c := range flt.Conns() {
		switch {
		case c.Proto == protoICMP6:
			t.Errorf("the table has %s %s of ICMPv6 (%s) from %s to %s, %d packets; want no entry: a ping of IPv6 goes nowhere",
				c.Verdict, c.Direction, c.ICMPText(), c.Src, c.Dst, c.Packets)
		case c.Proto == protoICMP && c.Direction == filter.Out && c.Src == machine && c.Dst == web:
			pings++
		case c.Proto == protoUDP && c.Dst == dns && c.Direction == filter.Out:
			fours++
		case c.Proto == protoUDP && c.Dst == dns6 && c.Direction == filter.Out:
			sixes++
		}
	}
	if pings != 1 || fours != 1 || sixes != 1 {
		t.Errorf("the table has %d entries for the ping and %d and %d for the datagrams; want one each: %v",
			pings, fours, sixes, flt.Conns())
	}
}

// TestTheTableShowsNoPingOfIPv6AsPassed is the same with the real lists,
// as "conns" reads them: a ping of IPv6 is in no entry, and a datagram of
// IPv6 is in one, allowed and out.
func TestTheTableShowsNoPingOfIPv6AsPassed(t *testing.T) {
	everything := []filter.Rule{{Net: netip.MustParsePrefix("0.0.0.0/0")}, {Net: netip.MustParsePrefix("::/0")}}
	r := newRig(t)
	flt, err := filter.New(r.adapt, filter.Rules{Default: filter.Deny, Allow: everything})
	if err != nil {
		t.Fatal(err)
	}
	r.real = flt
	o := r.options(nil)
	o.Local, o.Adapter = []netip.Addr{machine}, adapterNet
	l, err := New(flt, o)
	if err != nil {
		t.Fatal(err)
	}
	r.own(t, l)
	flt.Carry(l)
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		r.send(icmp6Packet(machine6, dns6, 128, make([]byte, 32)))
	}
	r.send(udp6Seg(machine6, dns6, 53001, 53, []byte("six?")))
	if !r.udp.waitWrote() {
		t.Fatal("the datagram of IPv6 was not sent on")
	}
	datagrams := 0
	for _, c := range r.real.Conns() {
		switch {
		case c.Proto == protoICMP6:
			t.Errorf("the table has %s %s of ICMPv6 (%s) from %s to %s, %d packets; want no entry: a ping of IPv6 goes nowhere",
				c.Verdict, c.Direction, c.ICMPText(), c.Src, c.Dst, c.Packets)
		case c.Proto == protoUDP && c.Dst == dns6 && c.Direction == filter.Out && c.Verdict == filter.Allow:
			datagrams++
		}
	}
	if datagrams != 1 {
		t.Errorf("the table has %d entries for the datagram of IPv6, allowed and out; want one: %+v", datagrams, r.real.Conns())
	}
}
