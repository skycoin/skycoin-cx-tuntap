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

	"github.com/skycoin/tuntap/internal/filter"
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

// countSent is how many messages the socket sent, after a moment.
func (f *fakeRaw) countSent(after time.Duration) int {
	time.Sleep(after)
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

// pingPacket is an echo request of a client, as ping.exe makes it: the
// payload of Windows, 32 bytes.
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

// readRaw takes one packet as the device gives WireGuard, in bytes.
func readRaw(t *testing.T, d *Device) []byte {
	t.Helper()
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
		if a.n != 1 || a.err != nil {
			t.Fatalf("Read gave %d, %v; want one packet", a.n, a.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing came for WireGuard")
	}
	return append([]byte(nil), bufs[0][:sizes[0]]...)
}

// echo is an echo message out of a packet the client got.
type echo struct {
	src, dst   netip.Addr
	typ        byte
	id, seq    uint16
	payload    []byte
	headerSum  uint16 // the folded sum of the header of IPv4: 0xffff when it is right
	messageSum uint16 // the same of the message of ICMP
}

// echoOutOf reads what the client got as an echo reply. It fails the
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

// TestPingGoesToTheInternetAndBack (R6-04): the hub sends the ping of a
// client in its own name, with an id of its own, and the answer comes to
// the client with its id and from where it pinged.
func TestPingGoesToTheInternetAndBack(t *testing.T) {
	r := makeRig(t, nil)
	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	r.from(pingPacket(client, web, 0x1234, 1, payload))
	sent, to, ok := r.raw.wrote()
	if !ok || len(sent) != 1 || to[0] != web {
		t.Fatalf("the socket sent %d messages to %v; want one echo request to %s", len(sent), to, web)
	}
	ours := binary.BigEndian.Uint16(sent[0][4:6])
	if sent[0][0] != echoRequest || ours < echoIDFirst || ours > echoIDLast ||
		binary.BigEndian.Uint16(sent[0][6:8]) != 1 || string(sent[0][8:]) != string(payload) ||
		uint16(foldedSum(sent[0], 0)) != 0xffff {
		t.Errorf("the hub sent % x; want an echo request with its own id in %d to %d, "+
			"sequence 1, the payload of the client, and a right checksum", sent[0], echoIDFirst, echoIDLast)
	}

	// The answer goes back with the id of the client, from where it
	// pinged, and with checksums that its machine checks.
	r.raw.given <- rawReply{web, append([]byte{echoReply, 0}, sent[0][2:]...)}
	got := echoOutOf(t, readRaw(t, r.d))
	if got.src != web || got.dst != client || got.id != 0x1234 || got.seq != 1 ||
		string(got.payload) != string(payload) || got.headerSum != 0xffff || got.messageSum != 0xffff {
		t.Errorf("the client got %+v; want an echo reply from %s to %s with id 0x1234, sequence 1, "+
			"the payload, and checksums that are right", got, web, client)
	}
	if asked := r.lists.askedBy(); asked != "out 203.0.113.5; in 203.0.113.5" {
		t.Errorf("the lists were asked %q; want the request when it left and the answer when it came", asked)
	}

	// The same ping again keeps the id of the hub.
	r.from(pingPacket(client, web, 0x1234, 2, payload))
	if sent, _, ok := r.raw.wrote(); !ok || len(sent) != 2 ||
		binary.BigEndian.Uint16(sent[1][4:6]) != ours {
		t.Errorf("the second request of one ping gave %d messages; want a second with the id the hub gave the ping", len(sent))
	}

	// With the header of IPv4 in front, as Windows gives it.
	withHeader := append(pingPacket(web, client, ours, 3, payload)[:20], []byte{echoReply, 0, 0, 0, byte(ours >> 8), byte(ours), 0, 3, 'y'}...)
	binary.BigEndian.PutUint16(withHeader[2:4], uint16(len(withHeader)))
	binary.BigEndian.PutUint16(withHeader[10:12], 0)
	binary.BigEndian.PutUint16(withHeader[10:12], checksumOf(withHeader[:20]))
	withHeader[22], withHeader[23] = 0, 0
	binary.BigEndian.PutUint16(withHeader[22:24], checksumOf(withHeader[20:]))
	r.raw.given <- rawReply{web, withHeader}
	if got := echoOutOf(t, readRaw(t, r.d)); got.id != 0x1234 || got.seq != 3 || got.src != web {
		t.Errorf("an answer with the header of IPv4 in front gave %+v; want sequence 3 for the client", got)
	}

	// An answer from somewhere the ping did not go is not given on, and
	// neither is one with the id of no ping.
	r.raw.given <- rawReply{dns, append([]byte{echoReply, 0}, sent[0][2:]...)}
	r.raw.given <- rawReply{web, []byte{echoReply, 0, 0, 0, 0x34, 0x12, 0, 9, 'x'}}
	readNoneRaw(t, r.d)
}

// readNoneRaw says that no packet comes for a while.
func readNoneRaw(t *testing.T, d *Device) {
	t.Helper()
	bufs, sizes := [][]byte{make([]byte, 2000)}, []int{0}
	if p, ok := readBytesWithin(d, bufs, sizes, 300*time.Millisecond); ok {
		t.Fatalf("a packet came for WireGuard: % x", p)
	}
}

// readBytesWithin takes one packet in bytes in the time, and says false
// when none comes.
func readBytesWithin(d *Device, bufs [][]byte, sizes []int, within time.Duration) ([]byte, bool) {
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
			return append([]byte(nil), bufs[0][:sizes[0]]...), true
		}
		return nil, false
	case <-time.After(within):
		return nil, false
	}
}

// TestWhatTheListsRefuseIsNotPinged: the lists are asked before the
// ping leaves, and a refused one never opens the socket.
func TestWhatTheListsRefuseIsNotPinged(t *testing.T) {
	r := makeRig(t, nil)
	r.lists.mu.Lock()
	r.lists.deny = []netip.Addr{web}
	r.lists.mu.Unlock()
	r.from(pingPacket(client, web, 1, 1, []byte("x")))
	readNoneRaw(t, r.d)
	if r.opens != 0 {
		t.Errorf("the socket of ICMP was asked for %d times; want not: the lists refused the ping", r.opens)
	}
	// With the rule gone, it goes on.
	r.lists.mu.Lock()
	r.lists.deny = nil
	r.lists.mu.Unlock()
	r.from(pingPacket(client, web, 1, 2, []byte("x")))
	if _, _, ok := r.raw.wrote(); !ok {
		t.Errorf("the ping was not sent on once the lists let it")
	}
}

// TestNoSocketForPingSaysItOnce: where the system gives no socket of
// ICMP, a ping is dropped as before M6, it is said once, and TCP still
// goes on.
func TestNoSocketForPingSaysItOnce(t *testing.T) {
	r := makeRig(t, nil)
	r.noEcho = true
	for seq := uint16(1); seq <= 3; seq++ {
		r.from(pingPacket(client, web, 1, seq, []byte("x")))
	}
	readNoneRaw(t, r.d)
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
	r := makeRig(t, nil)
	r.from(pingPacket(client, web, 1, 1, []byte("x")))
	if _, _, ok := r.raw.wrote(); !ok {
		t.Fatal("the ping was not sent on")
	}
	// The ping is idle for longer than it lives: the next one forgets it.
	r.d.mu.Lock()
	for _, flow := range r.d.echo.flows {
		flow.at = time.Now().Add(-echoIdle - time.Second)
	}
	r.d.echo.swept = time.Now().Add(-echoSweepEvery - time.Second)
	r.d.mu.Unlock()
	r.from(pingPacket(client, dns, 1, 1, []byte("x")))
	if sent, _, ok := r.raw.wrote(); !ok || len(sent) != 2 {
		t.Fatalf("the socket sent %d messages; want two", len(sent))
	}
	// An answer to the first ping comes: it is for nobody now.
	r.raw.given <- rawReply{web, []byte{echoReply, 0, 0, 0, byte(echoIDFirst >> 8), byte(echoIDFirst & 0xff), 0, 1, 'x'}}
	readNoneRaw(t, r.d)

	// Full: the pings beyond the room are not sent.
	r.d.mu.Lock()
	r.d.echo.flows = map[uint16]*echoFlow{}
	r.d.echo.ids = map[echoKey]uint16{}
	for i := 0; i < maxEchoFlows; i++ {
		r.d.echo.flows[uint16(echoIDFirst+i)] = &echoFlow{client: client, id: uint16(i), dst: web, at: time.Now()}
	}
	r.d.mu.Unlock()
	r.from(pingPacket(client, web, 0xfffe, 1, []byte("x")))
	if n := r.raw.countSent(100 * time.Millisecond); n != 2 {
		t.Errorf("the socket sent %d messages; want two: the room of the pings is full", n)
	}
}

// TestCloseEndsTheOneThatReadsThePings: Close takes the socket off, and
// waits for the one that reads it.
func TestCloseEndsTheOneThatReadsThePings(t *testing.T) {
	r := makeRig(t, nil)
	r.from(pingPacket(client, web, 1, 1, []byte("x")))
	if _, _, ok := r.raw.wrote(); !ok {
		t.Fatal("the ping was not sent on")
	}
	before := runtime.NumGoroutine()
	closed := make(chan error, 1)
	go func() { closed <- r.d.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close gave %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end: the one that reads the socket of the pings is still there")
	}
	// Nothing is opened again on a device that is closed.
	r.from(pingPacket(client, web, 1, 2, []byte("x")))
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
	r := makeRig(t, nil)
	// An echo reply that a client sends, and a message of another type.
	for _, typ := range []byte{echoReply, 3, 11} {
		packet := pingPacket(client, web, 1, 1, []byte("x"))
		packet[20] = typ
		r.from(packet)
	}
	readNoneRaw(t, r.d)
	if r.opens != 0 {
		t.Errorf("the socket of ICMP was asked for %d times; want not: none of it is an echo request", r.opens)
	}
	if len(r.dialed()) != 0 {
		t.Errorf("the internet was dialed for %v; want not", r.dialed())
	}
}

// icmp6Packet is a message of ICMPv6 of a client, with its checksum.
func icmp6Packet(src, dst netip.Addr, typ byte, rest []byte) []byte {
	message := make([]byte, 8+len(rest))
	message[0] = typ
	copy(message[8:], rest)
	binary.BigEndian.PutUint16(message[2:4], csumParts(pseudo6(src, dst, protoICMP6, len(message)), message))
	return ip6(src, dst, protoICMP6, message)
}

// notSentOn is packets of a client for the internet, of each kind that
// the hub does not send on.
func notSentOn() map[string][]byte {
	// A message of ICMP of IPv4 that is no echo request, with its checksum.
	icmp4 := func(typ byte) []byte {
		packet := pingPacket(client, web, 1, 1, []byte("x"))
		message := packet[20:]
		message[0], message[2], message[3] = typ, 0, 0
		binary.BigEndian.PutUint16(message[2:4], checksumOf(message))
		return packet
	}
	// TCP behind an extension header of IPv6 (the options of the
	// destination, 8 bytes): the stack has TCP right after the header only.
	behind := append([]byte{6, 0, 1, 4, 0, 0, 0, 0}, tcpHeader(40000, 443, seqOne, 0, syn, nil)...)
	return map[string][]byte{
		"an echo request of ICMPv6":           icmp6Packet(client6, dns6, 128, make([]byte, 32)),
		"a neighbour solicitation of ICMPv6":  icmp6Packet(client6, dns6, 135, make([]byte, 20)),
		"GRE in IPv6":                         ip6(client6, dns6, 47, make([]byte, 8)),
		"TCP behind an extension header":      ip6(client6, dns6, 60, behind),
		"an echo reply of ICMP":               icmp4(echoReply),
		"\"destination unreachable\" of ICMP": icmp4(3),
		"GRE in IPv4":                         ip(client, web, 47, make([]byte, 8)),
	}
}

// TestWhatTheHubDoesNotSendOnIsNotAskedOfTheLists (found on the pair on
// 2026-12-12): the lists were asked about every packet of a client for the
// internet, and counted it as passed, before the forwarder dropped what it
// does not send on. "conns" of the hub showed the pings of IPv6 of a
// client as allowed, and they went nowhere. The lists are asked only
// about what goes on: TCP, UDP, and an echo request of IPv4.
func TestWhatTheHubDoesNotSendOnIsNotAskedOfTheLists(t *testing.T) {
	r := makeRigLocal(t, nil, []netip.Addr{hub, hub6})
	for name, packet := range notSentOn() {
		r.from(packet)
		if asked := r.lists.askedBy(); asked != "" {
			t.Fatalf("for %s the lists were asked %q; want nothing: it goes nowhere", name, asked)
		}
	}
	readNoneRaw(t, r.d)
	if sentTo, _ := r.udp.wrote(); r.opens != 0 || len(r.dialed()) != 0 || len(sentTo) != 0 {
		t.Errorf("the socket of ICMP was asked for %d times, the internet dialed for %v and sent %q; want none of it",
			r.opens, r.dialed(), sentTo)
	}
	if asked := r.lists.askedBy(); asked != "" {
		t.Errorf("the lists were asked %q; want nothing", asked)
	}

	// What goes on is asked, as before: a ping of IPv4, and a datagram of
	// each family.
	r.from(pingPacket(client, web, 7, 1, []byte("x")))
	if _, _, ok := r.raw.wrote(); !ok {
		t.Fatal("a ping of IPv4 was not sent on")
	}
	r.from(udpSeg(client, dns, 53001, 53, []byte("four?")), udp6Seg(client6, dns6, 53002, 53, []byte("six?")))
	deadline := time.Now().Add(5 * time.Second)
	for r.sentUDP("four?")+r.sentUDP("six?") < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.sentUDP("four?") != 1 || r.sentUDP("six?") != 1 {
		t.Fatalf("the datagrams were sent on %d and %d times; want once each", r.sentUDP("four?"), r.sentUDP("six?"))
	}
	if asked, want := r.lists.askedBy(), "out "+web.String()+"; out "+dns.String()+"; out "+dns6.String(); asked != want {
		t.Errorf("the lists were asked %q; want %q", asked, want)
	}
}

// TestTheTableOfTheHubShowsNoPingOfIPv6AsPassed is the same with the real
// lists, as "conns" of a hub reads them: a ping of IPv6 of a client is in
// no entry, and its datagram of IPv6 is in one, allowed and out.
func TestTheTableOfTheHubShowsNoPingOfIPv6AsPassed(t *testing.T) {
	everything := []filter.Rule{{Net: netip.MustParsePrefix("0.0.0.0/0")}, {Net: netip.MustParsePrefix("::/0")}}
	r := makeRigFiltered(t, filter.Rules{Default: filter.Deny, Allow: everything})
	for i := 0; i < 4; i++ {
		r.from(icmp6Packet(client6, dns6, 128, make([]byte, 32)))
	}
	r.from(udp6Seg(client6, dns6, 53001, 53, []byte("six?")))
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
