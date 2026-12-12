package forward

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"
)

// S6-16: a client sends to no broadcast of the hub's networks, a flow of
// UDP takes no port of the hub, the addresses of the hub are asked for
// again when the asking fails, and the way to an address of IPv6 that
// failed is kept by address. And the buffers of a flow of UDP are small at
// first.

// TestAClientSendsToNoBroadcast: a directed broadcast of IPv4, which Go
// takes for a unicast address, is sent nowhere, by UDP or by TCP. So is the
// broadcast of a network of the hub with more than 24 bits of mask, which
// does not end in 255. What is no broadcast goes on.
func TestAClientSendsToNoBroadcast(t *testing.T) {
	r := makeRig(t, nil)
	first, ninth := netip.MustParseAddr("192.168.1.255"), netip.MustParseAddr("10.255.255.255")
	if first.Is4() && !first.IsGlobalUnicast() {
		t.Skip("Go takes a directed broadcast for no unicast address here: nothing is sent on by itself")
	}
	for i, cast := range []netip.Addr{first, ninth} {
		r.from(udpSeg(client, cast, uint16(53001+i), 9, []byte("wake every machine")))
		r.from(tcpSeg(client, cast, uint16(40001+i), 80, seqOne, 0, syn, nil))
	}
	time.Sleep(300 * time.Millisecond)
	if sent, _ := r.udp.wrote(); len(sent) != 0 || len(r.dialed()) != 0 {
		t.Errorf("a directed broadcast was sent on as %q and dialed for %v; want neither", sent, r.dialed())
	}

	// The broadcast of a network of the hub with more bits in its mask:
	// the last address of 10.9.8.0/25.
	long := netip.MustParseAddr("10.9.8.127")
	r.d.opts.Broadcasts = func() ([]netip.Addr, error) { return []netip.Addr{long}, nil }
	r.d.mu.Lock()
	r.d.ownAt = time.Time{} // asked anew
	r.d.mu.Unlock()
	r.from(udpSeg(client, long, 53003, 9, []byte("to the last of the network")))
	time.Sleep(300 * time.Millisecond)
	if sent, _ := r.udp.wrote(); len(sent) != 0 {
		t.Errorf("the broadcast of a network with 25 bits of mask was sent on as %q; want not", sent)
	}
	// The address before it is a machine: it goes on. And so does an
	// address that ends in 254.
	for i, dst := range []netip.Addr{netip.MustParseAddr("10.9.8.126"), netip.MustParseAddr("192.168.1.254")} {
		r.from(udpSeg(client, dst, uint16(53004+i), 9, []byte("to a machine")))
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.sentUDP("to a machine") < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.sentUDP("to a machine"); got != 2 {
		t.Errorf("to two machines of those networks the internet was sent %d datagrams; want two", got)
	}
}

// TestAFlowOfUDPTakesNoPortOfTheHub: the client's datagram comes from the
// port that a service of the hub may need. The socket of the flow is not
// made to listen there: the system says its port.
func TestAFlowOfUDPTakesNoPortOfTheHub(t *testing.T) {
	r := makeRig(t, nil)
	r.from(udpSeg(client, dns, 51820, 53, []byte("from the port of a service")))
	if !r.udp.waitWrote() {
		t.Fatal("the datagram was not sent on")
	}
	r.dialMu.Lock()
	listens := append([]net.UDPAddr(nil), r.listens...)
	r.dialMu.Unlock()
	if len(listens) != 1 {
		t.Fatalf("the flow asked for %v sockets; want one", listens)
	}
	if at := listens[0]; at.Port != 0 || at.IP == nil || !at.IP.IsUnspecified() {
		t.Errorf("the flow asked to listen at %v; want every address and the port 0: the system says the port, "+
			"and a client says which port of the hub is taken", at.String())
	}
}

// TestTheAddressesOfTheHubAreAskedAgainWhenTheAskingFails: the addresses
// of the hub's machine are asked for again soon while the asking fails, and
// the last answer is gone by for a while. Past it nothing is sent on for a
// client: the machine may have got another address. Asked again in time, it
// is.
func TestTheAddressesOfTheHubAreAskedAgainWhenTheAskingFails(t *testing.T) {
	r := makeRig(t, nil)
	var mu sync.Mutex
	asked, fails := 0, false
	r.d.opts.Own = func() ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		asked++
		if fails {
			return nil, errors.New("the interfaces are not known")
		}
		return []netip.Addr{mine}, nil
	}
	askedSoFar := func() int {
		mu.Lock()
		defer mu.Unlock()
		return asked
	}
	// The last answer is old by that much.
	aged := func(by time.Duration) {
		r.d.mu.Lock()
		r.d.ownAt, r.d.ownAskedAt = time.Now().Add(-by), time.Time{}
		r.d.mu.Unlock()
	}
	sent := func(text string) bool {
		deadline := time.Now().Add(5 * time.Second)
		for r.sentUDP(text) == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		return r.sentUDP(text) != 0
	}

	r.from(udpSeg(client, dns, 53001, 53, []byte("first")))
	if !sent("first") || askedSoFar() != 1 {
		t.Fatalf("the first datagram was sent %v times and the addresses asked for %d times; want once and once",
			r.sentUDP("first"), askedSoFar())
	}
	// The answer is a little too old, and the asking fails: it is gone by
	// still, and asked for again, but not for every packet.
	aged(ownFor + time.Second)
	mu.Lock()
	fails = true
	mu.Unlock()
	for i := 0; i < 20; i++ {
		r.from(udpSeg(client, dns, uint16(53100+i), 53, []byte("while it fails")))
	}
	if !sent("while it fails") {
		t.Fatal("while the asking fails, a datagram to what the last answer says is not the hub was not sent on")
	}
	// (The flows are made one after the other: the last datagrams come late.)
	deadline := time.Now().Add(5 * time.Second)
	for r.sentUDP("while it fails") < 20 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := askedSoFar() - 1; n > 1 {
		t.Errorf("with the asking failing, the addresses were asked for %d times for twenty datagrams; want at most once in %v",
			n, ownAgain)
	}
	if n := r.sentUDP("while it fails"); n != 20 {
		t.Errorf("of twenty datagrams %d were sent on while the asking fails; want twenty: the last answer is gone by still", n)
	}

	// The answer is too old to go by: nothing is sent on for a client.
	aged(ownFor + ownStaleFor + time.Second)
	r.from(udpSeg(client, dns, 53200, 53, []byte("too old")))
	r.from(tcpSeg(client, web, 40001, 80, seqOne, 0, syn, nil))
	time.Sleep(300 * time.Millisecond)
	if r.sentUDP("too old") != 0 || len(r.dialed()) != 0 {
		t.Errorf("with the addresses not known for too long, a datagram was sent %d times and the internet dialed for %v; "+
			"want neither: the address may be the hub's own now", r.sentUDP("too old"), r.dialed())
	}
	resets := 0
	for {
		p, ok := readWithin(r.d, 300*time.Millisecond)
		if !ok {
			break
		}
		if p.flags&rst != 0 {
			resets++
		}
	}
	if resets == 0 {
		t.Error("the client was told no nowhere")
	}
	found := false
	for _, line := range r.logged() {
		if bytes.Contains([]byte(line), []byte("not known")) {
			found = true
		}
	}
	if !found {
		t.Errorf("the log %q does not say that the addresses of the machine are not known", r.logged())
	}

	// Asked again, and answered: it goes on, and the hub's own machine is
	// refused as before.
	mu.Lock()
	fails = false
	mu.Unlock()
	aged(ownFor + ownStaleFor + time.Second) // not asked for a moment: the next packet asks
	r.from(udpSeg(client, dns, 53201, 53, []byte("known again")))
	if !sent("known again") {
		t.Fatal("the addresses are known again, and a datagram was not sent on")
	}
	r.from(udpSeg(client, mine, 53202, 53, []byte("to the hub itself")))
	time.Sleep(200 * time.Millisecond)
	if r.sentUDP("to the hub itself") != 0 {
		t.Error("a datagram to the hub's own machine was sent on")
	}
}

// TestAWayToIPv6ThatFailedIsKeptByAddress (lose6): a connection of IPv6
// was not made. To that address the next one is answered "no route" at
// once, as before. To another address the internet is tried: that one
// address being down over IPv6 takes the way to no other as lost. With a
// second address not reached, it is taken as lost for all, as it was.
func TestAWayToIPv6ThatFailedIsKeptByAddress(t *testing.T) {
	var mu sync.Mutex
	dialed := map[netip.Addr]int{}
	r := makeRigLocal(t, func(a netip.AddrPort) (net.Conn, error) {
		mu.Lock()
		dialed[a.Addr()]++
		mu.Unlock()
		return nil, errors.New("i/o timeout")
	}, []netip.Addr{hub, hub6})
	down := netip.MustParseAddr("2606:4700:4700::1111")
	another := netip.MustParseAddr("2606:4700:4700::1112")
	third := netip.MustParseAddr("2606:4700:4700::1113")
	calls := func(a netip.Addr) int {
		mu.Lock()
		defer mu.Unlock()
		return dialed[a]
	}
	// try makes a connection to dst as far as the dial: its SYN is
	// answered by the internet, as the stack makes it, and its ACK makes
	// the hub dial.
	try := func(dst netip.Addr, port uint16) {
		t.Helper()
		r.from(tcp6Seg(client6, dst, port, 443, seqOne, 0, syn, nil))
		var answer []byte
		for i := 0; i < 6; i++ {
			answer = readRaw(t, r.d)
			if len(answer) >= 60 && answer[6] == 6 && answer[53]&syn != 0 {
				break
			}
		}
		if len(answer) < 60 || answer[6] != 6 || netip.AddrFrom16([16]byte(answer[8:24])) != dst ||
			answer[53]&syn == 0 {
			t.Fatalf("the client got % x; want the start of a connection from %s", answer, dst)
		}
		r.from(tcp6Seg(client6, dst, port, 443, seqOne+1, binary.BigEndian.Uint32(answer[44:48])+1, ack, nil))
		deadline := time.Now().Add(5 * time.Second)
		for calls(dst) == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if calls(dst) != 1 {
			t.Fatalf("the internet was dialed %d times for %s; want once", calls(dst), dst)
		}
	}
	// told says that the next connection is answered "no route" (what the
	// stack says of a connection that ended comes first).
	told := func() bool {
		for i := 0; i < 6; i++ {
			if _, _, _, right, ok := noRoute(readRaw(t, r.d)); ok && right {
				return true
			}
		}
		return false
	}

	try(down, 40000)
	r.from(tcp6Seg(client6, down, 40001, 443, seqOne, 0, syn, nil))
	if !told() {
		t.Fatal("to the address that was not reached the client got nothing that says there is no route")
	}
	try(another, 40002)
	if calls(down) != 1 {
		t.Errorf("the internet was dialed %d times for the address that was not reached; want once", calls(down))
	}
	// Two addresses not reached in a minute: the way is taken as lost for
	// all of them.
	r.from(tcp6Seg(client6, third, 40003, 443, seqOne, 0, syn, nil))
	if !told() {
		t.Fatal("after two addresses were not reached, a connection to a third was not answered \"no route\"")
	}
	if len(dialed) != 2 {
		t.Errorf("the internet was dialed for %v; want two addresses, each once", dialed)
	}
}

// given is a connection of packets that gives the datagrams of a test, and
// says how large the buffer was each time.
type given struct {
	data   [][]byte
	sizes  []int
	closed chan struct{}
}

func (g *given) ReadFrom(b []byte) (int, net.Addr, error) {
	g.sizes = append(g.sizes, len(b))
	if len(g.data) == 0 {
		<-g.closed
		return 0, nil, io.EOF
	}
	n := copy(b, g.data[0]) // as a socket does: cut, and nothing said
	g.data = g.data[1:]
	return n, &net.UDPAddr{}, nil
}
func (g *given) WriteTo([]byte, net.Addr) (int, error) { return 0, nil }
func (g *given) Close() error                          { close(g.closed); return nil }
func (g *given) LocalAddr() net.Addr                   { return &net.UDPAddr{} }
func (g *given) SetDeadline(time.Time) error           { return nil }
func (g *given) SetReadDeadline(time.Time) error       { return nil }
func (g *given) SetWriteDeadline(time.Time) error      { return nil }

// TestABufferOfAFlowOfUDPGrowsWhenADatagramDoesNotFit: the buffer of a way
// of a flow is 8 KiB, and doubles when a datagram fills it, up to 64 KiB.
// The datagram that fills it is taken for one that was cut, and is not
// sent on; the next one goes whole, however large a datagram of UDP can
// be.
func TestABufferOfAFlowOfUDPGrowsWhenADatagramDoesNotFit(t *testing.T) {
	bigger := bytes.Repeat([]byte("b"), 2*udpLeast+808)
	full := bytes.Repeat([]byte("f"), udpLeast)
	largest := bytes.Repeat([]byte("l"), 65507)
	g := &given{data: [][]byte{full, full, []byte("small"), bigger, bigger, largest, largest, largest, largest},
		closed: make(chan struct{})}
	way := datagrams{conn: g, buf: make([]byte, udpLeast)}
	next := func() string {
		data, _, err := way.read()
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// One that fills the buffer is not sent on, and the buffer doubles.
	if got := next(); got != string(full) || len(g.sizes) != 2 || g.sizes[1] != 2*udpLeast {
		t.Fatalf("after a datagram that fills the buffer: got a datagram of %d bytes, read %d times, into %v; "+
			"want the second one whole, read twice, the second time into %d", len(got), len(g.sizes), g.sizes, 2*udpLeast)
	}
	if got := next(); got != "small" {
		t.Fatalf("got %q; want the small datagram", got)
	}
	// One larger than the buffer of 16 KiB: cut, and the buffer is 32 KiB.
	if got := next(); got != string(bigger) || g.sizes[len(g.sizes)-1] != 4*udpLeast {
		t.Fatalf("got a datagram of %d bytes and the buffer is %d wide; want %d bytes whole, with a buffer of %d",
			len(got), len(way.buf), len(bigger), 4*udpLeast)
	}
	// The largest datagram of UDP: cut twice, then whole, always.
	for range 3 {
		if got := next(); got != string(largest) || len(way.buf) != udpMost {
			t.Fatalf("the largest datagram: got one of %d bytes with a buffer of %d; want %d whole, with a buffer of %d",
				len(got), len(way.buf), len(largest), udpMost)
		}
	}
}

// TestTheBuffersOfAFlowOfUDPAreSmallAtFirst: idle flows hold little. With
// two buffers of 64 KiB each from the start, two hundred of them held 25
// MiB; now under half of it.
func TestTheBuffersOfAFlowOfUDPAreSmallAtFirst(t *testing.T) {
	const flows = 200
	r := makeRig(t, nil)
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	for i := 0; i < flows; i++ {
		r.from(udpSeg(client, dns, uint16(54000+i), 53, []byte("q")))
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.d.flows.Load() < flows && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.d.flows.Load(); got != flows {
		t.Fatalf("%d flows are open; want %d", got, flows)
	}
	grew := int64(heap()) - int64(before)
	t.Logf("RESULT S6-07: %d idle flows of UDP made the heap grow by %d bytes, %d for each; two buffers of 64 KiB each are %d",
		flows, grew, grew/int64(flows), 128*1024)
	if grew > flows*64*1024 {
		t.Errorf("%d idle flows made the heap grow by %d bytes; want less than %d: half of what two buffers of 64 KiB hold",
			flows, grew, flows*64*1024)
	}
}

// TestADatagramOfAFlowOfUDPCrossesWholeHoweverLarge: one of 9000 bytes, in
// fragments of IP. The first fills the buffer of the flow and is not sent
// on; from the second on they cross whole.
func TestADatagramOfAFlowOfUDPCrossesWholeHoweverLarge(t *testing.T) {
	r := makeRig(t, nil)
	big := bytes.Repeat([]byte("large datagram!"), 600) // 9000 bytes
	if len(big) <= udpLeast {
		t.Fatalf("the datagram of the test is %d bytes; want more than %d", len(big), udpLeast)
	}
	r.from(fragmentsOf(udpSeg(client, dns, 40001, 53, big), 1400)...)
	time.Sleep(200 * time.Millisecond)
	if got := r.sentUDP(string(big)); got != 0 {
		t.Errorf("the first datagram, larger than the buffer of the flow, was sent on %d times; want not: it was cut", got)
	}
	r.from(fragmentsOf(udpSeg(client, dns, 40001, 53, big), 1400)...)
	deadline := time.Now().Add(5 * time.Second)
	for r.sentUDP(string(big)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.sentUDP(string(big)); got != 1 {
		t.Errorf("the second datagram of 9000 bytes crossed whole %d times; want once", got)
	}
}
