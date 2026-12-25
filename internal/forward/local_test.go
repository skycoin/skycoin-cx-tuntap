package forward

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// The stack behind the adapter of the machine itself: the packets come
// from the machine, through the read of the lists, and the answers go back
// through their write. On the desk.

// startLocal makes the stack behind the adapter over lists, as the engine
// makes it: for the addresses of the machine, with the network of the
// adapter as what is not sent on to.
func (r *rig) startLocal(t *testing.T, lists tun.Device,
	dial func(netip.AddrPort) (net.Conn, error), local []netip.Addr, adapter []netip.Prefix) {
	t.Helper()
	o := r.options(dial)
	o.Local, o.Adapter = local, adapter
	l, err := New(lists, o)
	if err != nil {
		t.Fatalf("making the stack behind the adapter: %v", err)
	}
	r.own(t, l)
	if err := l.Start(); err != nil {
		t.Fatalf("starting the stack behind the adapter: %v", err)
	}
}

// makeLocalRig builds the stack behind the adapter of the machine, over
// the lists of a test. dial reaches the internet; nil refuses everything.
func makeLocalRig(t *testing.T, dial func(netip.AddrPort) (net.Conn, error)) *rig {
	t.Helper()
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	r.startLocal(t, r.lists, dial, []netip.Addr{machine}, adapterNet)
	return r
}

// send gives packets to the adapter, as programs of the machine send them
// into it.
func (r *rig) send(packets ...[]byte) {
	for _, packet := range packets {
		r.adapt.fromHost <- packet
	}
}

// written waits until n packets were written to the adapter, and gives all
// that were.
func (r *rig) written(t *testing.T, n int) [][]byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(r.lists.toAdapter()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := r.lists.toAdapter()
	if len(got) < n {
		t.Fatalf("%d packets went to the adapter; want at least %d", len(got), n)
	}
	return got
}

// noMore says that no packet came to the adapter beyond the n that were
// there, in the time.
func (r *rig) noMore(t *testing.T, n int, within time.Duration) {
	t.Helper()
	time.Sleep(within)
	if got := len(r.lists.toAdapter()); got != n {
		t.Fatalf("%d packets went to the adapter; want the %d there were", got, n)
	}
}

// TestWhatTheStackSendsWaitsForRoom: the queue to the adapter is the
// machine's own link, and nothing is lost in it: what does not fit waits
// for room (give).
func TestWhatTheStackSendsWaitsForRoom(t *testing.T) {
	full := func(ctx context.Context) *Local {
		l := &Local{ctx: ctx, back: make(chan []byte, queueSize)}
		for range queueSize {
			l.back <- []byte("what waits")
		}
		return l
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l := full(ctx)
	given := make(chan struct{})
	go func() { l.give([]byte("a packet of the stack")); close(given) }()
	select {
	case <-given:
		t.Fatal("a packet of a full queue was let go")
	case <-time.After(200 * time.Millisecond):
	}
	if got := <-l.back; string(got) != "what waits" {
		t.Fatalf("the first of the queue is %q; want what waited", got)
	}
	// There is room: the packet goes in after what waited, and the sender
	// goes on.
	<-given
	var waited []string
	for len(l.back) > 0 {
		waited = append(waited, string(<-l.back))
	}
	for i, got := range waited {
		want := "what waits"
		if i == len(waited)-1 {
			want = "a packet of the stack"
		}
		if got != want {
			t.Fatalf("packet %d of the queue is %q; want %q", i, got, want)
		}
	}
	if len(waited) != queueSize {
		t.Fatalf("%d packets were in the queue; want %d", len(waited), queueSize)
	}

	// Close ends a sender that waits, and its packet is not written.
	closed, end := context.WithCancel(context.Background())
	end()
	l = full(closed)
	l.give([]byte("a packet of the stack"))
	if got := len(l.back); got != queueSize {
		t.Fatalf("%d packets in the queue after Close; want %d", got, queueSize)
	}
}

// TestTheMachineReachesTheInternetThroughTheStack: a program makes a
// connection to the internet through the adapter, they talk both ways, and
// each side sees the other end. The lists are asked once for each packet,
// by the filter, and never here.
func TestTheMachineReachesTheInternetThroughTheStack(t *testing.T) {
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
	start := synAck.seq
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
		t.Fatalf("the machine did not get the end of the connection")
	}
	// The machine says that it saw the end: nothing of TCP comes after.
	r.send(tcpSeg(machine, web, 40000, 80, seqOne+7, start+2, ack, nil))

	// A flow of UDP goes both ways too, and only what it was made to
	// comes back.
	r.send(udpSeg(machine, dns, 53001, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatalf("the internet was not asked anything")
	}
	r.udp.given <- reply{netip.AddrPortFrom(dns, 53), []byte("answer")}
	answered := next()
	if string(answered.payload) != "answer" || answered.src != dns || answered.srcPort != 53 ||
		answered.dst != machine || answered.dstPort != 53001 {
		t.Fatalf("the machine got %+v; want \"answer\" from %s:53", answered, dns)
	}
	elsewhere := netip.MustParseAddr("198.51.100.54")
	r.udp.given <- reply{netip.AddrPortFrom(elsewhere, 53), []byte("no")}
	time.Sleep(200 * time.Millisecond)
	for i, raw := range r.lists.toAdapter() {
		if p := parseOf(raw); p.src == elsewhere {
			t.Errorf("packet %d came from %s, where the flow was not made to: %+v", i, elsewhere, p)
		}
	}
}

// TestWhatTheStackDoesNotCarryCrossesNothing: Carried is asked by the
// filter before the lists, and what it says no of is what the stack sends
// nowhere: for nobody in particular, for nowhere, for another machine of
// the network of the adapter, and what is not TCP, UDP or an echo request
// of IPv4.
func TestWhatTheStackDoesNotCarryCrossesNothing(t *testing.T) {
	r := makeLocalRig(t, nil)
	tcpFragments := fragmentsOf(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, make([]byte, 64)), 8)
	udpFragments := fragmentsOf(udpSeg(machine, web, 40000, 80, make([]byte, 64)), 8)
	pingFragments := fragmentsOf(pingPacket(machine, web, 1, 1, make([]byte, 64)), 8)
	for _, c := range []struct {
		what   string
		packet []byte
		carrie bool
	}{
		{"no IP", []byte("hello there"), false},
		{"a multicast address", udpSeg(machine, netip.MustParseAddr("224.0.0.251"), 5353, 5353, nil), false},
		{"the broadcast", udpSeg(machine, netip.MustParseAddr("255.255.255.255"), 67, 68, nil), false},
		{"a broadcast of a network", udpSeg(machine, netip.MustParseAddr("203.0.113.255"), 40000, 80, nil), false},
		{"the loopback", udpSeg(machine, netip.MustParseAddr("127.0.0.1"), 40000, 80, nil), false},
		{"a link-local address", udpSeg(machine, netip.MustParseAddr("169.254.1.1"), 40000, 80, nil), false},
		{"another machine of the network of the adapter", tcpSeg(machine, other, 40000, 80, seqOne, 0, syn, nil), false},
		{"the address of the machine itself", tcpSeg(machine, machine, 40000, 80, seqOne, 0, syn, nil), false},
		{"another machine of the network of IPv6", udp6Seg(machine, other6, 53001, 53, nil), false},
		{"the address of the machine itself, of IPv6", udp6Seg(machine6, machine6, 53001, 53, nil), false},
		{"a message of ICMP that is no echo request",
			ip(machine, web, 1, []byte{3, 3, 0, 0, 0, 0, 0, 0}), false},
		{"an echo request of ICMPv6", icmp6Packet(machine, dns6, 128, make([]byte, 4)), false},
		{"a fragment of TCP", tcpFragments[0], false},
		{"TCP", tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil), true},
		{"UDP", udpSeg(machine, dns, 53001, 53, nil), true},
		{"an echo request of ICMP", pingPacket(machine, web, 1, 1, nil), true},
		{"a fragment of UDP", udpFragments[0], true},
		{"the first fragment of an echo request", pingFragments[0], true},
		{"a later fragment of ICMP", pingFragments[1], true},
		{"the first fragment of another message of ICMP",
			fragmentsOf(ip(machine, web, 1, append([]byte{3, 3}, make([]byte, 60)...)), 8)[0], false},
		{"a fragment of ICMP into the network of the adapter",
			fragmentsOf(pingPacket(machine, other, 1, 1, make([]byte, 64)), 8)[1], false},
		{"TCP of IPv6", tcp6Seg(machine, dns6, 40000, 443, seqOne, 0, syn, nil), true},
		{"UDP of IPv6", udp6Seg(machine, dns6, 53001, 53, nil), true},
	} {
		if got := r.l.Carried(c.packet); got != c.carrie {
			t.Errorf("Carried says %v of %s; want %v", got, c.what, c.carrie)
		}
	}
	// And nothing of that reached the internet.
	if len(r.dialed()) != 0 || len(r.listens) != 0 {
		t.Errorf("the internet was reached for %v and %v; want not", r.dialed(), r.listens)
	}
}

// TestNothingIsSentOnIntoTheNetworkOfTheAdapter: the engine gives the
// stack the network of the adapter as what is not sent on to, and not the
// routes of the file (which have the route to everything under capture).
// A packet for another machine of that network goes nowhere: sent on, it
// would go back into the adapter from the stack's own socket.
func TestNothingIsSentOnIntoTheNetworkOfTheAdapter(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	r.startLocal(t, r.lists, nil, []netip.Addr{machine}, []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")})
	r.send(tcpSeg(machine, other, 40000, 80, seqOne, 0, syn, nil))
	r.send(udpSeg(machine, other, 53001, 53, []byte("who?")))
	r.send(pingPacket(machine, other, 1, 1, nil))
	time.Sleep(300 * time.Millisecond)
	if len(r.dialed()) != 0 || len(r.listens) != 0 || r.opens != 0 {
		t.Errorf("the network of the adapter was reached: dialed %v, sockets %v, the socket of the pings opened %d times",
			r.dialed(), r.listens, r.opens)
	}
	if got := r.lists.toAdapter(); len(got) != 0 {
		t.Errorf("%d packets went back to the adapter for the network of the adapter", len(got))
	}
	// What is not that network is sent on.
	r.send(udpSeg(machine, dns, 53002, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Errorf("the internet was asked")
	}
}

// TestTheLimitsForAllStay: what is open for all together is bounded.
func TestTheLimitsForAllStay(t *testing.T) {
	r := makeLocalRig(t, nil)
	for i := 1; i <= maxFlows; i++ {
		if !r.l.enter() {
			t.Fatalf("flow %d for all together is refused; want room for %d", i, maxFlows)
		}
	}
	if r.l.enter() {
		t.Errorf("a %dth flow is open for all together; want stopped there", maxFlows+1)
	}
	for id := 0; id < maxEchoFlows; id++ {
		if _, flow, _ := r.l.rememberEcho(machine, uint16(id), web); flow == nil {
			t.Fatalf("ping %d for all together is refused; want room for %d", id+1, maxEchoFlows)
		}
	}
	if _, flow, _ := r.l.rememberEcho(machine, maxEchoFlows, web); flow != nil {
		t.Errorf("a %dth ping is open for all together; want stopped there", maxEchoFlows+1)
	}
}

// TestTheOwnerIsToldOfALostAdapterAfterItIsClosed: Done says nothing while
// the adapter is still being closed. Told before, the owner found it open.
func TestTheOwnerIsToldOfALostAdapterAfterItIsClosed(t *testing.T) {
	r := makeLocalRig(t, nil)
	told := make(chan bool, 1)
	r.adapt.closing = func() {
		select {
		case <-r.l.Done():
			told <- true
		default:
			told <- false
		}
	}
	r.adapt.err <- errors.New("the adapter is gone")
	select {
	case early := <-told:
		if early {
			t.Error("Done is closed before the adapter is; want it after")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the adapter is not closed after it could be read no more")
	}
	select {
	case <-r.l.Done():
	case <-time.After(5 * time.Second):
		t.Error("Done is not closed after the adapter is")
	}
}

// TestTheAdapterThatCanBeReadNoMoreIsKnownToTheOwner: the owner learns
// that the adapter is gone (Done), and why (Err).
func TestTheAdapterThatCanBeReadNoMoreIsKnownToTheOwner(t *testing.T) {
	r := makeLocalRig(t, nil)
	select {
	case <-r.l.Done():
		t.Fatal("Done is closed while the adapter can be read")
	default:
	}
	if err := r.l.Err(); err != nil {
		t.Fatalf("Err says %v while the adapter can be read; want nothing", err)
	}
	gone := errors.New("the adapter is gone")
	r.adapt.err <- gone
	select {
	case <-r.l.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done is not closed after the adapter said it is gone")
	}
	if err := r.l.Err(); !errors.Is(err, gone) {
		t.Errorf("Err says %v; want the error of the adapter", err)
	}
	// The stack took the adapter with it: the owner finds it gone.
	select {
	case <-r.adapt.dead:
	default:
		t.Errorf("the adapter is still open after it could be read no more")
	}
	if err := r.l.Close(); err != nil {
		t.Errorf("closing after that: %v", err)
	}
}

// TestStartIsAskedOnceAndCloseEndsBothWays (rule C3).
func TestStartIsAskedOnceAndCloseEndsBothWays(t *testing.T) {
	r := makeLocalRig(t, nil)
	if err := r.l.Start(); !errors.Is(err, errStarted) {
		t.Errorf("a second Start gave %v; want errStarted", err)
	}
	r.send(udpSeg(machine, dns, 53001, 53, []byte("q")))
	if !r.udp.waitWrote() {
		t.Fatalf("the flow of UDP was not made")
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
	select {
	case <-r.adapt.dead:
	default:
		t.Errorf("the adapter is open after Close")
	}
	// Close is closed: asked again, it says nothing.
	if err := r.l.Close(); err != nil {
		t.Errorf("a second Close gave %v; want nothing", err)
	}
}

// TestAPingOfTheMachineCrosses: an echo request of the machine goes out by
// the socket of the pings, and the answer comes back to the adapter, with
// the id of the machine.
func TestAPingOfTheMachineCrosses(t *testing.T) {
	r := makeLocalRig(t, nil)
	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")
	r.send(pingPacket(machine, web, 0x1234, 1, payload))
	sent, to, ok := r.raw.wrote()
	if !ok || len(sent) != 1 || to[0] != web {
		t.Fatalf("the socket sent %d messages to %v; want one echo request to %s", len(sent), to, web)
	}
	ours := binary.BigEndian.Uint16(sent[0][4:6])
	r.raw.given <- rawReply{web, append([]byte{echoReply, 0}, sent[0][2:]...)}
	got := echoOutOf(t, r.written(t, 1)[0])
	if got.src != web || got.dst != machine || got.id != 0x1234 || got.seq != 1 ||
		string(got.payload) != string(payload) || got.headerSum != 0xffff || got.messageSum != 0xffff {
		t.Errorf("the machine got %+v; want an echo reply from %s with id 0x1234, sequence 1, "+
			"the payload, and checksums that are right", got, web)
	}
	if ours == 0 {
		t.Errorf("the ping got no id of its own")
	}
}

// TestWithoutAWayToIPv6TheMachineIsToldAtOnce: the stack answers "no
// route" itself, from the address of the machine in the adapter. That is
// its own answer, and no connection from anywhere: the filter asks Own of
// it, and does not count it.
func TestWithoutAWayToIPv6TheMachineIsToldAtOnce(t *testing.T) {
	r := newRig(t)
	r.lists = &lists{Device: r.adapt}
	o := r.options(nil)
	o.Local, o.Adapter = []netip.Addr{machine, machine6}, adapterNet
	o.Way6 = func() error { return errors.New("this machine has no way to the IPv6 internet") }
	l, err := New(r.lists, o)
	if err != nil {
		t.Fatal(err)
	}
	r.own(t, l)
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	r.send(udp6Seg(machine6, dns6, 53001, 53, []byte("query?")))
	raw := r.written(t, 1)[0]
	from, to, _, right, ok := noRoute(raw)
	if !ok || !right || from != machine6 || to != machine6 {
		t.Fatalf("the machine got % x; want \"no route\" from %s to %s, with a right checksum", raw, machine6, machine6)
	}
	if !r.l.Own(raw) {
		t.Errorf("Own says no of the stack's own answer")
	}
	if r.l.Own(udp6Seg(dns6, machine6, 53, 53001, []byte("answer"))) {
		t.Errorf("Own says yes of an answer of the internet")
	}
	if len(r.listens) != 0 {
		t.Errorf("%v sockets were opened for a flow that cannot go on; want none", r.listens)
	}
}

// recorder is the adapter of a test as the filter writes to it: it keeps
// what was written, which the adapter of a test throws away.
type recorder struct {
	tun.Device
	mu      sync.Mutex
	written [][]byte
}

func (r *recorder) Write(bufs [][]byte, offset int) (int, error) {
	r.mu.Lock()
	for _, buf := range bufs {
		r.written = append(r.written, append([]byte(nil), buf[offset:]...))
	}
	r.mu.Unlock()
	return r.Device.Write(bufs, offset)
}

// count is how many packets were written to the adapter.
func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.written)
}

// next gives the packet i (from 0) that was written to the adapter.
func (r *recorder) next(t *testing.T, i int) []byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		got := len(r.written)
		var packet []byte
		if got > i {
			packet = append([]byte(nil), r.written[i]...)
		}
		r.mu.Unlock()
		if got > i {
			return packet
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %dth packet was written to the adapter", i+1)
	return nil
}

// TestTheTableHasWhatCrossesOnce: with the filter of package filter around
// the adapter, as the engine has it, a connection is counted once in each
// way, and what the stack does not carry is in no table.
func TestTheTableHasWhatCrossesOnce(t *testing.T) {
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
	// A connection the machine makes, and what it sends to nowhere.
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	if got := parse(t, record.next(t, 0)); got.src != web || got.flags&syn == 0 {
		t.Fatalf("the machine got %+v; want the answer of the internet", got)
	}
	r.send(tcpSeg(machine, other, 40001, 80, seqOne, 0, syn, nil))
	r.send(ip(machine, web, 1, []byte{3, 3, 0, 0, 0, 0, 0, 0}))
	r.send(icmp6Packet(machine, netip.MustParseAddr("ff02::1:ff00:2"), 135, make([]byte, 20)))

	// Nothing else comes back: the three packets cross nothing.
	time.Sleep(300 * time.Millisecond)
	if got := record.count(); got != 1 {
		t.Errorf("%d packets went to the adapter; want one: what crosses nothing comes back as nothing", got)
	}
	var seen []string
	for _, c := range flt.Conns() {
		seen = append(seen, c.Direction.String()+" "+c.Src.String()+"->"+c.Dst.String()+
			" proto "+strconv.Itoa(int(c.Proto))+" x"+strconv.FormatUint(c.Packets, 10))
	}
	joined := strings.Join(seen, "; ")
	for _, want := range []string{"out " + machine.String() + "->" + web.String() + " proto 6 x1",
		"in " + web.String() + "->" + machine.String() + " proto 6 x1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the table has no %q: %s", want, joined)
		}
	}
	for _, nowhere := range []string{other.String(), "ff02::"} {
		if strings.Contains(joined, nowhere) {
			t.Errorf("the table has what crosses nothing (%s): %s", nowhere, joined)
		}
	}
	if strings.Contains(joined, "proto 1 ") {
		t.Errorf("the table has a message of ICMP that crosses nothing: %s", joined)
	}
}

// TestTheStackJoinsTheFragmentsOfADatagram (docs/design/M-Fixing.md,
// section 14): a datagram of UDP of IPv4 that comes in fragments is sent on
// whole, and only when all of its fragments came. A later fragment alone,
// without the first, completes nothing. The first alone carries the ports,
// and the filter judges it by them; so nothing passes by the lack of a port
// on a later fragment, which a rule with a port cannot name.
//
// Of IPv6 no fragment is carried at all: the stack takes IPv6 without an
// extension header alone, and a fragment has one. Such a datagram goes
// nowhere, from its first fragment on.
func TestTheStackJoinsTheFragmentsOfADatagram(t *testing.T) {
	r := makeLocalRig(t, nil)
	whole := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	// quietly waits, and says whether the internet got no more than want
	// datagrams.
	quietly := func(what string, want int) {
		t.Helper()
		time.Sleep(200 * time.Millisecond)
		if sent, _ := r.udp.wrote(); len(sent) != want {
			t.Fatalf("%s, the internet got %q; want %d datagrams", what, sent, want)
		}
	}

	// A later fragment, alone: it is held, and nothing is sent on.
	parts := fragmentsOf(udpSeg(machine, dns, 53001, 53, whole), 16)
	if len(parts) < 3 {
		t.Fatalf("the datagram is cut in %d fragments; want three at the least", len(parts))
	}
	for _, part := range parts[1:] {
		if !r.l.Carried(part) {
			t.Fatal("Carried says no of a later fragment of UDP of IPv4; want yes")
		}
	}
	r.send(parts[2])
	quietly("after a later fragment", 0)
	r.send(parts[1])
	quietly("after the second fragment", 0)
	// The first, with the ports: the datagram is whole, and goes on whole.
	r.send(parts[0])
	if !r.udp.waitWrote() {
		t.Fatal("the internet got nothing after the datagram was whole")
	}
	sent, at := r.udp.wrote()
	if len(sent) != 1 || sent[0] != string(whole) || at[0] != netip.AddrPortFrom(dns, 53) {
		t.Fatalf("the internet got %q to %v; want %q to %s:53, once and whole", sent, at, whole, dns)
	}

	// A datagram whose first fragment never comes: the rest completes
	// nothing, and nothing is sent on.
	never := fragmentsOf(udpSeg(machine, dns, 53002, 53, []byte("never whole")), 8)
	for _, part := range never[1:] {
		r.send(part)
	}
	quietly("after the later fragments of a datagram without its first", 1)

	// Of IPv6: no fragment is carried, the first neither.
	for i, part := range fragmentsOf(udp6Seg(machine6, dns6, 53001, 53, whole), 16) {
		if r.l.Carried(part) {
			t.Errorf("Carried says yes of fragment %d of a datagram of UDP of IPv6; want no", i)
		}
	}
}

// TestTheAdapterThatKeepsTheFamilyBeforeThePacket: utun of macOS has the
// family of the packet in the four bytes before it, and asks that a read
// and a write come with those as the offset. Read without them, the first
// packet under capture ended the server with a panic, and written without
// them nothing of the internet came back to the machine (the root test of
// 21 December 2026). The adapter of the test keeps four bytes too, and
// answers as utun does when it is asked with less.
func TestTheAdapterThatKeepsTheFamilyBeforeThePacket(t *testing.T) {
	heard := make(chan net.Conn, 1)
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		if c, err := server.Accept(); err == nil {
			heard <- c
		}
	}()
	r := newRig(t)
	r.adapt.ahead = 4
	r.lists = &lists{Device: r.adapt}
	r.startLocal(t, r.lists, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", server.Addr().String())
	}, []netip.Addr{machine}, adapterNet)
	if r.l.ahead != 4 {
		t.Fatalf("the stack keeps %d bytes before the packet; want the 4 of the adapter", r.l.ahead)
	}
	at := 0
	next := func() packet {
		at++
		return parse(t, r.written(t, at)[at-1])
	}

	// A program of the machine makes a connection: the stack answers for
	// the internet, and its answer comes to the adapter as the packet
	// alone.
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	synAck := next()
	if synAck.src != web || synAck.srcPort != 80 || synAck.dst != machine || synAck.dstPort != 40000 ||
		synAck.flags&syn == 0 || synAck.flags&ack == 0 || synAck.ack != seqOne+1 {
		t.Fatalf("the answer to the connection is %+v; want %s:80 to %s:40000, SYN and ACK for %d",
			synAck, web, machine, seqOne+1)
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
	var data packet
	for range 10 {
		if data = next(); len(data.payload) > 0 {
			break
		}
	}
	if string(data.payload) != "pong\n" || data.src != web || data.dst != machine {
		t.Fatalf("the machine got %+v; want \"pong\\n\" from %s:80 to %s", data, web, machine)
	}
	if r.adapt.shortSaid() {
		t.Error("the adapter was asked to read or to write with less room than it needs before the packet")
	}
}
