package forward

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"

	"github.com/skycoin/tuntap/internal/filter"
)

// The tests of what the security review of M6 found in the forwarder
// (S6). Each fails without its fix.

// TestAClientIsNotCarriedToAnotherClient (S6-01): what a client sends to
// another machine of the tunnel does not go on, by TCP, UDP or ping, of
// either family. Sent on, the hub would reach that machine from its own
// socket, by the adapter, and the other machine would take the client
// for the hub.
func TestAClientIsNotCarriedToAnotherClient(t *testing.T) {
	r := makeRigLocal(t, func(netip.AddrPort) (net.Conn, error) {
		return nil, net.ErrClosed
	}, []netip.Addr{hub, hub6})
	r.from(tcpSeg(client, other, 40000, 445, seqOne, 0, syn, nil),
		udpSeg(client, other, 40001, 137, []byte("name?")),
		pingPacket(client, other, 7, 1, []byte("x")),
		tcp6Seg(client6, other6, 40002, 445, seqOne, 0, syn, nil),
		udp6Seg(client6, other6, 40003, 137, []byte("name?")),
		// The broadcast of the network of the tunnel, and the address of
		// another client written as one of IPv6.
		udpSeg(client, netip.MustParseAddr("10.10.0.255"), 40004, 137, []byte("all?")),
		udp6Seg(client6, netip.AddrFrom16(other.As16()), 40005, 137, []byte("name?")))
	readNone(t, r.d)
	if got := r.dialed(); len(got) != 0 {
		t.Errorf("the hub dialed %v; want nothing", got)
	}
	if sent, _ := r.udp.wrote(); len(sent) != 0 {
		t.Errorf("the hub sent %q by UDP; want nothing", sent)
	}
	if n := r.raw.countSent(100 * time.Millisecond); n != 0 {
		t.Errorf("the hub sent %d pings; want none", n)
	}
	if asked := r.lists.askedBy(); asked != "" {
		t.Errorf("the lists were asked %q; want nothing: the packets go nowhere", asked)
	}
	if got := r.lists.ofTheHub(); len(got) != 0 {
		t.Errorf("%d packets went to the adapter of the hub; want none", len(got))
	}
}

// TestNoICMPMessageCrashesTheHub (S6-02): Go gives what a raw socket reads
// without the header of IPv4, so its first byte is the type of the
// message, which anyone can send to the hub. No type and no length of it
// is taken for the length of a header that is not there.
func TestNoICMPMessageCrashesTheHub(t *testing.T) {
	r := makeRig(t, nil)
	for typ := 0x40; typ <= 0x4f; typ++ {
		for n := 0; n <= 80; n++ {
			message := make([]byte, n)
			if n > 0 {
				message[0] = byte(typ)
			}
			r.d.echoReply(message, &net.IPAddr{IP: net.IP(web.AsSlice())})
		}
	}
	// And through the one that reads the socket: the server lives on, and
	// a ping still crosses.
	payload := []byte("abcdefgh")
	r.from(pingPacket(client, web, 0x1234, 1, payload))
	sent, _, ok := r.raw.wrote()
	if !ok {
		t.Fatalf("the ping was not sent on")
	}
	short := make([]byte, 20)
	short[0] = 0x4f
	r.raw.given <- rawReply{web, short}
	r.raw.given <- rawReply{web, append([]byte{echoReply, 0}, sent[0][2:]...)}
	if got := echoOutOf(t, readRaw(t, r.d)); got.id != 0x1234 || got.src != web ||
		!bytes.Equal(got.payload, payload) {
		t.Errorf("the client got %+v; want the answer to its ping", got)
	}
}

// TestAnOpenConnectionHoldsItsPlace (S6-06): a connection of TCP counts
// for maxFlows while it is open, and its place is given back when it
// ends. What is refused takes no place.
func TestAnOpenConnectionHoldsItsPlace(t *testing.T) {
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	heard := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := server.Accept()
			if err != nil {
				return
			}
			heard <- c
		}
	}()
	r := makeRig(t, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", server.Addr().String())
	})
	r.from(tcpSeg(client, web, 40000, 80, seqOne, 0, syn, nil))
	synAck := read(t, r.d)
	r.from(tcpSeg(client, web, 40000, 80, seqOne+1, seqOf(synAck)+1, ack, nil))
	var upstream net.Conn
	select {
	case upstream = <-heard:
	case <-time.After(5 * time.Second):
		t.Fatalf("the internet was not dialed")
	}
	if got := flowsWithin(r.d, 1, time.Second); got != 1 {
		t.Fatalf("%d places are taken while one connection is open; want 1", got)
	}
	// The internet ends it, and the client too.
	upstream.Close()
	for i := 0; i < 10; i++ {
		if p, ok := readWithin(r.d, time.Second); !ok || p.flags&fin != 0 {
			break
		}
	}
	r.from(tcpSeg(client, web, 40000, 80, seqOne+1, seqOf(synAck)+2, fin|ack, nil))
	if got := flowsWithin(r.d, 0, 5*time.Second); got != 0 {
		t.Errorf("%d places are taken after the connection ended; want 0", got)
	}

	// Refused, by TCP and by UDP: to the hub's own machine by another way,
	// and to another machine of the tunnel. Again and again, and no place
	// is kept.
	for i := 0; i < 50; i++ {
		port := uint16(41000 + i)
		r.from(udpSeg(client, mine, port, 53, []byte("x")),
			udpSeg(client, other, port, 53, []byte("x")),
			tcpSeg(client, mine, port, 22, seqOne, 0, syn, nil))
	}
	time.Sleep(200 * time.Millisecond)
	if got := r.d.flows.Load(); got != 0 {
		t.Errorf("%d places are taken by what was refused; want 0", got)
	}
}

// flowsWithin waits until the device counts want flows, and gives what it
// counts then, or at the end of the time.
func flowsWithin(d *Device, want int64, within time.Duration) int64 {
	deadline := time.Now().Add(within)
	for {
		got := d.flows.Load()
		if got == want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestAPingIsNotSentWhereTCPIsNot (S6-08): the hub's own machine is not
// pinged by this way, as it is not reached by TCP or UDP.
func TestAPingIsNotSentWhereTCPIsNot(t *testing.T) {
	r := makeRig(t, nil)
	r.from(pingPacket(client, mine, 7, 1, []byte("x")))
	if n := r.raw.countSent(200 * time.Millisecond); n != 0 {
		t.Errorf("the hub sent %d pings to %s, an address of its own machine; want none", n, mine)
	}
}

// slowUDP is the socket of a UDP flow that holds what it is to send until
// an answer of the internet was read: with one buffer for both ways, the
// answer was what went out (S6-09).
type slowUDP struct {
	fakeUDP
	writing chan struct{}
	readIn  chan struct{}
}

func (f *slowUDP) WriteTo(b []byte, addr net.Addr) (int, error) {
	close(f.writing)
	select {
	case <-f.readIn:
	case <-time.After(2 * time.Second):
	}
	return f.fakeUDP.WriteTo(b, addr)
}

func (f *slowUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := f.fakeUDP.ReadFrom(b)
	if err == nil {
		close(f.readIn)
	}
	return n, a, err
}

// TestTheTwoWaysOfAUDPFlowDoNotShareABuffer (S6-09).
func TestTheTwoWaysOfAUDPFlowDoNotShareABuffer(t *testing.T) {
	r := makeRig(t, nil)
	slow := &slowUDP{fakeUDP: fakeUDP{given: make(chan reply, 4), closed: make(chan struct{})},
		writing: make(chan struct{}), readIn: make(chan struct{})}
	r.d.opts.ListenPacket = func(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) { return slow, nil }
	r.from(udpSeg(client, dns, 40001, 53, []byte("what the client asks")))
	select {
	case <-slow.writing:
	case <-time.After(5 * time.Second):
		t.Fatalf("the flow sent nothing")
	}
	slow.given <- reply{netip.AddrPortFrom(dns, 53), []byte("ANSWER OF THE INTERNET")}
	if !slow.waitWrote() {
		t.Fatalf("the flow sent nothing")
	}
	if sent, _ := slow.wrote(); sent[0] != "what the client asks" {
		t.Errorf("the internet got %q; want what the client sent", sent[0])
	}
}

// watch reads the device for a test, as WireGuard does, until the device
// is closed, and gives what comes on the channel. A test that waits for a
// packet and gives up leaves no reader behind this way: one that reads the
// device itself and gives up does, and that one takes the packet that
// comes next.
func watch(r *rig) <-chan []byte {
	packets := make(chan []byte, 1024)
	go func() {
		bufs, sizes := [][]byte{make([]byte, 2000)}, []int{0}
		for {
			n, err := r.d.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			if n == 1 {
				packets <- append([]byte(nil), bufs[0][:sizes[0]]...)
			}
		}
	}()
	return packets
}

// cameFor says whether the internet's port port answered within the time,
// whatever else came.
func cameFor(packets <-chan []byte, port uint16, within time.Duration) bool {
	deadline := time.After(within)
	for {
		select {
		case b := <-packets:
			if parseOf(b).srcPort == port {
				return true
			}
		case <-deadline:
			return false
		}
	}
}

// next takes what comes for WireGuard first, and fails the test when
// nothing comes.
func next(t *testing.T, packets <-chan []byte) []byte {
	t.Helper()
	select {
	case b := <-packets:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("nothing came for WireGuard")
		return nil
	}
}

// quiet says that nothing comes for WireGuard in the time.
func quiet(t *testing.T, packets <-chan []byte, within time.Duration) {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case b := <-packets:
			t.Errorf("a packet came for WireGuard: % x; want nothing", b)
		case <-deadline:
			return
		}
	}
}

// sentUDP is how many datagrams the internet got with this text.
func (r *rig) sentUDP(text string) int {
	sent, _ := r.udp.wrote()
	n := 0
	for _, s := range sent {
		if s == text {
			n++
		}
	}
	return n
}

// TestADeniedClientIsForwardedNothing (S6-05): with the real filter, as on
// a hub, "deny add" of the address of a client cuts it off from the
// internet as it does from the hub. No connection, no flow and no ping of
// it goes on, and the answer of the internet to a flow it had does not
// reach it. Another client is forwarded as before.
func TestADeniedClientIsForwardedNothing(t *testing.T) {
	everything := []filter.Rule{{Net: netip.MustParsePrefix("0.0.0.0/0")}}
	r := makeRigFiltered(t, filter.Rules{Default: filter.Deny, Allow: everything})
	packets := watch(r)
	r.from(udpSeg(client, dns, 40001, 53, []byte("ask")))
	if !r.udp.waitWrote() {
		t.Fatal("the flow of the client sent nothing")
	}

	// The hub denies the client.
	denied := filter.Rules{Default: filter.Deny, Allow: everything,
		Deny: []filter.Rule{{Net: netip.PrefixFrom(client, 32)}}}
	if err := r.real.SetRules(denied); err != nil {
		t.Fatal(err)
	}
	r.from(tcpSeg(client, web, 40002, 80, seqOne, 0, syn, nil),
		udpSeg(client, dns, 40003, 53, []byte("ask again")),
		pingPacket(client, web, 7, 1, []byte("x")))
	quiet(t, packets, 300*time.Millisecond)
	// The answer of the internet to the flow the client had is not given.
	r.udp.given <- reply{netip.AddrPortFrom(dns, 53), []byte("ANSWER OF THE INTERNET")}
	quiet(t, packets, 300*time.Millisecond)
	if got := r.sentUDP("ask again"); got != 0 {
		t.Errorf("the internet got the datagram of the denied client %d times; want none", got)
	}
	if n := r.raw.countSent(100 * time.Millisecond); n != 0 {
		t.Errorf("the hub sent %d pings for the denied client; want none", n)
	}
	if got := r.sentUDP("ask"); got != 1 {
		t.Errorf("the internet got the first datagram of the client %d times; want once", got)
	}

	// Another client is forwarded as before.
	r.from(tcpSeg(other, web, 40004, 80, seqOne, 0, syn, nil))
	if p := parseOf(next(t, packets)); p.srcPort != 80 || p.dst != other || p.flags&syn == 0 {
		t.Errorf("the other client got %+v; want the answer to its connection", p)
	}
}

// TestOneClientCannotHoldEveryConnectionBeingMade (S6-07): the connections
// being made are counted for each client too. A client that sends SYNs
// and never answers holds at most maxMaking of the maxInFlight: what it
// sends beyond is not answered, and another client is answered.
func TestOneClientCannotHoldEveryConnectionBeingMade(t *testing.T) {
	r := makeRig(t, nil)
	packets := watch(r)
	var syns [][]byte
	for i := 0; i < maxMaking; i++ {
		syns = append(syns, tcpSeg(client, web, 40000, uint16(50000+i), seqOne, 0, syn, nil))
	}
	r.from(syns...)
	// Every one is answered, in no order in particular.
	answered := map[uint16]bool{}
	for len(answered) < maxMaking {
		select {
		case b := <-packets:
			answered[parseOf(b).srcPort] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("%d of %d connections were answered", len(answered), maxMaking)
		}
	}
	for i := 0; i < maxMaking; i++ {
		if !answered[uint16(50000+i)] {
			t.Errorf("the connection to the port %d was not answered", 50000+i)
		}
	}
	r.from(tcpSeg(client, web, 40000, 50000+maxMaking, seqOne, 0, syn, nil))
	if cameFor(packets, 50000+maxMaking, 300*time.Millisecond) {
		t.Errorf("the hub answered the connection %d the client is making; want it unanswered: one client holds at most %d",
			maxMaking+1, maxMaking)
	}
	r.from(tcpSeg(other, web, 40000, 50001+maxMaking, seqOne, 0, syn, nil))
	if !cameFor(packets, 50001+maxMaking, 5*time.Second) {
		t.Errorf("the hub did not answer the connection of another client; want it answered")
	}
}

// TestOneClientCannotHoldEveryFlow (S6-07): the places of maxFlows are
// counted for each client too. A client holds at most maxOfClient: what
// it sends beyond is not sent on, and a flow of another client is.
func TestOneClientCannotHoldEveryFlow(t *testing.T) {
	r := makeRig(t, nil)
	var packets [][]byte
	for i := 0; i < maxOfClient; i++ {
		packets = append(packets, udpSeg(client, web, uint16(40000+i), 53, []byte("first")))
	}
	r.from(packets...)
	deadline := time.Now().Add(10 * time.Second)
	for r.sentUDP("first") < maxOfClient {
		if time.Now().After(deadline) {
			t.Fatalf("the internet got %d of %d first packets", r.sentUDP("first"), maxOfClient)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := flowsWithin(r.d, maxOfClient, time.Second); got != maxOfClient {
		t.Fatalf("%d places are taken; want %d", got, maxOfClient)
	}
	r.from(udpSeg(client, web, 40000+maxOfClient, 53, []byte("beyond the room")),
		udpSeg(other, web, 40000, 53, []byte("of another client")))
	deadline = time.Now().Add(5 * time.Second)
	for r.sentUDP("of another client") == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.sentUDP("of another client"); got != 1 {
		t.Errorf("the internet got the flow of another client %d times; want once", got)
	}
	if got := r.sentUDP("beyond the room"); got != 0 {
		t.Errorf("the internet got %d datagrams beyond the %d flows a client may hold; want none", got, maxOfClient)
	}
}

// waitSent waits until n messages were sent, and says how many were.
func (f *fakeRaw) waitSent(n int) int {
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		got := len(f.sent)
		f.mu.Unlock()
		if got >= n || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestOneClientCannotHoldEveryPing (S6-07): the room of the pings is
// counted for each client too. A client has at most maxEchoOfClient, and
// what it pings beyond is not sent; another client's ping is.
func TestOneClientCannotHoldEveryPing(t *testing.T) {
	r := makeRig(t, nil)
	var pings [][]byte
	for i := 0; i < maxEchoOfClient; i++ {
		pings = append(pings, pingPacket(client, web, uint16(i+1), 1, []byte("x")))
	}
	r.from(pings...)
	if got := r.raw.waitSent(maxEchoOfClient); got != maxEchoOfClient {
		t.Fatalf("%d pings were sent; want %d", got, maxEchoOfClient)
	}
	r.from(pingPacket(client, web, maxEchoOfClient+1, 1, []byte("x")),
		pingPacket(other, web, 1, 1, []byte("x")))
	if got := r.raw.waitSent(maxEchoOfClient + 1); got != maxEchoOfClient+1 {
		t.Fatalf("%d pings were sent; want %d: the ping of another client", got, maxEchoOfClient+1)
	}
	if got := r.raw.countSent(200 * time.Millisecond); got != maxEchoOfClient+1 {
		t.Errorf("%d pings were sent; want %d: one client has no more than %d", got, maxEchoOfClient+1, maxEchoOfClient)
	}
}

// server is a server of TCP on this machine: what stands for the
// internet. It ends with the test, and says of every connection it takes.
//
// It keeps every connection it takes until the test ends. A test that
// lets one go would have it closed by the garbage collector, at a moment
// of the collector's choosing, and the forwarder would tell the client so
// with a packet: TestOnlyUDPCrossesInFragments failed for it about once
// in twenty runs, where it waits for no packet at all.
func server(t *testing.T) (net.Listener, chan net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		taken []net.Conn
	)
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range taken {
			c.Close()
		}
	})
	heard := make(chan net.Conn, 64)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			taken = append(taken, c)
			mu.Unlock()
			heard <- c
		}
	}()
	return l, heard
}

// connect makes a connection of TCP for the client, as three segments do,
// and gives the connection the internet took and where it starts.
func connect(t *testing.T, r *rig, packets <-chan []byte, heard chan net.Conn,
	port uint16) (net.Conn, packet) {
	t.Helper()
	r.from(tcpSeg(client, web, port, 80, seqOne, 0, syn, nil))
	synAck := parseOf(next(t, packets))
	r.from(tcpSeg(client, web, port, 80, seqOne+1, seqOf(synAck)+1, ack, nil))
	select {
	case c := <-heard:
		return c, synAck
	case <-time.After(5 * time.Second):
		t.Fatal("the internet was not dialed")
		return nil, synAck
	}
}

// TestAConnectionOfTCPIsClosedWhenItIsIdle (S6-07): a connection that
// carries no data for TCPIdle is closed on both sides, and gives its place
// back. Only data keeps it: a packet that carries none does not.
func TestAConnectionOfTCPIsClosedWhenItIsIdle(t *testing.T) {
	l, heard := server(t)
	r := makeRig(t, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", l.Addr().String())
	})
	packets := watch(r)
	r.d.opts.TCPIdle = 400 * time.Millisecond
	upstream, synAck := connect(t, r, packets, heard, 40000)

	// Data keeps it: a segment every 100 ms, for longer than a connection
	// may be idle.
	seq := uint32(seqOne) + 1
	for i := 0; i < 8; i++ {
		r.from(tcpSeg(client, web, 40000, 80, seq, seqOf(synAck)+1, psh|ack, []byte("data")))
		seq += 4
		seen := make([]byte, 4)
		upstream.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(upstream, seen); err != nil || string(seen) != "data" {
			t.Fatalf("the internet got %q, %v; want the data of the client", seen, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Then nothing that carries data: for three times the time of an idle
	// connection, only packets that say nothing.
	for i := 0; i < 12; i++ {
		time.Sleep(100 * time.Millisecond)
		r.from(tcpSeg(client, web, 40000, 80, seq, seqOf(synAck)+1, ack, nil))
	}
	upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := upstream.Read(make([]byte, 16)); !ended(err) {
		t.Errorf("1.2 s without data, the connection at the internet says %v; want it ended", err)
	}
	if got := flowsWithin(r.d, 0, 5*time.Second); got != 0 {
		t.Errorf("%d places are taken after the connection was closed; want 0", got)
	}
}

// ended says whether a read failed because the other end closed the
// connection, and not because nothing came in the time.
func ended(err error) bool {
	if err == nil {
		return false
	}
	var e net.Error
	return !errors.As(err, &e) || !e.Timeout()
}

// fragmentsOf cuts a packet in pieces of step bytes of what follows its
// header of IP, as a stack does that must (RFC 791, RFC 8200): every piece
// but the last says that more come. The checksum of the header of IPv4 is
// made again; those of what it carries were made over the whole.
func fragmentsOf(packet []byte, step int) [][]byte {
	var out [][]byte
	if packet[0]>>4 == 4 {
		for offset := 0; offset < len(packet)-20; offset += step {
			part := packet[20+offset : min(20+offset+step, len(packet))]
			f := append([]byte(nil), packet[:20]...)
			binary.BigEndian.PutUint16(f[2:4], uint16(20+len(part)))
			if more := 20+offset+step < len(packet); more {
				f[6] |= byte(flagMore >> 8)
			}
			binary.BigEndian.PutUint16(f[6:8], binary.BigEndian.Uint16(f[6:8])|uint16(offset/8))
			binary.BigEndian.PutUint16(f[10:12], 0)
			binary.BigEndian.PutUint16(f[10:12], checksumOf(f))
			out = append(out, append(f, part...))
		}
		return out
	}
	for offset := 0; offset < len(packet)-40; offset += step {
		part := packet[40+offset : min(40+offset+step, len(packet))]
		f := make([]byte, 48, 48+len(part))
		copy(f, packet[:40])
		binary.BigEndian.PutUint16(f[4:6], uint16(8+len(part)))
		f[6] = protoFragment6 // the header of a fragment follows
		f[40] = packet[6]     // and says what it carries
		// Where the fragment starts is said in pieces of 8 bytes, and the
		// last bit says whether more come.
		field := uint16(offset/8) << 3
		if more := 40+offset+step < len(packet); more {
			field |= 1
		}
		binary.BigEndian.PutUint16(f[42:44], field)
		copy(f[44:48], []byte{1, 2, 3, 4})
		out = append(out, append(f, part...))
	}
	return out
}

// TestOnlyUDPCrossesInFragments (S6-07): data of TCP sent in fragments of
// IP, a few bytes each, is not taken: the stack says nothing of it, and so
// holds none of it. The same data, whole, is taken, of IPv4 and of IPv6.
// A datagram of UDP larger than the packet of the tunnel crosses whole, in
// fragments of IPv4.
func TestOnlyUDPCrossesInFragments(t *testing.T) {
	l, heard := server(t)
	r := makeRig(t, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", l.Addr().String())
	})
	packets := watch(r)
	data := []byte("data of the client, in pieces")

	// Of IPv4.
	_, synAck := connect(t, r, packets, heard, 40000)
	r.from(fragmentsOf(tcpSeg(client, web, 40000, 80, seqOne+1, seqOf(synAck)+1, psh|ack, data), 8)...)
	quiet(t, packets, 300*time.Millisecond)
	r.from(tcpSeg(client, web, 40000, 80, seqOne+1, seqOf(synAck)+1, psh|ack, data))
	if p := parseOf(next(t, packets)); p.ack != seqOne+1+uint32(len(data)) {
		t.Errorf("the stack said %+v of the data sent whole; want it taken", p)
	}

	// And of IPv6. The answer of the stack starts where its header of TCP
	// does, after 40 bytes of IPv6.
	r.from(tcp6Seg(client6, dns6, 40002, 853, seqOne, 0, syn, nil))
	start6 := binary.BigEndian.Uint32(next(t, packets)[44:48])
	r.from(tcp6Seg(client6, dns6, 40002, 853, seqOne+1, start6+1, ack, nil))
	select {
	case <-heard:
	case <-time.After(5 * time.Second):
		t.Fatal("the internet was not dialed for the connection of IPv6")
	}
	r.from(fragmentsOf(tcp6Seg(client6, dns6, 40002, 853, seqOne+1, start6+1, psh|ack, data), 8)...)
	quiet(t, packets, 300*time.Millisecond)

	// A datagram larger than the packet of the tunnel, in fragments.
	big := bytes.Repeat([]byte("whole datagram "), 200)
	r.from(fragmentsOf(udpSeg(client, dns, 40001, 53, big), 1400)...)
	deadline := time.Now().Add(5 * time.Second)
	for r.sentUDP(string(big)) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.sentUDP(string(big)); got != 1 {
		t.Errorf("the internet got the datagram of UDP in fragments %d times whole; want once", got)
	}
}

// TestTheBuffersOfAConnectionAreSmall (S6-07): the stack holds less in a
// connection than it would by itself, and grows it to less.
func TestTheBuffersOfAConnectionAreSmall(t *testing.T) {
	r := makeRig(t, nil)
	var rs tcpip.TCPReceiveBufferSizeRangeOption
	var ss tcpip.TCPSendBufferSizeRangeOption
	if err := r.d.st.TransportProtocolOption(tcp.ProtocolNumber, &rs); err != nil {
		t.Fatalf("the range of the receive buffer: %v", err)
	}
	if err := r.d.st.TransportProtocolOption(tcp.ProtocolNumber, &ss); err != nil {
		t.Fatalf("the range of the send buffer: %v", err)
	}
	for name, got := range map[string]struct{ Default, Max int }{
		"receive": {rs.Default, rs.Max}, "send": {ss.Default, ss.Max},
	} {
		if got.Default != rcvBuf || got.Max != mostBuf {
			t.Errorf("the buffer of %s is %d by default and grows to %d; want %d and %d",
				name, got.Default, got.Max, rcvBuf, mostBuf)
		}
	}
}
