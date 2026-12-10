package forward

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"
)

// The tests of what the security review of M6 found in the forwarder (S6,
// docs/reviews/S6.md). Each fails without its fix.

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
	r.d.opts.ListenPacket = func(string, *net.UDPAddr) (net.PacketConn, error) { return slow, nil }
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
