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
)

// The tests of what the security review of M6 found in the stack (S6).
// Each fails without its fix.

// TestNoICMPMessageCrashesTheStack (S6-02): Go gives what a raw socket
// reads without the header of IPv4, so its first byte is the type of the
// message, which anyone can send to the machine. No type and no length of
// it is taken for the length of a header that is not there.
func TestNoICMPMessageCrashesTheStack(t *testing.T) {
	r := makeLocalRig(t, nil)
	for typ := 0x40; typ <= 0x4f; typ++ {
		for n := 0; n <= 80; n++ {
			message := make([]byte, n)
			if n > 0 {
				message[0] = byte(typ)
			}
			r.l.echoReply(message, &net.IPAddr{IP: net.IP(web.AsSlice())})
		}
	}
	// And through the one that reads the socket: the server lives on, and
	// a ping still crosses.
	payload := []byte("abcdefgh")
	r.send(pingPacket(machine, web, 0x1234, 1, payload))
	sent, _, ok := r.raw.wrote()
	if !ok {
		t.Fatalf("the ping was not sent on")
	}
	short := make([]byte, 20)
	short[0] = 0x4f
	r.raw.given <- rawReply{web, short}
	r.raw.given <- rawReply{web, append([]byte{echoReply, 0}, sent[0][2:]...)}
	if got := echoOutOf(t, r.written(t, 1)[0]); got.id != 0x1234 || got.src != web ||
		!bytes.Equal(got.payload, payload) {
		t.Errorf("the machine got %+v; want the answer to its ping", got)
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
	r := makeLocalRig(t, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", server.Addr().String())
	})
	r.send(tcpSeg(machine, web, 40000, 80, seqOne, 0, syn, nil))
	synAck := parse(t, r.written(t, 1)[0])
	r.send(tcpSeg(machine, web, 40000, 80, seqOne+1, seqOf(synAck)+1, ack, nil))
	var upstream net.Conn
	select {
	case upstream = <-heard:
	case <-time.After(5 * time.Second):
		t.Fatalf("the internet was not dialed")
	}
	if got := flowsWithin(r.l, 1, time.Second); got != 1 {
		t.Fatalf("%d places are taken while one connection is open; want 1", got)
	}
	// The internet ends it, and the machine too.
	upstream.Close()
	sawFin := false
	deadline := time.Now().Add(5 * time.Second)
	for !sawFin && time.Now().Before(deadline) {
		for _, raw := range r.lists.toAdapter()[1:] {
			if parseOf(raw).flags&fin != 0 {
				sawFin = true
				break
			}
		}
		if !sawFin {
			time.Sleep(10 * time.Millisecond)
		}
	}
	r.send(tcpSeg(machine, web, 40000, 80, seqOne+1, seqOf(synAck)+2, fin|ack, nil))
	if got := flowsWithin(r.l, 0, 5*time.Second); got != 0 {
		t.Errorf("%d places are taken after the connection ended; want 0", got)
	}

	// Refused, by TCP and by UDP: to the machine itself by another way,
	// and to another machine of the network of the adapter. Again and
	// again, and no place is kept.
	for i := 0; i < 50; i++ {
		port := uint16(41000 + i)
		r.send(udpSeg(machine, mine, port, 53, []byte("x")))
		r.send(udpSeg(machine, other, port, 53, []byte("x")))
		r.send(tcpSeg(machine, mine, port, 22, seqOne, 0, syn, nil))
	}
	time.Sleep(200 * time.Millisecond)
	if got := r.l.flows.Load(); got != 0 {
		t.Errorf("%d places are taken by what was refused; want 0", got)
	}
}

// flowsWithin waits until the stack counts want flows, and gives what it
// counts then, or at the end of the time.
func flowsWithin(l *Local, want int64, within time.Duration) int64 {
	deadline := time.Now().Add(within)
	for {
		got := l.flows.Load()
		if got == want || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestAPingIsNotSentWhereTCPIsNot (S6-08): the machine itself is not
// pinged by this way, as it is not reached by TCP or UDP.
func TestAPingIsNotSentWhereTCPIsNot(t *testing.T) {
	r := makeLocalRig(t, nil)
	r.send(pingPacket(machine, mine, 7, 1, []byte("x")))
	if n := r.raw.countSent(200 * time.Millisecond); n != 0 {
		t.Errorf("the stack sent %d pings to %s, an address of the machine; want none", n, mine)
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
	r := makeLocalRig(t, nil)
	slow := &slowUDP{fakeUDP: fakeUDP{given: make(chan reply, 4), closed: make(chan struct{})},
		writing: make(chan struct{}), readIn: make(chan struct{})}
	r.l.opts.ListenPacket = func(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) { return slow, nil }
	r.send(udpSeg(machine, dns, 40001, 53, []byte("what the machine asks")))
	select {
	case <-slow.writing:
	case <-time.After(5 * time.Second):
		t.Fatalf("the flow sent nothing")
	}
	slow.given <- reply{netip.AddrPortFrom(dns, 53), []byte("ANSWER OF THE INTERNET")}
	if !slow.waitWrote() {
		t.Fatalf("the flow sent nothing")
	}
	if sent, _ := slow.wrote(); sent[0] != "what the machine asks" {
		t.Errorf("the internet got %q; want what the machine sent", sent[0])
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

// server is a server of TCP on this machine: what stands for the
// internet. It ends with the test, and says of every connection it takes.
//
// It keeps every connection it takes until the test ends. A test that
// lets one go would have it closed by the garbage collector, at a moment
// of the collector's choosing, and the stack would tell the machine so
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

// connect makes a connection of TCP for the machine, as three segments
// do, and gives the connection the internet took and where it starts. at
// is how many packets the stack had written to the adapter, and is left
// where it read.
func connect(t *testing.T, r *rig, at *int, heard chan net.Conn,
	port uint16) (net.Conn, packet) {
	t.Helper()
	r.send(tcpSeg(machine, web, port, 80, seqOne, 0, syn, nil))
	*at++
	synAck := parseOf(r.written(t, *at)[*at-1])
	r.send(tcpSeg(machine, web, port, 80, seqOne+1, seqOf(synAck)+1, ack, nil))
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
	r := makeLocalRig(t, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", l.Addr().String())
	})
	r.l.opts.TCPIdle = 400 * time.Millisecond
	at := 0
	upstream, synAck := connect(t, r, &at, heard, 40000)

	// Data keeps it: a segment every 100 ms, for longer than a connection
	// may be idle.
	seq := uint32(seqOne) + 1
	for i := 0; i < 8; i++ {
		r.send(tcpSeg(machine, web, 40000, 80, seq, seqOf(synAck)+1, psh|ack, []byte("data")))
		seq += 4
		seen := make([]byte, 4)
		upstream.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(upstream, seen); err != nil || string(seen) != "data" {
			t.Fatalf("the internet got %q, %v; want the data of the machine", seen, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Then nothing that carries data: for three times the time of an idle
	// connection, only packets that say nothing.
	for i := 0; i < 12; i++ {
		time.Sleep(100 * time.Millisecond)
		r.send(tcpSeg(machine, web, 40000, 80, seq, seqOf(synAck)+1, ack, nil))
	}
	upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := upstream.Read(make([]byte, 16)); !ended(err) {
		t.Errorf("1.2 s without data, the connection at the internet says %v; want it ended", err)
	}
	if got := flowsWithin(r.l, 0, 5*time.Second); got != 0 {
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
// A datagram of UDP larger than a packet crosses whole, in fragments of
// IPv4.
func TestOnlyUDPCrossesInFragments(t *testing.T) {
	l, heard := server(t)
	r := makeLocalRig(t, func(netip.AddrPort) (net.Conn, error) {
		return net.Dial("tcp", l.Addr().String())
	})
	at := 0
	next := func() []byte {
		at++
		return r.written(t, at)[at-1]
	}
	data := []byte("data of the machine, in pieces")

	// Of IPv4.
	_, synAck := connect(t, r, &at, heard, 40000)
	r.send(fragmentsOf(tcpSeg(machine, web, 40000, 80, seqOne+1, seqOf(synAck)+1, psh|ack, data), 8)...)
	r.noMore(t, at, 300*time.Millisecond)
	r.send(tcpSeg(machine, web, 40000, 80, seqOne+1, seqOf(synAck)+1, psh|ack, data))
	if p := parseOf(next()); p.ack != seqOne+1+uint32(len(data)) {
		t.Errorf("the stack said %+v of the data sent whole; want it taken", p)
	}

	// And of IPv6. The answer of the stack starts where its header of TCP
	// does, after 40 bytes of IPv6.
	r.send(tcp6Seg(machine6, dns6, 40002, 853, seqOne, 0, syn, nil))
	start6 := binary.BigEndian.Uint32(next()[44:48])
	r.send(tcp6Seg(machine6, dns6, 40002, 853, seqOne+1, start6+1, ack, nil))
	select {
	case <-heard:
	case <-time.After(5 * time.Second):
		t.Fatal("the internet was not dialed for the connection of IPv6")
	}
	r.send(fragmentsOf(tcp6Seg(machine6, dns6, 40002, 853, seqOne+1, start6+1, psh|ack, data), 8)...)
	r.noMore(t, at, 300*time.Millisecond)

	// A datagram larger than a packet, in fragments.
	big := bytes.Repeat([]byte("whole datagram "), 200)
	r.send(fragmentsOf(udpSeg(machine, dns, 40001, 53, big), 1400)...)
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
	r := makeLocalRig(t, nil)
	var rs tcpip.TCPReceiveBufferSizeRangeOption
	var ss tcpip.TCPSendBufferSizeRangeOption
	if err := r.l.st.TransportProtocolOption(tcp.ProtocolNumber, &rs); err != nil {
		t.Fatalf("the range of the receive buffer: %v", err)
	}
	if err := r.l.st.TransportProtocolOption(tcp.ProtocolNumber, &ss); err != nil {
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
