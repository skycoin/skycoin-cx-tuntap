package forward

import (
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// The way of a ping (R6-04). The stack has no ICMP: an echo request of
// IPv4 that a program of the machine sends is sent on from here, in the
// name of the machine, by a raw socket of ICMP that the system gives. The
// answer is written back to the adapter, as coming from where it pinged.
//
// The lists said what they say of the request when it came in (the read
// of the filter), and say it of the answer when it goes back (the write
// of the filter).
//
// Only IPv4 crosses: Windows gives no raw socket of ICMP for IPv6. Where
// the system gives no socket at all, a ping is dropped as it was before
// M6, and that is said once in the log.

// The limits of the relay.
const (
	// maxEchoFlows is how many pings are open at once. A ping is who
	// sends it, the id its ping uses, and what it pings.
	maxEchoFlows = 1024
	// echoIdle is how long a ping lives without a request: a ping waits
	// a few seconds for its answer.
	echoIdle = 10 * time.Second
	// echoSweepEvery is how often the pings that are idle are forgotten.
	echoSweepEvery = time.Second
)

// The ids the stack uses for the pings it sends on. The pings that the
// machine itself sends, outside the adapter, have theirs from 1 and up, as
// Windows gives them.
const (
	echoIDFirst = 0x8000
	echoIDLast  = 0xbfff
)

// The types of ICMP that the relay knows, and the network of Go for its
// socket.
const (
	echoRequest  = 8
	echoReply    = 0
	protoICMP    = 1
	echoNetwork  = "ip4:icmp"
	echoListenOn = "0.0.0.0"
)

// echoFlow is one ping of a program of the machine that the stack sent on.
type echoFlow struct {
	client netip.Addr // who sent it, as the adapter saw it
	id     uint16     // the id its ping uses
	dst    netip.Addr // what is pinged
	at     time.Time  // when it last asked
}

// echoKey is a ping as the one who sent it knows it.
type echoKey struct {
	client netip.Addr
	id     uint16
	dst    netip.Addr
}

// echoRelay sends the pings on and their answers back. It is under the
// mutex of the stack.
type echoRelay struct {
	socket  net.PacketConn
	refused bool                 // the system gave no socket: said once
	flows   map[uint16]*echoFlow // by the id the stack uses
	ids     map[echoKey]uint16
	next    uint16
	swept   time.Time
}

// isPing says whether a packet is one the relay takes: ICMP of IPv4.
// Only an echo request goes on; the rest is dropped with it, as the stack
// has no ICMP.
func isPing(protocol tcpip.NetworkProtocolNumber, packet []byte) bool {
	return protocol == ipv4.ProtocolNumber && len(packet) > 9 && packet[9] == protoICMP
}

// isEchoRequest says whether a packet of ICMP of IPv4 is an echo request:
// the one message of ICMP that the stack sends on.
func isEchoRequest(packet []byte) bool {
	_, _, _, _, _, ok := echoOf(packet, echoRequest)
	return ok
}

// isTCPOrUDP says whether a packet carries TCP or UDP right after the
// header of IP, which is all the stack has. Of IPv6 that is without an
// extension header.
func isTCPOrUDP(protocol tcpip.NetworkProtocolNumber, packet []byte) bool {
	if protocol == ipv4.ProtocolNumber {
		return len(packet) >= 20 && isPortProtocol(packet[9])
	}
	return len(packet) >= 40 && isPortProtocol(packet[6])
}

// isPortProtocol says whether protocol is TCP or UDP.
func isPortProtocol(protocol byte) bool {
	return protocol == 6 || protocol == 17
}

// echoRequest sends an echo request on, in the name of the machine. packet
// is the whole packet that came from the adapter.
func (l *Local) echoRequest(packet []byte) {
	client, dst, id, seq, payload, ok := echoOf(packet, echoRequest)
	if !ok || l.forbidden(dst) {
		// Where TCP and UDP are not sent, a ping is not either (S6-08):
		// this machine itself by another way than the adapter, and the
		// network of the adapter.
		return
	}
	socket, ok := l.echoSocket()
	if !ok {
		return
	}
	ours, ok := l.rememberEcho(client, id, dst)
	if !ok {
		return // no room: this ping is dropped
	}
	message := make([]byte, 8+len(payload))
	message[0] = echoRequest
	binary.BigEndian.PutUint16(message[4:6], ours)
	binary.BigEndian.PutUint16(message[6:8], seq)
	copy(message[8:], payload)
	binary.BigEndian.PutUint16(message[2:4], checksumOf(message))
	if _, err := socket.WriteTo(message, &net.IPAddr{IP: net.IP(bytes4(dst))}); err != nil && !l.isClosed() {
		l.echoFailed(err)
	}
}

// echoSocket is the socket of the relay, and opens it the first time it
// is asked for. It is false when the system gives none.
func (l *Local) echoSocket() (net.PacketConn, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, false
	}
	if l.echo.socket != nil {
		return l.echo.socket, true
	}
	if l.echo.refused {
		return nil, false
	}
	socket, err := l.opts.ListenEcho(echoNetwork, echoListenOn)
	if err != nil {
		l.echo.refused = true
		l.opts.Logf("forward: a ping does not cross: the system gave "+
			"no socket of ICMP: %v", err)
		return nil, false
	}
	l.echo.socket = socket
	l.workers.Add(1)
	go l.echoRead(socket)
	return socket, true
}

// echoRead reads what the internet answers to the pings the stack sent,
// and gives each answer back to the adapter. It ends when the socket is
// closed, which Close does.
func (l *Local) echoRead(socket net.PacketConn) {
	defer l.workers.Done()
	buf := make([]byte, 65536)
	for {
		n, from, err := socket.ReadFrom(buf)
		if err != nil {
			if !l.isClosed() {
				l.echoFailed(err)
			}
			return
		}
		l.echoReply(buf[:n], from)
	}
}

// echoReply gives an answer of the internet back, to who pinged.
func (l *Local) echoReply(data []byte, from net.Addr) {
	// Go takes the header of IPv4 off what a raw socket reads, on Windows
	// too (stripIPv4Header in package net). Where a header is still in
	// front of the message, it is passed over, and only when it fits in
	// what was read: the first byte may as well be the type of a message
	// of ICMP, which anyone can send to the machine, and a length read from it
	// was once taken as it was, and crashed the server (S6-02).
	if len(data) >= 20 && data[0]>>4 == 4 {
		if header := int(data[0]&0x0f) * 4; header >= 20 && header <= len(data) {
			data = data[header:]
		}
	}
	id, seq, payload, ok := echoMessageOf(data, echoReply)
	if !ok {
		return // not an echo reply: for no ping of this machine
	}
	origin, ok := ipOf(from)
	if !ok {
		return
	}
	flow, ok := l.pingOf(id, origin)
	if !ok {
		return // an answer from somewhere no ping went
	}
	packet := echoPacket(flow.dst, flow.client, echoReply, flow.id, seq, payload)
	l.give(packet)
}

// rememberEcho is the id the stack uses for a ping: the one it has
// already, or a new one. false when there is no room for a ping.
func (l *Local) rememberEcho(client netip.Addr, id uint16, dst netip.Addr) (uint16, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := &l.echo
	if r.flows == nil {
		r.flows = map[uint16]*echoFlow{}
		r.ids = map[echoKey]uint16{}
	}
	if time.Since(r.swept) >= echoSweepEvery {
		r.sweep()
	}
	key := echoKey{client, id, dst}
	if ours, ok := r.ids[key]; ok {
		r.flows[ours].at = time.Now()
		return ours, true
	}
	if len(r.flows) >= maxEchoFlows {
		return 0, false
	}
	for range echoIDLast - echoIDFirst + 1 {
		// The ids go round, so that one that was just forgotten is not
		// given again at once.
		if r.next < echoIDFirst || r.next > echoIDLast {
			r.next = echoIDFirst
		}
		ours := r.next
		r.next++
		if _, taken := r.flows[ours]; !taken {
			r.flows[ours] = &echoFlow{client: client, id: id, dst: dst, at: time.Now()}
			r.ids[key] = ours
			return ours, true
		}
	}
	return 0, false
}

// pingOf is the ping that an answer with the id ours is for, when the
// answer comes from where the ping went.
func (l *Local) pingOf(ours uint16, origin netip.Addr) (echoFlow, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	flow, ok := l.echo.flows[ours]
	if !ok || flow.dst != origin {
		return echoFlow{}, false
	}
	flow.at = time.Now()
	return *flow, true
}

// sweep forgets the pings that are idle.
func (r *echoRelay) sweep() {
	r.swept = time.Now()
	for ours, flow := range r.flows {
		if time.Since(flow.at) >= echoIdle {
			delete(r.flows, ours)
			delete(r.ids, echoKey{flow.client, flow.id, flow.dst})
		}
	}
}

// echoFailed says what went wrong with the socket, at most once in
// failLogEvery: a ping that is lost is lost.
func (l *Local) echoFailed(err error) {
	now := time.Now().UnixNano()
	if last := l.lastEchoFail.Load(); last != 0 && time.Since(time.Unix(0, last)) < failLogEvery {
		return
	}
	l.lastEchoFail.Store(now)
	l.opts.Logf("forward: the pings: %v", err)
}

// closeEcho takes the socket of the relay off, which ends the one that
// reads it.
func (l *Local) closeEcho() {
	l.mu.Lock()
	socket := l.echo.socket
	l.echo.socket = nil
	l.mu.Unlock()
	if socket != nil {
		// It ends the one that reads it. Closing it again is no failure,
		// and neither is a socket that the system took already.
		_ = socket.Close()
	}
}

// isClosed says whether Close was called.
func (l *Local) isClosed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closed
}

// echoOf reads an echo request of ICMP out of a whole packet of IPv4:
// who sends it, where it goes, the id and the sequence
// number of the ping, and what follows the header of ICMP. ok is false
// for what is not one.
func echoOf(packet []byte, want byte) (src, dst netip.Addr, id, seq uint16, payload []byte, ok bool) {
	if len(packet) < 28 || packet[0]>>4 != 4 || packet[9] != protoICMP {
		return
	}
	header := int(packet[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(packet[2:4]))
	if header < 20 || header+8 > len(packet) {
		return
	}
	if total < header+8 || total > len(packet) {
		total = len(packet)
	}
	id, seq, payload, ok = echoMessageOf(packet[header:total], want)
	if !ok {
		return
	}
	return netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20])),
		id, seq, payload, true
}

// echoMessageOf reads an echo message of ICMP: its id, its sequence
// number, and what follows its header. ok is false for what is not an
// echo message of the type wanted.
func echoMessageOf(message []byte, want byte) (id, seq uint16, payload []byte, ok bool) {
	if len(message) < 8 || message[0] != want || message[1] != 0 {
		return
	}
	return binary.BigEndian.Uint16(message[4:6]), binary.BigEndian.Uint16(message[6:8]),
		message[8:], true
}

// ipOf is the address a packet of the socket came from.
func ipOf(from net.Addr) (netip.Addr, bool) {
	a, err := netip.ParseAddr(from.String())
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// echoPacket is the whole packet of IPv4 of an echo message from src to
// dst, with the checksums that the machine checks.
func echoPacket(src, dst netip.Addr, typ byte, id, seq uint16, payload []byte) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[1] = 0x45, 0
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8], packet[9] = 64, protoICMP
	copy(packet[12:16], bytes4(src))
	copy(packet[16:20], bytes4(dst))
	message := packet[20:]
	message[0], message[1] = typ, 0
	binary.BigEndian.PutUint16(message[4:6], id)
	binary.BigEndian.PutUint16(message[6:8], seq)
	copy(message[8:], payload)
	binary.BigEndian.PutUint16(message[2:4], checksumOf(message))
	binary.BigEndian.PutUint16(packet[10:12], checksumOf(packet[:20]))
	return packet
}

// bytes4 is an address of IPv4 as its 4 bytes.
func bytes4(a netip.Addr) []byte {
	v := a.As4()
	return v[:]
}

// checksumOf is the checksum of buf (RFC 1071). What a machine checks
// is that the checksum of a header with its checksum in it is 0xffff.
func checksumOf(buf []byte) uint16 {
	return ^uint16(foldedSum(buf, 0))
}

// foldedSum is the sum of the 16-bit words of buf, folded into 16 bits,
// with initial as what was summed before.
func foldedSum(buf []byte, initial uint32) uint32 {
	sum := initial
	for len(buf) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(buf))
		buf = buf[2:]
	}
	if len(buf) == 1 {
		sum += uint32(buf[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return sum
}
