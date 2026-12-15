package forward

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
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
	// asking says that the question of the flow waits: the repeats of its
	// request are dropped, and the request is not sent on yet (part 3,
	// section 4.5). It is asked from a goroutine of the relay, so that
	// the read of the adapter waits for nothing.
	asking bool
	// waiting says that the flow holds a place of the pings that wait.
	waiting bool
	// canceled says that the connection was closed by who decided: the
	// requests and the answers of the flow are dropped from here on.
	canceled bool
	// answered says that the question of the flow was answered, and ended
	// that the engine was told that the connection ended. The end is said
	// once, and after the answer: one that ended while it was asked about
	// would be noted as open by the answer that comes after (takeEnded).
	answered bool
	ended    bool
	// q is the question of the flow. ID is 0 for a stack that decides of
	// nothing.
	q Question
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
//
// The question of a new flow is asked here (part 3, section 4.1). A
// bounded question is asked in this turn: it is answered from the lists
// and the default alone, and answers at once. One that waits for a
// program is asked from a goroutine of the relay, and the request is kept
// until the answer is there; the repeats of the request are dropped while
// it waits.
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
	// The buffer of the adapter is used again: what the request carried is
	// kept for the question and for the send.
	kept := slices.Clone(payload)
	ours, flow, fresh := l.rememberEcho(client, id, dst)
	if flow == nil {
		return // no room: this ping is dropped
	}
	if !fresh {
		// The flow is decided already, or its question waits: a repeat is
		// dropped while it does.
		l.mu.Lock()
		busy := flow.asking || flow.canceled
		l.mu.Unlock()
		if busy {
			return
		}
		l.sendEcho(socket, flow, ours, seq, kept)
		return
	}
	if l.opts.Decide == nil {
		l.sendEcho(socket, flow, ours, seq, kept)
		return
	}
	if flow.q.Bounded {
		// Answered at once, in this turn (Question.Bounded): the lists and
		// the default are asked, and no program.
		answer := l.opts.Decide(flow.q)
		l.echoDecided(flow, answer)
		if answer.action() == ActionAccept {
			l.sendEcho(socket, flow, ours, seq, kept)
		}
		return
	}
	q := flow.q
	// The goroutine is counted with the workers, so that Close waits for
	// a decision that is still being made (R-Fixing-09).
	l.workers.Add(1)
	go func() {
		defer l.workers.Done()
		answer := l.opts.Decide(q)
		l.echoDecided(flow, answer)
		if answer.action() == ActionAccept && !l.echoCanceled(flow) {
			l.sendEcho(l.echoSocketIfOpen(), flow, ours, seq, kept)
		}
	}()
}

// sendEcho sends a request of a flow on, with the id the stack uses for
// it. The flow must not be asking any more, and must not be canceled.
func (l *Local) sendEcho(socket net.PacketConn, flow *echoFlow, ours uint16,
	seq uint16, payload []byte) {
	if socket == nil || l.echoCanceled(flow) {
		return
	}
	message := make([]byte, 8+len(payload))
	message[0] = echoRequest
	binary.BigEndian.PutUint16(message[4:6], ours)
	binary.BigEndian.PutUint16(message[6:8], seq)
	copy(message[8:], payload)
	binary.BigEndian.PutUint16(message[2:4], checksumOf(message))
	if _, err := socket.WriteTo(message, &net.IPAddr{IP: net.IP(bytes4(flow.dst))}); err != nil && !l.isClosed() {
		l.echoFailed(err)
	}
}

// echoCanceled says whether the flow was closed by who decided.
func (l *Local) echoCanceled(flow *echoFlow) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return flow.canceled
}

// echoDecided is what was decided of the flow, where the answer is there:
// the repeats of its request go on from here, or nothing of it does.
func (l *Local) echoDecided(flow *echoFlow, answer Answer) {
	allow := answer.action() == ActionAccept
	l.mu.Lock()
	if flow.waiting {
		flow.waiting = false
		l.waitingEcho--
	}
	flow.asking, flow.answered = false, true
	if flow.canceled {
		// The connection was closed while the answer was on its way: what
		// comes late says nothing.
		allow = false
	}
	if !allow {
		flow.canceled = true
	}
	l.mu.Unlock()
	if !allow {
		l.echoEnded(flow)
	}
}

// echoEnded says the engine that the connection of the flow ended
// (takeEnded).
func (l *Local) echoEnded(flow *echoFlow) {
	l.mu.Lock()
	q, say := l.takeEnded(flow)
	l.mu.Unlock()
	if say {
		l.sayEnded(q)
	}
}

// echoSocketIfOpen is the socket of the relay, when it is open. The
// goroutine of a question uses it, for the socket may have been closed
// while the answer waited.
func (l *Local) echoSocketIfOpen() net.PacketConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.echo.socket
}

// cancelEcho closes the flow for who decided: its requests and its answers
// are dropped from here on, and the engine is told that it ended: at once,
// or when the question that still waits is answered (echoDecided).
func (l *Local) cancelEcho(flow *echoFlow) {
	l.mu.Lock()
	if flow.canceled {
		l.mu.Unlock()
		return
	}
	flow.canceled = true
	if flow.waiting {
		flow.waiting = false
		l.waitingEcho--
	}
	l.mu.Unlock()
	l.echoEnded(flow)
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
// already, or a new one. flow is nil when there is no room for a ping, and
// fresh says whether the flow is a new one, whose question is to be asked.
// A new flow takes its question, and a place of the pings that wait when
// there is one: without one, the question is asked bounded (Question.
// Bounded), and is answered at once.
func (l *Local) rememberEcho(client netip.Addr, id uint16, dst netip.Addr) (ours uint16, flow *echoFlow, fresh bool) {
	l.mu.Lock()
	var said []Question
	r := &l.echo
	if r.flows == nil {
		r.flows = map[uint16]*echoFlow{}
		r.ids = map[echoKey]uint16{}
	}
	for _, gone := range r.sweep() {
		if q, said2 := l.takeEnded(gone); said2 {
			said = append(said, q)
		}
	}
	key := echoKey{client, id, dst}
	if ours, ok := r.ids[key]; ok {
		flow := r.flows[ours]
		flow.at = time.Now()
		l.mu.Unlock()
		for _, q := range said {
			l.sayEnded(q)
		}
		return ours, flow, false
	}
	if len(r.flows) >= maxEchoFlows {
		l.mu.Unlock()
		for _, q := range said {
			l.sayEnded(q)
		}
		return 0, nil, false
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
			flow := &echoFlow{client: client, id: id, dst: dst, at: time.Now()}
			if l.opts.Decide != nil {
				flow.asking = true
				// The number is of the allocator of the connections, and
				// not the id of the wire: both name a question to the
				// engine, and two questions of one number are one too
				// many (R-Fixing-07). It is kept with the flow, so that
				// the end is of the question that was asked (R-Fixing-20).
				flow.q = Question{
					ID:    l.ids.new(),
					Proto: ProtoICMP,
					Src:   client, SrcPort: 0,
					Dst: dst, DstPort: 0,
					Done: l.ctx.Done(),
				}
				// At most 16 pings wait (section 4.5). Without a place,
				// the question is asked bounded, and is answered at once.
				if l.waitingEcho < maxWaitingEcho {
					l.waitingEcho++
					flow.waiting = true
				} else {
					flow.q.Bounded = true
				}
				flow.q.Cancel = func() { l.cancelEcho(flow) }
			}
			r.flows[ours] = flow
			r.ids[key] = ours
			l.mu.Unlock()
			for _, q := range said {
				l.sayEnded(q)
			}
			return ours, flow, true
		}
	}
	l.mu.Unlock()
	for _, q := range said {
		l.sayEnded(q)
	}
	return 0, nil, false
}

// takeEnded says that a flow ended, and gives its question for the engine to
// be told. The second is false when the engine is to be told nothing: it was
// told already, the flow had no question, or the question still waits for
// its answer. The flow takes nothing from here on, so the one who is
// answered says the end then (echoDecided). The mutex is held.
func (l *Local) takeEnded(flow *echoFlow) (Question, bool) {
	flow.canceled = true
	if flow.waiting {
		flow.waiting = false
		l.waitingEcho--
	}
	if flow.q.ID == 0 || !flow.answered || flow.ended {
		return Question{}, false
	}
	flow.ended = true
	return flow.q, true
}

// pingOf is the ping that an answer with the id ours is for, when the
// answer comes from where the ping went. A flow that was closed by who
// decided, or whose request was not sent on yet, takes nothing.
func (l *Local) pingOf(ours uint16, origin netip.Addr) (echoFlow, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	flow, ok := l.echo.flows[ours]
	if !ok || flow.dst != origin || flow.canceled || flow.asking {
		return echoFlow{}, false
	}
	flow.at = time.Now()
	return *flow, true
}

// sweep forgets the pings that are idle, and gives them back, so that the
// one who holds the mutex says the engine of those that had a question.
// The mutex is held.
func (r *echoRelay) sweep() []*echoFlow {
	r.swept = time.Now()
	var gone []*echoFlow
	for ours, flow := range r.flows {
		if time.Since(flow.at) >= echoIdle {
			delete(r.flows, ours)
			delete(r.ids, echoKey{flow.client, flow.id, flow.dst})
			gone = append(gone, flow)
		}
	}
	return gone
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

// endEchoes forgets every ping, and says the engine of each that had a
// question that it ended, for Close: the end is said for every question that
// was asked (Options.Ended). It is asked when no worker runs any more, so
// that no answer comes after the end.
func (l *Local) endEchoes() {
	l.mu.Lock()
	var said []Question
	for _, flow := range l.echo.flows {
		if q, say := l.takeEnded(flow); say {
			said = append(said, q)
		}
	}
	l.echo.flows, l.echo.ids = nil, nil
	l.mu.Unlock()
	for _, q := range said {
		l.sayEnded(q)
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
