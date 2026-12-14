package forward

// The refusals of TCP that is being made (refuseRequest). A reset that
// says no to a SYN carries the sequence of that SYN: the stacks of the
// machine take only a reset whose sequence is inside their window, and
// read one of the sequence 0 as no answer, so that the program repeats
// its SYN for the whole budget of its retries (seen on the pair on
// 2026-12-14, Step 1 of part 4: two seconds, and in the run of part 3
// with it). The sequence is read where the SYN is read (toInternet),
// and the reset is built here, as the answer of no route of ICMPv6 is.

import (
	"encoding/binary"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// synKey is a connection that is being made, as what the sequences of its
// SYNs are kept by.
type synKey struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
}

// synsMax is the most sequences of SYNs that are kept. They are kept for
// one moment, from the read of the SYN to the refusal of the connection
// it begins; the map is emptied when it is full, so that it is bounded
// whatever the programs of the machine send.
const synsMax = 1024

// rememberSYN keeps the sequence of a SYN that the stack takes, for the
// refusal of its connection (refuseRequest). It is asked where the SYN is
// read, before the stack is given it, and once more for every SYN that
// is made again: they carry the same sequence.
func (l *Local) rememberSYN(packet []byte) {
	isn, ok := synSequence(packet)
	if !ok {
		return
	}
	src, srcOK := sourceAddressOf(packet)
	dst, _, dstOK := destinationOf(packet)
	if !srcOK || !dstOK {
		return
	}
	off, ok := headerOfTCP(packet)
	if !ok {
		return
	}
	key := synKey{
		src: src.Unmap(), dst: dst.Unmap(),
		srcPort: binary.BigEndian.Uint16(packet[off : off+2]),
		dstPort: binary.BigEndian.Uint16(packet[off+2 : off+4]),
	}
	l.synMu.Lock()
	defer l.synMu.Unlock()
	if l.syns == nil {
		l.syns = map[synKey]uint32{}
	}
	if _, there := l.syns[key]; !there && len(l.syns) >= synsMax {
		l.syns = map[synKey]uint32{}
	}
	l.syns[key] = isn
}

// synSequence is the sequence of a SYN of TCP in packet: true when packet
// is a whole packet of TCP that asks for a connection (a SYN, and no
// ACK), and the sequence is what it says.
func synSequence(packet []byte) (uint32, bool) {
	off, ok := headerOfTCP(packet)
	if !ok {
		return 0, false
	}
	if len(packet) < off+14 {
		return 0, false
	}
	flags := packet[off+13]
	if flags&flagSYN == 0 || flags&flagACK != 0 {
		return 0, false
	}
	return binary.BigEndian.Uint32(packet[off+4 : off+8]), true
}

// headerOfTCP is where the header of TCP starts in an IP packet: after
// the header of IP, and of no other. An IPv4 packet with options is not
// refused: its connection is, with the reset of Complete(true).
func headerOfTCP(packet []byte) (int, bool) {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		off := int(packet[0]&0xf) * 4
		if off < 20 || len(packet) < off+20 || packet[9] != protoTCP {
			return 0, false
		}
		return off, true
	case len(packet) >= 40 && packet[0]>>4 == 6:
		if packet[6] != protoTCP {
			return 0, false
		}
		return 40, true
	}
	return 0, false
}

// refuse says no to the connection of id, with a reset built from the
// sequence of its SYN (rememberSYN). It says whether the reset was built
// and given to the adapter: one whose SYN is not known, or that cannot be
// built, is refused by the caller as Complete(true) says it.
func (l *Local) refuse(id stack.TransportEndpointID) bool {
	src, srcOK := addrPort(id.LocalAddress, id.LocalPort)
	dst, dstOK := addrPort(id.RemoteAddress, id.RemotePort)
	if !srcOK || !dstOK {
		return false
	}
	key := synKey{src: dst.Addr().Unmap(), dst: src.Addr().Unmap(),
		srcPort: dst.Port(), dstPort: src.Port()}
	l.synMu.Lock()
	isn, ok := l.syns[key]
	if ok {
		delete(l.syns, key)
	}
	l.synMu.Unlock()
	if !ok {
		return false
	}
	// The reset answers the SYN: its acknowledgement is one past the
	// sequence of the SYN, and its own sequence is the same, inside the
	// window the peer holds for the answer (RFC 793, the reset for a
	// connection that does not exist, with the sequence the peers of
	// BSD expect).
	answer := isn + 1
	l.give(resetOf(src, dst, answer))
	return true
}

// resetOf is a packet of TCP that says no: a reset with its
// acknowledgement, from src to dst. It is as the stacks build them when
// they refuse a connection of their own.
func resetOf(src, dst netip.AddrPort, answer uint32) []byte {
	const (
		headIP4 = 20
		headIP6 = 40
		headTCP = 20
	)
	if src.Addr().Is4() && dst.Addr().Is4() {
		packet := make([]byte, headIP4+headTCP)
		ip := packet[:headIP4]
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], headIP4+headTCP)
		ip[8] = hopLimit
		ip[9] = protoTCP
		from, to := src.Addr().As4(), dst.Addr().As4()
		copy(ip[12:16], from[:])
		copy(ip[16:20], to[:])
		binary.BigEndian.PutUint16(ip[10:12], checksumOf(ip))
		segmentOfReset(packet[headIP4:], src.Port(), dst.Port(), answer)
		binary.BigEndian.PutUint16(packet[headIP4+16:headIP4+18],
			checksumOf(append(header4OfChecksum(src.Addr(), dst.Addr(),
				protoTCP, headTCP), packet[headIP4:]...)))
		return packet
	}
	packet := make([]byte, headIP6+headTCP)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], headTCP)
	packet[6] = protoTCP
	packet[7] = hopLimit
	from, to := src.Addr().As16(), dst.Addr().As16()
	copy(packet[8:24], from[:])
	copy(packet[24:40], to[:])
	segmentOfReset(packet[headIP6:], src.Port(), dst.Port(), answer)
	binary.BigEndian.PutUint16(packet[headIP6+16:headIP6+18],
		checksumOf(append(header6OfChecksum(src.Addr(), dst.Addr(),
			protoTCP, headTCP), packet[headIP6:]...)))
	return packet
}

// segmentOfReset is the header of TCP of a reset: from the port of the
// stack to the port of the machine, of the sequence and with the
// acknowledgement of the SYN it answers, and nothing more.
func segmentOfReset(segment []byte, srcPort, dstPort uint16, answer uint32) {
	binary.BigEndian.PutUint16(segment[0:2], srcPort)
	binary.BigEndian.PutUint16(segment[2:4], dstPort)
	binary.BigEndian.PutUint32(segment[4:8], answer)
	binary.BigEndian.PutUint32(segment[8:12], answer)
	segment[12] = 5 << 4
	segment[13] = flagRST | flagACK
}

// sourceAddressOf is where the packet says it comes from, as destinationOf
// is where it goes to.
func sourceAddressOf(packet []byte) (src netip.Addr, ok bool) {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(packet[12:16])), true
	case len(packet) >= 40 && packet[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(packet[8:24])), true
	}
	return netip.Addr{}, false
}

// header4OfChecksum is what a checksum of TCP of IPv4 is made over: the
// two addresses, the protocol and the length of what follows (RFC 793).
func header4OfChecksum(src, dst netip.Addr, protocol byte, length int) []byte {
	b := make([]byte, 12)
	from, to := src.As4(), dst.As4()
	copy(b[0:4], from[:])
	copy(b[4:8], to[:])
	b[9] = protocol
	binary.BigEndian.PutUint16(b[10:12], uint16(length))
	return b
}

// The flags of TCP that the read of a SYN and the building of a reset
// need.
const (
	flagSYN = 0x02
	flagRST = 0x04
	flagACK = 0x10
)

// protoTCP is TCP in the field of the protocol of a packet of IPv4, and
// in the next header of one of IPv6.
const protoTCP = 6
