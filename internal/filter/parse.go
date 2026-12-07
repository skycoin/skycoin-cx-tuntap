package filter

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
)

// The lengths of the headers, in bytes (RFC 791, RFC 8200, RFC 9293,
// RFC 768, RFC 792).
const (
	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
	tcpHeaderLen  = 20
	udpHeaderLen  = 8
	icmpHeaderLen = 4
	icmpEchoLen   = 8 // an echo request and an echo reply, with identifier and sequence number

	ipv6FragHeaderLen = 8
)

// The protocols above IP, with the numbers the IANA assigns them.
const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoESP    = 50
	protoICMPv6 = 58
)

// The extension headers of IPv6 that Parse walks over, and how each says
// its length (RFC 8200, section 4; RFC 4302).
const (
	protoHopByHop   = 0  // in blocks of 8 bytes
	protoRouting    = 43 // in blocks of 8 bytes
	protoFragment   = 44 // always 8 bytes
	protoAH         = 51 // the Authentication Header, in words of 4 bytes
	protoDestOpts   = 60 // in blocks of 8 bytes
	protoNoNextHead = 59 // nothing follows
)

// The types of ICMP that carry an identifier: the echo, which is a ping.
const (
	icmpEchoRequest   uint8 = 8
	icmpEchoReply     uint8 = 0
	icmpv6EchoRequest uint8 = 128
	icmpv6EchoReply   uint8 = 129
)

// The errors of Parse. They are values, so that a packet that cannot be
// parsed costs no allocation: a flood of them must not use up the memory
// of the server.
var (
	// ErrNotIP says that the packet is no IP packet: it is shorter than
	// an IP header, or its version is neither 4 nor 6.
	ErrNotIP = errors.New("the packet is not IP")
	// ErrTruncated says that the packet is shorter than its own header
	// says: what came is not the whole packet.
	ErrTruncated = errors.New("the packet is shorter than its IP header says")
	// ErrMalformed says that a header cannot be parsed: an IPv4 header
	// below 20 bytes, a total length below the header, a transport header
	// that is not whole in the packet, or a chain of extension headers of
	// IPv6 that does not fit in it.
	ErrMalformed = errors.New("a header of the packet cannot be parsed")
)

// Packet is what the filter reads of one IP packet (playbook, M3): what
// the lists need for a verdict, the addresses, and what the connection
// table shows.
type Packet struct {
	// Src is where the packet says it comes from, and Dst where it goes
	// to. An address in the IPv6 form of an IPv4 address (::ffff:10.0.0.1)
	// is read as the IPv4 address: Src and Dst are then the address that
	// a rule is written with.
	Src, Dst netip.Addr
	// Proto is the protocol above IP, with its number of the IANA: 6 for
	// TCP, 17 for UDP, 1 for ICMP and 58 for ICMPv6.
	Proto uint8
	// SrcPort and DstPort are the ports of TCP and of UDP. They are 0 for
	// every other protocol, and for a fragment that is not the first one.
	SrcPort, DstPort uint16
	// ICMPType and ICMPCode are the type and the code of ICMP and of
	// ICMPv6. They are 0 for every other protocol.
	ICMPType, ICMPCode uint8
	// Fragment says that the packet is a fragment of a datagram and not
	// the first one. The addresses are in every fragment, and the
	// transport header only in the first.
	Fragment bool
	// Length is the length of the IP packet as its header says it, in
	// bytes. What comes after it in the buffer is not part of the packet.
	Length int
}

// Parse reads the IP header of b, and the transport header after it,
// into p (playbook, M3). It reads inside b and nowhere else, and it
// gives an error for every packet that cannot be parsed: the filter drops
// those.
//
// The checksums are not checked. The system that sent the packet made
// them, and the system that gets it looks at them: nothing is gained by
// doing it twice in the middle.
func (p *Packet) Parse(b []byte) error {
	*p = Packet{} // p can be used for many packets
	if len(b) < ipv4HeaderLen {
		return ErrNotIP
	}
	switch b[0] >> 4 {
	case 4:
		return p.parse4(b)
	case 6:
		return p.parse6(b)
	}
	return ErrNotIP
}

// parse4 reads an IPv4 packet (RFC 791).
func (p *Packet) parse4(b []byte) error {
	headerLen := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	switch {
	case headerLen < ipv4HeaderLen:
		return ErrMalformed
	case total < headerLen:
		// This says so for a total length of zero too.
		return ErrMalformed
	case len(b) < total:
		return ErrTruncated
	}
	p.Src = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	p.Dst = netip.AddrFrom4([4]byte{b[16], b[17], b[18], b[19]})
	p.Proto, p.Length = b[9], total

	// The offset of the fragment is in blocks of 8 bytes. One that is not
	// the first has no transport header.
	if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		p.Fragment = true
		return nil
	}
	return p.parseTransport(b[headerLen:total], false)
}

// parse6 reads an IPv6 packet (RFC 8200) and walks its extension headers
// up to the transport header.
//
// Every step checks that a header is whole inside the packet before it is
// read. So the walk reads nothing outside the packet, and it cannot go on
// forever: each header is at least 8 bytes long, and the packet is at
// most 65575.
func (p *Packet) parse6(b []byte) error {
	if len(b) < ipv6HeaderLen {
		return ErrNotIP
	}
	total := ipv6HeaderLen + int(binary.BigEndian.Uint16(b[4:6]))
	if len(b) < total {
		return ErrTruncated
	}
	var src, dst [16]byte
	copy(src[:], b[8:24])
	copy(dst[:], b[24:40])
	p.Src, p.Dst = netip.AddrFrom16(src).Unmap(), netip.AddrFrom16(dst).Unmap()
	p.Length = total

	next, offset := b[6], ipv6HeaderLen
	for {
		switch next {
		case protoHopByHop, protoRouting, protoDestOpts:
			// These say their length in blocks of 8 bytes, not counting
			// the first.
			if offset+2 > total {
				return ErrMalformed
			}
			next = b[offset]
			offset += (int(b[offset+1]) + 1) * 8
			if offset > total {
				return ErrMalformed
			}
		case protoAH:
			// The Authentication Header says its length in words of 4
			// bytes, not counting the first two.
			if offset+2 > total {
				return ErrMalformed
			}
			next = b[offset]
			offset += (int(b[offset+1]) + 2) * 4
			if offset > total {
				return ErrMalformed
			}
		case protoFragment:
			if offset+ipv6FragHeaderLen > total {
				return ErrMalformed
			}
			next = b[offset]
			// The offset of the fragment is the first 13 bits of the
			// third and the fourth byte.
			first := binary.BigEndian.Uint16(b[offset+2:offset+4])>>3 == 0
			offset += ipv6FragHeaderLen
			if !first {
				p.Proto, p.Fragment = next, true
				return nil
			}
		case protoICMPv6, protoTCP, protoUDP:
			p.Proto = next
			return p.parseTransport(b[offset:total], true)
		default:
			// No Next Header, ESP, or a protocol that is not looked into:
			// the verdict is by the address all the same.
			p.Proto = next
			return nil
		}
	}
}

// parseTransport reads the header of TCP, of UDP or of ICMP. sub is the
// packet from that header on, to the end that the IP header names. ipv6
// says whether IP is IPv6, which tells ICMPv6 from ICMP.
func (p *Packet) parseTransport(sub []byte, ipv6 bool) error {
	switch {
	case p.Proto == protoTCP:
		if len(sub) < tcpHeaderLen {
			return ErrMalformed
		}
	case p.Proto == protoUDP:
		if len(sub) < udpHeaderLen {
			return ErrMalformed
		}
	case p.Proto == protoICMP || (ipv6 && p.Proto == protoICMPv6):
		if len(sub) < icmpHeaderLen {
			return ErrMalformed
		}
		p.ICMPType, p.ICMPCode = sub[0], sub[1]
		// An echo request and an echo reply carry an identifier and a
		// sequence number after the four bytes that every message has.
		request, reply := icmpEchoRequest, icmpEchoReply
		if ipv6 {
			request, reply = icmpv6EchoRequest, icmpv6EchoReply
		}
		if (p.ICMPType == request || p.ICMPType == reply) && len(sub) < icmpEchoLen {
			return ErrMalformed
		}
	default:
		// A protocol that is not looked into.
	}
	if p.Proto == protoTCP || p.Proto == protoUDP {
		p.SrcPort = binary.BigEndian.Uint16(sub[0:2])
		p.DstPort = binary.BigEndian.Uint16(sub[2:4])
	}
	return nil
}

// ProtocolName is how a protocol is said, in the connection table and in
// the API: "tcp", "udp", "icmp" and "icmpv6", and for any other protocol
// its number.
func ProtocolName(proto uint8) string {
	switch proto {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	case protoICMP:
		return "icmp"
	case protoICMPv6:
		return "icmpv6"
	}
	return strconv.Itoa(int(proto))
}
