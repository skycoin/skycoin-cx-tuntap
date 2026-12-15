package filter

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun/tuntest"
)

// The tests of the parser. The packets are made here byte for byte, as
// RFC 791, RFC 8200, RFC 9293, RFC 768 and RFC 792 write them, except
// the first: it is the ping of WireGuard's own tests.

// The addresses of the tests.
const (
	src4, dst4 = "10.10.0.2", "10.10.0.1"
	src6, dst6 = "fd00::2", "fd00::1"
)

// ip4 is an IPv4 packet from src to dst with the protocol proto and the
// payload after the header. Each of opts changes the packet after it is
// made.
func ip4(src, dst string, proto byte, payload []byte,
	opts ...func([]byte)) []byte {
	pkt := make([]byte, ipv4HeaderLen+len(payload))
	h := pkt
	h[0] = 4<<4 | 5
	binary.BigEndian.PutUint16(h[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(h[6:8], 0x4000) // do not fragment
	h[8], h[9] = 64, proto
	copy(h[12:], netip.MustParseAddr(src).AsSlice())
	copy(h[16:], netip.MustParseAddr(dst).AsSlice())
	copy(pkt[ipv4HeaderLen:], payload)
	for _, opt := range opts {
		opt(pkt)
	}
	return pkt
}

// ip4WithOptions is an IPv4 packet with options after its header.
func ip4WithOptions(src, dst string, options []byte, proto byte,
	payload []byte) []byte {
	headerLen := ipv4HeaderLen + len(options)
	pkt := make([]byte, headerLen+len(payload))
	pkt[0] = 4<<4 | byte(headerLen/4)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8], pkt[9] = 64, proto
	copy(pkt[12:], netip.MustParseAddr(src).AsSlice())
	copy(pkt[16:], netip.MustParseAddr(dst).AsSlice())
	copy(pkt[ipv4HeaderLen:], options)
	copy(pkt[headerLen:], payload)
	return pkt
}

// tcp is the header of a TCP segment, without options.
func tcp(sport, dport uint16) []byte {
	h := make([]byte, tcpHeaderLen)
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	h[12] = 5 << 4
	return h
}

// udp is a UDP datagram with length bytes after its header.
func udp(sport, dport uint16, length int) []byte {
	h := make([]byte, udpHeaderLen+length)
	binary.BigEndian.PutUint16(h[0:2], sport)
	binary.BigEndian.PutUint16(h[2:4], dport)
	binary.BigEndian.PutUint16(h[4:6], uint16(udpHeaderLen+length))
	return h
}

// icmp4 is a message of ICMP: type, code, and for an echo the identifier
// and the sequence number.
func icmp4(typ, code byte, id, seq uint16) []byte {
	h := make([]byte, icmpEchoLen)
	h[0], h[1] = typ, code
	binary.BigEndian.PutUint16(h[4:6], id)
	binary.BigEndian.PutUint16(h[6:8], seq)
	return h
}

// ip6 is an IPv6 packet from src to dst. next is the protocol or the
// extension header that follows, and payload is what follows.
func ip6(src, dst string, next byte, payload []byte) []byte {
	pkt := make([]byte, ipv6HeaderLen+len(payload))
	pkt[0] = 6 << 4
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6], pkt[7] = next, 64
	copy(pkt[8:24], netip.MustParseAddr(src).AsSlice())
	copy(pkt[24:40], netip.MustParseAddr(dst).AsSlice())
	copy(pkt[ipv6HeaderLen:], payload)
	return pkt
}

// ext8 is an extension header of IPv6 that says its length in blocks of
// 8 bytes, not counting the first: hop-by-hop options, routing or
// destination options. size is a multiple of 8, and 8 at the least.
func ext8(next byte, size int) []byte {
	h := make([]byte, size)
	h[0], h[1] = next, byte(size/8-1)
	return h
}

// ah is the Authentication Header of IPv6, size bytes long: a multiple
// of 4, and 12 at the least.
func ah(next byte, size int) []byte {
	h := make([]byte, size)
	h[0], h[1] = next, byte(size/4-2)
	return h
}

// withLength is the extension header h with another byte of length: the
// one it has says more than the header is long.
func withLength(h []byte, length byte) []byte {
	h[1] = length
	return h
}

// concat is its arguments one after the other.
func concat(parts ...[]byte) []byte {
	var all []byte
	for _, part := range parts {
		all = append(all, part...)
	}
	return all
}

// frag6 is the Fragment header of IPv6. offset is in blocks of 8 bytes.
func frag6(next byte, offset int, more bool) []byte {
	h := make([]byte, ipv6FragHeaderLen)
	h[0] = next
	f := uint16(offset) << 3 // the M flag is the last bit of these 16
	if more {
		f |= 1
	}
	binary.BigEndian.PutUint16(h[2:4], f)
	return h
}

// addr keeps the tables of the tests short.
func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// tcp4 and udp6 are two whole packets that many tests start from.
func tcp4() []byte {
	return ip4(src4, dst4, protoTCP, tcp(51000, 5201))
}

func udp6() []byte {
	return ip6(src6, dst6, protoUDP, udp(51000, 53, 40))
}

func TestParseReadsIPv4(t *testing.T) {
	tests := []struct {
		name string
		pkt  []byte
		want Packet
	}{
		{"an echo request, the ping of WireGuard's tests", tuntest.Ping(
			addr("10.0.0.1"), addr("10.0.0.2")),
			Packet{Src: addr("10.0.0.2"), Dst: addr("10.0.0.1"),
				Proto: protoICMP, ICMPType: icmpEchoRequest, Length: 32}},
		{"TCP", ip4(src4, dst4, protoTCP, tcp(51000, 5201)),
			Packet{Src: addr(src4), Dst: addr(dst4), Proto: protoTCP,
				SrcPort: 51000, DstPort: 5201, Length: 40}},
		{"UDP", ip4(src4, dst4, protoUDP, udp(51000, 53, 40)),
			Packet{Src: addr(src4), Dst: addr(dst4), Proto: protoUDP,
				SrcPort: 51000, DstPort: 53, Length: 68}},
		{"an ICMP message that is no echo, with its type and its code",
			ip4(dst4, src4, protoICMP, icmp4(3, 1, 0, 0)),
			Packet{Src: addr(dst4), Dst: addr(src4), Proto: protoICMP,
				ICMPType: 3, ICMPCode: 1, Length: 28}},
		{"a protocol that is not looked into (GRE)",
			ip4(src4, dst4, 47, []byte{0, 0, 8, 0, 1, 2, 3, 4}),
			Packet{Src: addr(src4), Dst: addr(dst4), Proto: 47, Length: 28}},
		{"a protocol that is not looked into, with nothing after the header",
			ip4(src4, dst4, 47, nil),
			Packet{Src: addr(src4), Dst: addr(dst4), Proto: 47, Length: 20}},
		{"options after the header",
			ip4WithOptions(src4, dst4, []byte{0x01, 0x01, 0x01, 0x00}, protoTCP,
				tcp(51000, 5201)),
			Packet{Src: addr(src4), Dst: addr(dst4), Proto: protoTCP,
				SrcPort: 51000, DstPort: 5201, Length: 44}},
		{"bytes after the packet, which are not part of it",
			append(ip4(src4, dst4, protoTCP, tcp(1, 2)), 0, 0, 0, 0),
			Packet{Src: addr(src4), Dst: addr(dst4), Proto: protoTCP,
				SrcPort: 1, DstPort: 2, Length: 40}},
		{"the first fragment of a TCP segment: it has the header",
			ip4(src4, dst4, protoTCP, tcp(51000, 5201),
				func(p []byte) { binary.BigEndian.PutUint16(p[6:8], 0x2000) }),
			Packet{Src: addr(src4), Dst: addr(dst4), Proto: protoTCP,
				SrcPort: 51000, DstPort: 5201, Length: 40}},
		{"a fragment that is not the first: no transport header",
			ip4(src4, dst4, protoUDP, []byte{1, 2, 3, 4, 5, 6, 7, 8},
				func(p []byte) { binary.BigEndian.PutUint16(p[6:8], 185<<3|1) }),
			Packet{Src: addr(src4), Dst: addr(dst4), Proto: protoUDP,
				Fragment: true, Length: 28}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p Packet
			if err := p.Parse(tt.pkt); err != nil {
				t.Fatalf("Parse gave %v", err)
			}
			if p != tt.want {
				t.Errorf("Parse read\n got %+v\nwant %+v", p, tt.want)
			}
		})
	}
}

func TestParseReadsIPv6(t *testing.T) {
	tests := []struct {
		name string
		pkt  []byte
		want Packet
	}{
		{"TCP", ip6(src6, dst6, protoTCP, tcp(51000, 5201)),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoTCP,
				SrcPort: 51000, DstPort: 5201, Length: 60}},
		{"UDP", udp6(),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoUDP,
				SrcPort: 51000, DstPort: 53, Length: 88}},
		{"an echo request of ICMPv6",
			ip6(src6, dst6, protoICMPv6, icmp4(icmpv6EchoRequest, 0, 1, 2)),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoICMPv6,
				ICMPType: icmpv6EchoRequest, Length: 48}},
		{"a hop-by-hop header, then UDP",
			ip6(src6, dst6, protoHopByHop, append(ext8(protoUDP, 16), udp(51000, 53, 0)...)),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoUDP,
				SrcPort: 51000, DstPort: 53, Length: 64}},
		{"a routing header and destination options, then TCP",
			ip6(src6, dst6, protoRouting,
				concat(ext8(protoDestOpts, 8), ext8(protoTCP, 8), tcp(1, 2))),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoTCP,
				SrcPort: 1, DstPort: 2, Length: 76}},
		{"the Authentication Header, then TCP",
			ip6(src6, dst6, protoAH, append(ah(protoTCP, 12), tcp(1, 2)...)),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoTCP,
				SrcPort: 1, DstPort: 2, Length: 72}},
		{"the Fragment header of the first fragment, then UDP",
			ip6(src6, dst6, protoFragment,
				append(frag6(protoUDP, 0, true), udp(51000, 53, 0)...)),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoUDP,
				SrcPort: 51000, DstPort: 53, Length: 56}},
		{"the Fragment header of one that is not the first",
			ip6(src6, dst6, protoFragment, append(frag6(protoUDP, 185, true), make([]byte, 100)...)),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoUDP,
				Fragment: true, Length: 148}},
		{"ESP: it is not looked into",
			ip6(src6, dst6, protoESP, make([]byte, 40)),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoESP, Length: 80}},
		{"No Next Header: an empty packet",
			ip6(src6, dst6, protoNoNextHead, nil),
			Packet{Src: addr(src6), Dst: addr(dst6), Proto: protoNoNextHead, Length: 40}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p Packet
			if err := p.Parse(tt.pkt); err != nil {
				t.Fatalf("Parse gave %v", err)
			}
			if p != tt.want {
				t.Errorf("Parse read\n got %+v\nwant %+v", p, tt.want)
			}
		})
	}
}

// TestParseReadsAnAddressInIPv6FormAsIPv4: ::ffff:10.0.0.1 is 10.0.0.1.
// So a rule for 10.0.0.1 matches the packet, in whichever form the
// address comes.
func TestParseReadsAnAddressInIPv6FormAsIPv4(t *testing.T) {
	var p Packet
	err := p.Parse(ip6("::ffff:10.10.0.2", "::ffff:10.10.0.1", protoTCP, tcp(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Packet{Src: addr(src4), Dst: addr(dst4), Proto: protoTCP,
		SrcPort: 1, DstPort: 2, Length: 60}); p != want {
		t.Errorf("Parse read %+v, want %+v", p, want)
	}

	// A message of ICMPv6 in a packet of IPv6 is read as one, whatever
	// its addresses look like. The fuzzing found this case
	// (testdata/fuzz/FuzzParse): a packet of this form was taken for
	// one that cannot be, since its source looks like IPv4.
	pkt := ip6("::ffff:10.10.0.2", "::ffff:10.10.0.1", protoICMPv6,
		icmp4(icmpv6EchoRequest, 0, 1, 1))
	p = Packet{}
	if err := p.Parse(pkt); err != nil {
		t.Fatal(err)
	}
	if want := (Packet{Src: addr(src4), Dst: addr(dst4), Proto: protoICMPv6,
		ICMPType: icmpv6EchoRequest, Length: 48}); p != want {
		t.Errorf("Parse read %+v, want %+v", p, want)
	}
	if !sound(pkt, &p) {
		t.Errorf("what Parse read is sound, and the fuzz test would say it is not:\n%+v", p)
	}
}

func TestParseRefusesWhatCannotBeParsed(t *testing.T) {
	setTotal := func(n int) func([]byte) {
		return func(p []byte) { binary.BigEndian.PutUint16(p[2:4], uint16(n)) }
	}
	tests := []struct {
		name string
		pkt  []byte
		want error
	}{
		{"nothing", nil, ErrNotIP},
		{"shorter than an IP header", tcp4()[:19], ErrNotIP},
		{"IPv4 shorter than its header says", tcp4()[:30], ErrTruncated},
		{"a version that is neither 4 nor 6",
			ip4(src4, dst4, protoTCP, tcp(1, 2), func(p []byte) { p[0] = 5 << 4 }),
			ErrNotIP},
		{"an IPv4 header below 20 bytes",
			ip4(src4, dst4, protoTCP, tcp(1, 2), func(p []byte) { p[0] = 4<<4 | 4 }),
			ErrMalformed},
		{"an IPv4 header longer than the packet",
			ip4(src4, dst4, protoTCP, tcp(1, 2), func(p []byte) { p[0] = 4<<4 | 15 }),
			ErrMalformed},
		{"an IPv4 total length of zero", ip4(src4, dst4, protoTCP, tcp(1, 2), setTotal(0)),
			ErrMalformed},
		{"an IPv4 total length below the header",
			ip4(src4, dst4, protoTCP, tcp(1, 2), setTotal(19)), ErrMalformed},
		{"a TCP header that is not whole in an IPv4 packet",
			ip4(src4, dst4, protoTCP, tcp(1, 2)[:19]), ErrMalformed},
		{"a UDP header that is not whole in an IPv4 packet",
			ip4(src4, dst4, protoUDP, udp(1, 2, 0)[:7]), ErrMalformed},
		{"an ICMP message below four bytes",
			ip4(src4, dst4, protoICMP, icmp4(3, 1, 0, 0)[:3]), ErrMalformed},
		{"an echo below eight bytes",
			ip4(src4, dst4, protoICMP, icmp4(icmpEchoRequest, 0, 1, 2)[:7]),
			ErrMalformed},
		{"the first fragment of a TCP segment without its whole header",
			ip4(src4, dst4, protoTCP, tcp(1, 2)[:10],
				func(p []byte) { binary.BigEndian.PutUint16(p[6:8], 0x2000) }),
			ErrMalformed},
		{"an echo with four bytes only",
			ip4(src4, dst4, protoICMP, icmp4(icmpEchoRequest, 0, 1, 2)[:4]),
			ErrMalformed},

		{"IPv6 shorter than its header", udp6()[:39], ErrNotIP},
		{"IPv6 shorter than its payload length says", udp6()[:50], ErrTruncated},
		{"a TCP header that is not whole in an IPv6 packet",
			ip6(src6, dst6, protoTCP, tcp(1, 2)[:19]), ErrMalformed},
		{"an echo of ICMPv6 below eight bytes",
			ip6(src6, dst6, protoICMPv6, icmp4(icmpv6EchoRequest, 0, 1, 2)[:7]),
			ErrMalformed},
		{"an extension header of which one byte is missing",
			ip6(src6, dst6, protoHopByHop, []byte{protoUDP}), ErrMalformed},
		{"an extension header of three bytes that says it is eight",
			ip6(src6, dst6, protoHopByHop, []byte{protoUDP, 0, 0}), ErrMalformed},
		{"an extension header of eight bytes that says it is fifty-six",
			ip6(src6, dst6, protoHopByHop, withLength(ext8(protoUDP, 8), 6)),
			ErrMalformed},
		{"the Authentication Header of which one byte is missing",
			ip6(src6, dst6, protoAH, []byte{protoTCP}), ErrMalformed},
		{"the Authentication Header of twelve bytes that says it is sixty-four",
			ip6(src6, dst6, protoAH, withLength(ah(protoTCP, 12), 14)),
			ErrMalformed},
		{"a Fragment header that is not whole",
			ip6(src6, dst6, protoFragment, make([]byte, 7)), ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p Packet
			err := p.Parse(tt.pkt)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Parse gave %v, want %v", err, tt.want)
			}
		})
	}
}

// TestParseOfEveryCutIsAnError: a packet of which any byte is missing at
// the end cannot be parsed. What comes out of a cut packet is never a
// whole packet with other fields.
func TestParseOfEveryCutIsAnError(t *testing.T) {
	packets := seedPackets()
	for _, pkt := range packets {
		for cut := 0; cut < len(pkt); cut++ {
			var p Packet
			err := p.Parse(pkt[:cut])
			if err == nil {
				t.Errorf("the first %d bytes of a packet of %d were parsed:\n%x",
					cut, len(pkt), pkt)
			}
		}
		var p Packet
		if err := p.Parse(pkt); err != nil {
			t.Errorf("the whole packet was not parsed: %v\n%x", err, pkt)
		}
	}
}

// TestParseOfChangedPacketsNeverPanics: bytes changed, cut off and added
// to valid packets, with a fixed source of random numbers so that a
// failure is seen again. Parse must give a packet or an error, and never
// panic (playbook, M3: "It must never crash on bad input").
func TestParseOfChangedPacketsNeverPanics(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 2026))
	seeds := seedPackets()
	for i := 0; i < 200000; i++ {
		pkt := slices.Clone(seeds[random.IntN(len(seeds))])
		switch random.IntN(6) {
		case 0: // a byte changed anywhere
			pkt[random.IntN(len(pkt))] = byte(random.Uint32())
		case 1: // the length fields
			pos := random.IntN(len(pkt) - 1)
			binary.BigEndian.PutUint16(pkt[pos:], uint16(random.Uint32()))
		case 2: // cut off
			pkt = pkt[:random.IntN(len(pkt))]
		case 3: // something added
			pkt = append(pkt, byte(random.Uint32()))
		case 4: // one byte flipped
			pkt[random.IntN(len(pkt))] ^= 1 << random.IntN(8)
		case 5: // left as it is
		}
		var p Packet
		err := p.Parse(pkt)
		if err == nil && !sound(pkt, &p) {
			t.Fatalf("packet %d was parsed into what cannot be:\n%x\n%+v", i, pkt, p)
		}
	}
}

// seedPackets are whole packets of every kind the parser knows: what
// the fuzz test starts from.
func seedPackets() [][]byte {
	return [][]byte{
		tuntest.Ping(addr("10.0.0.1"), addr("10.0.0.2")),
		tuntest.Ping(addr("fd00::1"), addr("fd00::2")),
		tcp4(),
		ip4(src4, dst4, protoUDP, udp(51000, 53, 40)),
		ip4(src4, dst4, protoICMP, icmp4(3, 1, 0, 0)),
		ip4(src4, dst4, protoICMP, icmp4(icmpEchoReply, 0, 1, 2)),
		ip4(src4, dst4, protoUDP, []byte{1, 2, 3, 4, 5, 6, 7, 8},
			func(p []byte) { binary.BigEndian.PutUint16(p[6:8], 185<<3|1) }),
		ip4WithOptions(src4, dst4, []byte{0x01, 0x01, 0x01, 0x00}, protoTCP,
			tcp(51000, 5201)),
		ip6(src6, dst6, protoTCP, tcp(51000, 5201)),
		udp6(),
		ip6(src6, dst6, protoICMPv6, icmp4(icmpv6EchoRequest, 0, 1, 2)),
		ip6(src6, dst6, protoICMPv6, icmp4(1, 0, 0, 0)),
		ip6(src6, dst6, protoHopByHop, append(ext8(protoUDP, 16), udp(51000, 53, 0)...)),
		ip6(src6, dst6, protoRouting,
			concat(ext8(protoDestOpts, 8), ext8(protoTCP, 8), tcp(1, 2))),
		ip6(src6, dst6, protoAH, append(ah(protoTCP, 12), tcp(1, 2)...)),
		ip6(src6, dst6, protoFragment,
			append(frag6(protoUDP, 0, true), udp(51000, 53, 0)...)),
		ip6(src6, dst6, protoFragment, append(frag6(protoUDP, 185, true), make([]byte, 16)...)),
		ip6(src6, dst6, protoESP, make([]byte, 16)),
		ip6(src6, dst6, protoNoNextHead, nil),
		ip6("::ffff:10.10.0.2", "::ffff:10.10.0.1", protoTCP, tcp(1, 2)),
		ip6("::ffff:10.10.0.2", "::ffff:10.10.0.1", protoICMPv6,
			icmp4(icmpv6EchoRequest, 0, 1, 1)),
	}
}

// sound says whether what Parse read of pkt can be: every address is one
// that a rule can be written for, and where the packet has it; the
// length is within the packet; and ports are only where a header has
// them. The fuzz test holds the parser to it.
func sound(pkt []byte, p *Packet) bool {
	if !p.Src.IsValid() || !p.Dst.IsValid() || p.Src.Is4In6() ||
		p.Dst.Is4In6() || p.Src.Zone() != "" || p.Dst.Zone() != "" {
		return false
	}
	if p.Length < ipv4HeaderLen || p.Length > len(pkt) {
		return false
	}
	if p.Fragment && (p.SrcPort != 0 || p.DstPort != 0) {
		return false
	}
	if p.Proto != protoTCP && p.Proto != protoUDP && (p.SrcPort != 0 || p.DstPort != 0) {
		return false
	}
	// A message of ICMP is read for ICMP in IPv4, and for ICMPv6 in IPv6.
	// The version is that of the packet, and not what an address looks
	// like: one in the IPv6 form of an IPv4 address is read as the IPv4
	// address, also in a packet of IPv6.
	icmp := p.Proto == protoICMP
	if pkt[0]>>4 == 6 {
		icmp = p.Proto == protoICMPv6
	}
	if !icmp && (p.ICMPType != 0 || p.ICMPCode != 0) {
		return false
	}
	// Each address is the one the packet has. It is read as IPv4 when
	// IP is IPv4, or when it has the IPv6 form of an IPv4 address
	// (::ffff:a.b.c.d): then both spellings are one address for the lists.
	if pkt[0]>>4 == 4 {
		return p.Src == netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]}) &&
			p.Dst == netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
	}
	var src, dst [16]byte
	copy(src[:], pkt[8:24])
	copy(dst[:], pkt[24:40])
	return p.Src == netip.AddrFrom16(src).Unmap() &&
		p.Dst == netip.AddrFrom16(dst).Unmap()
}
