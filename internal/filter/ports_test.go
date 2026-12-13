package filter

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The tests of a rule with a protocol and a port (playbook, M-Fixing, part
// 2; docs/design/M-Fixing.md, sections 3 and 14).

// fragment4 is an IPv4 packet that is a fragment of a datagram: offset is
// in bytes, a multiple of 8, and more says whether fragments follow. The
// first fragment, at offset 0, carries the transport header; another one
// carries none.
func fragment4(src, dst string, proto byte, payload []byte, offset int,
	more bool) []byte {
	return ip4(src, dst, proto, payload, func(p []byte) {
		field := uint16(offset / 8) // in blocks of 8 bytes
		if more {
			field |= 0x2000 // more fragments follow
		}
		binary.BigEndian.PutUint16(p[6:8], field)
	})
}

// fragment6 is a fragment of IPv6, as fragment4. The Fragment header says
// what follows it (next), where the fragment starts, and whether more
// come.
func fragment6(src, dst string, next byte, payload []byte, offset int,
	more bool) []byte {
	return ip6(src, dst, protoFragment, concat(frag6(next, offset, more), payload))
}

// TestVerdictOfARuleWithAProtocolAndAPort is the table of the lists for
// rules that say a protocol or a port, as TestVerdict is for the others
// (playbook, M3, "done when"): allow only, deny only, rules that overlap,
// IPv4 and IPv6, the first and the last port of a row, and a rule without
// a protocol. The address and the port are the ones at the other end of a
// packet.
func TestVerdictOfARuleWithAProtocolAndAPort(t *testing.T) {
	const web = "203.0.113.5"
	tests := []struct {
		name     string
		set      Rules
		remote   string
		proto    uint8
		port     uint16
		fragment bool
		want     Verdict
	}{
		// Allow only: the default is deny.
		{"allow only, a port: the port", Rules{Allow: rules("0.0.0.0/0 tcp 443")}, web, protoTCP, 443, false, Allow},
		{"allow only, a port: another port", Rules{Allow: rules("0.0.0.0/0 tcp 443")}, web, protoTCP, 80, false, Deny},
		{"allow only, a port: the same port of another protocol", Rules{Allow: rules("0.0.0.0/0 tcp 443")}, web, protoUDP, 443, false, Deny},
		{"allow only, a port: the first of the range", Rules{Allow: rules("10.0.0.0/8 tcp 443")}, "10.0.0.0", protoTCP, 443, false, Allow},
		{"allow only, a port: the last of the range", Rules{Allow: rules("10.0.0.0/8 tcp 443")}, "10.255.255.255", protoTCP, 443, false, Allow},
		{"allow only, a port: outside the range", Rules{Allow: rules("10.0.0.0/8 tcp 443")}, web, protoTCP, 443, false, Deny},
		{"allow only, a protocol: every port of it", Rules{Allow: rules("10.0.0.0/8 udp")}, "10.1.2.3", protoUDP, 53, false, Allow},
		{"allow only, a protocol: the last port of it", Rules{Allow: rules("10.0.0.0/8 udp")}, "10.1.2.3", protoUDP, 65535, false, Allow},
		{"allow only, a protocol: another protocol is not allowed", Rules{Allow: rules("10.0.0.0/8 udp")}, "10.1.2.3", protoTCP, 53, false, Deny},
		{"allow only, icmp", Rules{Allow: rules("10.0.0.0/8 icmp")}, "10.1.2.3", protoICMP, 0, false, Allow},
		{"allow only, icmp: a port of UDP is not a ping", Rules{Allow: rules("10.0.0.0/8 icmp")}, "10.1.2.3", protoUDP, 0, false, Deny},
		{"allow only: a rule without a protocol is for every protocol and every port",
			Rules{Allow: rules("10.0.0.0/8")}, "10.1.2.3", protoTCP, 80, false, Allow},
		{"allow only: a rule without a protocol is for every protocol and every port, in UDP",
			Rules{Allow: rules("10.0.0.0/8")}, "10.1.2.3", protoUDP, 80, false, Allow},
		{"allow only: a rule without a protocol is for every protocol and every port, in ICMP",
			Rules{Allow: rules("10.0.0.0/8")}, "10.1.2.3", protoICMP, 0, false, Allow},

		// Deny only: the default is allow.
		{"deny only, a port: the port", Rules{Default: Allow, Deny: rules("0.0.0.0/0 tcp 80")}, web, protoTCP, 80, false, Deny},
		{"deny only, a port: another port", Rules{Default: Allow, Deny: rules("0.0.0.0/0 tcp 80")}, web, protoTCP, 443, false, Allow},
		{"deny only, a port: the same port of another protocol", Rules{Default: Allow, Deny: rules("0.0.0.0/0 tcp 80")}, web, protoUDP, 80, false, Allow},
		{"deny only, a protocol", Rules{Default: Allow, Deny: rules("10.0.0.0/8 udp")}, "10.1.2.3", protoUDP, 53, false, Deny},
		{"deny only, a protocol: another protocol", Rules{Default: Allow, Deny: rules("10.0.0.0/8 udp")}, "10.1.2.3", protoTCP, 53, false, Allow},
		{"deny only, icmp", Rules{Default: Allow, Deny: rules("10.0.0.0/8 icmp")}, "10.1.2.3", protoICMP, 0, false, Deny},
		{"deny only: a rule without a protocol denies every port", Rules{Default: Allow, Deny: rules("10.0.0.0/8")}, "10.1.2.3", protoTCP, 443, false, Deny},

		// Rules that overlap, and deny wins.
		{"overlapping: a port denied inside an allowed range", Rules{Allow: rules("10.0.0.0/8 tcp 1-65535"), Deny: rules("10.0.0.0/8 tcp 80")}, "10.1.2.3", protoTCP, 80, false, Deny},
		{"overlapping: the rest of an allowed range around a denied port", Rules{Allow: rules("10.0.0.0/8 tcp 1-65535"), Deny: rules("10.0.0.0/8 tcp 80")}, "10.1.2.3", protoTCP, 443, false, Allow},
		{"overlapping: an allowed port inside a denied row, and deny wins", Rules{Allow: rules("10.0.0.0/8 tcp 8080"), Deny: rules("10.0.0.0/8 tcp 8000-8999")}, "10.1.2.3", protoTCP, 8080, false, Deny},
		{"overlapping: the same port in both lists, and deny wins", Rules{Allow: rules("0.0.0.0/0 tcp 443"), Deny: rules("0.0.0.0/0 tcp 443")}, web, protoTCP, 443, false, Deny},
		{"overlapping: a deny without a protocol names every port", Rules{Allow: rules("10.0.0.0/8 tcp 443"), Deny: rules("10.1.0.0/16")}, "10.1.2.3", protoTCP, 443, false, Deny},
		{"overlapping: a deny without a protocol leaves the rest", Rules{Allow: rules("10.0.0.0/8 tcp 443"), Deny: rules("10.1.0.0/16")}, "10.2.3.4", protoTCP, 443, false, Allow},
		{"overlapping: an allow without a protocol carries all but the denied port", Rules{Allow: rules("10.0.0.0/8"), Deny: rules("10.0.0.0/8 tcp 80")}, "10.2.3.4", protoTCP, 443, false, Allow},
		{"overlapping: an allow without a protocol does not carry the denied port", Rules{Allow: rules("10.0.0.0/8"), Deny: rules("10.0.0.0/8 tcp 80")}, "10.2.3.4", protoTCP, 80, false, Deny},
		{"overlapping: an allow with a protocol and a deny with a port", Rules{Allow: rules("10.0.0.0/8 udp"), Deny: rules("10.0.0.0/8 udp 53")}, "10.2.3.4", protoUDP, 53, false, Deny},
		{"overlapping: with the default allow, the deny list makes the exceptions by port", Rules{Default: Allow, Deny: rules("10.1.0.0/16 tcp 25", "10.1.4.0/24")}, "10.1.5.9", protoTCP, 25, false, Deny},
		{"overlapping: with the default allow, the rest passes", Rules{Default: Allow, Deny: rules("10.1.0.0/16 tcp 25", "10.1.4.0/24")}, "10.1.5.9", protoTCP, 443, false, Allow},
		{"overlapping: with the default allow, the rule without a protocol wins by address", Rules{Default: Allow, Deny: rules("10.1.0.0/16 tcp 25", "10.1.4.0/24")}, "10.1.4.9", protoTCP, 443, false, Deny},
		{"overlapping: with the default allow, the allow list changes nothing", Rules{Default: Allow, Allow: rules("0.0.0.0/0 tcp 443"), Deny: rules("10.1.0.0/16 tcp 443")}, "10.1.2.3", protoTCP, 443, false, Deny},

		// IPv4 and IPv6.
		{"IPv6: a port", Rules{Allow: rules("fd00::/64 tcp 443")}, "fd00::abcd", protoTCP, 443, false, Allow},
		{"IPv6: another port", Rules{Allow: rules("fd00::/64 tcp 443")}, "fd00::abcd", protoTCP, 80, false, Deny},
		{"IPv6: outside the range", Rules{Allow: rules("fd00::/64 tcp 443")}, "fd00:0:0:1::5", protoTCP, 443, false, Deny},
		{"IPv6: icmp is ICMPv6", Rules{Allow: rules("fd00::/16 icmp")}, "fd00::5", protoICMPv6, 0, false, Allow},
		{"IPv6: a rule that says icmp names ICMPv6, and not the number of ICMP of IPv4", Rules{Default: Allow, Deny: rules("fd00::/16 icmp")}, "fd00::5", protoICMP, 0, false, Allow},
		{"IPv6: deny only, a row of ports", Rules{Default: Allow, Deny: rules("fd00::/16 udp 6881-6999")}, "fd00::5", protoUDP, 6999, false, Deny},
		{"IPv6 and IPv4: a rule for both families is two rules", Rules{Allow: rules("0.0.0.0/0 tcp 443", "::/0 tcp 443")}, "fd00::1", protoTCP, 443, false, Allow},
		{"IPv6 and IPv4: the rule of IPv4 alone does not match an IPv6 address", Rules{Allow: rules("0.0.0.0/0 tcp 443")}, "fd00::1", protoTCP, 443, false, Deny},
		{"IPv6 and IPv4: the rule of IPv6 alone does not match an IPv4 address", Rules{Allow: rules("::/0 tcp 443")}, web, protoTCP, 443, false, Deny},
		{"IPv6 and IPv4: an IPv4 deny rule with a port does not match an IPv6 address", Rules{Default: Allow, Deny: rules("0.0.0.0/0 tcp 80")}, "fd00::1", protoTCP, 80, false, Allow},
		{"IPv6 and IPv4: an IPv6 deny rule with a port does not match an IPv4 address", Rules{Default: Allow, Deny: rules("::/0 tcp 80")}, web, protoTCP, 80, false, Allow},

		// The first and the last port of a row.
		{"the first port of a row", Rules{Allow: rules("10.0.0.0/8 tcp 6881-6999")}, "10.1.2.3", protoTCP, 6881, false, Allow},
		{"the last port of a row", Rules{Allow: rules("10.0.0.0/8 tcp 6881-6999")}, "10.1.2.3", protoTCP, 6999, false, Allow},
		{"a port in the middle of a row", Rules{Allow: rules("10.0.0.0/8 tcp 6881-6999")}, "10.1.2.3", protoTCP, 6940, false, Allow},
		{"before the first port of a row", Rules{Allow: rules("10.0.0.0/8 tcp 6881-6999")}, "10.1.2.3", protoTCP, 6880, false, Deny},
		{"after the last port of a row", Rules{Allow: rules("10.0.0.0/8 tcp 6881-6999")}, "10.1.2.3", protoTCP, 7000, false, Deny},
		{"a row of one port", Rules{Allow: rules("10.0.0.0/8 tcp 443-443")}, "10.1.2.3", protoTCP, 443, false, Allow},
		{"after a row of one port", Rules{Allow: rules("10.0.0.0/8 tcp 443-443")}, "10.1.2.3", protoTCP, 444, false, Deny},
		{"the first port of all", Rules{Allow: rules("0.0.0.0/0 udp 1-65535")}, web, protoUDP, 1, false, Allow},
		{"the last port of all", Rules{Allow: rules("0.0.0.0/0 udp 1-65535")}, web, protoUDP, 65535, false, Allow},
		{"a row of UDP is not one of TCP", Rules{Allow: rules("10.0.0.0/8 udp 53")}, "10.1.2.3", protoTCP, 53, false, Deny},

		// A later fragment has no port: a rule with a port does not name
		// it, not to allow it and not to deny it. A rule with a protocol
		// and no port does.
		{"a later fragment is not allowed by a rule with a port", Rules{Allow: rules("0.0.0.0/0 tcp 443")}, web, protoTCP, 0, true, Deny},
		{"a later fragment is allowed by a rule without a port", Rules{Allow: rules("0.0.0.0/0")}, web, protoTCP, 0, true, Allow},
		{"a later fragment is not denied by a rule with a port", Rules{Default: Allow, Deny: rules("0.0.0.0/0 udp 6881-6999")}, web, protoUDP, 0, true, Allow},
		{"a later fragment is denied by a rule with a protocol", Rules{Default: Allow, Deny: rules("0.0.0.0/0 udp")}, web, protoUDP, 0, true, Deny},
		{"a later fragment is denied by a rule with a protocol, and not by another", Rules{Default: Allow, Deny: rules("0.0.0.0/0 udp")}, web, protoTCP, 0, true, Allow},
		{"a later fragment is denied by a rule without a protocol", Rules{Default: Allow, Deny: rules("0.0.0.0/0")}, web, protoUDP, 0, true, Deny},
		{"a later fragment of IPv6 is denied by a rule with a protocol", Rules{Default: Allow, Deny: rules("fd00::/16 udp")}, "fd00::5", protoUDP, 0, true, Deny},

		// An empty list with each default.
		{"empty lists, default deny, a port", Rules{}, web, protoTCP, 80, false, Deny},
		{"empty lists, default allow, a port", Rules{Default: Allow}, web, protoTCP, 80, false, Allow},
		{"empty lists, default allow, a later fragment", Rules{Default: Allow}, web, protoUDP, 0, true, Allow},

		// What a packet never has.
		{"no address denies, also with the default allow and a port", Rules{Default: Allow}, "", protoTCP, 443, false, Deny},
		{"an address with a zone denies, as every packet does", Rules{Default: Allow}, "fe80::1%eth0", protoTCP, 443, false, Deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			remote := netip.Addr{}
			if tt.remote != "" {
				remote = addr(tt.remote)
			}
			p := Packet{Proto: tt.proto, Fragment: tt.fragment}
			got := compile(tt.set).verdict(remote, &p, tt.port)
			if got != tt.want {
				t.Errorf("the verdict for %s, protocol %d, port %d is %v, want %v",
					tt.remote, tt.proto, tt.port, got, tt.want)
			}
		})
	}
}

// TestARuleWithAPortNamesThePortAtTheOtherEnd: a rule with a port is asked
// of the port at the other end of a packet, as it is of the address: of
// the port a packet goes to when it leaves the machine, and of the port it
// comes from when it comes back. The port of the machine itself is not
// asked.
func TestARuleWithAPortNamesThePortAtTheOtherEnd(t *testing.T) {
	d, inner := newFilter(t, 5, Rules{Allow: rules("10.10.0.1 tcp 443", "10.10.0.1 udp")})
	defer d.Close()

	to443 := ip4(client, hub, protoTCP, tcp(50000, 443))
	to80 := ip4(client, hub, protoTCP, tcp(50000, 80))
	to443UDP := ip4(client, hub, protoUDP, udp(50000, 443, 0))
	// The port of the machine is 80, the one that is not allowed at the
	// other end: it is not asked.
	fromPort80 := ip4(client, hub, protoTCP, tcp(80, 443))
	toOther := ip4(client, otherMachine, protoTCP, tcp(50000, 443))
	inner.give(to443, to80, to443UDP, fromPort80, toOther)
	if got := readOnce(t, d, 5); !samePackets(got, [][]byte{to443, to443UDP, fromPort80}) {
		t.Errorf("of five packets leaving, three passed and %v did", said(got))
	}

	from443 := ip4(hub, client, protoTCP, tcp(443, 50000))
	from80 := ip4(hub, client, protoTCP, tcp(80, 50000))
	// The port of the machine is 443: it is not asked.
	toPort443 := ip4(hub, client, protoTCP, tcp(80, 443))
	writeOnce(t, d, from443, from80, toPort443)
	if got := inner.wrote(); !samePackets(got, [][]byte{from443}) {
		t.Errorf("of three packets arriving, one passed and the adapter got %v", said(got))
	}

	got, want := connLines(d.Conns()), []string{
		"allow out tcp 10.10.0.2 -> 10.10.0.1 50000 -> 443 1 pkts 40 B",
		"deny out tcp 10.10.0.2 -> 10.10.0.1 50000 -> 80 1 pkts 40 B",
		"allow out udp 10.10.0.2 -> 10.10.0.1 50000 -> 443 1 pkts 28 B",
		"allow out tcp 10.10.0.2 -> 10.10.0.1 80 -> 443 1 pkts 40 B",
		"deny out tcp 10.10.0.2 -> 10.10.0.3 50000 -> 443 1 pkts 40 B",
		"allow in tcp 10.10.0.1 -> 10.10.0.2 443 -> 50000 1 pkts 40 B",
		"deny in tcp 10.10.0.1 -> 10.10.0.2 80 -> 50000 1 pkts 40 B",
		"deny in tcp 10.10.0.1 -> 10.10.0.2 80 -> 443 1 pkts 40 B",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the table is\n got %v\nwant %v", got, want)
	}
}

// TestADeniedPortIsDeniedInBothDirectionsOfAConnection: a connection is
// denied by its port as a whole. The packet that begins it does not
// leave, and an answer that comes back all the same does not arrive.
func TestADeniedPortIsDeniedInBothDirectionsOfAConnection(t *testing.T) {
	d, inner := newFilter(t, 4, Rules{Allow: rules("10.10.0.0/24"), Deny: rules("10.10.0.0/24 tcp 80")})
	defer d.Close()

	to80 := ip4(client, hub, protoTCP, tcp(50000, 80))
	to443 := ip4(client, hub, protoTCP, tcp(50000, 443))
	to80UDP := ip4(client, hub, protoUDP, udp(50000, 80, 0)) // the rule says tcp
	inner.give(to80, to443, to80UDP)
	if got := readOnce(t, d, 3); !samePackets(got, [][]byte{to443, to80UDP}) {
		t.Errorf("a connection to port 80 began: %v left", said(got))
	}
	from80 := ip4(hub, client, protoTCP, tcp(80, 50000))
	from443 := ip4(hub, client, protoTCP, tcp(443, 50000))
	writeOnce(t, d, from80, from443)
	if got := inner.wrote(); !samePackets(got, [][]byte{from443}) {
		t.Errorf("the adapter got %v, want only the answer from port 443", said(got))
	}

	// A new rule applies to the next packet of a connection that is open:
	// 443 is denied now, and the next segment of the connection does not
	// leave.
	if err := d.SetRules(Rules{Allow: rules("10.10.0.0/24"),
		Deny: rules("10.10.0.0/24 tcp 80", "10.10.0.0/24 tcp 443")}); err != nil {
		t.Fatal(err)
	}
	inner.give(to443)
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Errorf("after port 443 was denied, %v left", said(got))
	}
}

// TestALaterFragmentHasNoPort (docs/design/M-Fixing.md, section 14): the
// first fragment of a datagram carries the ports, and is judged by them.
// A later fragment carries none, and a rule with a port does not name it:
// not to deny it, and not to allow it. What a tunnel behind the adapter
// sees is here: every packet goes on by itself.
func TestALaterFragmentHasNoPort(t *testing.T) {
	const web = "203.0.113.5"
	// A datagram of UDP in two fragments. The first carries the header,
	// and says that the datagram goes to port 6881.
	first := fragment4(client, web, protoUDP, concat(udp(50000, 6881, 0), make([]byte, 1472)), 0, true)
	later := fragment4(client, web, protoUDP, make([]byte, 100), 1480, false)
	var p Packet
	if err := p.Parse(first); err != nil || p.DstPort != 6881 || p.Fragment {
		t.Fatalf("the first fragment is not read as one with its port: %+v, %v", p, err)
	}
	if err := p.Parse(later); err != nil || !p.Fragment || p.DstPort != 0 || p.Proto != protoUDP {
		t.Fatalf("the later fragment is not read as one without a port: %+v, %v", p, err)
	}
	six := fragment6(src6, dst6, protoUDP, make([]byte, 100), 1480, false)

	// A deny by port, and all else allowed: the first fragment is denied,
	// and the later one goes on, as no rule with a port names it.
	d, inner := newFilter(t, 2, Rules{Deny: rules("0.0.0.0/0 udp 6881-6999"), Allow: rules("0.0.0.0/0")})
	defer d.Close()
	inner.give(first, later)
	if got := readOnce(t, d, 2); !samePackets(got, [][]byte{later}) {
		t.Errorf("with the first fragment denied by its port, %v went on; want the later one alone", said(got))
	}
	// At the other end the later fragment completes nothing: without its
	// first one, no datagram is made of it.

	// An allow by port alone, and the default deny: the first fragment
	// passes, and the later one does not, as no rule names it. The
	// datagram is lost.
	if err := d.SetRules(Rules{Allow: rules("203.0.113.0/24 udp 6881-6999")}); err != nil {
		t.Fatal(err)
	}
	inner.give(first, later)
	if got := readOnce(t, d, 2); !samePackets(got, [][]byte{first}) {
		t.Errorf("with an allow rule with a port alone, %v went on; want the first fragment alone", said(got))
	}

	// A rule with a protocol and no port names a later fragment.
	for _, r := range []struct {
		rules Rules
		pass  int
	}{
		{Rules{Default: Allow, Deny: rules("0.0.0.0/0 udp")}, 0},
		{Rules{Default: Allow, Deny: rules("0.0.0.0/0 udp 6881-6999")}, 1},
		{Rules{Default: Allow, Deny: rules("0.0.0.0/0")}, 0},
		{Rules{Default: Allow, Allow: rules("0.0.0.0/0 tcp 443")}, 1},
	} {
		if err := d.SetRules(r.rules); err != nil {
			t.Fatal(err)
		}
		inner.give(later)
		if got := readOnce(t, d, 1); len(got) != r.pass {
			t.Errorf("with %v, a later fragment of UDP went on %d times; want %d", r.rules, len(got), r.pass)
		}
	}
	// The same of IPv6.
	if err := d.SetRules(Rules{Default: Allow, Deny: rules("fd00::/16 udp")}); err != nil {
		t.Fatal(err)
	}
	inner.give(six)
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Errorf("with udp of IPv6 denied, a later fragment of IPv6 went on: %v", said(got))
	}
	// What the table says of a later fragment.
	if err := d.SetRules(Rules{Default: Allow, Deny: rules("0.0.0.0/0 udp")}); err != nil {
		t.Fatal(err)
	}
	inner.give(six, later)
	readOnce(t, d, 2)
	// The fragments of one datagram are one entry, without ports.
	if got := connLines(d.Conns()); !slices.ContainsFunc(got, func(line string) bool {
		return strings.HasPrefix(line, "deny out udp 10.10.0.2 -> 203.0.113.5 fragment ") &&
			strings.HasSuffix(line, " 4 pkts 480 B")
	}) {
		t.Errorf("the table does not show the later fragments of one datagram as one entry, denied: %v", got)
	}
}

// TestAHubAsksThePortOfTheClientEndToo (S6-05): on a hub a packet is asked
// of both of its ends, and each end by its address, its protocol and its
// port. A rule with a port for the network of the clients denies what
// comes from that port, and what goes to it.
func TestAHubAsksThePortOfTheClientEndToo(t *testing.T) {
	const web = "203.0.113.5"
	d, _ := newFilter(t, 1, Rules{Default: Deny, Allow: rules("0.0.0.0/0"),
		Deny: rules("10.10.0.0/24 udp 6881-6999")})
	defer d.Close()
	for _, c := range []struct {
		name   string
		packet []byte
		dir    Direction
		want   bool
	}{
		{"from the client's port 6881, going out", ip4(client, web, protoUDP, udp(6881, 53, 0)), Out, false},
		{"from the client's port 60000, going out", ip4(client, web, protoUDP, udp(60000, 53, 0)), Out, true},
		{"to the client's port 6999, coming back", ip4(web, client, protoUDP, udp(53, 6999, 0)), In, false},
		{"to the client's port 60000, coming back", ip4(web, client, protoUDP, udp(53, 60000, 0)), In, true},
		{"a ping of the client: the rule says udp", ping(web, client), Out, true},
	} {
		if got := d.Forwarded(c.packet, c.dir); got != c.want {
			t.Errorf("Forwarded said %v of the packet %s; want %v", got, c.name, c.want)
		}
	}

	// A rule with a protocol alone says it of that protocol: the client's
	// TCP is forwarded nothing, and its ping still is.
	d.SetRules(Rules{Default: Deny, Allow: rules("0.0.0.0/0"), Deny: rules(client + " tcp")})
	if d.Forwarded(ip4(client, web, protoTCP, tcp(50000, 443)), Out) ||
		d.Forwarded(ip4(web, client, protoTCP, tcp(443, 50000)), In) {
		t.Error("the TCP of a client whose rule says tcp is forwarded; want nothing")
	}
	if !d.Forwarded(ping(web, client), Out) {
		t.Error("a ping of a client whose rule says tcp is forwarded nothing; want it forwarded")
	}

	// What a hub says of a client by its address alone is said by rules
	// without a protocol: a rule with a protocol or a port says something
	// of a packet, and not of the client.
	rules := Rules{Default: Deny, Allow: rules("0.0.0.0/0"), Deny: rules(client+" tcp", "10.10.0.0/24 udp 6881-6999")}
	if rule, denied := rules.DeniedBy(addr(client)); denied {
		t.Errorf("by its address alone the client is said to be forwarded nothing, by %s", rule)
	}
}

// TestParseRuleOfAProtocolAndAPort: the text of a rule as it is written,
// and as it is kept.
func TestParseRuleOfAProtocolAndAPort(t *testing.T) {
	tests := []struct {
		text string
		want string
	}{
		{"10.0.0.0/8 tcp", "10.0.0.0/8 tcp"},
		{"10.0.0.0/8 udp", "10.0.0.0/8 udp"},
		{"10.0.0.0/8 icmp", "10.0.0.0/8 icmp"},
		{"fd00::/64 icmp", "fd00::/64 icmp"},
		{"10.0.0.0/8 tcp 443", "10.0.0.0/8 tcp 443"},
		{"10.10.0.1 tcp 443", "10.10.0.1/32 tcp 443"},
		{"fd00::1 udp 53", "fd00::1/128 udp 53"},
		{"0.0.0.0/0 udp 6881-6999", "0.0.0.0/0 udp 6881-6999"},
		{"::/0 udp 1-65535", "::/0 udp 1-65535"},
		{"10.0.0.0/8 tcp 443-443", "10.0.0.0/8 tcp 443"}, // a row of one port is one port
		{" 10.0.0.0/8 tcp 443 ", "10.0.0.0/8 tcp 443"},   // as a shell can pass it
		{"  10.0.0.0/8   tcp\t443  ", "10.0.0.0/8 tcp 443"},
		{"10.0.0.0/8 tcp 0443", "10.0.0.0/8 tcp 443"},
		{"2001:db8:0:0:0:0:0:1/128 tcp 443", "2001:db8::1/128 tcp 443"},
		{"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128 udp 65535-65535", // as written, the longest: 65
			"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 udp 65535"},
		{"ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128 udp 10000-65535", // 65, a row
			"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 udp 10000-65535"},
	}
	for _, tt := range tests {
		got, err := ParseRule(tt.text)
		if err != nil {
			t.Errorf("ParseRule(%q) gave %v", tt.text, err)
			continue
		}
		if got.String() != tt.want {
			t.Errorf("ParseRule(%q) gave %q, want %q", tt.text, got, tt.want)
		}
		if !got.Net.IsValid() || !strings.HasPrefix(tt.want, got.Net.String()) {
			t.Errorf("ParseRule(%q) keeps %v", tt.text, got)
		}
	}
	icmp4rule, icmp6rule := rule("10.0.0.0/8 icmp"), rule("fd00::/64 icmp")
	if icmp4rule.Proto != protoICMP || icmp6rule.Proto != protoICMPv6 {
		t.Errorf("icmp is kept as %d in a network of IPv4 and as %d in one of IPv6; want %d and %d",
			icmp4rule.Proto, icmp6rule.Proto, protoICMP, protoICMPv6)
	}
	row := rule("0.0.0.0/0 udp 6881-6999")
	if row.Proto != protoUDP || row.First != 6881 || row.Last != 6999 {
		t.Errorf("a row of ports is kept as %+v; want 6881 to 6999 of udp", row)
	}
	if every := rule("0.0.0.0/0"); every.Proto != 0 || every.First != 0 || every.Last != 0 {
		t.Errorf("a rule without a protocol is kept as %+v; want the zero value after the network", every)
	}
	// A text that is too long is no rule, and is not repeated.
	_, err := ParseRule("10.0.0.0/8 tcp 443 " + strings.Repeat("x", 100))
	if err == nil || strings.Contains(err.Error(), "xxxx") || len(err.Error()) > 200 {
		t.Errorf("a long text gave %v", err)
	}
}

// TestTheErrorOfABadWordIsQuoted: the error of a rule ends in the log of
// the server and in the terminal of the CLI. A word of the rule that holds
// a control character must not make a line of that log.
func TestTheErrorOfABadWordIsQuoted(t *testing.T) {
	for _, text := range []string{
		"10.0.0.0/8 tcp\x00", "10.0.0.0/8\n443", "10.0.0.0/8\x1b[31m", "10.0.0.0/8 tcp 4\x1b",
		"10.0.0.0/8 tcp 1\n2", "10.0.0.0/8 tcp\x1b[2J 443",
	} {
		_, err := ParseRule(text)
		if err == nil {
			t.Fatalf("ParseRule(%q) gave no error", text)
		}
		if strings.ContainsAny(err.Error(), "\n\r\x1b\t\x00") {
			t.Errorf("the error of %q holds a control character: %q", text, err)
		}
	}
}

// TestCompareOfAProtocolAndAPort: for one network, the rule of every
// protocol first, then by protocol, then by the first port, and for one
// first port the wider row.
func TestCompareOfAProtocolAndAPort(t *testing.T) {
	got := rules("10.10.0.0/24", "10.0.0.0/8 tcp 443", "10.0.0.0/8 tcp 443-450",
		"10.0.0.0/8 tcp 451", "10.0.0.0/8", "10.0.0.0/8 udp", "10.0.0.0/8 icmp",
		"fd00::/64 icmp", "fd00::/64 tcp 1-65535", "fd00::/64", "10.0.0.0/8 tcp")
	want := []string{"10.0.0.0/8", "10.0.0.0/8 icmp", "10.0.0.0/8 tcp",
		"10.0.0.0/8 tcp 443-450", "10.0.0.0/8 tcp 443", "10.0.0.0/8 tcp 451",
		"10.0.0.0/8 udp", "10.10.0.0/24", "fd00::/64", "fd00::/64 tcp 1-65535", "fd00::/64 icmp"}
	slices.SortFunc(got, Compare)
	if !slices.EqualFunc(got, want, func(r Rule, s string) bool { return r.String() == s }) {
		var texts []string
		for _, r := range got {
			texts = append(texts, r.String())
		}
		t.Errorf("in order the rules are %v, want %v", texts, want)
	}
	one := rule("10.0.0.0/8 tcp 443-450")
	if Compare(one, one) != 0 {
		t.Error("Compare says that a rule differs from itself")
	}
	// A list is shown in that order by whoever reads it: what "status"
	// and config.json keep.
	sorted := Rules{Allow: rules("10.0.0.0/8 tcp 443", "10.0.0.0/8", "10.0.0.0/8 udp 53")}
	set := compile(sorted)
	if set.allow[0].String() != "10.0.0.0/8" || set.allow[2].String() != "10.0.0.0/8 udp 53" {
		t.Errorf("the rule set keeps the rules as %v", set.allow)
	}
	if sorted.Allow[0].String() != "10.0.0.0/8 tcp 443" {
		t.Errorf("compile changed the list of the caller: %v", sorted.Allow)
	}
}
