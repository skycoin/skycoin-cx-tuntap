package filter

import (
	"net/netip"
	"testing"
)

// The lists as they are shown to a person (S6-05).

// TestWhySaysWhatThePacketIsJudgedBy: Why and DeniedBy say what the rule
// set of the device decides, for every address and every default, and
// name the rule that decides: the narrowest of a list that has the
// address.
func TestWhySaysWhatThePacketIsJudgedBy(t *testing.T) {
	prefixes := rules
	lists := Rules{
		Allow: prefixes("0.0.0.0/0", "10.10.0.0/24", "10.10.0.7/32", "fd00::/64"),
		Deny:  prefixes("10.10.0.3/32", "10.10.0.8/30", "10.10.0.9/32", "203.0.113.0/24", "fd00::9/128"),
	}
	for _, c := range []struct {
		addr       string
		list, rule string // what decides, whatever the default
		deniedBy   string
	}{
		{"10.10.0.2", ByAllow, "10.10.0.0/24", ""},
		{"10.10.0.7", ByAllow, "10.10.0.7/32", ""},
		{"10.10.0.3", ByDeny, "10.10.0.3/32", "10.10.0.3/32"},
		{"10.10.0.9", ByDeny, "10.10.0.9/32", "10.10.0.9/32"}, // in two rules of the deny list
		{"10.10.0.10", ByDeny, "10.10.0.8/30", "10.10.0.8/30"},
		{"203.0.113.5", ByDeny, "203.0.113.0/24", "203.0.113.0/24"}, // deny wins over allow 0.0.0.0/0
		{"198.51.100.1", ByAllow, "0.0.0.0/0", ""},
		{"fd00::2", ByAllow, "fd00::/64", ""},
		{"fd00::9", ByDeny, "fd00::9/128", "fd00::9/128"},
		{"2001:db8::1", ByDefault, "", ""},                           // in neither list
		{"::ffff:10.10.0.3", ByDeny, "10.10.0.3/32", "10.10.0.3/32"}, // IPv4 in the form of IPv6
	} {
		addr := netip.MustParseAddr(c.addr)
		for _, def := range []Verdict{Deny, Allow} {
			lists.Default = def
			set := compile(lists)
			verdict, list, rule, named := lists.Why(addr)
			if verdict != byAddress(set, addr) {
				t.Errorf("with the default %v, Why says %v of %s and a packet gets %v", def, verdict, c.addr, byAddress(set, addr))
			}
			gotRule := ""
			if named {
				gotRule = rule.String()
			}
			if list != c.list || gotRule != c.rule {
				t.Errorf("with the default %v, %s is decided by %s %q; want %s %q", def, c.addr, list, gotRule, c.list, c.rule)
			}
			if list == ByDefault && verdict != def {
				t.Errorf("%s is in neither list and gets %v; want the default, %v", c.addr, verdict, def)
			}
			by, denied := lists.DeniedBy(addr)
			var p Packet
			if denied != set.denied(addr, &p, 0) {
				t.Errorf("DeniedBy says %v of %s and the device %v", denied, c.addr, set.denied(addr, &p, 0))
			}
			gotBy := ""
			if denied {
				gotBy = by.String()
			}
			if gotBy != c.deniedBy {
				t.Errorf("%s is named by the deny rule %q; want %q", c.addr, gotBy, c.deniedBy)
			}
		}
	}
	// What is no address that a rule could name.
	for _, addr := range []netip.Addr{{}, netip.MustParseAddr("fe80::1%eth0")} {
		lists.Default = Allow
		if verdict, list, _, _ := lists.Why(addr); verdict != Deny || list != ByDefault || verdict != byAddress(compile(lists), addr) {
			t.Errorf("of %v Why says %v by %s; want deny, as a packet gets", addr, verdict, list)
		}
		if _, denied := lists.DeniedBy(addr); denied {
			t.Errorf("%v is named by the deny list; want not", addr)
		}
	}
}

// TestOfAnAddressAloneOnlyARuleWithoutAProtocolSaysSomething: Why and
// DeniedBy are asked of an address, and not of a packet. A rule with a
// protocol or a port says something of a packet, so of an address alone it
// says nothing: the lists are read as they were before M-Fixing, part 2.
func TestOfAnAddressAloneOnlyARuleWithoutAProtocolSaysSomething(t *testing.T) {
	// The lists of a hub, with rules that say a protocol or a port, and
	// the same lists without them.
	with := Rules{
		Allow: rules("0.0.0.0/0 tcp 443", "10.10.0.0/24 udp", "10.10.0.7/32 icmp", "10.0.0.0/8"),
		Deny: rules("10.10.0.3/32 tcp 80", "10.10.0.0/24 udp 53", "203.0.113.0/24 tcp",
			"fd00::9/128 icmp", "10.10.0.9/32"),
	}
	without := Rules{Allow: rules("10.0.0.0/8"), Deny: rules("10.10.0.9/32")}
	for _, a := range []string{"10.10.0.2", "10.10.0.9", "10.20.0.1",
		"203.0.113.5", "fd00::9", "2001:db8::1"} {
		for _, def := range []Verdict{Deny, Allow} {
			with.Default, without.Default = def, def
			gotV, gotL, gotR, gotN := with.Why(addr(a))
			wantV, wantL, wantR, wantN := without.Why(addr(a))
			if gotV != wantV || gotL != wantL || gotN != wantN || gotN && gotR != wantR {
				t.Errorf("with the default %v, of %s Why says %v by %s %q; want %v by %s %q",
					def, a, gotV, gotL, gotR, wantV, wantL, wantR)
			}
			if gotV != byAddress(compile(with), addr(a)) {
				t.Errorf("with the default %v, Why says %v of %s and a packet known by its address alone gets %v",
					def, gotV, a, byAddress(compile(with), addr(a)))
			}
			gotBy, gotDenied := with.DeniedBy(addr(a))
			wantBy, wantDenied := without.DeniedBy(addr(a))
			if gotDenied != wantDenied || gotDenied && gotBy != wantBy {
				t.Errorf("with the default %v, of %s DeniedBy says %v by %q; want %v by %q",
					def, a, gotDenied, gotBy, wantDenied, wantBy)
			}
			var p Packet
			if gotDenied != compile(with).denied(addr(a), &p, 0) {
				t.Errorf("of %s DeniedBy says %v and the device %v", a, gotDenied,
					compile(with).denied(addr(a), &p, 0))
			}
		}
	}
	// Of a packet they are seen: there a rule says its protocol and its
	// port.
	with.Default = Deny
	set := compile(with)
	for _, c := range []struct {
		remote string
		proto  uint8
		port   uint16
		want   Verdict
	}{
		{"10.10.0.2", protoTCP, 443, Allow}, {"10.10.0.2", protoTCP, 80, Allow},
		{"10.10.0.2", protoUDP, 53, Deny}, {"10.10.0.2", protoUDP, 54, Allow},
		{"10.10.0.3", protoTCP, 443, Allow}, {"10.10.0.3", protoTCP, 80, Deny},
		{"10.10.0.7", protoICMP, 0, Allow}, {"10.10.0.9", protoTCP, 443, Deny},
		{"10.20.0.1", protoTCP, 80, Allow}, {"203.0.113.5", protoTCP, 443, Deny},
		{"198.51.100.1", protoTCP, 443, Allow}, {"198.51.100.1", protoUDP, 443, Deny},
		{"fd00::9", protoICMPv6, 0, Deny}, {"fd00::9", protoUDP, 53, Deny},
	} {
		if got := set.verdict(addr(c.remote), &Packet{Proto: c.proto}, c.port); got != c.want {
			t.Errorf("%s, protocol %d, port %d gets %v; want %v", c.remote, c.proto, c.port, got, c.want)
		}
	}
}
