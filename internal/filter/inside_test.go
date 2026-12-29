package filter

import (
	"net/netip"
	"slices"
	"testing"
)

// TestInside: the addresses of IPv4 in one of IPv6, as RFC 6052 (section 2.4)
// and RFC 3056 write them.
func TestInside(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want string // one of what it may stand for; "" for nothing
	}{
		{"64:ff9b::192.0.2.33", "192.0.2.33"},
		{"2002:c000:221::1", "192.0.2.33"},
		{"64:ff9b:1:c000:2:2100::", "192.0.2.33"},    // after 48 bits
		{"64:ff9b:1:c0:0:221::", "192.0.2.33"},       // after 56 bits
		{"64:ff9b:1:0:c0:2:2100::", "192.0.2.33"},    // after 64 bits
		{"64:ff9b:1:fffe::192.0.2.33", "192.0.2.33"}, // after 96 bits
		{"64:ff9b::1:c000:221", ""},                  // not in the /96
		{"64:ff9b:2::192.0.2.33", ""},
		{"2001:db8::192.0.2.33", ""},
		{"2003:c000:221::1", ""},
		{"192.0.2.33", ""},
		{"::ffff:192.0.2.33", ""}, // that is the address of IPv4 itself
	} {
		got := Inside(addr(tc.addr))
		if tc.want == "" && len(got) != 0 || tc.want != "" && !slices.Contains(got, addr(tc.want)) {
			t.Errorf("inside %s is %v, want %q", tc.addr, got, tc.want)
		}
	}
	if got := Inside(netip.Addr{}); got != nil {
		t.Errorf("inside no address is %v", got)
	}
}

// TestADeniedAddressIsDeniedHoweverItIsWritten: a rule of the deny list for an
// address of IPv4 names it in an address of IPv6 too, by packet and by
// connection, on both ways, with its protocol and its port. A rule of the allow
// list does not.
func TestADeniedAddressIsDeniedHoweverItIsWritten(t *testing.T) {
	const here6 = "fd00::2"
	forms := []string{"64:ff9b::10.10.0.1", "64:ff9b:1::10.10.0.1", "2002:a0a:1::1"}
	for _, form := range forms {
		for _, tc := range []struct {
			name, rule string
			out, in    []byte
			passes     bool
		}{
			{"the address", "10.10.0.1", ip6(here6, form, protoTCP, tcp(50000, 443)),
				ip6(form, here6, protoTCP, tcp(443, 50000)), false},
			{"the port", "10.10.0.1 tcp 443", ip6(here6, form, protoTCP, tcp(50000, 443)),
				ip6(form, here6, protoTCP, tcp(443, 50000)), false},
			{"another port", "10.10.0.1 tcp 80", ip6(here6, form, protoTCP, tcp(50000, 443)),
				ip6(form, here6, protoTCP, tcp(443, 50000)), true},
			{"a ping", "10.10.0.1 icmp", ip6(here6, form, protoICMPv6, icmp4(128, 0, 1, 1)),
				ip6(form, here6, protoICMPv6, icmp4(129, 0, 1, 1)), false},
			{"another address", "10.10.0.9", ip6(here6, form, protoTCP, tcp(50000, 443)),
				ip6(form, here6, protoTCP, tcp(443, 50000)), true},
			{"every address of IPv4", "0.0.0.0/0", ip6(here6, form, protoTCP, tcp(50000, 443)),
				ip6(form, here6, protoTCP, tcp(443, 50000)), false},
		} {
			for _, connections := range []bool{false, true} {
				d, inner := newFilter(t, 1, Rules{Default: Allow, Deny: rules(tc.rule)})
				if connections {
					d.DecideConnections()
				}
				inner.give(tc.out)
				if got := len(readOnce(t, d, 1)) == 1; got != tc.passes {
					t.Errorf("%s in %s, by connection %v: the packet out passes: %v, want %v",
						tc.name, form, connections, got, tc.passes)
				}
				writeOnce(t, d, tc.in)
				if got := len(inner.wrote()) == 1; got != tc.passes {
					t.Errorf("%s in %s, by connection %v: the packet in passes: %v, want %v",
						tc.name, form, connections, got, tc.passes)
				}
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			}
		}
		// The one who decides by connection is told so too.
		d, _ := newFilter(t, 1, Rules{Allow: rules("10.10.0.1"), Deny: rules("10.10.0.1 udp")})
		if denied, allowed := d.Verdicts(addr(form), protoTCP, 443); denied || allowed {
			t.Errorf("%s: denied %v, allowed %v; no rule allows it, and none denies TCP", form, denied, allowed)
		}
		if denied, _ := d.Verdicts(addr(form), protoUDP, 53); !denied {
			t.Errorf("%s: the deny list does not name it for UDP", form)
		}
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	}
}
