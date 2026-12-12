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
	prefixes := func(texts ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, text := range texts {
			out = append(out, netip.MustParsePrefix(text))
		}
		return out
	}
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
			verdict, list, rule := lists.Why(addr)
			if verdict != set.verdict(addr) {
				t.Errorf("with the default %v, Why says %v of %s and a packet gets %v", def, verdict, c.addr, set.verdict(addr))
			}
			gotRule := ""
			if rule.IsValid() {
				gotRule = rule.String()
			}
			if list != c.list || gotRule != c.rule {
				t.Errorf("with the default %v, %s is decided by %s %q; want %s %q", def, c.addr, list, gotRule, c.list, c.rule)
			}
			if list == ByDefault && verdict != def {
				t.Errorf("%s is in neither list and gets %v; want the default, %v", c.addr, verdict, def)
			}
			by, denied := lists.DeniedBy(addr)
			if denied != set.denied(addr) {
				t.Errorf("DeniedBy says %v of %s and the device %v", denied, c.addr, set.denied(addr))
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
		if verdict, list, _ := lists.Why(addr); verdict != Deny || list != ByDefault || verdict != compile(lists).verdict(addr) {
			t.Errorf("of %v Why says %v by %s; want deny, as a packet gets", addr, verdict, list)
		}
		if _, denied := lists.DeniedBy(addr); denied {
			t.Errorf("%v is named by the deny list; want not", addr)
		}
	}
}
