package filter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// rule is a rule as text, as ParseRule would read it.
func rule(text string) Rule {
	r, err := ParseRule(text)
	if err != nil {
		panic(err)
	}
	return r
}

// rules is a list of rules, as text.
func rules(text ...string) []Rule {
	list := make([]Rule, 0, len(text))
	for _, t := range text {
		list = append(list, rule(t))
	}
	return list
}

// byAddress is what the rule set says of an address by itself: of a packet
// that is known by its address alone, as Why is asked of it.
func byAddress(set *ruleSet, remote netip.Addr) Verdict {
	var p Packet
	return set.verdict(remote, &p, 0)
}

// TestVerdict is the table of the lists (playbook, M3, "done when"): allow
// only, deny only, overlapping ranges, IPv4 and IPv6, the first and the
// last address of a range, and an empty list with each default. The
// address is the one at the other end of a packet. The rules say no
// protocol: those that say one are in TestVerdictOfARuleWithAProtocolAndAPort.
func TestVerdict(t *testing.T) {
	tests := []struct {
		name   string
		set    Rules
		remote string
		want   Verdict
	}{
		// Allow only: the default is deny.
		{"allow only: the address", Rules{Allow: rules("10.10.0.1")}, "10.10.0.1", Allow},
		{"allow only: its neighbour", Rules{Allow: rules("10.10.0.1")}, "10.10.0.2", Deny},
		{"allow only: a range", Rules{Allow: rules("10.10.0.0/24")}, "10.10.0.7", Allow},
		{"allow only: outside the range", Rules{Allow: rules("10.10.0.0/24")}, "10.10.1.7", Deny},
		{"allow only: two ranges, the address is in the second",
			Rules{Allow: rules("10.10.0.0/24", "10.20.0.0/24")}, "10.20.0.9", Allow},

		// Deny only: the default is allow.
		{"deny only: the address", Rules{Default: Allow, Deny: rules("10.10.0.1")}, "10.10.0.1", Deny},
		{"deny only: its neighbour", Rules{Default: Allow, Deny: rules("10.10.0.1")}, "10.10.0.2", Allow},
		{"deny only: a range", Rules{Default: Allow, Deny: rules("10.10.0.0/24")}, "10.10.0.7", Deny},
		{"deny only: outside the range", Rules{Default: Allow, Deny: rules("10.10.0.0/24")}, "10.10.1.7", Allow},

		// Overlapping ranges.
		{"overlapping ranges: a denied range inside an allowed one",
			Rules{Allow: rules("10.0.0.0/8"), Deny: rules("10.1.0.0/16")}, "10.1.2.3", Deny},
		{"overlapping ranges: the allowed range around the denied one",
			Rules{Allow: rules("10.0.0.0/8"), Deny: rules("10.1.0.0/16")}, "10.2.3.4", Allow},
		{"overlapping ranges: an allowed range inside a denied one, and deny wins",
			Rules{Allow: rules("10.1.0.0/16"), Deny: rules("10.0.0.0/8")}, "10.1.2.3", Deny},
		{"overlapping ranges: one address denied inside an allowed range",
			Rules{Allow: rules("10.10.0.0/24"), Deny: rules("10.10.0.1")}, "10.10.0.1", Deny},
		{"overlapping ranges: the same range in both lists, and deny wins",
			Rules{Allow: rules("10.0.0.0/8"), Deny: rules("10.0.0.0/8")}, "10.5.5.5", Deny},
		{"overlapping ranges: with the default allow, the deny list makes the exceptions",
			Rules{Default: Allow, Deny: rules("10.1.0.0/16", "10.1.4.0/24")}, "10.1.4.9", Deny},
		{"overlapping ranges: with the default allow, the allow list changes nothing",
			Rules{Default: Allow, Allow: rules("10.0.0.0/8"), Deny: rules("10.1.0.0/16")}, "10.1.2.3", Deny},

		// IPv4 and IPv6.
		{"IPv6: an address", Rules{Allow: rules("fd00::1")}, "fd00::1", Allow},
		{"IPv6: its neighbour", Rules{Allow: rules("fd00::1")}, "fd00::2", Deny},
		{"IPv6: a range", Rules{Allow: rules("fd00::/64")}, "fd00::abcd", Allow},
		{"IPv6: outside the range", Rules{Allow: rules("fd00::/64")}, "fd00:0:0:1::1", Deny},
		{"IPv6: denied inside an allowed range",
			Rules{Allow: rules("fd00::/16"), Deny: rules("fd00:0:0:1::/64")}, "fd00:0:0:1::5", Deny},
		{"IPv6: deny only", Rules{Default: Allow, Deny: rules("fd00::/16")}, "fd00::5", Deny},
		{"IPv6 and IPv4: each list has rules of both families",
			Rules{Allow: rules("10.10.0.0/24", "fd00::/64")}, "10.10.0.3", Allow},
		{"IPv6 and IPv4: the IPv6 rule matches the IPv6 address",
			Rules{Allow: rules("10.10.0.0/24", "fd00::/64")}, "fd00::3", Allow},
		{"IPv6 and IPv4: an IPv4 rule does not match an IPv6 address",
			Rules{Allow: rules("0.0.0.0/0")}, "fd00::1", Deny},
		{"IPv6 and IPv4: an IPv6 rule does not match an IPv4 address",
			Rules{Allow: rules("::/0")}, "10.10.0.1", Deny},
		{"IPv6 and IPv4: an IPv4 deny rule does not match an IPv6 address",
			Rules{Default: Allow, Deny: rules("0.0.0.0/0")}, "fd00::1", Allow},
		{"IPv6 and IPv4: an IPv6 deny rule does not match an IPv4 address",
			Rules{Default: Allow, Deny: rules("::/0")}, "10.10.0.1", Allow},

		// The first and the last address of a range.
		{"the first address of a range", Rules{Allow: rules("10.10.0.0/24")}, "10.10.0.0", Allow},
		{"the last address of a range", Rules{Allow: rules("10.10.0.0/24")}, "10.10.0.255", Allow},
		{"before the first address of a range", Rules{Allow: rules("10.10.0.0/24")}, "10.9.255.255", Deny},
		{"after the last address of a range", Rules{Allow: rules("10.10.0.0/24")}, "10.10.1.0", Deny},
		{"the first address of a range that does not start at a byte",
			Rules{Allow: rules("10.10.0.8/29")}, "10.10.0.8", Allow},
		{"the last address of a range that does not end at a byte",
			Rules{Allow: rules("10.10.0.8/29")}, "10.10.0.15", Allow},
		{"after a range that does not end at a byte",
			Rules{Allow: rules("10.10.0.8/29")}, "10.10.0.16", Deny},
		{"the first address of an IPv6 range", Rules{Allow: rules("fd00::/64")}, "fd00::", Allow},
		{"the last address of an IPv6 range",
			Rules{Allow: rules("fd00::/64")}, "fd00::ffff:ffff:ffff:ffff", Allow},
		{"after an IPv6 range", Rules{Allow: rules("fd00::/64")}, "fd00:0:0:1::", Deny},
		{"the first address of the whole of IPv4", Rules{Allow: rules("0.0.0.0/0")}, "0.0.0.0", Allow},
		{"the last address of the whole of IPv4", Rules{Allow: rules("0.0.0.0/0")}, "255.255.255.255", Allow},
		{"the first address of the whole of IPv6", Rules{Allow: rules("::/0")}, "::", Allow},
		{"the last address of the whole of IPv6",
			Rules{Allow: rules("::/0")}, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Allow},

		// An empty list with each default.
		{"empty lists, default deny", Rules{}, "10.10.0.1", Deny},
		{"empty lists, default deny, IPv6", Rules{}, "fd00::1", Deny},
		{"empty lists, default allow", Rules{Default: Allow}, "10.10.0.1", Allow},
		{"empty lists, default allow, IPv6", Rules{Default: Allow}, "fd00::1", Allow},
		{"an empty allow list, default deny: nothing passes", Rules{Allow: []Rule{}}, "10.10.0.1", Deny},
		{"an empty deny list, default allow: everything passes", Rules{Default: Allow, Deny: []Rule{}}, "10.10.0.1", Allow},

		// What a packet never has, and what a rule was never meant to be.
		{"the zero value of Rules denies", Rules{}, "10.10.0.1", Deny},
		{"a default that is neither allow nor deny denies", Rules{Default: Verdict(7)}, "10.10.0.1", Deny},
		// "" is the zero value of an address.
		{"no address denies, also with the default allow", Rules{Default: Allow}, "", Deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			remote := netip.Addr{}
			if tt.remote != "" {
				remote = addr(tt.remote)
			}
			got := byAddress(compile(tt.set), remote)
			if got != tt.want {
				t.Errorf("the verdict for %s is %v, want %v", tt.remote, got, tt.want)
			}
		})
	}
}

// TestAVerdictOfAnAddressInIPv6FormIsTheVerdictOfTheIPv4Address: a packet
// can carry ::ffff:10.10.0.1 where it carries 10.10.0.1. The lists must
// say of one what they say of the other.
func TestAVerdictOfAnAddressInIPv6FormIsTheVerdictOfTheIPv4Address(t *testing.T) {
	set := compile(Rules{Allow: rules("10.0.0.0/8"), Deny: rules("10.1.0.0/16")})
	for _, tc := range []struct{ v4, v6 string }{
		{"10.2.3.4", "::ffff:10.2.3.4"}, {"10.1.2.3", "::ffff:10.1.2.3"},
	} {
		got := byAddress(set, addr(tc.v6))
		if want := byAddress(set, addr(tc.v4)); got != want {
			t.Errorf("%s gets %v, and %s gets %v: both are one address", tc.v6, got, tc.v4, want)
		}
	}
	// A rule in that form is refused, so nobody relies on it.
	if _, err := ParseRule("::ffff:10.0.0.0/104"); err == nil {
		t.Error("a rule in the IPv6 form of an IPv4 network was accepted")
	}
}

func TestParseRule(t *testing.T) {
	tests := []struct {
		text string
		want string
	}{
		{"10.10.0.1", "10.10.0.1/32"},
		{"fd00::1", "fd00::1/128"},
		{"10.10.0.0/24", "10.10.0.0/24"},
		{"fd00::/64", "fd00::/64"},
		{"0.0.0.0/0", "0.0.0.0/0"},
		{"::/0", "::/0"},
		{" 10.10.0.1 ", "10.10.0.1/32"}, // as a shell can pass it
		{"2001:db8:0:0:0:0:0:1/128", "2001:db8::1/128"},
	}
	for _, tt := range tests {
		got, err := ParseRule(tt.text)
		if err != nil {
			t.Errorf("ParseRule(%q) gave %v", tt.text, err)
			continue
		}
		if got.String() != tt.want {
			t.Errorf("ParseRule(%q) gave %s, want %s", tt.text, got, tt.want)
		}
	}
}

func TestParseRuleRefusesWhatIsNoRule(t *testing.T) {
	tests := []struct {
		text string
		want string // is in the error
	}{
		{"", "neither an address nor a network"},
		{"10.10.0.300", "neither an address nor a network"},
		{"10.10.0.1:5201", "neither an address nor a network"},
		{"10.10.0.0/33", "neither an address nor a network"},
		{"fd00::/129", "neither an address nor a network"},
		{"10.10.0.1/32/3", "neither an address nor a network"},
		{"example.com", "neither an address nor a network"},
		{"10.10.0.9/24", `has bits after the network; write it as 10.10.0.0/24`},
		{"fd00::1/64", "has bits after the network; write it as fd00::/64"},
		{"::ffff:10.0.0.0/104", "write it as 10.0.0.0/8"},
		{"::ffff:10.10.0.1", "write it as 10.10.0.1"},
		{"fe80::1%eth0", "has a zone"},
		{strings.Repeat("1", 100), "longer than any rule"},
		{"10.10.0.1 tcp 443 udp", `a rule is an address or a network, a protocol and a port`},
		{"tcp", "neither an address nor a network"},
		{"10.0.0.0/8 sctp", `is a protocol, "tcp", "udp" or "icmp"`},
		{"10.0.0.0/8 TCP", `is a protocol, "tcp", "udp" or "icmp"`},
		{"10.0.0.0/8 443", `is a protocol, "tcp", "udp" or "icmp"`},
		{"10.0.0.0/8 icmp 8", "icmp has no port"},
		{"fd00::/64 icmp 0", "icmp has no port"},
		{"10.0.0.0/8 tcp 0", `the port is one, "443"`},
		{"10.0.0.0/8 tcp 65536", `the port is one, "443"`},
		{"10.0.0.0/8 tcp -443", `the port is one, "443"`},
		{"10.0.0.0/8 tcp 443-", `the port is one, "443"`},
		{"10.0.0.0/8 tcp 8443-443", "the first port of the row is after its last one"},
		{"10.0.0.0/8 tcp 443-8443-9443", `the port is one, "443"`},
		{"10.0.0.0/8 tcp 443 8443", `a rule is an address or a network, a protocol and a port`},
		{"10.0.0.0/8 tcp +443", `the port is one, "443"`},
		{"10.0.0.0/8 tcp 4_43", `the port is one, "443"`},
		{"fe80::1%eth0 tcp", "has a zone"},
	}
	for _, tt := range tests {
		_, err := ParseRule(tt.text)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("ParseRule(%q) gave %v, want an error that says %q", tt.text, err, tt.want)
		}
		// What is refused is not repeated at length: an error ends in the
		// log of the server.
		if err != nil && len(err.Error()) > 200 {
			t.Errorf("ParseRule(%q) gives an error of %d characters", tt.text, len(err.Error()))
		}
	}
}

// TestTheErrorOfARuleWithAZoneIsQuoted: the text of a zone may hold any
// character, and the error of a rule ends in the log of the server and in
// the terminal of the CLI. A newline or an escape sequence in a zone must
// not make a line of the log or reach a terminal.
func TestTheErrorOfARuleWithAZoneIsQuoted(t *testing.T) {
	for _, text := range []string{
		"fe80::1%x\nforged line",
		"fe80::1%x\x1b[31mred",
		"::ffff:10.0.0.1%x\ty",
		"fe80::1%x\x00y",
		"fe80::1%x\ry",
	} {
		_, err := ParseRule(text)
		if err == nil || !strings.Contains(err.Error(), "has a zone") {
			t.Fatalf("ParseRule(%q) gave %v, want an error about the zone", text, err)
		}
		if strings.ContainsAny(err.Error(), "\n\r\x1b\t\x00") {
			t.Errorf("the error of %q holds a control character: %q", text, err)
		}
		// The quoted text still says the address that was refused.
		if !strings.Contains(err.Error(), "fe80::1%x") &&
			!strings.Contains(err.Error(), "::ffff:10.0.0.1%x") {
			t.Errorf("the error does not say the address: %q", err)
		}
	}
}

func TestCheck(t *testing.T) {
	good := Rules{Allow: rules("10.10.0.0/24", "fd00::/64"), Deny: rules("10.10.0.1")}
	if err := good.Check(); err != nil {
		t.Errorf("Check refuses a rule set that can be used: %v", err)
	}
	// Check changes nothing: the order is for whoever shows the lists.
	if good.Allow[0].String() != "10.10.0.0/24" || good.Deny[0].String() != "10.10.0.1/32" {
		t.Errorf("Check changed the rule set: %+v", good)
	}

	tests := []struct {
		name string
		set  Rules
		want string // "" when Check takes the rule set
	}{
		{
			"a rule twice in one list",
			Rules{Allow: rules("10.10.0.1", "10.10.0.1")},
			"the allow list has the rule 10.10.0.1/32 twice",
		},
		{
			"a rule with a port twice in one list",
			Rules{Allow: rules("10.0.0.0/8 tcp 443", "10.0.0.0/8 tcp 443-443")},
			"the allow list has the rule 10.0.0.0/8 tcp 443 twice",
		},
		{
			"the same network with another protocol, and with another port, in both lists: nothing is refused",
			Rules{Allow: rules("10.0.0.0/8 tcp", "10.0.0.0/8 tcp 80"),
				Deny: rules("10.0.0.0/8 udp", "10.0.0.0/8 tcp 443")},
			"",
		},
		{
			"the same rule in both lists: deny wins, and nothing is refused",
			Rules{Allow: rules("10.10.0.1"), Deny: rules("10.10.0.1")},
			"",
		},
		{
			"a rule with bits after the network",
			Rules{Deny: []Rule{{Net: netip.MustParsePrefix("10.10.0.9/24")}}},
			"rule 1 of the deny list: 10.10.0.9/24 has bits after the network",
		},
		{
			"a rule in the IPv6 form of an IPv4 network",
			Rules{Allow: []Rule{{Net: netip.MustParsePrefix("::ffff:10.0.0.0/104")}}},
			"rule 1 of the allow list: ::ffff:10.0.0.0/104 is an IPv6 form",
		},
		{
			"a rule that is no network",
			Rules{Deny: []Rule{{}}},
			"rule 1 of the deny list: it is not a network",
		},
		{
			"a rule that is no network, in the allow list",
			Rules{Allow: []Rule{{}}},
			"rule 1 of the allow list: it is not a network",
		},
		{
			"a rule with bits after the network, and a port",
			Rules{Deny: []Rule{{Net: netip.MustParsePrefix("10.10.0.9/24"), Proto: protoTCP, First: 80, Last: 80}}},
			"rule 1 of the deny list: 10.10.0.9/24 has bits after the network",
		},
		{
			"a port without a protocol",
			Rules{Deny: []Rule{{Net: rule("10.0.0.0/8").Net, First: 443, Last: 443}}},
			"rule 1 of the deny list: 10.0.0.0/8 443: a port without a protocol",
		},
		{
			"a port with icmp",
			Rules{Deny: []Rule{{Net: rule("10.0.0.0/8").Net, Proto: protoICMP, First: 8, Last: 8}}},
			"rule 1 of the deny list: 10.0.0.0/8 icmp 8: only tcp and udp have a port in a rule",
		},
		{
			"a row whose last port is before its first",
			Rules{Deny: []Rule{{Net: rule("10.0.0.0/8").Net, Proto: protoUDP, First: 6999, Last: 6881}}},
			"rule 1 of the deny list: 10.0.0.0/8 udp 6999-6881: the ports of the rule are not a row",
		},
		{
			"a row that begins at port zero",
			Rules{Deny: []Rule{{Net: rule("10.0.0.0/8").Net, Proto: protoUDP, First: 0, Last: 1024}}},
			"rule 1 of the deny list: 10.0.0.0/8 udp 0-1024: the ports of the rule are not a row",
		},
		{
			"a protocol that a rule cannot name",
			Rules{Deny: []Rule{{Net: rule("10.0.0.0/8").Net, Proto: protoESP}}},
			"rule 1 of the deny list: 10.0.0.0/8 50: the protocol is tcp, udp or icmp",
		},
		{
			"too many rules in the allow list",
			Rules{Allow: manyRules(MaxRules + 1)},
			fmt.Sprintf("the allow list has %d rules, and one list holds at most %d",
				MaxRules+1, MaxRules),
		},
		{
			"too many rules in the deny list",
			Rules{Default: Allow, Deny: manyRules(MaxRules + 1)},
			fmt.Sprintf("the deny list has %d rules, and one list holds at most %d",
				MaxRules+1, MaxRules),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.set.Check()
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Check gave %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Check gave %v, want an error that says %q", err, tt.want)
			}
		})
	}
	// One list may hold exactly MaxRules.
	if err := (Rules{Allow: manyRules(MaxRules)}).Check(); err != nil {
		t.Errorf("Check refuses a list of exactly %d rules: %v", MaxRules, err)
	}
}

// manyRules makes n rules of single addresses, all different.
func manyRules(n int) []Rule {
	list := make([]Rule, 0, n)
	for i := 0; i < n; i++ {
		list = append(list, Rule{Net: netip.PrefixFrom(
			netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 32)})
	}
	return list
}

func TestCompare(t *testing.T) {
	got := rules("10.10.0.0/24", "fd00::/64", "10.0.0.0/8", "10.10.0.0/16", "10.10.0.1")
	slices.SortFunc(got, Compare)
	want := []string{"10.0.0.0/8", "10.10.0.0/16", "10.10.0.0/24", "10.10.0.1/32", "fd00::/64"}
	for i, r := range got {
		if r.String() != want[i] {
			t.Fatalf("in order the rules are %v, want %v", got, want)
		}
	}
	if Compare(rule("10.0.0.0/8"), rule("10.0.0.0/8")) != 0 {
		t.Error("Compare says that a rule differs from itself")
	}
}

// TestCompileKeepsItsOwnLists: a rule set is made from the lists as they
// are at that moment. What the caller does with them after changes
// nothing in it.
func TestCompileKeepsItsOwnLists(t *testing.T) {
	allow := rules("10.10.0.1")
	set := compile(Rules{Allow: allow})
	allow[0] = rule("10.10.0.2")
	if got := byAddress(set, addr("10.10.0.1")); got != Allow {
		t.Errorf("a change to the list of the caller changed the rule set: 10.10.0.1 gets %v", got)
	}
	if got := byAddress(set, addr("10.10.0.2")); got != Deny {
		t.Errorf("10.10.0.2 gets %v, want deny: it was never in the rule set", got)
	}
}

func TestVerdictString(t *testing.T) {
	if Deny.String() != "deny" || Allow.String() != "allow" || Verdict(9).String() != "deny" {
		t.Errorf("the verdicts say %q, %q and %q", Deny, Allow, Verdict(9))
	}
	if !errors.Is(fmt.Errorf("x: %w", ErrNotIP), ErrNotIP) {
		t.Error("the errors of the parser are not values")
	}
}

// FuzzParseRule gives ParseRule whatever text the source of fuzzing makes
// of the rules of the tests, with a protocol and a port among them
// (M-Fixing, part 2). It must give a rule or an error, and never panic.
// A rule it gives is one that Check takes, and reads back as itself. What
// the lists do with it must not panic either, for any end of a packet.
//
//	go test -fuzz=FuzzParseRule -fuzztime=10m ./internal/filter
//
// Without -fuzz, as tools/check runs it, the seeds alone are checked.
func FuzzParseRule(f *testing.F) {
	for _, text := range []string{"10.10.0.1", "fd00::1", "10.10.0.0/24", "fd00::/64",
		"0.0.0.0/0", "::/0", "10.10.0.9/24", "::ffff:10.0.0.0/104", "", "fe80::1%eth0",
		"10.10.0.1:5201",
		"10.0.0.0/8 tcp", "10.0.0.0/8 udp", "10.0.0.0/8 icmp", "fd00::/64 icmp",
		"10.0.0.0/8 tcp 443", "0.0.0.0/0 udp 6881-6999", "fd00::/64 tcp 1-65535",
		"10.0.0.0/8 443", "10.0.0.0/8 icmp 8", "10.0.0.0/8 tcp 8443-443", "10.0.0.0/8 sctp",
		"  10.0.0.0/8\ttcp   443 "} {
		f.Add(text, uint8(0), uint16(0), false)
	}
	f.Fuzz(func(t *testing.T, text string, proto uint8, port uint16, fragment bool) {
		r, err := ParseRule(text)
		if err != nil {
			return
		}
		if err := CheckRule(r); err != nil {
			t.Fatalf("ParseRule(%q) gave %s, which CheckRule refuses: %v", text, r, err)
		}
		if err := (Rules{Allow: []Rule{r}, Deny: []Rule{r}}).Check(); err != nil {
			t.Fatalf("ParseRule(%q) gave %s, which Check refuses: %v", text, r, err)
		}
		back, err := ParseRule(r.String())
		if err != nil || back != r {
			t.Fatalf("%s does not read back as itself: %s, %v", r, back, err)
		}
		// What the lists do with it must not panic, and must say one of
		// the two verdicts, for any end of a packet.
		p := Packet{Proto: proto, Fragment: fragment}
		set := compile(Rules{Allow: []Rule{r}, Deny: []Rule{r}})
		if v := set.verdict(netip.MustParseAddr("10.10.0.1"), &p, port); v != Allow && v != Deny {
			t.Fatalf("the verdict of a packet is %v", v)
		}
		if v := compile(Rules{Deny: []Rule{r}}).verdict(netip.MustParseAddr("fd00::1"), &Packet{}, 0); v != Deny && v != Allow {
			t.Fatalf("the verdict of a packet of IPv6 is %v", v)
		}
	})
}
