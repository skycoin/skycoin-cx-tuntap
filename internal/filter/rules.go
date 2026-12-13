package filter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Verdict is what the filter does with a packet.
type Verdict uint8

const (
	// Deny drops the packet. It is the zero value: a Verdict that was
	// never set denies, so nothing passes that was not allowed.
	Deny Verdict = iota
	// Allow passes the packet on: to the transport, or to the system.
	Allow
)

// String is the verdict as the API and the CLI say it.
func (v Verdict) String() string {
	if v == Allow {
		return "allow"
	}
	return "deny" // also for a value that is neither: it denies
}

// MaxRules is how many rules one list may hold. Every packet is matched
// against every rule of a list, so this keeps the work per packet bounded.
const MaxRules = 1024

// Rule is one rule of a list: a network, and what it says of the protocol
// and of the port at one end of a packet (playbook, M-Fixing, part 2;
// docs/design/M-Fixing.md, section 3).
//
// The zero value of Proto says every protocol, and the zero value of First
// says every port: such a rule is the rule as it was before part 2. The
// zero value of Net is no rule (CheckRule).
type Rule struct {
	// Net is the network of the rule, as it is kept: an address alone is
	// a network of one address (/32 or /128).
	Net netip.Prefix
	// Proto is the protocol the rule names: protoTCP, protoUDP, and
	// protoICMP in a network of IPv4 or protoICMPv6 in one of IPv6. Zero
	// says every protocol.
	Proto uint8
	// First and Last are the ports of the rule, from the first to the
	// last of a row, both included. First is 0 for every port, and Last
	// is 0 then. They are given only with Proto tcp or udp.
	First, Last uint16
}

// String is the rule as ParseRule reads it and as the lists show it: the
// network, then the protocol, then a port or the first and the last of a
// row, with one space between them.
func (r Rule) String() string {
	var b strings.Builder
	b.WriteString(r.Net.String())
	if r.Proto != 0 {
		b.WriteByte(' ')
		b.WriteString(ruleProtocol(r.Proto))
	}
	switch {
	case r.First == 0:
	case r.Last > r.First:
		fmt.Fprintf(&b, " %d-%d", r.First, r.Last)
	default:
		fmt.Fprintf(&b, " %d", r.First)
	}
	return b.String()
}

// ruleProtocol is the protocol of a rule as its text says it. Both ICMP
// are "icmp": which one a rule names is said by its network.
func ruleProtocol(proto uint8) string {
	switch proto {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	case protoICMP, protoICMPv6:
		return "icmp"
	}
	return strconv.Itoa(int(proto))
}

// Rules is the whole rule set of one moment: the default, and the two
// lists (docs/design/M3-allow-deny-lists.md, sections 2 to 4).
type Rules struct {
	// Default is the verdict for an address that is in neither list.
	Default Verdict
	// Allow and Deny are the rules.
	Allow []Rule
	Deny  []Rule
}

// Check reports what cannot be used in r. It does not change r.
//
// The order of the rules is not checked: a list is shown in the order of
// Compare, whoever reads it.
func (r Rules) Check() error {
	for _, list := range []struct {
		name  string
		rules []Rule
	}{{"allow", r.Allow}, {"deny", r.Deny}} {
		if len(list.rules) > MaxRules {
			return fmt.Errorf("the %s list has %d rules, and one list holds at most %d",
				list.name, len(list.rules), MaxRules)
		}
		seen := make(map[Rule]struct{}, len(list.rules))
		for i, rule := range list.rules {
			if err := CheckRule(rule); err != nil {
				return fmt.Errorf("rule %d of the %s list: %w", i+1, list.name, err)
			}
			if _, there := seen[rule]; there {
				return fmt.Errorf("the %s list has the rule %s twice", list.name, rule)
			}
			seen[rule] = struct{}{}
		}
	}
	return nil
}

// CheckRule reports whether rule can be used. The network is one as it is
// kept: one with bits after the network is refused and not cut off, and an
// IPv4 network in an IPv6 form is refused too, as both would be another
// rule than the one written. The protocol is one that a rule names, and
// the ports are a row, with tcp and udp alone.
func CheckRule(rule Rule) error {
	switch {
	case !rule.Net.IsValid():
		return errors.New("it is not a network")
	case rule.Net.Addr().Is4In6():
		if rule.Net.Bits() >= 96 {
			v4 := netip.PrefixFrom(rule.Net.Addr().Unmap(), rule.Net.Bits()-96)
			return fmt.Errorf("%s is an IPv6 form of an IPv4 network; write it as %s",
				rule.Net, v4)
		}
		return fmt.Errorf("%s is an IPv6 form of an IPv4 network", rule.Net)
	case rule.Net.Addr() != rule.Net.Masked().Addr():
		return fmt.Errorf("%s has bits after the network; write it as %s",
			rule.Net, rule.Net.Masked())
	}
	switch rule.Proto {
	case 0, protoTCP, protoUDP, protoICMP, protoICMPv6:
	default:
		return fmt.Errorf("%s: the protocol is tcp, udp or icmp", rule)
	}
	switch {
	case rule.Proto == 0 && (rule.First != 0 || rule.Last != 0):
		return fmt.Errorf("%s %d: a port without a protocol; a port is given with tcp or udp",
			rule.Net, rule.First)
	case rule.Proto == protoTCP || rule.Proto == protoUDP:
		if rule.First > rule.Last || rule.First == 0 && rule.Last != 0 {
			return fmt.Errorf("%s %s %d-%d: the ports of the rule are not a row from the first to the last",
				rule.Net, ruleProtocol(rule.Proto), rule.First, rule.Last)
		}
	case rule.First != 0 || rule.Last != 0:
		return fmt.Errorf("%s: only tcp and udp have a port in a rule", rule)
	}
	return nil
}

// Compare says in which order rules are kept and shown: by address, for
// one address the wider network first, then for one network the rule of
// every protocol, then by protocol, then by the first port and the wider
// row.
func Compare(a, b Rule) int {
	if c := a.Net.Addr().Compare(b.Net.Addr()); c != 0 {
		return c
	}
	if c := a.Net.Bits() - b.Net.Bits(); c != 0 {
		return c
	}
	if a.Proto != b.Proto {
		return int(a.Proto) - int(b.Proto)
	}
	if a.First != b.First {
		return int(a.First) - int(b.First)
	}
	return int(b.Last) - int(a.Last)
}

// maxRuleText is how long the text of a rule may be. The longest is an
// IPv6 network written in full with a row of ports, "ffff:ffff:ffff:ffff:
// ffff:ffff:255.255.255.255/128 udp 65535-65535": 65 characters. What is
// longer is no rule, and is not repeated in an error, where it would end
// in the log of the server.
const maxRuleText = 80

// errNoRule is said of a first word that is neither an address nor a
// network.
var errNoRule = errors.New(`it is neither an address nor a network, like "10.10.0.1" or "10.10.0.0/24"`)

// errProtocol is said of a second word that is no protocol.
var errProtocol = errors.New(`the word after an address or a network is a protocol, "tcp", "udp" or "icmp", and a port comes after it: "10.0.0.0/8 tcp 443"`)

// errPort is said of a third word that is no port and no row of ports.
var errPort = errors.New(`the port is one, "443", or the first and the last of a row, "6881-6999"`)

// ParseRule reads a rule as an administrator writes it (docs/design/
// M-Fixing.md, section 3): an address, "10.10.0.1", which is a rule for
// that one machine, or a network, "10.10.0.0/24"; then a protocol, "tcp",
// "udp" or "icmp"; then a port, "443", or the first and the last of a row,
// "6881-6999". The words stand apart by white space, as much of it as a
// shell or a file has. It gives the rule as it is kept.
//
// What is no rule gives an error that says what to write instead.
func ParseRule(text string) (Rule, error) {
	text = strings.TrimSpace(text)
	if len(text) > maxRuleText {
		return Rule{}, errors.New("it is longer than any rule")
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return Rule{}, errNoRule
	}
	if len(words) > 3 {
		return Rule{}, errors.New(`a rule is an address or a network, a protocol and a port, like "10.0.0.0/8 tcp 443"`)
	}
	net, err := parseNetwork(words[0])
	if err != nil {
		return Rule{}, err
	}
	rule := Rule{Net: net}
	if len(words) == 1 {
		return rule, nil // the rule of every protocol and every port
	}
	switch words[1] {
	case "tcp":
		rule.Proto = protoTCP
	case "udp":
		rule.Proto = protoUDP
	case "icmp":
		// A ping of IPv6 is ICMPv6, in a network of IPv6.
		rule.Proto = protoICMP
		if !net.Addr().Is4() {
			rule.Proto = protoICMPv6
		}
	default:
		return Rule{}, errProtocol
	}
	if len(words) == 2 {
		return rule, nil
	}
	if rule.Proto == protoICMP || rule.Proto == protoICMPv6 {
		return Rule{}, fmt.Errorf("icmp has no port; write it as %q", rule.String())
	}
	first, last, err := parsePorts(words[2])
	if err != nil {
		return Rule{}, err
	}
	rule.First, rule.Last = first, last
	return rule, nil
}

// parseNetwork reads an address or a network, and gives the rule as it is
// kept: an address alone is one of a single address.
func parseNetwork(text string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(text); err == nil {
		switch {
		case addr.Zone() != "":
			// The text is quoted: a zone may hold any character, and the
			// error ends up in the log of the server. A newline or an
			// escape sequence in it must not make a line of that log.
			return netip.Prefix{}, fmt.Errorf("%q has a zone, which an address of the tunnel cannot have", text)
		case addr.Is4In6():
			// No zone, so the text has no control character: it is a
			// valid address, and it is given as it is written.
			return netip.Prefix{}, fmt.Errorf("%s is an IPv6 form of an IPv4 address; write it as %s",
				text, addr.Unmap())
		}
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	rule, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, errNoRule
	}
	if err := CheckRule(Rule{Net: rule}); err != nil {
		return netip.Prefix{}, err
	}
	return rule, nil
}

// parsePorts reads a port, "443", or the first and the last of a row,
// "6881-6999". One port is a row of one.
func parsePorts(text string) (first, last uint16, err error) {
	low, high, row := strings.Cut(text, "-")
	first, ok := portNumber(low)
	if !ok {
		return 0, 0, errPort
	}
	if !row {
		return first, first, nil
	}
	if last, ok = portNumber(high); !ok {
		return 0, 0, errPort
	}
	if first > last {
		return 0, 0, errors.New(`the first port of the row is after its last one: write it as "6881-6999"`)
	}
	return first, last, nil
}

// portNumber reads a port: digits only, from 1 to 65535.
func portNumber(text string) (uint16, bool) {
	if len(text) == 0 || len(text) > 5 {
		return 0, false
	}
	var port uint32
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
		port = port*10 + uint32(text[i]-'0')
	}
	return uint16(port), port >= 1 && port <= 65535
}

// ruleSet is the rules of one moment in the form in which a packet is
// matched against them. It is made once and never changed: a packet reads
// one whole rule set, whoever changes the lists meanwhile.
type ruleSet struct {
	def   Verdict
	allow []Rule
	deny  []Rule
}

// compile makes the rule set of rules. The lists are copied, so that a
// change to rules later changes nothing in the set.
func compile(rules Rules) *ruleSet {
	set := &ruleSet{def: rules.Default,
		allow: slices.Clone(rules.Allow), deny: slices.Clone(rules.Deny)}
	slices.SortFunc(set.allow, Compare)
	slices.SortFunc(set.deny, Compare)
	return set
}

// verdict is what the lists say of one end of a packet (docs/design/
// M3-allow-deny-lists.md, section 2): its address, and for a rule with a
// protocol the protocol of the packet and for a rule with a port the port
// of that end (endPort). The deny list wins over the allow list, and an
// end that no rule names gets the default.
func (rs *ruleSet) verdict(remote netip.Addr, p *Packet, port uint16) Verdict {
	if !remote.IsValid() || remote.Zone() != "" {
		return Deny // no address that a rule could name
	}
	// An address in the IPv6 form of an IPv4 one is the IPv4 address.
	// Parse reads it as that, and a rule can be written only as that.
	remote = remote.Unmap()
	if listed(rs.deny, remote, p, port) ||
		(rs.def != Allow && !listed(rs.allow, remote, p, port)) {
		return Deny
	}
	return Allow
}

// denied says whether a rule of the deny list names one end of a packet,
// whatever the default and the allow list say.
func (rs *ruleSet) denied(remote netip.Addr, p *Packet, port uint16) bool {
	if !remote.IsValid() || remote.Zone() != "" {
		return false
	}
	return listed(rs.deny, remote.Unmap(), p, port)
}

// listed says whether a rule of list names one end of a packet. An IPv4
// rule has IPv4 addresses only, and an IPv6 rule IPv6 addresses.
func listed(list []Rule, remote netip.Addr, p *Packet, port uint16) bool {
	for _, rule := range list {
		if rule.names(remote, p, port) {
			return true
		}
	}
	return false
}

// names says whether the rule names one end of a packet: remote is the
// address of that end, p the packet and port the port of that end. The
// zero value of p is a packet of which nothing is known but the address:
// then only a rule without a protocol names it.
func (r Rule) names(remote netip.Addr, p *Packet, port uint16) bool {
	if !r.Net.Contains(remote) {
		return false
	}
	switch {
	case r.Proto == 0:
		return true // every protocol and every port
	case r.Proto != p.Proto:
		return false
	case r.First == 0:
		return true // the protocol, every port: a later fragment too
	case p.Fragment:
		return false // a later fragment has no port
	}
	return r.First <= port && port <= r.Last
}

// The lists that Why names, with the default.
const (
	ByDeny    = "deny"
	ByAllow   = "allow"
	ByDefault = "default"
)

// Why says what the lists say of addr by itself, and what in them says it:
// ByDeny with the rule of the deny list that names addr, ByAllow with the
// rule of the allow list, or ByDefault, with no rule, for an address in
// neither list. Of several rules of a list that name the address it gives
// the narrowest, and ok says whether there is one.
//
// Only a rule without a protocol names an address by itself: one with a
// protocol or a port says something of a packet, which this is not asked
// of.
//
// It is for showing the lists to a person (the status of a hub says of
// each client what the lists make of it). A packet is not judged by it:
// that is the rule set of the device, and a test holds the two together.
func (r Rules) Why(addr netip.Addr) (verdict Verdict, by string, rule Rule, ok bool) {
	if !addr.IsValid() || addr.Zone() != "" {
		return Deny, ByDefault, Rule{}, false // no address that a rule could name
	}
	addr = addr.Unmap()
	var nothing Packet // known by its address alone
	if rule, ok := narrowest(r.Deny, addr, &nothing); ok {
		return Deny, ByDeny, rule, true
	}
	if rule, ok := narrowest(r.Allow, addr, &nothing); ok {
		return Allow, ByAllow, rule, true
	}
	if r.Default == Allow {
		return Allow, ByDefault, Rule{}, false
	}
	return Deny, ByDefault, Rule{}, false
}

// DeniedBy is the rule of the deny list that names addr by itself, and
// whether there is one: a rule without a protocol, as in Why. On a hub a
// client that one names is forwarded nothing (Device.Forwarded), whatever
// the default and the allow list say.
func (r Rules) DeniedBy(addr netip.Addr) (Rule, bool) {
	if !addr.IsValid() || addr.Zone() != "" {
		return Rule{}, false
	}
	var nothing Packet
	return narrowest(r.Deny, addr.Unmap(), &nothing)
}

// narrowest is the rule of list with the fewest addresses that names addr
// by itself.
func narrowest(list []Rule, addr netip.Addr, p *Packet) (Rule, bool) {
	var found Rule
	for _, rule := range list {
		if rule.names(addr, p, 0) && (!found.Net.IsValid() || rule.Net.Bits() > found.Net.Bits()) {
			found = rule
		}
	}
	return found, found.Net.IsValid()
}
