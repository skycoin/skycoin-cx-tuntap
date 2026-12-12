package filter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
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

// Rules is the whole rule set of one moment: the default, and the two
// lists (docs/design/M3-allow-deny-lists.md, sections 2 to 4).
type Rules struct {
	// Default is the verdict for an address that is in neither list.
	Default Verdict
	// Allow and Deny are the rules, each one network: an address alone is
	// a network of one address (/32 or /128).
	Allow []netip.Prefix
	Deny  []netip.Prefix
}

// Check reports what cannot be used in r. It does not change r.
//
// The order of the rules is not checked: a list is shown in the order of
// Compare, whoever reads it.
func (r Rules) Check() error {
	for _, list := range []struct {
		name  string
		rules []netip.Prefix
	}{{"allow", r.Allow}, {"deny", r.Deny}} {
		if len(list.rules) > MaxRules {
			return fmt.Errorf("the %s list has %d rules, and one list holds at most %d",
				list.name, len(list.rules), MaxRules)
		}
		seen := make(map[netip.Prefix]struct{}, len(list.rules))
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

// CheckRule reports whether rule can be used: it is a network, as it is
// kept. One with bits after the network is refused and not cut off, and
// an IPv4 network in an IPv6 form is refused too: both would be another
// rule than the one written.
func CheckRule(rule netip.Prefix) error {
	switch {
	case !rule.IsValid():
		return errors.New("it is not a network")
	case rule.Addr().Is4In6():
		if rule.Bits() >= 96 {
			v4 := netip.PrefixFrom(rule.Addr().Unmap(), rule.Bits()-96)
			return fmt.Errorf("%s is an IPv6 form of an IPv4 network; write it as %s",
				rule, v4)
		}
		return fmt.Errorf("%s is an IPv6 form of an IPv4 network", rule)
	case rule.Addr() != rule.Masked().Addr():
		return fmt.Errorf("%s has bits after the network; write it as %s",
			rule, rule.Masked())
	}
	return nil
}

// Compare says in which order rules are kept and shown: by address, and
// for one address the wider network first.
func Compare(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// maxRuleText is how long the text of a rule may be. The longest is an
// IPv6 network written in full, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128":
// 49 characters. What is longer is no rule, and is not repeated in an
// error, where it would end in the log of the server.
const maxRuleText = 64

// ParseRule reads a rule as an administrator writes it (proposal, section
// 9.1): an address, "10.10.0.1", which is a rule for that one machine, or
// a network, "10.10.0.0/24". It gives the rule as it is kept.
//
// What is no rule gives an error that says what to write instead.
func ParseRule(text string) (netip.Prefix, error) {
	text = strings.TrimSpace(text)
	if len(text) > maxRuleText {
		return netip.Prefix{}, errors.New("it is longer than any address or network")
	}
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
		return netip.Prefix{}, errors.New(`it is neither an address nor a network, like "10.10.0.1" or "10.10.0.0/24"`)
	}
	if err := CheckRule(rule); err != nil {
		return netip.Prefix{}, err
	}
	return rule, nil
}

// ruleSet is the rules of one moment in the form in which a packet is
// matched against them. It is made once and never changed: a packet reads
// one whole rule set, whoever changes the lists meanwhile.
type ruleSet struct {
	def   Verdict
	allow []netip.Prefix
	deny  []netip.Prefix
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

// verdict is what the lists say of the address at the other end of a
// packet (docs/design/M3-allow-deny-lists.md, section 2). The deny list
// wins over the allow list, and an address in neither list gets the
// default.
func (rs *ruleSet) verdict(remote netip.Addr) Verdict {
	if !remote.IsValid() || remote.Zone() != "" {
		return Deny // no address that a rule could name
	}
	// An address in the IPv6 form of an IPv4 one is the IPv4 address.
	// Parse reads it as that, and a rule can be written only as that.
	remote = remote.Unmap()
	if listed(rs.deny, remote) ||
		(rs.def != Allow && !listed(rs.allow, remote)) {
		return Deny
	}
	return Allow
}

// denied says whether a rule of the deny list names addr, whatever the
// default and the allow list say.
func (rs *ruleSet) denied(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	return listed(rs.deny, addr.Unmap())
}

// listed says whether a rule of list has addr. An IPv4 rule has IPv4
// addresses only, and an IPv6 rule IPv6 addresses.
func listed(list []netip.Prefix, addr netip.Addr) bool {
	for _, rule := range list {
		if rule.Contains(addr) {
			return true
		}
	}
	return false
}

// The lists that Why names, with the default.
const (
	ByDeny    = "deny"
	ByAllow   = "allow"
	ByDefault = "default"
)

// Why says what the lists say of addr, as a packet whose other end it is
// would be judged, and what in them says it: ByDeny with the rule of the
// deny list that names addr, ByAllow with the rule of the allow list, or
// ByDefault, with no rule, for an address in neither list. Of several
// rules of a list that name the address it gives the narrowest.
//
// It is for showing the lists to a person (the status of a hub says of
// each client what the lists make of it). A packet is not judged by it:
// that is the rule set of the device, and a test holds the two together.
func (r Rules) Why(addr netip.Addr) (Verdict, string, netip.Prefix) {
	if !addr.IsValid() || addr.Zone() != "" {
		return Deny, ByDefault, netip.Prefix{} // no address that a rule could name
	}
	addr = addr.Unmap()
	if rule, ok := narrowest(r.Deny, addr); ok {
		return Deny, ByDeny, rule
	}
	if rule, ok := narrowest(r.Allow, addr); ok {
		return Allow, ByAllow, rule
	}
	if r.Default == Allow {
		return Allow, ByDefault, netip.Prefix{}
	}
	return Deny, ByDefault, netip.Prefix{}
}

// DeniedBy is the rule of the deny list that names addr, and whether
// there is one. On a hub a client that it names is forwarded nothing
// (Device.Forwarded), whatever the default and the allow list say.
func (r Rules) DeniedBy(addr netip.Addr) (netip.Prefix, bool) {
	if !addr.IsValid() || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	return narrowest(r.Deny, addr.Unmap())
}

// narrowest is the rule of list with the fewest addresses that has addr.
func narrowest(list []netip.Prefix, addr netip.Addr) (netip.Prefix, bool) {
	var found netip.Prefix
	for _, rule := range list {
		if rule.Contains(addr) && (!found.IsValid() || rule.Bits() > found.Bits()) {
			found = rule
		}
	}
	return found, found.IsValid()
}
