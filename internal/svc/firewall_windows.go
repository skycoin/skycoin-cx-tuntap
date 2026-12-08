//go:build windows

package svc

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/tuntap/internal/state"
)

// Windows Firewall is spoken to through its COM interfaces (netfw.h of the
// Windows SDK): the policy of the firewall (INetFwPolicy2), its rules
// (INetFwRules) and one rule (INetFwRule). So it says exactly whether a
// rule is there, and why something failed, whatever language the system
// is in. netsh says "there is no such rule" and "you may not" with one
// exit code, and its words are in the language of the system.
//
// The COM calls are few, and each is one line of the interface's
// definition in netfw.idl. What COM is, is in com_windows.go.

// The GUIDs of the classes and the interfaces, from netfw.idl.
var (
	classPolicy2 = windows.GUID{Data1: 0xe2b3c97f, Data2: 0x6ae1,
		Data3: 0x41ac, Data4: [8]byte{0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd}}
	ifacePolicy2 = windows.GUID{Data1: 0x98325047, Data2: 0xc671,
		Data3: 0x4174, Data4: [8]byte{0x8d, 0x81, 0xde, 0xfc, 0xd3, 0xf0, 0x31, 0x86}}
	classRule = windows.GUID{Data1: 0x2c5bc43e, Data2: 0x3369,
		Data3: 0x4c33, Data4: [8]byte{0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4}}
	ifaceRule = windows.GUID{Data1: 0xaf230d27, Data2: 0xbaba,
		Data3: 0x4e42, Data4: [8]byte{0xac, 0xed, 0xf5, 0x24, 0xf2, 0x2c, 0xfc, 0xe2}}
	ifaceRules = windows.GUID{Data1: 0x9c4c6277, Data2: 0x5027,
		Data3: 0x441e, Data4: [8]byte{0xaf, 0xae, 0xca, 0x1f, 0x54, 0x2d, 0xa0, 0x09}}
)

// Where the functions of the firewall's interfaces are in the table of a
// COM object, from netfw.idl. The seven of IUnknown and IDispatch come
// first. The properties of a rule follow in the order of their numbers:
// Name, Description, ApplicationName, ServiceName, Protocol, LocalPorts,
// RemotePorts, LocalAddresses, RemoteAddresses, IcmpTypesAndCodes,
// Direction, Interfaces, InterfaceTypes, Enabled, Grouping, Profiles,
// EdgeTraversal, Action. Each is a get and a put.
const (
	unknownRelease = 2 // IUnknown::Release

	policyRules = 18 // INetFwPolicy2::get_Rules

	rulesCount  = 7  // INetFwRules::get_Count
	rulesAdd    = 8  // INetFwRules::Add
	rulesRemove = 9  // INetFwRules::Remove
	rulesItem   = 10 // INetFwRules::Item

	ruleSetName        = 8
	ruleSetDescription = 10
	ruleProtocol       = 15
	ruleSetProtocol    = 16
	rulePorts          = 17
	ruleSetPorts       = 18
	ruleDirection      = 27
	ruleSetDirection   = 28
	// Interfaces says which adapters a rule is for. It is a VARIANT: it is
	// read by pointer, and goes by value (variant_windows.go).
	ruleInterfaces    = 29
	ruleSetInterfaces = 30
	ruleEnabled       = 33
	ruleSetEnabled    = 34
	ruleProfiles      = 37
	ruleSetProfiles   = 38
	ruleAction        = 41
	ruleSetAction     = 42
)

// What the rule says, as icftypes.h of the Windows SDK numbers it.
const (
	udp         = 17  // NET_FW_IP_PROTOCOL_UDP
	anyProtocol = 256 // NET_FW_IP_PROTOCOL_ANY: every protocol
	ruleInbound = 1   // NET_FW_RULE_DIR_IN
	ruleAllow   = 1   // NET_FW_ACTION_ALLOW
	// NET_FW_PROFILE2_ALL: the domain, the private and the public
	// profile. A hub must be reachable wherever the machine is.
	everyProfile = 0x7fffffff
	// variantOn is what COM says for true (VARIANT_TRUE): 16 bits, all
	// set. A VARIANT_BOOL has 16 bits.
	variantOn = 0xffff
)

// tunnelRuleName is the name of the rule of the tunnel: that of the service,
// and what the rule is for (see Firewall).
const tunnelRuleName = Name + " tunnel"

// AllowHub makes the rule that lets UDP packets to port in, or leaves the
// rule as it is when it is that rule already. A rule of another port, or
// one that somebody changed, is made anew. It needs administrator rights.
func (Firewall) AllowHub(port uint16) error {
	if port == 0 {
		return errors.New("a hub listens on a UDP port, and this one is 0")
	}
	return withCOM(func() error {
		return withRules(func(rules *comObject) error {
			return ensureRule(rules, hubRule(port))
		})
	})
}

// AllowTunnel makes the rule that lets what arrives on the adapter come in,
// or leaves the rule as it is when it is that rule already. The rule is for
// that adapter only: on the other networks of the machine the firewall
// stays as it is. A rule for another adapter, or one that somebody changed,
// is made anew. It needs administrator rights.
func (Firewall) AllowTunnel(adapter string) error {
	if adapter == "" {
		return errors.New("the adapter of the tunnel has no name")
	}
	return withCOM(func() error {
		return withRules(func(rules *comObject) error {
			return ensureRule(rules, tunnelRule(adapter))
		})
	})
}

// RemoveRule takes the rule of a hub away. When there is none, that is
// nothing. It needs administrator rights.
func (Firewall) RemoveRule() error {
	return withCOM(func() error { return withRules(removeHubRule) })
}

// RemoveTunnelRule takes the rule of the tunnel away. When there is none,
// that is nothing. It needs administrator rights.
func (Firewall) RemoveTunnelRule() error {
	return withCOM(func() error { return withRules(removeTunnelRule) })
}

// RemoveRules takes both rules away, the one of a hub and the one of the
// tunnel. When there is none, that is nothing. It needs administrator
// rights.
func (Firewall) RemoveRules() error {
	return withCOM(func() error {
		return withRules(func(rules *comObject) error {
			return errors.Join(removeHubRule(rules), removeTunnelRule(rules))
		})
	})
}

// firewallFor makes the rule that config.json needs while the adapter is
// down: the one of a hub, or none. The rule of the tunnel is made when the
// adapter comes up.
func firewallFor(cfg state.Config) error {
	if cfg.Role != state.RoleHub {
		return Firewall{}.RemoveRule()
	}
	return Firewall{}.AllowHub(uint16(cfg.Port))
}

// withRules gives the rules of the firewall to fn, and lets the object go
// after.
func withRules(fn func(rules *comObject) error) error {
	rules, err := firewallRules()
	if err != nil {
		return err
	}
	defer rules.release()
	return fn(rules)
}

// fwRule is one rule of tuntap in the firewall: its name, what it is for,
// and how to know whether the rule that has the name is the wanted one.
type fwRule struct {
	name string
	// forWhat says what the rule is for, as the errors say it: "for the
	// UDP port 51820".
	forWhat string
	// wanted says whether the rule that has the name, as it reads itself,
	// is the one that tuntap makes.
	wanted func(ruleProps) bool
	// interfaces says whether the adapters of the rule are read too, which
	// the rule of the tunnel needs to know whether it is the wanted one.
	interfaces bool
	// make is the rule as tuntap makes it. It is not in the firewall until
	// it is added.
	make func() (*comObject, error)
}

// hubRule is the rule that lets UDP packets to port in.
func hubRule(port uint16) fwRule {
	return fwRule{
		name:    Name,
		forWhat: fmt.Sprintf("for the UDP port %d", port),
		wanted:  func(p ruleProps) bool { return p.isRuleFor(port) },
		make:    func() (*comObject, error) { return newRule(port) },
	}
}

// tunnelRule is the rule that lets what arrives on the adapter come in.
func tunnelRule(adapter string) fwRule {
	return fwRule{
		name:       tunnelRuleName,
		forWhat:    fmt.Sprintf("for the tunnel adapter %q", adapter),
		wanted:     func(p ruleProps) bool { return p.isTunnelRuleFor(adapter) },
		interfaces: true,
		make:       func() (*comObject, error) { return newTunnelRule(adapter) },
	}
}

// ensureRule makes sure that r is in the rules as tuntap makes it. A rule
// with the name that is the wanted one stays: it is not taken away and made
// again at every "up". Another one goes before the wanted one comes: Windows
// takes a second rule with the name of a first.
func ensureRule(rules *comObject, r fwRule) error {
	name, err := newBSTR(r.name)
	if err != nil {
		return err
	}
	defer freeBSTR(name)

	old, err := rules.item(name)
	switch {
	case err == nil:
		props, perr := old.props(r.interfaces)
		old.release()
		if perr != nil {
			return fmt.Errorf("reading the firewall rule %q: %w", r.name, perr)
		}
		if r.wanted(props) {
			return nil
		}
		if err := rules.remove(name); err != nil {
			return fmt.Errorf("taking the firewall rule %q away to make "+
				"it %s: %w", r.name, r.forWhat, err)
		}
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		// There is none: this is the rule's first time.
	default:
		return fmt.Errorf("asking the firewall for the rule %q: %w", r.name, err)
	}

	rule, err := r.make()
	if err != nil {
		return err
	}
	defer rule.release()
	if err := rules.add(rule); err != nil {
		return fmt.Errorf("making the firewall rule %q %s: %w",
			r.name, r.forWhat, err)
	}
	return nil
}

// removeHubRule takes the rule of a hub away from rules.
func removeHubRule(rules *comObject) error {
	return removeNamed(rules, Name)
}

// removeTunnelRule takes the rule of the tunnel away from rules.
func removeTunnelRule(rules *comObject) error {
	return removeNamed(rules, tunnelRuleName)
}

// removeNamed takes the rule with the name away from rules. When there is
// none, that is nothing.
func removeNamed(rules *comObject, name string) error {
	b, err := newBSTR(name)
	if err != nil {
		return err
	}
	defer freeBSTR(b)
	err = rules.remove(b)
	if err == nil || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	return fmt.Errorf("taking the firewall rule %q away: %w", name, err)
}

// firewallRules is the rules of the firewall. The caller lets the object
// go.
func firewallRules() (*comObject, error) {
	policy, err := createObject(&classPolicy2, &ifacePolicy2)
	if err != nil {
		return nil, fmt.Errorf("reaching the firewall of Windows: %w", err)
	}
	defer policy.release()
	var rules *comObject
	if err := policy.call(policyRules, uintptr(unsafe.Pointer(&rules))); err != nil {
		return nil, fmt.Errorf("asking the firewall of Windows for its rules: %w", err)
	}
	return rules, nil
}

// The functions of INetFwRules, on the object that get_Rules gave.

// count is how many rules the firewall has.
func (r *comObject) count() (int32, error) {
	var n int32
	err := r.call(rulesCount, uintptr(unsafe.Pointer(&n)))
	return n, err
}

// item is the rule with the name. When there is none, the error is
// windows.ERROR_FILE_NOT_FOUND, as COM carries it. The caller lets the
// rule go.
func (r *comObject) item(name bstr) (*comObject, error) {
	var rule *comObject
	err := r.call(rulesItem, uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(&rule)))
	return rule, err
}

func (r *comObject) remove(name bstr) error {
	return r.call(rulesRemove, uintptr(unsafe.Pointer(name)))
}

func (r *comObject) add(rule *comObject) error {
	return r.call(rulesAdd, uintptr(unsafe.Pointer(rule)))
}

// ruleProps is what a rule says of itself: what tuntap sets, and nothing
// more. The interfaces are read only for the rule of the tunnel, which is
// the only one that sets them.
type ruleProps struct {
	enabled   bool
	protocol  int32
	direction int32
	action    int32
	profiles  int32
	ports     string
	// interfaces are the adapters the rule is for.
	interfaces []string
}

// isRuleFor says whether the rule is the one that lets UDP packets to
// port in. It has to be on for that: Windows keeps a rule that is off,
// and lets nothing through it.
func (r ruleProps) isRuleFor(port uint16) bool {
	return r.enabled && r.protocol == udp && r.direction == ruleInbound &&
		r.action == ruleAllow && r.profiles == everyProfile &&
		r.ports == strconv.Itoa(int(port))
}

// isTunnelRuleFor says whether the rule is the one that lets what arrives
// on the adapter come in: on, for every protocol, and for that adapter only.
// A rule for every adapter is not it: it would let in what arrives on the
// other networks of the machine, where no filter of tuntap stands.
func (r ruleProps) isTunnelRuleFor(adapter string) bool {
	return r.enabled && r.protocol == anyProtocol && r.direction == ruleInbound &&
		r.action == ruleAllow && r.profiles == everyProfile &&
		slices.Equal(r.interfaces, []string{adapter})
}

// props is what the rule says of itself. With interfaces, the adapters the
// rule is for are read too.
func (r *comObject) props(interfaces bool) (ruleProps, error) {
	var p ruleProps
	ports, err := r.string(rulePorts)
	if err != nil {
		return p, err
	}
	defer freeBSTR(ports)
	p.ports = bstrToString(ports)
	// Enabled is a VARIANT_BOOL: 16 bits, and no more are written.
	var on int16
	if err := r.call(ruleEnabled, uintptr(unsafe.Pointer(&on))); err != nil {
		return p, err
	}
	p.enabled = uint16(on) == variantOn
	for _, get := range []struct {
		at int
		to *int32
	}{{ruleProtocol, &p.protocol}, {ruleDirection, &p.direction},
		{ruleProfiles, &p.profiles}, {ruleAction, &p.action}} {
		if err := r.call(get.at, uintptr(unsafe.Pointer(get.to))); err != nil {
			return p, err
		}
	}
	if interfaces {
		if p.interfaces, err = r.interfaceNames(); err != nil {
			return p, err
		}
	}
	return p, nil
}

// interfaceNames is the adapters the rule is for, as its Interfaces property
// says them (INetFwRule): an array of strings.
func (r *comObject) interfaceNames() ([]string, error) {
	var v variant
	if err := r.call(ruleInterfaces, uintptr(unsafe.Pointer(&v))); err != nil {
		return nil, err
	}
	defer v.free()
	return v.strings()
}

// setInterfaces says which adapters the rule is for. The property takes a
// VARIANT by value, in the table of the interface (variant_windows.go). Only
// one form is taken, an array of variants (arrayOfStrings); through
// IDispatch, where the value goes by pointer, every form is refused. The
// firewall must know the adapter: the name of one that is not there is
// refused with "Element not found".
func (r *comObject) setInterfaces(adapter string) error {
	v, err := arrayOfStrings([]string{adapter})
	if err != nil {
		return err
	}
	defer v.free() // the firewall has a copy of its own after the call
	return r.call(ruleSetInterfaces, variantArgs(v)...)
}

// newRule is a rule that lets UDP packets to port in, in every profile,
// named as the service. It is not in the firewall until it is added.
func newRule(port uint16) (*comObject, error) {
	return newRuleNamed(Name,
		"tuntap: the UDP port of the hub, where the clients reach it",
		"the protocol and the ports",
		func(rule *comObject) error {
			if err := rule.call(ruleSetProtocol, udp); err != nil {
				return err
			}
			return rule.set(ruleSetPorts, strconv.Itoa(int(port)))
		})
}

// newTunnelRule is a rule that lets what arrives on the adapter come in:
// every protocol, in every profile, and for that adapter only. It is not in
// the firewall until it is added.
func newTunnelRule(adapter string) (*comObject, error) {
	return newRuleNamed(tunnelRuleName,
		"tuntap: what comes in on the tunnel adapter, which the filter of "+
			"tuntap let pass",
		"the protocol and the adapters",
		func(rule *comObject) error {
			if err := rule.call(ruleSetProtocol, anyProtocol); err != nil {
				return err
			}
			// For the adapter of the tunnel only: on the other networks of
			// the machine the firewall stays as it is.
			return rule.setInterfaces(adapter)
		})
}

// newRuleNamed is a rule of tuntap with the name and the description: on,
// inbound, in every profile, and allowing. say gives what is the rule's
// own, as the protocol and the ports or the adapters, and names it for
// the error. When something of it is refused, the error says what.
func newRuleNamed(name, description string,
	own string, say func(*comObject) error) (*comObject, error) {
	rule, err := createObject(&classRule, &ifaceRule)
	if err != nil {
		return nil, fmt.Errorf("making a rule for the firewall: %w", err)
	}
	for _, put := range []struct {
		what string
		do   func() error
	}{
		{"the name", func() error { return rule.set(ruleSetName, name) }},
		{"the description", func() error { return rule.set(ruleSetDescription, description) }},
		// A new rule is off, as netfw.idl says. It lets nothing in until it
		// is on.
		{"that it is on", func() error { return rule.call(ruleSetEnabled, variantOn) }},
		{own, func() error { return say(rule) }},
		{"the direction", func() error { return rule.call(ruleSetDirection, ruleInbound) }},
		{"the profiles", func() error { return rule.call(ruleSetProfiles, everyProfile) }},
		{"the action", func() error { return rule.call(ruleSetAction, ruleAllow) }},
	} {
		if err := put.do(); err != nil {
			rule.release()
			return nil, fmt.Errorf("saying what the firewall rule is, %s: %w",
				put.what, err)
		}
	}
	return rule, nil
}
