//go:build windows

package svc

import (
	"errors"
	"fmt"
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
	ruleEnabled        = 33
	ruleSetEnabled     = 34
	ruleProfiles       = 37
	ruleSetProfiles    = 38
	ruleAction         = 41
	ruleSetAction      = 42
)

// What the rule says, as icftypes.h of the Windows SDK numbers it.
const (
	udp         = 17 // NET_FW_IP_PROTOCOL_UDP
	ruleInbound = 1  // NET_FW_RULE_DIR_IN
	ruleAllow   = 1  // NET_FW_ACTION_ALLOW
	// NET_FW_PROFILE2_ALL: the domain, the private and the public
	// profile. A hub must be reachable wherever the machine is.
	everyProfile = 0x7fffffff
	// variantOn is what COM says for true (VARIANT_TRUE): 16 bits, all
	// set. A VARIANT_BOOL has 16 bits.
	variantOn = 0xffff
)

// AllowHub makes the rule that lets UDP packets to port in, or leaves the
// rule as it is when it is that rule already. A rule of another port, or
// one that somebody changed, is made anew. It needs administrator rights.
func (Firewall) AllowHub(port uint16) error {
	if port == 0 {
		return errors.New("a hub listens on a UDP port, and this one is 0")
	}
	return withCOM(func() error { return allowHub(port) })
}

// RemoveRule takes the rule away. When there is none, that is nothing.
// It needs administrator rights.
func (Firewall) RemoveRule() error {
	return withCOM(func() error {
		rules, err := firewallRules()
		if err != nil {
			return err
		}
		defer rules.release()
		return removeRule(rules)
	})
}

// firewallFor makes the rule that config.json needs: the one of a hub, or
// none.
func firewallFor(cfg state.Config) error {
	if cfg.Role != state.RoleHub {
		return Firewall{}.RemoveRule()
	}
	return Firewall{}.AllowHub(uint16(cfg.Port))
}

// allowHub is AllowHub, on a thread where COM is made ready.
func allowHub(port uint16) error {
	rules, err := firewallRules()
	if err != nil {
		return err
	}
	defer rules.release()

	name, err := newBSTR(Name)
	if err != nil {
		return err
	}
	defer freeBSTR(name)

	// What is there for the name. A rule that is the wanted one stays:
	// it is not taken away and made again at every "up".
	old, err := rules.item(name)
	switch {
	case err == nil:
		props, perr := old.props()
		old.release()
		if perr != nil {
			return fmt.Errorf("reading the firewall rule %q: %w", Name, perr)
		}
		if props.isRuleFor(port) {
			return nil
		}
		// Windows takes a second rule with the name of a first. So
		// the one that is there goes before the wanted one comes.
		if err := rules.remove(name); err != nil {
			return fmt.Errorf("taking the firewall rule %q away to make "+
				"it for the UDP port %d: %w", Name, port, err)
		}
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		// There is none: this is the rule's first time.
	default:
		return fmt.Errorf("asking the firewall for the rule %q: %w", Name, err)
	}

	rule, err := newRule(port)
	if err != nil {
		return err
	}
	defer rule.release()
	if err := rules.add(rule); err != nil {
		return fmt.Errorf("making the firewall rule %q for the UDP port "+
			"%d: %w", Name, port, err)
	}
	return nil
}

// removeRule takes the rule away from rules.
func removeRule(rules *comObject) error {
	name, err := newBSTR(Name)
	if err != nil {
		return err
	}
	defer freeBSTR(name)
	err = rules.remove(name)
	if err == nil || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	return fmt.Errorf("taking the firewall rule %q away: %w", Name, err)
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
// more.
type ruleProps struct {
	enabled   bool
	protocol  int32
	direction int32
	action    int32
	profiles  int32
	ports     string
}

// isRuleFor says whether the rule is the one that lets UDP packets to
// port in. It has to be on for that: Windows keeps a rule that is off,
// and lets nothing through it.
func (r ruleProps) isRuleFor(port uint16) bool {
	return r.enabled && r.protocol == udp && r.direction == ruleInbound &&
		r.action == ruleAllow && r.profiles == everyProfile &&
		r.ports == strconv.Itoa(int(port))
}

// props is what the rule says of itself.
func (r *comObject) props() (ruleProps, error) {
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
	return p, nil
}

// newRule is a rule that lets UDP packets to port in, in every profile,
// named as the service. It is not in the firewall until it is added.
func newRule(port uint16) (*comObject, error) {
	rule, err := createObject(&classRule, &ifaceRule)
	if err != nil {
		return nil, fmt.Errorf("making a rule for the firewall: %w", err)
	}
	err = rule.set(ruleSetName, Name)
	if err == nil {
		err = rule.set(ruleSetDescription,
			"tuntap: the UDP port of the hub, where the clients reach it")
	}
	if err == nil {
		// A new rule is off, as netfw.idl says. It lets nothing in
		// until it is on.
		err = rule.call(ruleSetEnabled, variantOn)
	}
	if err == nil {
		err = rule.call(ruleSetProtocol, udp)
	}
	if err == nil {
		err = rule.set(ruleSetPorts, strconv.Itoa(int(port)))
	}
	if err == nil {
		err = rule.call(ruleSetDirection, ruleInbound)
	}
	if err == nil {
		err = rule.call(ruleSetProfiles, everyProfile)
	}
	if err == nil {
		err = rule.call(ruleSetAction, ruleAllow)
	}
	if err != nil {
		rule.release()
		return nil, fmt.Errorf("saying what the firewall rule is: %w", err)
	}
	return rule, nil
}
