//go:build windows

package lock

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// The network lock on Windows: rules in the Windows Filtering Platform,
// under a provider and a sublayer of tuntap (playbook, M6, part 2). They
// are made after those of Tailscale (wf/firewall.go): what is allowed is
// permitted by rules of the highest weight, then what a network needs to
// work, and a rule of no weight blocks everything else.

// The identifiers of our provider and sublayer are fixed, so that what a
// server that died left is found again. They were made once, for this.
var (
	providerID = wf.ProviderID{Data1: 0x55a4ecf6, Data2: 0x2869, Data3: 0x498b,
		Data4: [8]byte{0x9a, 0x48, 0x38, 0xe4, 0x2c, 0x6c, 0x21, 0x4e}}
	sublayerID = wf.SublayerID{Data1: 0x5a5a5c22, Data2: 0xeb08, Data3: 0x4c13,
		Data4: [8]byte{0x8b, 0xe5, 0x70, 0xf9, 0x73, 0x44, 0xf5, 0x0f}}
)

const (
	providerName  = "tuntap"
	sublayerName  = "tuntap"
	sessionName   = "tuntap network lock"
	sessionTell   = "rules that stop traffic from going around the tunnel"
	sublayerTell  = "permits and blocks of tuntap"
	sublayerDepth = 0
)

// The weights of our rules. Windows takes the rule with the highest weight
// that matches first, in these numbers from 0 to 15.
const (
	weightOurs  = 15 // the tunnel, this program, loopback
	weightKnown = 12 // DHCP, and the neighbour discovery of IPv6
	weightRest  = 0  // everything else
)

// linkLocal is fe80::/10, and the routers of it are asked at ff02::2.
var (
	linkLocal        = netip.MustParsePrefix("fe80::/10")
	linkLocalRouters = netip.MustParseAddr("ff02::2")
)

var (
	mu   sync.Mutex
	held *wf.Session // the session that holds the rules that are on; nil with none
)

// Enable is Locker.Enable.
func (Locker) Enable(o Options) error {
	mu.Lock()
	defer mu.Unlock()
	if held != nil {
		// What is on goes off first: nothing is on twice. With the kill
		// switch off the rules go with the session; with it on they are
		// taken off by name below.
		held.Close()
		held = nil
	}
	rules, err := makeRules(o)
	if err != nil {
		return err
	}
	// A session that is not dynamic ends without taking its rules along:
	// that is the kill switch on.
	s, err := wf.New(&wf.Options{Name: sessionName, Description: sessionTell,
		Dynamic: !o.Stay})
	if err != nil {
		return fmt.Errorf("opening the firewall of Windows: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			s.Close()
		}
	}()
	if err := forget(s); err != nil {
		return err
	}
	if err := s.AddProvider(&wf.Provider{ID: providerID, Name: providerName,
		Persistent: o.Stay}); err != nil {
		return fmt.Errorf("making the provider of tuntap: %w", err)
	}
	if err := s.AddSublayer(&wf.Sublayer{ID: sublayerID, Name: sublayerName,
		Description: sublayerTell, Weight: sublayerDepth, Provider: providerID,
		Persistent: o.Stay}); err != nil {
		return fmt.Errorf("making the sublayer of tuntap: %w", err)
	}
	// What is permitted comes first and what blocks everything comes
	// last: a server that dies in between leaves the machine reachable,
	// and not cut off.
	for _, r := range rules {
		if err := s.AddRule(r); err != nil {
			return fmt.Errorf("making the rule %q: %w", r.Name, err)
		}
	}
	held = s
	keep = true
	return nil
}

// Disable is Locker.Disable.
func (Locker) Disable() error {
	mu.Lock()
	defer mu.Unlock()
	if held != nil {
		held.Close()
		held = nil
	}
	s, err := wf.New(&wf.Options{Name: sessionName, Description: sessionTell})
	if err != nil {
		return fmt.Errorf("opening the firewall of Windows: %w", err)
	}
	defer s.Close()
	return forget(s)
}

// forget takes off what is ours from before: the rules that a server that
// died left when the kill switch was on, with their sublayer and their
// provider. With none there it does nothing.
func forget(s *wf.Session) error {
	ours, err := rulesOf(s)
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range ours {
		if err := s.DeleteRule(r.ID); err != nil {
			errs = append(errs, fmt.Errorf("taking the rule %q off: %w", r.Name, err))
		}
	}
	if sublayers, err := s.Sublayers(providerID); err == nil && len(sublayers) > 0 {
		for _, sublayer := range sublayers {
			if err := s.DeleteSublayer(sublayer.ID); err != nil {
				errs = append(errs, fmt.Errorf("taking the sublayer of tuntap off: %w", err))
			}
		}
	} else if err != nil {
		errs = append(errs, fmt.Errorf("looking for the sublayer of tuntap: %w", err))
	}
	if providers, err := s.Providers(); err == nil {
		for _, p := range providers {
			if p.ID == providerID {
				if err := s.DeleteProvider(providerID); err != nil {
					errs = append(errs, fmt.Errorf("taking the provider of tuntap off: %w", err))
				}
			}
		}
	} else {
		errs = append(errs, fmt.Errorf("looking for the provider of tuntap: %w", err))
	}
	return errors.Join(errs...)
}

// rulesOf is every rule of ours that Windows has.
func rulesOf(s *wf.Session) ([]*wf.Rule, error) {
	rules, err := s.Rules()
	if err != nil {
		return nil, fmt.Errorf("reading the rules of the firewall: %w", err)
	}
	var ours []*wf.Rule
	for _, r := range rules {
		if r.Provider == providerID {
			ours = append(ours, r)
		}
	}
	return ours, nil
}

// makeRules is every rule of the lock, in the order in which they are
// made: see Enable. Each has an identifier of its own.
func makeRules(o Options) ([]*wf.Rule, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("finding the path of this program: %w", err)
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		return nil, fmt.Errorf("finding how the firewall names %s: %w", exe, err)
	}
	udp := &wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoUDP}
	port := func(field wf.FieldID, number int) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: uint16(number)}
	}
	address := func(field wf.FieldID, a any) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: a}
	}
	icmpType := func(number int) *wf.Match { return port(wf.FieldIPLocalPort, number) }
	icmpCode := func(number int) *wf.Match { return port(wf.FieldIPRemotePort, number) }
	icmpv6 := &wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual,
		Value: wf.IPProtoICMPV6}
	neighbour := func(number int, remote any) []*wf.Match {
		m := []*wf.Match{icmpv6, icmpType(number), icmpCode(0)}
		if remote != nil {
			m = append(m, address(wf.FieldIPRemoteAddress, remote))
		}
		return m
	}
	loopback := &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet,
		Value: wf.ConditionFlagIsLoopback}

	var rs []*wf.Rule
	add := func(name string, weight uint64, ipv4, ipv6, inbound, outbound bool,
		action wf.Action, conditions ...*wf.Match) {
		for _, family := range []struct {
			there bool
			name  string
			out   wf.LayerID
			in    wf.LayerID
		}{
			{ipv4, "IPv4", wf.LayerALEAuthConnectV4, wf.LayerALEAuthRecvAcceptV4},
			{ipv6, "IPv6", wf.LayerALEAuthConnectV6, wf.LayerALEAuthRecvAcceptV6},
		} {
			for _, way := range []struct {
				there bool
				name  string
				layer wf.LayerID
			}{{outbound, "outbound", family.out}, {inbound, "inbound", family.in}} {
				if !family.there || !way.there {
					continue
				}
				id, err := windows.GenerateGUID()
				if err != nil {
					panic(err) // never: Windows makes a number
				}
				rs = append(rs, &wf.Rule{
					ID:         wf.RuleID(id),
					Name:       fmt.Sprintf("%s %s %s (%s)", verb(action), way.name, name, family.name),
					Layer:      way.layer,
					Sublayer:   sublayerID,
					Weight:     weight,
					Conditions: conditions,
					Action:     action,
					Provider:   providerID,
					Persistent: o.Stay,
				})
			}
		}
	}

	add("on loopback", weightOurs, true, true, true, true, wf.ActionPermit, loopback)
	add("of the server of tuntap", weightOurs, true, true, true, true,
		wf.ActionPermit, address(wf.FieldALEAppID, appID))
	// With no tunnel (0) there is nothing to let through: the tunnel is
	// not up, and the lock is on because it should be (kill switch).
	if o.Tunnel != 0 {
		add("on the tunnel", weightOurs, true, true, true, true, wf.ActionPermit,
			address(wf.FieldIPLocalInterface, o.Tunnel))
	}

	add("DHCP request", weightKnown, true, false, false, true, wf.ActionPermit,
		udp, port(wf.FieldIPLocalPort, 68), port(wf.FieldIPRemotePort, 67))
	add("DHCP response", weightKnown, true, false, true, false, wf.ActionPermit,
		udp, port(wf.FieldIPLocalPort, 68), port(wf.FieldIPRemotePort, 67))
	add("DHCPv6 request", weightKnown, false, true, false, true, wf.ActionPermit,
		udp, address(wf.FieldIPLocalAddress, linkLocal),
		port(wf.FieldIPLocalPort, 546), port(wf.FieldIPRemotePort, 547))
	add("DHCPv6 response", weightKnown, false, true, true, false, wf.ActionPermit,
		udp, address(wf.FieldIPLocalAddress, linkLocal),
		port(wf.FieldIPLocalPort, 546), port(wf.FieldIPRemotePort, 547),
		address(wf.FieldIPRemoteAddress, linkLocal))
	add("neighbour discovery: router solicitation", weightKnown, false, true, false, true,
		wf.ActionPermit, neighbour(133, linkLocalRouters)...)
	add("neighbour discovery: router advertisement", weightKnown, false, true, true, false,
		wf.ActionPermit, neighbour(134, linkLocal)...)
	add("neighbour discovery: neighbour solicitation", weightKnown, false, true, true, true,
		wf.ActionPermit, neighbour(135, nil)...)
	add("neighbour discovery: neighbour advertisement", weightKnown, false, true, true, true,
		wf.ActionPermit, neighbour(136, nil)...)
	add("neighbour discovery: redirect", weightKnown, false, true, true, false,
		wf.ActionPermit, neighbour(137, linkLocal)...)

	add("that is not allowed", weightRest, true, true, true, true, wf.ActionBlock)
	return rs, nil
}

// verb names what a rule does, for who reads the rules of the firewall.
func verb(action wf.Action) string {
	if action == wf.ActionPermit {
		return "permit"
	}
	return "block"
}
