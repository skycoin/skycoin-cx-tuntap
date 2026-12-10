//go:build windows

package lock

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// The network lock on Windows: rules in the Windows Filtering Platform,
// under a provider and a sublayer of tuntap (playbook, M6, part 2). They
// are made after those of Tailscale (wf/firewall.go): what is allowed is
// permitted by rules of the highest weight, then what a network needs to
// work, and a rule of no weight blocks everything else.
//
// Windows has no call, in the library that is used, by which many objects
// change as one. So a change is ordered by what a server that dies in
// between leaves (R6-R01):
//
//   - A set is made with its block first, one for each family and way,
//     and no permit is ever there without the block of its family and
//     way. A change that fails leaves the machine no more open than it
//     was: a set that was on is still the lock, whole, and with none the
//     four blocks of the set that could not be made stay. What is on is
//     said to be on only when every family and way is blocked: part of a
//     lock is no lock.
//   - A new set is complete before the set it replaces goes.
//   - What a server that died in between left is found again, by the
//     provider it was made under. The set asked for is made whole, the
//     block first, and only then what was left goes. What could not be
//     taken off is said (Left), and the next call takes it off, also one
//     that asks for the same set again.
//   - A set is taken off with its block first: a server that dies while
//     the lock goes leaves the machine as it was before the lock. A
//     teardown that is refused is not a teardown: the blocks that went are
//     put back, and the lock is on, whole, until it is asked off again.

const (
	providerName  = "tuntap"
	sublayerName  = "tuntap"
	sessionName   = "tuntap network lock"
	sessionTell   = "rules that stop traffic from going around the tunnel"
	sublayerTell  = "permits and blocks of tuntap"
	sublayerDepth = 0
)

// The identifiers of our providers and sublayers are fixed, so that what a
// server that died left is found again. They were made once, for this.
//
// The lock can be on in two ways, and each has a provider and a sublayer
// of its own (see mode). The two share no object.
var (
	offMode = mode{
		name: providerName,
		provider: wf.ProviderID{Data1: 0x55a4ecf6, Data2: 0x2869, Data3: 0x498b,
			Data4: [8]byte{0x9a, 0x48, 0x38, 0xe4, 0x2c, 0x6c, 0x21, 0x4e}},
		sublayer: wf.SublayerID{Data1: 0x5a5a5c22, Data2: 0xeb08, Data3: 0x4c13,
			Data4: [8]byte{0x8b, 0xe5, 0x70, 0xf9, 0x73, 0x44, 0xf5, 0x0f}},
	}
	onMode = mode{
		name: providerName + " (kill switch)",
		provider: wf.ProviderID{Data1: 0x4bbf8fc4, Data2: 0x4585, Data3: 0x4cae,
			Data4: [8]byte{0x98, 0x5e, 0x20, 0x0f, 0xdb, 0x3c, 0x99, 0x00}},
		sublayer: wf.SublayerID{Data1: 0xcd4dd51d, Data2: 0x1923, Data3: 0x4686,
			Data4: [8]byte{0xb9, 0x65, 0x3b, 0x59, 0xe5, 0xce, 0x32, 0x05}},
		stay: true,
	}
)

// mode is one way the rules can be on. With the kill switch off they are
// made in a dynamic session, and go when the session ends: with the
// process, or at "down". With it on they are persistent, and stay until
// they are taken off by name.
//
// Each mode has a provider and a sublayer of its own. So one set is made
// complete before the other goes, and a whole set goes at once: a dynamic
// session ends, or a provider is taken off. A provider cannot be both, and
// taking one off and making it again would be a moment without the lock.
type mode struct {
	name     string
	provider wf.ProviderID
	sublayer wf.SublayerID
	stay     bool
}

// The weights of our rules. Windows takes the rule with the highest weight
// that matches first, in these numbers from 0 to 15.
const (
	weightOurs  = 15 // the tunnel, the program's own way to the hub, loopback
	weightKnown = 12 // DHCP, and the neighbour discovery of IPv6
	weightRest  = 0  // everything else
)

// linkLocal is fe80::/10, and the routers of it are asked at ff02::2.
var (
	linkLocal        = netip.MustParsePrefix("fe80::/10")
	linkLocalRouters = netip.MustParseAddr("ff02::2")
)

// session is what the lock does with one session on the firewall. It is
// *wf.Session there, and in the tests a stand-in that can fail at any step.
type session interface {
	AddProvider(*wf.Provider) error
	DeleteProvider(wf.ProviderID) error
	AddSublayer(*wf.Sublayer) error
	DeleteSublayer(wf.SublayerID) error
	AddRule(*wf.Rule) error
	DeleteRule(wf.RuleID) error
	Rules() ([]*wf.Rule, error)
	Sublayers(providers ...wf.ProviderID) ([]*wf.Sublayer, error)
	Providers() ([]*wf.Provider, error)
	Close() error
}

// newSession opens a session on the firewall of Windows. With dynamic,
// everything the session makes goes when it ends.
var newSession = func(dynamic bool) (session, error) {
	return wf.New(&wf.Options{Name: sessionName, Description: sessionTell,
		Dynamic: dynamic})
}

var (
	mu   sync.Mutex
	held *setOn // the rules this process has on; nil with none
)

// setOn is a set of rules that this process has on: the session that made
// it and holds it, what it was asked for, and its rules in the order they
// were made, the block first and the permits after.
type setOn struct {
	s     session
	mode  mode
	opts  Options
	rules []wf.RuleID
}

// Enable is Locker.Enable. What is on when it returns is said, also when a
// change failed and the rules that were on still are.
//
// A change that fails leaves the machine no more open than it was: the
// rules that were on still are, and nothing of the change (R6-R01). The
// one exception is a set that stays, made where no set was on: its four
// blocks are left when all four were made, and what is on is said to be
// not as asked. Were fewer made, they go too, and nothing is on.
//
// When the rules asked for are on and rules of before could not be taken
// off, the error is a Left: the next call takes them off, also a call
// that asks for the same set again.
func (Locker) Enable(o Options) (on bool, err error) {
	mu.Lock()
	defer mu.Unlock()
	rules, err := makeRules(o)
	if err != nil {
		return held != nil, err
	}
	want, other := offMode, onMode
	if o.Stay {
		want, other = onMode, offMode
	}
	old := held
	if old != nil && old.mode == want && old.opts == o {
		// The set that is on is the one asked for. Only what enforced
		// before, and is still there, is taken off now.
		left, err := rulesOf(old.s, want.provider)
		if err != nil {
			return true, saidLeft(err)
		}
		return true, saidLeft(errors.Join(
			takeRules(old.s, ruleIDs(without(left, old.rules))), takeSet(old.s, other)))
	}
	same := old != nil && old.mode == want
	var (
		s     session
		left  []*wf.Rule // under the provider of the mode, and not the old set
		stale []*wf.Rule // under the provider of the other mode
		made  []func() error
		// added is what this made, the blocks first.
		added []*wf.Rule
		// complete is set when the new set is whole and is what this
		// process has on. From then a Left is no failure: the undo must
		// not take the new set off.
		complete bool
		// guarded says whether a set of before is the lock meanwhile: the
		// old set, or what was left that blocks every family and way.
		guarded = old != nil
		closeIt = func() error { return nil }
	)
	// What this made goes when the change fails.
	defer func() {
		if err == nil || complete {
			return
		}
		errs := takeRules(s, ruleIDs(byAction(added, wf.ActionPermit)))
		// Where a set of before is the lock, all of this goes, the blocks
		// last: that set is whole, and nothing is besides it. Where none
		// is, the blocks of a set that stays are left when all four were
		// made: the machine is locked, and what is on is said to be not
		// as asked. With fewer they go too: part of a lock is no lock.
		stays := !guarded && want.stay && covers(added)
		if !stays {
			errs = errors.Join(errs, takeRules(s, ruleIDs(byAction(added, wf.ActionBlock))),
				unmake(made))
		}
		// The session ends last. What it made ends with it only when the
		// session is a dynamic one, and what stays needs it no longer;
		// but a session that ended can take nothing off.
		errs = errors.Join(errs, closeIt())
		err = errors.Join(err, errs)
		on = guarded || stays
	}()
	if same {
		// A set of this process in the same mode is changed in its own
		// session: its provider and its sublayer are that session's, and
		// another one cannot add to them. The rules of the old set stay
		// until the new one is complete.
		s = old.s
	} else {
		// Otherwise the new set is made in a session of its own, beside
		// the old set and what was left.
		if s, err = newSession(!want.stay); err != nil {
			return false, fmt.Errorf("opening the firewall of Windows: %w", err)
		}
		closeIt = func() error { return s.Close() }
	}
	if left, err = rulesOf(s, want.provider); err != nil {
		return false, err
	}
	if same {
		left = without(left, old.rules)
	} else if stale, err = rulesOf(s, other.provider); err != nil {
		return false, err
	}
	guarded = guarded || covers(left, stale)

	// The provider and the sublayer of the mode are made where they are
	// not: a server that died may have made one and not the other.
	if there, err := hasProvider(s, want.provider); err != nil {
		return false, err
	} else if !there {
		if err := s.AddProvider(&wf.Provider{ID: want.provider, Name: want.name,
			Persistent: want.stay}); err != nil {
			return false, fmt.Errorf("making the provider of tuntap: %w", err)
		}
		made = append(made, func() error { return s.DeleteProvider(want.provider) })
	}
	if there, err := hasSublayer(s, want); err != nil {
		return false, err
	} else if !there {
		if err := s.AddSublayer(&wf.Sublayer{ID: want.sublayer, Name: sublayerName,
			Description: sublayerTell, Weight: sublayerDepth, Provider: want.provider,
			Persistent: want.stay}); err != nil {
			return false, fmt.Errorf("making the sublayer of tuntap: %w", err)
		}
		made = append(made, func() error { return s.DeleteSublayer(want.sublayer) })
	}

	// The block comes first, so that a set that is half made blocks too
	// much; the permits come after it, the tunnel and the way to the hub
	// before what a network needs.
	for _, r := range rules {
		r.Provider, r.Sublayer, r.Persistent = want.provider, want.sublayer, want.stay
		if err := s.AddRule(r); err != nil {
			return false, fmt.Errorf("making the rule %q: %w", r.Name, err)
		}
		added = append(added, r)
	}
	complete = true
	held = &setOn{s: s, mode: want, opts: o, rules: ruleIDs(added)}

	// The new set is complete. What enforced before goes: the set of this
	// process in the other mode, what a server that died left, and what
	// could not be taken off before.
	var errs []error
	if old != nil && !same {
		errs = append(errs, old.take())
	}
	errs = append(errs, takeSet(s, other), takeRules(s, ruleIDs(left)))
	if same {
		errs = append(errs, takeRules(s, old.rules))
	}
	return true, saidLeft(errors.Join(errs...))
}

// saidLeft is a Left with err, and nil without.
func saidLeft(err error) error {
	if err == nil {
		return nil
	}
	return &Left{Err: err}
}

// unmake takes off what a change made before it failed, the last first.
func unmake(made []func() error) error {
	var errs []error
	for i := len(made) - 1; i >= 0; i-- {
		if err := made[i](); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// hasProvider says whether Windows has a provider with that identifier.
func hasProvider(s session, id wf.ProviderID) (bool, error) {
	providers, err := s.Providers()
	if err != nil {
		return false, fmt.Errorf("looking for the provider of tuntap: %w", err)
	}
	for _, p := range providers {
		if p.ID == id {
			return true, nil
		}
	}
	return false, nil
}

// hasSublayer says whether Windows has the sublayer of a mode.
func hasSublayer(s session, m mode) (bool, error) {
	sublayers, err := s.Sublayers(m.provider)
	if err != nil {
		return false, fmt.Errorf("looking for the sublayer of tuntap: %w", err)
	}
	for _, sl := range sublayers {
		if sl.ID == m.sublayer {
			return true, nil
		}
	}
	return false, nil
}

// without is rules without those of the given identifiers.
func without(rules []*wf.Rule, ids []wf.RuleID) []*wf.Rule {
	var rest []*wf.Rule
	for _, r := range rules {
		if !slices.Contains(ids, r.ID) {
			rest = append(rest, r)
		}
	}
	return rest
}

// blockLayers are the layers a set blocks: both families, both ways. A
// lock is on when each has a block.
var blockLayers = []wf.LayerID{
	wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6,
	wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6,
}

// covers says whether among the rules there is a block for every family
// and way.
func covers(rules ...[]*wf.Rule) bool {
	there := map[wf.LayerID]bool{}
	for _, rs := range rules {
		for _, r := range rs {
			if r.Action == wf.ActionBlock {
				there[r.Layer] = true
			}
		}
	}
	for _, layer := range blockLayers {
		if !there[layer] {
			return false
		}
	}
	return true
}

// byAction is the rules with an action, in their order.
func byAction(rules []*wf.Rule, action wf.Action) []*wf.Rule {
	var of []*wf.Rule
	for _, r := range rules {
		if r.Action == action {
			of = append(of, r)
		}
	}
	return of
}

// Disable is Locker.Disable.
func (Locker) Disable() error {
	mu.Lock()
	defer mu.Unlock()
	var errs []error
	if held != nil {
		errs = append(errs, held.take())
		held = nil
	}
	// A session that is not dynamic: it ends nothing by ending, and takes
	// off what stayed.
	s, err := newSession(false)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("opening the firewall of Windows: %w", err))...)
	}
	defer s.Close()
	return errors.Join(append(errs, takeSet(s, onMode), takeSet(s, offMode))...)
}

// take takes the whole set off, and ends its session. A set that goes with
// its session only ends that. One that stays is taken off by name, the
// block first: if this ends in between, the machine is not locked.
func (on *setOn) take() error {
	if !on.mode.stay {
		return on.s.Close()
	}
	return errors.Join(takeSet(on.s, on.mode), on.s.Close())
}

// takeSet takes off what there is of a mode: its rules, the block first,
// then its sublayer and its provider. With nothing there it does nothing.
//
// When a block cannot be taken off, the set is neither whole nor off. The
// blocks that went are put back, and the error says it: the lock is on,
// whole, until it is asked off again. So what is on is never part of a
// lock when this returns. (A server that dies in between is another
// matter: the next call finds what it left.)
func takeSet(s session, m mode) error {
	rules, err := rulesOf(s, m.provider)
	if err != nil {
		return err
	}
	var blocks, rest []*wf.Rule
	for _, r := range rules {
		if r.Action == wf.ActionBlock {
			blocks = append(blocks, r)
		} else {
			rest = append(rest, r)
		}
	}
	var (
		gone []*wf.Rule // the blocks that went
		errs []error
	)
	for _, r := range blocks {
		if err := s.DeleteRule(r.ID); err != nil {
			errs = append(errs, fmt.Errorf("taking a rule of tuntap off: %w", err))
			continue
		}
		gone = append(gone, r)
	}
	if len(errs) > 0 {
		for _, r := range gone {
			// As it was made: under the provider, the sublayer and the
			// way of its mode, whatever the reading of it left out.
			r.Provider, r.Sublayer, r.Persistent = m.provider, m.sublayer, m.stay
			if err := s.AddRule(r); err != nil {
				errs = append(errs, fmt.Errorf("putting the block %q back: %w", r.Name, err))
			}
		}
		return errors.Join(errs...)
	}
	errs = []error{takeRules(s, ruleIDs(rest))}
	if sublayers, err := s.Sublayers(m.provider); err == nil {
		for _, sublayer := range sublayers {
			if err := s.DeleteSublayer(sublayer.ID); err != nil {
				errs = append(errs, fmt.Errorf("taking the sublayer of tuntap off: %w", err))
			}
		}
	} else {
		errs = append(errs, fmt.Errorf("looking for the sublayer of tuntap: %w", err))
	}
	if providers, err := s.Providers(); err == nil {
		for _, p := range providers {
			if p.ID == m.provider {
				if err := s.DeleteProvider(m.provider); err != nil {
					errs = append(errs, fmt.Errorf("taking the provider of tuntap off: %w", err))
				}
			}
		}
	} else {
		errs = append(errs, fmt.Errorf("looking for the provider of tuntap: %w", err))
	}
	return errors.Join(errs...)
}

// takeRules takes rules off by their identifier.
func takeRules(s session, ids []wf.RuleID) error {
	var errs []error
	for _, id := range ids {
		if err := s.DeleteRule(id); err != nil {
			errs = append(errs, fmt.Errorf("taking a rule of tuntap off: %w", err))
		}
	}
	return errors.Join(errs...)
}

// ruleIDs is the identifiers of rules.
func ruleIDs(rules []*wf.Rule) []wf.RuleID {
	ids := make([]wf.RuleID, 0, len(rules))
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	return ids
}

// rulesOf is every rule Windows has under a provider of ours.
func rulesOf(s session, provider wf.ProviderID) ([]*wf.Rule, error) {
	rules, err := s.Rules()
	if err != nil {
		return nil, fmt.Errorf("reading the rules of the firewall: %w", err)
	}
	var ours []*wf.Rule
	for _, r := range rules {
		if r.Provider == provider {
			ours = append(ours, r)
		}
	}
	return ours, nil
}

// makeRules is every rule of the lock, in the order in which they are
// made: the block first, then what is permitted, the most before the rest
// (see Enable). Each has an identifier of its own.
func makeRules(o Options) ([]*wf.Rule, error) {
	if !o.Hub.IsValid() || o.Hub.Addr().Zone() != "" {
		return nil, errors.New("the lock needs the address and the port of the hub: " +
			"the program itself is let through for that one connection, and for nothing else")
	}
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
				// The provider, the sublayer and whether it stays
				// are those of the mode the set is made for (Enable).
				rs = append(rs, &wf.Rule{
					ID:         wf.RuleID(id),
					Name:       fmt.Sprintf("%s %s %s (%s)", verb(action), way.name, name, family.name),
					Layer:      way.layer,
					Weight:     weight,
					Conditions: conditions,
					Action:     action,
				})
			}
		}
	}

	// The block comes first: it is made before the permits (see Enable).
	add("that is not allowed", weightRest, true, true, true, true, wf.ActionBlock)

	add("on loopback", weightOurs, true, true, true, true, wf.ActionPermit, loopback)
	// The program itself is let through for one connection only: its UDP
	// to the hub, at the address and the port the transport was given.
	// Not for anything else it might send, and in both ways: the hub's
	// answers come back to it.
	hub, hubPort := o.Hub.Addr().Unmap(), o.Hub.Port()
	add("of the program to the hub", weightOurs, hub.Is4(), !hub.Is4(), true, true,
		wf.ActionPermit, address(wf.FieldALEAppID, appID), udp,
		address(wf.FieldIPRemoteAddress, hub), port(wf.FieldIPRemotePort, int(hubPort)))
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
	return rs, nil
}

// verb names what a rule does, for who reads the rules of the firewall.
func verb(action wf.Action) string {
	if action == wf.ActionPermit {
		return "permit"
	}
	return "block"
}
