//go:build windows

package lock

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wf"
)

// The rules of the lock, before Windows sees them, and the changes of the
// lock against a stand-in for the firewall.

var hub = netip.MustParseAddrPort("203.0.113.1:51820")

// key names a rule by its family and its way.
func key(r *wf.Rule) string {
	family := "IPv4"
	if r.Layer == wf.LayerALEAuthConnectV6 || r.Layer == wf.LayerALEAuthRecvAcceptV6 {
		family = "IPv6"
	}
	way := "outbound"
	if r.Layer == wf.LayerALEAuthRecvAcceptV4 || r.Layer == wf.LayerALEAuthRecvAcceptV6 {
		way = "inbound"
	}
	return family + " " + way
}

// TestTheRulesAreMadeBlockFirst: in every family and way the block comes
// before the permits, so that no permit is ever there without it.
func TestTheRulesAreMadeBlockFirst(t *testing.T) {
	for _, stay := range []bool{false, true} {
		rules, err := makeRules(Options{Tunnel: 7, Stay: stay, Hub: hub})
		if err != nil {
			t.Fatal(err)
		}
		seen := make(map[string]int)
		for i, r := range rules {
			k := key(r)
			seen[k]++
			if r.ID.IsZero() {
				t.Errorf("rule %d (%s) has no identifier", i, r.Name)
			}
			// The first of a family and way is the block of everything,
			// and all that come after it permit.
			if seen[k] == 1 && (r.Action != wf.ActionBlock || len(r.Conditions) != 0) {
				t.Errorf("%s: the first rule is %q, action %d; want the block of everything", k, r.Name, r.Action)
			}
			if seen[k] > 1 && r.Action != wf.ActionPermit {
				t.Errorf("%s: %q comes after the block and is no permit", k, r.Name)
			}
		}
		for _, k := range []string{"IPv4 outbound", "IPv4 inbound", "IPv6 outbound", "IPv6 inbound"} {
			if seen[k] == 0 {
				t.Errorf("%s has no rule", k)
			}
		}
		// With a hub of IPv4: loopback, the way to the hub, the tunnel,
		// DHCP and the block are 10 of IPv4 (2 + 2 + 2 + 2 + 2), and
		// loopback, the tunnel, DHCPv6, the neighbour discovery of IPv6
		// and the block are 15 of IPv6 (2 + 2 + 2 + 7 + 2).
		if seen["IPv4 outbound"]+seen["IPv4 inbound"] != 10 ||
			seen["IPv6 outbound"]+seen["IPv6 inbound"] != 15 || len(rules) != 25 {
			t.Errorf("there are %d rules (%v); want 25: 10 of IPv4 and 15 of IPv6", len(rules), seen)
		}
	}
}

// TestTheFirstRuleOfEachWayBlocksEverything: with no condition.
func TestTheFirstRuleOfEachWayBlocksEverything(t *testing.T) {
	rules, err := makeRules(Options{Tunnel: 7, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	first := make(map[string]*wf.Rule)
	for _, r := range rules {
		if _, there := first[key(r)]; !there {
			first[key(r)] = r
		}
	}
	for k, r := range first {
		if r.Action != wf.ActionBlock || len(r.Conditions) != 0 || r.Weight != weightRest {
			t.Errorf("%s: the first rule is %q, action %d, %d conditions, weight %d; want the block of everything, of no weight",
				k, r.Name, r.Action, len(r.Conditions), r.Weight)
		}
	}
	// The tunnel is permitted on every family and way, with the address
	// of the tunnel.
	tunnel := 0
	for _, r := range rules {
		for _, c := range r.Conditions {
			if c.Field == wf.FieldIPLocalInterface && c.Value == uint64(7) && r.Action == wf.ActionPermit {
				tunnel++
			}
		}
	}
	if tunnel != 4 {
		t.Errorf("the tunnel is permitted in %d rules; want 4", tunnel)
	}
	// Nothing permits a port outside the tunnel but DHCP and the way to
	// the hub: DNS outside the tunnel is stopped. (The rules of the
	// neighbour discovery name a port for the code of ICMP, which is no
	// port.)
	for _, r := range rules {
		icmpv6 := false
		for _, c := range r.Conditions {
			icmpv6 = icmpv6 || c.Value == wf.IPProtoICMPV6
		}
		for _, c := range r.Conditions {
			if r.Action == wf.ActionPermit && !icmpv6 && c.Field == wf.FieldIPRemotePort &&
				c.Value != uint16(67) && c.Value != uint16(547) && c.Value != uint16(51820) {
				t.Errorf("%q permits remote port %v", r.Name, c.Value)
			}
		}
	}
}

// TestTheProgramIsLetThroughForTheHubOnly: the rules that name the program
// name the hub too, as UDP to its address and its port, and they are two:
// out, and the answers back in. So another connection of the program goes
// nowhere, as does anything of another program to the hub.
func TestTheProgramIsLetThroughForTheHubOnly(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		hub     netip.AddrPort
		out, in wf.LayerID
	}{
		{hub, wf.LayerALEAuthConnectV4, wf.LayerALEAuthRecvAcceptV4},
		{netip.MustParseAddrPort("[2001:db8::1]:51820"), wf.LayerALEAuthConnectV6, wf.LayerALEAuthRecvAcceptV6},
	} {
		rules, err := makeRules(Options{Tunnel: 7, Hub: c.hub})
		if err != nil {
			t.Fatal(err)
		}
		ours := 0
		for _, r := range rules {
			has := map[any]wf.FieldID{}
			for _, m := range r.Conditions {
				has[m.Value] = m.Field
			}
			if has[appID] != wf.FieldALEAppID {
				continue
			}
			ours++
			if r.Action != wf.ActionPermit || has[wf.IPProtoUDP] != wf.FieldIPProtocol ||
				has[c.hub.Addr()] != wf.FieldIPRemoteAddress ||
				has[uint16(51820)] != wf.FieldIPRemotePort || len(r.Conditions) != 4 ||
				(r.Layer != c.out && r.Layer != c.in) {
				t.Errorf("%q (layer %v) is not the program's UDP to the hub and nothing more",
					r.Name, r.Layer)
			}
		}
		if ours != 2 {
			t.Errorf("for the hub %v, %d rules name the program; want 2: out to the hub, and its answers in",
				c.hub, ours)
		}
	}
	// Without a hub there is no lock: the program could never bring the
	// tunnel back.
	for _, none := range []netip.AddrPort{{}, netip.MustParseAddrPort("[fe80::1%3]:51820")} {
		if _, err := makeRules(Options{Hub: none}); err == nil {
			t.Errorf("makeRules accepted the hub %v", none)
		}
	}
}

// TestWithoutATunnelNothingGoesThroughIt: the tunnel has a rule only
// when there is one (the tunnel is not up, and the kill switch is on).
func TestWithoutATunnelNothingGoesThroughIt(t *testing.T) {
	rules, err := makeRules(Options{Stay: true, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		for _, c := range r.Conditions {
			if c.Field == wf.FieldIPLocalInterface {
				t.Errorf("%q names a tunnel, and there is none", r.Name)
			}
		}
	}
	if len(rules) != 21 { // 25 without the 4 of the tunnel
		t.Errorf("there are %d rules; want 21", len(rules))
	}
}

// The stand-in for the firewall.

// fakeFirewall is the firewall of a test, with what Windows keeps: the
// providers, the sublayers and the rules. A session that is dynamic loses
// what it made when it ends. It can be told to refuse a rule when it is
// added, and every rule when it is taken off. And it can be told that the
// process dies after a change: from then on its sessions are gone, and
// what they made dynamically is gone with them.
//
// It counts what must never be: a permit made while its family and way
// has no block (permitBeforeBlock), and a block taken off while a permit
// of the same family and way stays, with no block besides (opened). The
// second is how a set goes that takes the lock off: it is a breach only
// where the lock should stay on.
type fakeFirewall struct {
	mu         sync.Mutex
	providers  map[wf.ProviderID]*wf.Provider
	sublayers  map[wf.SublayerID]*wf.Sublayer
	rules      map[wf.RuleID]*wf.Rule
	sessions   []*fakeSession
	failAddAt  int // the rule, from 1, that is refused; 0 for none
	failRemove bool
	// refuseKey is a family and way whose block cannot be taken off.
	refuseKey string
	added     int
	// least is the fewest rules there were just before one was taken
	// off: the lock has no gap when that is never below a whole set.
	least int
	// dieAfter is the change, from 1, after which the process dies; 0
	// for never. changes counts them, dead says that it died.
	dieAfter, changes int
	dead              bool

	permitBeforeBlock int
	opened            int
}

type fakeSession struct {
	f       *fakeFirewall
	dynamic bool
	open    bool
	dead    bool
	made    []any // what a dynamic session made: a provider, a sublayer, a rule
}

var (
	errRefused = errors.New("the firewall refused it")
	errGone    = errors.New("the session is gone")
)

// step refuses a change when the process died. The caller has f.mu.
func (s *fakeSession) step() error {
	if s.dead || !s.open {
		return errGone // as the firewall of Windows: a session that ended can do nothing
	}
	return nil
}

// after is called when a change was made: it may be the one after which
// the process dies. The caller has f.mu.
func (s *fakeSession) after() {
	s.f.changes++
	if s.f.changes == s.f.dieAfter {
		s.f.die()
	}
}

// die is the end of the process: its sessions are gone, and what they made
// dynamically with them. The caller has f.mu.
func (f *fakeFirewall) die() {
	for _, s := range f.sessions {
		if !s.open || s.dead {
			continue
		}
		s.open, s.dead = false, true
		if s.dynamic {
			f.lose(s.made)
		}
	}
	f.dead = true
}

// lose takes off what a dynamic session made. The caller has f.mu.
func (f *fakeFirewall) lose(made []any) {
	for _, id := range made {
		switch id := id.(type) {
		case wf.ProviderID:
			delete(f.providers, id)
		case wf.SublayerID:
			delete(f.sublayers, id)
		case wf.RuleID:
			delete(f.rules, id)
		}
	}
}

// blockKeys is the families and ways that have a block, of any provider of
// ours. The caller has f.mu.
func (f *fakeFirewall) blockKeys() map[string]bool {
	keys := map[string]bool{}
	for _, r := range f.rules {
		if r.Action == wf.ActionBlock {
			keys[key(r)] = true
		}
	}
	return keys
}

// permitted says whether a family and way has a rule of ours that permits.
// The caller has f.mu.
func (f *fakeFirewall) permitted(k string) bool {
	for _, r := range f.rules {
		if r.Action == wf.ActionPermit && key(r) == k {
			return true
		}
	}
	return false
}

func newFakeFirewall() *fakeFirewall {
	return &fakeFirewall{providers: map[wf.ProviderID]*wf.Provider{},
		sublayers: map[wf.SublayerID]*wf.Sublayer{}, rules: map[wf.RuleID]*wf.Rule{},
		least: 1 << 30}
}

// install makes the lock use f, and puts the lock of the process back at
// the end of the test.
func install(t *testing.T, f *fakeFirewall) {
	t.Helper()
	old := newSession
	newSession = func(dynamic bool) (session, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		s := &fakeSession{f: f, dynamic: dynamic, open: true}
		f.sessions = append(f.sessions, s)
		return s, nil
	}
	// The lock of a test before, if a loop of the test made one, is
	// forgotten: its rules are those of a firewall that is not asked any
	// more.
	forget()
	t.Cleanup(func() {
		newSession = old
		forget()
	})
}

// forget makes this process have no rules on.
func forget() {
	mu.Lock()
	held = nil
	mu.Unlock()
}

func (s *fakeSession) AddProvider(p *wf.Provider) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	if _, there := s.f.providers[p.ID]; there {
		return errRefused
	}
	s.f.providers[p.ID] = p
	s.own(p.ID)
	s.after()
	return nil
}

func (s *fakeSession) DeleteProvider(id wf.ProviderID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	if _, there := s.f.providers[id]; !there {
		return errRefused
	}
	delete(s.f.providers, id)
	s.after()
	return nil
}

func (s *fakeSession) AddSublayer(sl *wf.Sublayer) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	if _, there := s.f.sublayers[sl.ID]; there {
		return errRefused
	}
	s.f.sublayers[sl.ID] = sl
	s.own(sl.ID)
	s.after()
	return nil
}

func (s *fakeSession) DeleteSublayer(id wf.SublayerID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	if _, there := s.f.sublayers[id]; !there {
		return errRefused
	}
	delete(s.f.sublayers, id)
	s.after()
	return nil
}

func (s *fakeSession) AddRule(r *wf.Rule) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	s.f.added++
	if s.f.added == s.f.failAddAt {
		return errRefused
	}
	if r.Action == wf.ActionPermit && !s.f.blockKeys()[key(r)] {
		s.f.permitBeforeBlock++
	}
	s.f.rules[r.ID] = r
	s.own(r.ID)
	s.after()
	return nil
}

func (s *fakeSession) DeleteRule(id wf.RuleID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	if n := len(s.f.rules); n < s.f.least {
		s.f.least = n
	}
	if s.f.failRemove {
		return errRefused
	}
	r, there := s.f.rules[id]
	if !there || (s.f.refuseKey != "" && r.Action == wf.ActionBlock && key(r) == s.f.refuseKey) {
		return errRefused
	}
	delete(s.f.rules, id)
	if r.Action == wf.ActionBlock && !s.f.blockKeys()[key(r)] && s.f.permitted(key(r)) {
		s.f.opened++
	}
	s.after()
	return nil
}

func (s *fakeSession) Rules() ([]*wf.Rule, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.dead || !s.open {
		return nil, errGone
	}
	var rules []*wf.Rule
	for _, r := range s.f.rules {
		rules = append(rules, r)
	}
	return rules, nil
}

func (s *fakeSession) Sublayers(providers ...wf.ProviderID) ([]*wf.Sublayer, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.dead || !s.open {
		return nil, errGone
	}
	var sublayers []*wf.Sublayer
	for _, sl := range s.f.sublayers {
		for _, p := range providers {
			if sl.Provider == p {
				sublayers = append(sublayers, sl)
			}
		}
	}
	return sublayers, nil
}

func (s *fakeSession) Providers() ([]*wf.Provider, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.dead || !s.open {
		return nil, errGone
	}
	var providers []*wf.Provider
	for _, p := range s.f.providers {
		providers = append(providers, p)
	}
	return providers, nil
}

// Close ends the session. A dynamic one takes what it made along, as
// Windows does when the process ends.
func (s *fakeSession) Close() error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.dead || !s.open {
		return nil
	}
	s.open = false
	if !s.dynamic {
		return nil
	}
	s.f.lose(s.made)
	return nil
}

func (s *fakeSession) own(id any) {
	if s.dynamic {
		s.made = append(s.made, id)
	}
}

// of is how many rules are there under a provider.
func (f *fakeFirewall) of(provider wf.ProviderID) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.rules {
		if r.Provider == provider {
			n++
		}
	}
	return n
}

// total is how many rules are there.
func (f *fakeFirewall) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rules)
}

// objects is what is there besides rules: providers and sublayers.
func (f *fakeFirewall) objects() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.providers) + len(f.sublayers)
}

func (f *fakeFirewall) openSessions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, s := range f.sessions {
		if s.open {
			n++
		}
	}
	return n
}

// died is a server that died: the lock of the next one knows nothing of
// its rules, and its sessions are gone.
func (f *fakeFirewall) died() {
	f.mu.Lock()
	f.die()
	f.mu.Unlock()
	mu.Lock()
	held = nil
	mu.Unlock()
}

// whole says whether exactly the rules of the set this process has on are
// there: no more, and with a block in every family and way.
func (f *fakeFirewall) whole() bool {
	mu.Lock()
	on := held
	mu.Unlock()
	if on == nil || len(on.rules) == 0 {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rules) != len(on.rules) {
		return false
	}
	keys := map[string]bool{}
	for _, id := range on.rules {
		r, there := f.rules[id]
		if !there {
			return false
		}
		if r.Action == wf.ActionBlock {
			keys[key(r)] = true
		}
	}
	return len(keys) == 4
}

// oneSet says whether one whole set is there, under one provider and one
// sublayer: those of m.
func (f *fakeFirewall) oneSet(m mode) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.rules {
		if r.Provider == m.provider && r.Sublayer == m.sublayer {
			n++
		}
	}
	return n == withTunnel && len(f.rules) == withTunnel &&
		len(f.providers) == 1 && len(f.sublayers) == 1
}

// counts is how often a permit was made without a block of its family
// and way, and how often a block went while a permit stayed without one.
func (f *fakeFirewall) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.permitBeforeBlock, f.opened
}

// left is what a server that died left: its rules, and whether any is a
// permit.
func (f *fakeFirewall) left() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rules, permits := 0, 0
	for _, r := range f.rules {
		rules++
		if r.Action == wf.ActionPermit {
			permits++
		}
	}
	return rules, permits
}

// covered says whether every family and way has a block of ours: then,
// and only then, is the lock on.
func (f *fakeFirewall) covered() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for k := range f.blockKeys() {
		if k != "" {
			n++
		}
	}
	return n == 4
}

// isDead says whether the process died in what ran.
func (f *fakeFirewall) isDead() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dead
}

// again counts the changes from the start again, for the next process.
func (f *fakeFirewall) again() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.changes, f.dead, f.dieAfter = 0, false, 0
}

// neverOpen fails the test when a permit was made without a block, or a
// block went while a permit stayed without one.
func (f *fakeFirewall) neverOpen(t *testing.T, what string) {
	t.Helper()
	before, opened := f.counts()
	if before != 0 || opened != 0 {
		t.Errorf("%s: a permit was made %d times without a block of its family and way, "+
			"and a block went %d times while a permit stayed without one", what, before, opened)
	}
}

const withTunnel = 25 // the rules of a set with a tunnel, and a hub of IPv4

func modeOf(stay bool) mode {
	if stay {
		return onMode
	}
	return offMode
}

// TestAFreshSetThatIsRefusedHalfWay: the "up" fails, and the machine is no
// more open than it was, with the kill switch off and with it on. Off, the
// rules go with the session, and nothing is on. On, no permit stays. The
// four blocks of the set stay when all four were made, with nothing
// besides them as the lock, and what is on is said to be not as asked;
// when the refusal came among the blocks, they go too, and nothing is on:
// part of a lock is no lock, and is not said to be one (R6-R01b). The set
// that comes next is whole before the blocks go.
func TestAFreshSetThatIsRefusedHalfWay(t *testing.T) {
	for _, stay := range []bool{false, true} {
		for _, refused := range []int{1, 3, 4, 5, 13, withTunnel} {
			f := newFakeFirewall()
			install(t, f)
			f.failAddAt = refused
			on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub})
			if !errors.Is(err, errRefused) {
				t.Fatalf("stay %v, rule %d: Enable gave %v; want the refusal", stay, refused, err)
			}
			left, permits := f.left()
			if permits != 0 {
				t.Errorf("stay %v, rule %d: %d rules that permit are left; want none", stay, refused, permits)
			}
			want := 0 // the rules that stay: the four blocks, or none
			if stay && refused > 4 {
				want = 4
			}
			objects := 0 // the provider and the sublayer stay with the blocks
			if want > 0 {
				objects = 2
			}
			if on != (want > 0) || left != want || f.covered() != (want > 0) || f.objects() != objects {
				t.Errorf("stay %v, rule %d: Enable says on %v, %d rules and %d objects are left, and every family and way is blocked: %v; want %v, %d rules, %d objects",
					stay, refused, on, left, f.objects(), f.covered(), want > 0, want, objects)
			}
			if f.openSessions() != 0 {
				t.Errorf("stay %v, rule %d: %d sessions are still open", stay, refused, f.openSessions())
			}
			// The next set is whole before what was left goes.
			f.failAddAt = 0
			if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
				t.Fatalf("stay %v, rule %d: the set that comes next: on %v, %v", stay, refused, on, err)
			}
			if !f.oneSet(modeOf(stay)) {
				t.Errorf("stay %v, rule %d: %d rules and %d objects are there; want one whole set",
					stay, refused, f.total(), f.objects())
			}
			f.neverOpen(t, fmt.Sprintf("stay %v, rule %d", stay, refused))
			// A set that goes, goes with its block first: that is the lock
			// going off, and no breach.
			if err := (Locker{}).Disable(); err != nil || f.total() != 0 || f.objects() != 0 {
				t.Errorf("stay %v, rule %d: Disable gave %v, and %d rules and %d objects are left",
					stay, refused, err, f.total(), f.objects())
			}
		}
	}
}

// TestADeathAtEveryStepOfAFreshSet: the process dies after any one change
// of a first set, with the kill switch off and with it on. Nothing is
// left that lets through what the whole set stops, and the next server has
// one whole set when it returns.
func TestADeathAtEveryStepOfAFreshSet(t *testing.T) {
	for _, stay := range []bool{false, true} {
		for at := 1; ; at++ {
			f := newFakeFirewall()
			install(t, f)
			f.dieAfter = at
			(Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}) // it does not return: the process dies
			died := f.isDead()
			f.died()
			f.again()
			f.neverOpen(t, fmt.Sprintf("stay %v, a death at change %d", stay, at))
			if !stay {
				if rules, _ := f.left(); rules != 0 || f.objects() != 0 {
					t.Fatalf("stay %v, a death at change %d: %d rules and %d objects are left; want none, they went with the process",
						stay, at, rules, f.objects())
				}
			}
			if !died {
				break // the change ran whole
			}
			// The next server asks for the same set.
			on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub})
			left, _ := f.left()
			if !on || err != nil || !f.oneSet(modeOf(stay)) || !f.whole() {
				t.Fatalf("stay %v, after a death at change %d: Enable says %v, %v; %d rules and %d objects are there; want on, nothing, one whole set",
					stay, at, on, err, left, f.objects())
			}
		}
	}
}

// TestADeathAtEveryStepOfAChange: the kill switch is turned, or only the
// tunnel is new, while the tunnel is up, and the process dies after any
// one change of it. The next server has one whole set when it returns,
// with nothing besides. Turning the kill switch on, and changing the rules
// that stay, the machine is never less closed from the first change to
// the last.
func TestADeathAtEveryStepOfAChange(t *testing.T) {
	for _, c := range []struct {
		from, to bool
		tunnel   uint64
	}{{false, true, 7}, {true, false, 7}, {true, true, 8}} {
		what := fmt.Sprintf("%v to %v, tunnel %d", c.from, c.to, c.tunnel)
		for at := 1; ; at++ {
			f := newFakeFirewall()
			install(t, f)
			if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.from, Hub: hub}); !on || err != nil {
				t.Fatalf("%s: the first set: on %v, %v", what, on, err)
			}
			f.dieAfter = at
			(Locker{}).Enable(Options{Tunnel: c.tunnel, Stay: c.to, Hub: hub}) // it does not return
			died := f.isDead()
			f.died()
			f.again()
			if c.to {
				f.neverOpen(t, what+", a death at change "+fmt.Sprint(at))
			}
			if !died {
				break // the change ran whole
			}
			on, err := (Locker{}).Enable(Options{Tunnel: c.tunnel, Stay: c.to, Hub: hub})
			left, _ := f.left()
			if !on || err != nil || !f.oneSet(modeOf(c.to)) || !f.whole() {
				t.Fatalf("%s, after a death at change %d: Enable says %v, %v; %d rules and %d objects are there; want on, nothing, one whole set",
					what, at, on, err, left, f.objects())
			}
		}
	}
}

// TestAChangeThatIsRefusedKeepsTheRulesThatWereOn: the kill switch is
// turned while the tunnel is up, and the new set cannot be made. The old
// set is still the lock, whole and alone, and Enable says that the rules
// are on.
func TestAChangeThatIsRefusedKeepsTheRulesThatWereOn(t *testing.T) {
	for _, c := range []struct{ from, to bool }{{false, true}, {true, false}} {
		for _, refused := range []int{1, 9, withTunnel} {
			f := newFakeFirewall()
			install(t, f)
			if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.from, Hub: hub}); !on || err != nil {
				t.Fatalf("%v to %v: the first set: on %v, %v", c.from, c.to, on, err)
			}
			before := modeOf(c.from)
			f.failAddAt = withTunnel + refused
			on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.to, Hub: hub})
			if !on || !errors.Is(err, errRefused) {
				t.Errorf("%v to %v, rule %d: Enable says on %v, %v; want on, and the refusal", c.from, c.to, refused, on, err)
			}
			if errors.As(err, new(*Left)) {
				t.Errorf("%v to %v, rule %d: the error is a Left; the rules asked for are not on", c.from, c.to, refused)
			}
			if got := f.of(before.provider); got != withTunnel || f.total() != withTunnel || !f.whole() || !f.covered() {
				t.Errorf("%v to %v, rule %d: the old set has %d rules and there are %d in all; want the whole old set, %d, and nothing else",
					c.from, c.to, refused, got, f.total(), withTunnel)
			}
			// The rules of the change that failed are gone, and with them
			// its session: it took them off before it ended. The session
			// of the old set is still open.
			if n := f.openSessions(); n != 1 || f.of(modeOf(c.to).provider) != 0 {
				t.Errorf("%v to %v, rule %d: %d sessions are open and %d rules of the other mode are there; want the old set's session, and none",
					c.from, c.to, refused, n, f.of(modeOf(c.to).provider))
			}
			// The lock goes off as it should after that.
			if err := (Locker{}).Disable(); err != nil || f.total() != 0 || f.objects() != 0 {
				t.Errorf("%v to %v, rule %d: Disable gave %v, and %d rules and %d objects are left",
					c.from, c.to, refused, err, f.total(), f.objects())
			}
		}
	}
}

// TestTheNewSetIsCompleteBeforeTheOldOneGoes: at no moment while the set
// changes is there less than a whole set, whichever way the kill switch
// turns, and the same when only the tunnel is new.
func TestTheNewSetIsCompleteBeforeTheOldOneGoes(t *testing.T) {
	for _, c := range []struct{ from, to bool }{{false, true}, {true, false}, {false, false}, {true, true}} {
		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.from, Hub: hub}); !on || err != nil {
			t.Fatalf("%v to %v: the first set: on %v, %v", c.from, c.to, on, err)
		}
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: c.to, Hub: hub}); !on || err != nil {
			t.Errorf("%v to %v: the second set: on %v, %v", c.from, c.to, on, err)
		}
		if f.least < withTunnel {
			t.Errorf("%v to %v: there were only %d rules just before one was taken off; want never less than %d",
				c.from, c.to, f.least, withTunnel)
		}
		f.neverOpen(t, fmt.Sprintf("%v to %v", c.from, c.to))
		if !f.oneSet(modeOf(c.to)) || !f.whole() {
			t.Errorf("%v to %v: %d rules in all, %d under the provider of the new set, %d providers, %d sublayers; want %d, %d, 1, 1",
				c.from, c.to, f.total(), f.of(modeOf(c.to).provider), len(f.providers), len(f.sublayers),
				withTunnel, withTunnel)
		}
	}
}

// TestATeardownThatIsRefusedLeavesTheLockWhole: one of the four blocks
// cannot be taken off, and the other three went. They are put back: the
// lock is on, whole, and the error says it. So what is on is never part
// of a lock. The same when the kill switch goes off and the old set
// cannot be taken off.
func TestATeardownThatIsRefusedLeavesTheLockWhole(t *testing.T) {
	for _, way := range []string{"IPv4 outbound", "IPv4 inbound", "IPv6 outbound", "IPv6 inbound"} {
		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
			t.Fatalf("the first set: on %v, %v", on, err)
		}
		f.refuseKey = way
		if err := (Locker{}).Disable(); !errors.Is(err, errRefused) {
			t.Errorf("%s: Disable gave %v; want the refusal", way, err)
		}
		if f.total() != withTunnel || !f.covered() || f.objects() != 2 {
			t.Errorf("%s: after the refused Disable %d rules and %d objects are there, and every family and way is blocked: %v; want the whole set, %d, 2 objects, and true",
				way, f.total(), f.objects(), f.covered(), withTunnel)
		}
		f.refuseKey = ""
		if err := (Locker{}).Disable(); err != nil || f.total() != 0 || f.objects() != 0 {
			t.Errorf("%s: Disable after that gave %v, and %d rules and %d objects are left; want nothing", way, err, f.total(), f.objects())
		}

		// The kill switch goes off while the tunnel is up: the new set
		// is made, and the old one cannot be taken off whole.
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
			t.Fatalf("%s: the set again: on %v, %v", way, on, err)
		}
		f.refuseKey = way
		on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: false, Hub: hub})
		var left *Left
		if !on || !errors.Is(err, errRefused) || !errors.As(err, &left) {
			t.Errorf("%s: Enable says on %v, %v; want on, and a Left", way, on, err)
		}
		if !f.covered() || f.of(onMode.provider) != withTunnel || f.of(offMode.provider) != withTunnel {
			t.Errorf("%s: %d rules that stay and %d that go with the process are there, every family and way blocked: %v; want the whole old set and the whole new one",
				way, f.of(onMode.provider), f.of(offMode.provider), f.covered())
		}
		f.refuseKey = ""
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: false, Hub: hub}); !on || err != nil || !f.oneSet(offMode) {
			t.Errorf("%s: Enable after that says on %v, %v, and %d rules are there; want on, nothing, one whole set", way, on, err, f.total())
		}
	}
}

// TestADeathAtEveryStepOfATeardown: the lock goes off, and the process
// dies after any one change of it. What is left is part of a set or
// nothing, and nobody says it is on: the next server, which comes with
// config.json saying the tunnel is down, takes it off, for every family
// and way.
func TestADeathAtEveryStepOfATeardown(t *testing.T) {
	for at := 1; ; at++ {
		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
			t.Fatalf("the first set: on %v, %v", on, err)
		}
		f.dieAfter = at
		(Locker{}).Disable() // it does not return: the process dies
		died := f.isDead()
		f.died()
		f.again()
		if !died {
			break // the teardown ran whole
		}
		if err := (Locker{}).Disable(); err != nil || f.total() != 0 || f.objects() != 0 {
			t.Fatalf("after a death at change %d of the teardown: Disable gave %v, and %d rules and %d objects are left; want nothing",
				at, err, f.total(), f.objects())
		}
	}
}

// TestWhatADeadServerLeft: the rules that stayed are found again. A new
// set of the same kind is complete before they go, and they are left alone
// when it is refused.
func TestWhatADeadServerLeft(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the first set: on %v, %v", on, err)
	}
	f.died()

	f.failAddAt = withTunnel + 5
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || !errors.Is(err, errRefused) {
		t.Errorf("Enable says on %v, %v; want on, and the refusal", on, err)
	}
	if got := f.of(onMode.provider); got != withTunnel || f.total() != withTunnel {
		t.Errorf("after the refusal %d rules of the kind that stays are there, %d in all; want the set that was left, %d, and nothing else",
			got, f.total(), withTunnel)
	}
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the new set: on %v, %v", on, err)
	}
	if !f.oneSet(onMode) || !f.whole() {
		t.Errorf("%d rules of the kind that stays are there, %d in all; want one whole set, %d",
			f.of(onMode.provider), f.total(), withTunnel)
	}
	if f.least < withTunnel {
		t.Errorf("there were only %d rules just before one was taken off; want never less than %d",
			f.least, withTunnel)
	}

	// The server dies again, and the next one comes with the kill switch
	// off in config.json: the rules that stayed go for a set that goes
	// with the process.
	f.died()
	if on, err := (Locker{}).Enable(Options{Tunnel: 9, Stay: false, Hub: hub}); !on || err != nil {
		t.Fatalf("the set that goes with the process: on %v, %v", on, err)
	}
	if !f.oneSet(offMode) || !f.whole() {
		t.Errorf("%d rules of the kind that stays and %d of the other are there, with %d objects; want none that stay, one whole set, 2 objects",
			f.of(onMode.provider), f.of(offMode.provider), f.objects())
	}
	// That one ends with the process.
	f.mu.Lock()
	var open []*fakeSession
	for _, s := range f.sessions {
		if s.open {
			open = append(open, s)
		}
	}
	f.mu.Unlock()
	for _, s := range open {
		s.Close()
	}
	if f.total() != 0 || f.objects() != 0 {
		t.Errorf("%d rules and %d objects are left after the process ended; want none", f.total(), f.objects())
	}
}

// TestWhatWasLeftWithOnlyHalfOfItIsFound: a server died after it made the
// provider, and after the sublayer, with no rule. The next one does not
// make them again, and goes on to a whole set.
func TestWhatWasLeftWithOnlyHalfOfItIsFound(t *testing.T) {
	for at := 1; at <= 2; at++ {
		f := newFakeFirewall()
		install(t, f)
		f.dieAfter = at
		(Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub})
		f.died()
		if left, _ := f.left(); left != 0 || f.objects() != at {
			t.Fatalf("a death at change %d left %d rules and %d objects; want none, %d", at, left, f.objects(), at)
		}
		f.dieAfter = 0
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil || !f.oneSet(onMode) {
			t.Errorf("after a death at change %d: Enable says on %v, %v, one whole set %v; want on, nothing, true",
				at, on, err, f.oneSet(onMode))
		}
	}
}

// TestDisableTakesOffWhatStayed: with no lock of this process, what a
// server that died left goes.
func TestDisableTakesOffWhatStayed(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the first set: on %v, %v", on, err)
	}
	f.died()
	if err := (Locker{}).Disable(); err != nil {
		t.Fatalf("Disable gave %v", err)
	}
	if f.total() != 0 || f.objects() != 0 {
		t.Errorf("%d rules and %d objects are left after Disable; want none", f.total(), f.objects())
	}
	// With nothing there it is no failure.
	if err := (Locker{}).Disable(); err != nil {
		t.Errorf("Disable with nothing there gave %v", err)
	}
}

// TestWhatCannotBeTakenOffIsSaidAndTakenOffNext: the lock is on with the
// new rules, and the error says that the old ones are still there. The
// next call takes them off, and so does one that asks for the same set
// again.
func TestWhatCannotBeTakenOffIsSaidAndTakenOffNext(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the first set: on %v, %v", on, err)
	}
	f.failRemove = true
	on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub})
	var left *Left
	if !on || !errors.Is(err, errRefused) || !errors.As(err, &left) {
		t.Fatalf("Enable says on %v, %v; want on, and a Left that says the old rules are still there", on, err)
	}
	if got := f.of(onMode.provider); got != 2*withTunnel {
		t.Errorf("%d rules are there; want the new set and the old one", got)
	}
	// It is tried again by the call that asks for the same set.
	for range 2 {
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || !errors.As(err, &left) {
			t.Fatalf("Enable again says on %v, %v; want on, and a Left: the old rules are still there", on, err)
		}
		if got := f.of(onMode.provider); got != 2*withTunnel {
			t.Errorf("%d rules are there; want the new set and the old one still", got)
		}
	}
	f.failRemove = false
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || err != nil || !f.oneSet(onMode) {
		t.Errorf("Enable says on %v, %v, and %d rules are there; want on, nothing, one whole set", on, err, f.total())
	}
	// The same with a set that goes with the process: the kill switch
	// goes off, and the old one cannot be taken off.
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the set again: on %v, %v", on, err)
	}
	f.failRemove = true
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: false, Hub: hub}); !on || !errors.As(err, &left) {
		t.Fatalf("Enable says on %v, %v; want on, and a Left", on, err)
	}
	f.failRemove = false
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: false, Hub: hub}); !on || err != nil || !f.oneSet(offMode) {
		t.Errorf("Enable says on %v, %v, and %d rules are there; want on, nothing, one whole set", on, err, f.total())
	}
}

// TestTheLockOnThisMachine puts the rules on and takes them off, with the
// real firewall of Windows. While they are on, nothing reaches this
// machine but the tunnel, the way to the hub and DHCP may: so it is run
// only when TUNTAP_LOCK_TEST is set, and on a machine with a way back.
//
//	set TUNTAP_LOCK_TEST=1
//	go test -run TestTheLockOnThisMachine -v ./internal/lock
//
// A tunnel that is not there is named (LUID 7): what goes out there is
// nothing, and the test sees only what Windows keeps. The hub is named
// too, and nothing is sent to it.
func TestTheLockOnThisMachine(t *testing.T) {
	if os.Getenv("TUNTAP_LOCK_TEST") == "" {
		t.Skip("it runs only when TUNTAP_LOCK_TEST is set: it stops the network of this machine for a moment")
	}
	// The way back: whatever happens in the test, the rules go.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			(Locker{}).Disable()
		}
	}()
	for _, stay := range []bool{false, true} {
		m := modeOf(stay)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
			t.Fatalf("stay %v: enabling the lock: on %v, %v", stay, on, err)
		}
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
			t.Fatalf("stay %v: enabling the lock again: on %v, %v", stay, on, err)
		}
		s, err := wf.New(&wf.Options{Name: sessionName})
		if err != nil {
			t.Fatal(err)
		}
		ours, err := rulesOf(s, m.provider)
		s.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(ours) != withTunnel {
			t.Errorf("stay %v: Windows has %d rules of ours; want %d", stay, len(ours), withTunnel)
		}
		t.Logf("RESULT: with the kill switch on %v, Windows has %d rules of ours", stay, len(ours))
		if err := (Locker{}).Disable(); err != nil {
			t.Fatalf("stay %v: disabling the lock: %v", stay, err)
		}
		s, err = wf.New(&wf.Options{Name: sessionName})
		if err != nil {
			t.Fatal(err)
		}
		ours, err = rulesOf(s, m.provider)
		s.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(ours) != 0 {
			t.Errorf("stay %v: %d rules of ours are still there after Disable", stay, len(ours))
		}
	}
}
