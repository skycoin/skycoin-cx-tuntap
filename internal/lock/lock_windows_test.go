//go:build windows

package lock

import (
	"errors"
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

func TestTheRulesPermitFirstAndBlockLast(t *testing.T) {
	for _, stay := range []bool{false, true} {
		rules, err := makeRules(Options{Tunnel: 7, Stay: stay, Hub: hub})
		if err != nil {
			t.Fatal(err)
		}
		seen := make(map[string]int)
		lastWeight := make(map[string]uint64)
		for i, r := range rules {
			k := key(r)
			seen[k]++
			if r.ID.IsZero() {
				t.Errorf("rule %d (%s) has no identifier", i, r.Name)
			}
			// The weight never rises within one family and way: what
			// is permitted comes before what blocks everything.
			if i > 0 && seen[k] > 1 && r.Weight > lastWeight[k] {
				t.Errorf("%s: %q (weight %d) comes after one of weight %d", k, r.Name, r.Weight, lastWeight[k])
			}
			lastWeight[k] = r.Weight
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

// TestTheLastRuleOfEachWayBlocksEverything: with no condition.
func TestTheLastRuleOfEachWayBlocksEverything(t *testing.T) {
	rules, err := makeRules(Options{Tunnel: 7, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	last := make(map[string]*wf.Rule)
	for _, r := range rules {
		last[key(r)] = r
	}
	for k, r := range last {
		if r.Action != wf.ActionBlock || len(r.Conditions) != 0 || r.Weight != weightRest {
			t.Errorf("%s: the last rule is %q, action %d, %d conditions, weight %d; want the block of everything, of no weight",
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
// added, and every rule when it is taken off.
type fakeFirewall struct {
	mu         sync.Mutex
	providers  map[wf.ProviderID]*wf.Provider
	sublayers  map[wf.SublayerID]*wf.Sublayer
	rules      map[wf.RuleID]*wf.Rule
	sessions   []*fakeSession
	failAddAt  int // the rule, from 1, that is refused; 0 for none
	failRemove bool
	added      int
	// least is the fewest rules there were just before one was taken
	// off: the lock has no gap when that is never below a whole set.
	least int
}

type fakeSession struct {
	f       *fakeFirewall
	dynamic bool
	open    bool
	made    []any // what a dynamic session made: a provider, a sublayer, a rule
}

var errRefused = errors.New("the firewall refused it")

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
	if _, there := s.f.providers[p.ID]; there {
		return errRefused
	}
	s.f.providers[p.ID] = p
	s.own(p.ID)
	return nil
}

func (s *fakeSession) DeleteProvider(id wf.ProviderID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if _, there := s.f.providers[id]; !there {
		return errRefused
	}
	delete(s.f.providers, id)
	return nil
}

func (s *fakeSession) AddSublayer(sl *wf.Sublayer) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if _, there := s.f.sublayers[sl.ID]; there {
		return errRefused
	}
	s.f.sublayers[sl.ID] = sl
	s.own(sl.ID)
	return nil
}

func (s *fakeSession) DeleteSublayer(id wf.SublayerID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if _, there := s.f.sublayers[id]; !there {
		return errRefused
	}
	delete(s.f.sublayers, id)
	return nil
}

func (s *fakeSession) AddRule(r *wf.Rule) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	s.f.added++
	if s.f.added == s.f.failAddAt {
		return errRefused
	}
	s.f.rules[r.ID] = r
	s.own(r.ID)
	return nil
}

func (s *fakeSession) DeleteRule(id wf.RuleID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if n := len(s.f.rules); n < s.f.least {
		s.f.least = n
	}
	if s.f.failRemove {
		return errRefused
	}
	if _, there := s.f.rules[id]; !there {
		return errRefused
	}
	delete(s.f.rules, id)
	return nil
}

func (s *fakeSession) Rules() ([]*wf.Rule, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	var rules []*wf.Rule
	for _, r := range s.f.rules {
		rules = append(rules, r)
	}
	return rules, nil
}

func (s *fakeSession) Sublayers(providers ...wf.ProviderID) ([]*wf.Sublayer, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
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
	s.open = false
	if !s.dynamic {
		return nil
	}
	for _, id := range s.made {
		switch id := id.(type) {
		case wf.ProviderID:
			delete(s.f.providers, id)
		case wf.SublayerID:
			delete(s.f.sublayers, id)
		case wf.RuleID:
			delete(s.f.rules, id)
		}
	}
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

// died is a server that died with its rules on: the lock of the next one
// knows nothing of them, and its sessions are gone.
func (f *fakeFirewall) died() {
	f.mu.Lock()
	for _, s := range f.sessions {
		s.open = false
	}
	f.mu.Unlock()
	mu.Lock()
	held = nil
	mu.Unlock()
}

const withTunnel = 25 // the rules of a set with a tunnel, and a hub of IPv4

func modeOf(stay bool) mode {
	if stay {
		return onMode
	}
	return offMode
}

// TestAFreshSetThatIsRefusedHalfWayLeavesNothing: the "up" fails, and no
// half-made set stays behind, with the kill switch off and with it on.
func TestAFreshSetThatIsRefusedHalfWayLeavesNothing(t *testing.T) {
	for _, stay := range []bool{false, true} {
		for _, refused := range []int{1, 13, withTunnel} {
			f := newFakeFirewall()
			install(t, f)
			f.failAddAt = refused
			on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub})
			if on || !errors.Is(err, errRefused) {
				t.Errorf("stay %v, rule %d: Enable says on %v, %v; want off, and the refusal",
					stay, refused, on, err)
			}
			if f.total() != 0 || f.objects() != 0 {
				t.Errorf("stay %v, rule %d: %d rules and %d providers or sublayers are left; want none",
					stay, refused, f.total(), f.objects())
			}
			if f.openSessions() != 0 {
				t.Errorf("stay %v, rule %d: %d sessions are still open", stay, refused, f.openSessions())
			}
		}
	}
}

// TestAChangeThatIsRefusedKeepsTheRulesThatWereOn: the kill switch is
// turned while the tunnel is up, and the new set cannot be made. The old
// set is still the lock, and Enable says that the rules are on.
func TestAChangeThatIsRefusedKeepsTheRulesThatWereOn(t *testing.T) {
	for _, c := range []struct {
		from, to bool
	}{{false, true}, {true, false}} {
		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.from, Hub: hub}); !on || err != nil {
			t.Fatalf("%v to %v: the first set: on %v, %v", c.from, c.to, on, err)
		}
		before := modeOf(c.from)
		f.failAddAt = withTunnel + 9
		on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.to, Hub: hub})
		if !on || !errors.Is(err, errRefused) {
			t.Errorf("%v to %v: Enable says on %v, %v; want on, and the refusal", c.from, c.to, on, err)
		}
		if got := f.of(before.provider); got != withTunnel || f.total() != withTunnel {
			t.Errorf("%v to %v: the old set has %d rules and there are %d in all; want the whole old set, %d, and nothing else",
				c.from, c.to, got, f.total(), withTunnel)
		}
		// The lock goes off as it should after that.
		if err := (Locker{}).Disable(); err != nil || f.total() != 0 || f.objects() != 0 {
			t.Errorf("%v to %v: Disable gave %v, and %d rules and %d objects are left",
				c.from, c.to, err, f.total(), f.objects())
		}
	}
}

// TestTheNewSetIsCompleteBeforeTheOldOneGoes: at no moment while the set
// changes is there less than a whole set, whichever way the kill switch
// turns, and the same when only the tunnel is new.
func TestTheNewSetIsCompleteBeforeTheOldOneGoes(t *testing.T) {
	for _, c := range []struct {
		from, to bool
	}{{false, true}, {true, false}, {false, false}, {true, true}} {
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
		want := modeOf(c.to)
		if f.total() != withTunnel || f.of(want.provider) != withTunnel ||
			len(f.providers) != 1 || len(f.sublayers) != 1 {
			t.Errorf("%v to %v: %d rules in all, %d under the provider of the new set, %d providers, %d sublayers; want %d, %d, 1, 1",
				c.from, c.to, f.total(), f.of(want.provider), len(f.providers), len(f.sublayers),
				withTunnel, withTunnel)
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
		t.Errorf("after the refusal %d rules of the kind that stays are there, %d in all; want the set that was left, %d",
			got, f.total(), withTunnel)
	}
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the new set: on %v, %v", on, err)
	}
	if got := f.of(onMode.provider); got != withTunnel || f.total() != withTunnel {
		t.Errorf("%d rules of the kind that stays are there, %d in all; want one whole set, %d",
			got, f.total(), withTunnel)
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
	if f.of(onMode.provider) != 0 || f.of(offMode.provider) != withTunnel || f.objects() != 2 {
		t.Errorf("%d rules of the kind that stays and %d of the other are there, with %d objects; want none that stay, a whole set, 2 objects",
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

// TestWhatCannotBeTakenOffIsSaid: the lock is on with the new rules, and
// the error says that the old ones are still there.
func TestWhatCannotBeTakenOffIsSaid(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the first set: on %v, %v", on, err)
	}
	f.failRemove = true
	on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub})
	if !on || !errors.Is(err, errRefused) {
		t.Errorf("Enable says on %v, %v; want on, and that the old rules are still there", on, err)
	}
	if got := f.of(onMode.provider); got != 2*withTunnel {
		t.Errorf("%d rules are there; want the new set and the old one", got)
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
