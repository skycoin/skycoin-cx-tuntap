//go:build windows

package lock

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wf"
)

// The rules of the lock, before Windows sees them, and the changes of the
// lock against a stand-in for the firewall.

var hub = netip.MustParseAddrPort("203.0.113.1:51820")

// key names a rule by its family, its way and the place it stands at.
func key(r *wf.Rule) string {
	family, way := "IPv4", "outbound"
	switch r.Layer {
	case wf.LayerALEAuthRecvAcceptV4, wf.LayerInboundTransportV4:
		way = "inbound"
	case wf.LayerIPForwardV4:
		way = "forwarded"
	case wf.LayerALEAuthConnectV6, wf.LayerOutboundTransportV6:
		family = "IPv6"
	case wf.LayerALEAuthRecvAcceptV6, wf.LayerInboundTransportV6:
		family, way = "IPv6", "inbound"
	case wf.LayerIPForwardV6:
		family, way = "IPv6", "forwarded"
	}
	return family + " " + way + " at " + placeOf(r.Layer)
}

// placeOf is the name of the place a layer is at.
func placeOf(layer wf.LayerID) string {
	switch layer {
	case wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6,
		wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6:
		return "connect"
	case wf.LayerIPForwardV4, wf.LayerIPForwardV6:
		return "forwarding"
	}
	return "packets"
}

// allKeys are the keys of the ten blocks of a lock.
func allKeys() []string {
	var keys []string
	for _, layer := range blockLayers {
		keys = append(keys, key(&wf.Rule{Layer: layer}))
	}
	return keys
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
			// With the kill switch on, a second block comes for the
			// start of Windows. All the rest permits.
			if seen[k] > 1 && r.Action != wf.ActionPermit && !r.BootTime {
				t.Errorf("%s: %q comes after the block and is no permit", k, r.Name)
			}
		}
		for _, k := range allKeys() {
			if seen[k] == 0 {
				t.Errorf("%s has no rule", k)
			}
		}
		// With a hub of IPv4: loopback, the way to the hub, the tunnel,
		// DHCP and the block are 10 of IPv4 (2 + 2 + 2 + 2 + 2), and
		// loopback, the tunnel, DHCPv6, the neighbour discovery of IPv6
		// and the block are 15 of IPv6 (2 + 2 + 2 + 7 + 2).
		if seen["IPv4 outbound at connect"]+seen["IPv4 inbound at connect"] != 10 ||
			seen["IPv6 outbound at connect"]+seen["IPv6 inbound at connect"] != 15 ||
			len(rules) != size(stay, true) {
			t.Errorf("there are %d rules (%v); want %d: where the connection is made, 10 of IPv4 and 15 of IPv6",
				len(rules), seen, size(stay, true))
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
	if tunnel != 8 {
		t.Errorf("the tunnel is permitted in %d rules; want 8: 4 where the connection is made and 4 where the packets go by", tunnel)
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

// TestARequestOfDHCPGoesToItsServersOnly (S6-03): the requests of DHCP and
// DHCPv6 name where they may go, as in Tailscale and WireGuard. Without
// it, a program that takes the port 68 talked to the port 67 of any host
// around the tunnel.
func TestARequestOfDHCPGoesToItsServersOnly(t *testing.T) {
	rules, err := makeRules(Options{Tunnel: 7, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]netip.Addr{
		"permit outbound DHCP request (IPv4)":   {netip.MustParseAddr("255.255.255.255")},
		"permit outbound DHCPv6 request (IPv6)": {netip.MustParseAddr("ff02::1:2"), netip.MustParseAddr("ff05::1:3")},
	}
	for _, r := range rules {
		addrs, ok := want[r.Name]
		if !ok {
			continue
		}
		delete(want, r.Name)
		var got []netip.Addr
		for _, c := range r.Conditions {
			if c.Field == wf.FieldIPRemoteAddress {
				a, isAddr := c.Value.(netip.Addr)
				if !isAddr {
					t.Errorf("%q names a remote of %T; want addresses", r.Name, c.Value)
					continue
				}
				got = append(got, a)
			}
		}
		if !slices.Equal(got, addrs) {
			t.Errorf("%q goes to %v; want %v and nowhere else", r.Name, got, addrs)
		}
	}
	for name := range want {
		t.Errorf("there is no rule %q", name)
	}
}

// TestTheProgramIsLetThroughForTheHubOnly: the rules that name the program
// name the hub too, as UDP to its address and its port, and they are two:
// out, and the answers back in. So another connection of the program goes
// nowhere, as does anything of another program to the hub. The program is
// named where the connection is made only (TestWhatIsPermittedIsAskedAtBothPlaces).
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
			// It is the program's, and this user's (S6-10).
			user := false
			for _, m := range r.Conditions {
				user = user || m.Field == wf.FieldALEUserID
			}
			if r.Action != wf.ActionPermit || has[wf.IPProtoUDP] != wf.FieldIPProtocol ||
				has[c.hub.Addr()] != wf.FieldIPRemoteAddress ||
				has[uint16(51820)] != wf.FieldIPRemotePort || len(r.Conditions) != 5 || !user ||
				(r.Layer != c.out && r.Layer != c.in) {
				t.Errorf("%q (layer %v) is not this user's program's UDP to the hub and nothing more",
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
	if len(rules) != size(true, false) {
		t.Errorf("there are %d rules; want %d", len(rules), size(true, false))
	}
}

// The stand-in for the firewall.

// fakeFirewall is the firewall of a test, with what Windows keeps: the
// providers, the sublayers and the rules. A session that is dynamic loses
// what it made when it ends.
//
// A change is one, as in the firewall: what a session changes between
// begin and commit is in the system for that session to see, and is not
// in the system when the change is abandoned, or when the process dies
// in it.
//
// It can be told to refuse a rule when it is added, one block when it is
// taken off (refuseKey), every rule when it is taken off, and the
// abandoning of a change (failAbort: then a session that ends does not
// drop it either, as a firewall that is broken would not). And it can be
// told that the process dies after a change.
//
// It counts what must never be: a permit made while its family and way
// has no block (permitBeforeBlock), and a block taken off while a permit
// of the same family and way stays, with no block besides (opened). The
// second is how a set goes that takes the lock off: it is a breach only
// where the lock should stay on.
type fakeFirewall struct {
	mu        sync.Mutex
	providers map[wf.ProviderID]*wf.Provider
	sublayers map[wf.SublayerID]*wf.Sublayer
	rules     map[wf.RuleID]*wf.Rule
	sessions  []*fakeSession
	failAddAt int // the rule, from 1, that is refused; 0 for none
	// refuseKey is a family and way whose block cannot be taken off.
	refuseKey  string
	failRemove bool
	// failAbort refuses the abandoning of a change. With
	// breakOnAbortFail the session is gone with it, as one whose
	// transaction is stuck may be, and a dynamic one takes its rules.
	failAbort        bool
	breakOnAbortFail bool
	failOpen         bool // the firewall cannot be opened
	// wontEndAt is the number (from 0) of a session that the firewall
	// will not end, from the moment it is made; -1 for none.
	wontEndAt int
	added     int
	// least is the fewest rules there were after a change: the lock
	// has no gap when that is never below a whole set.
	least int
	// dieAfter is the change, from 1, after which the process dies; 0
	// for never. changes counts them, dead says that it died.
	dieAfter, changes int
	dead              bool

	permitBeforeBlock int
	opened            int
}

type fakeSession struct {
	f         *fakeFirewall
	dynamic   bool
	open      bool
	dead      bool
	made      []any    // what a dynamic session made: a provider, a sublayer, a rule
	txn       []func() // undoes, the last first, what the change that runs changed
	cantRead  bool     // its rules cannot be read, while it is open
	cancelAt  int      // the call, from 1, at which the firewall ends the session
	cancelled bool
	wontEnd   bool // the firewall refuses to end it
}

var (
	errRefused = errors.New("the firewall refused it")
	errGone    = errors.New("the session is gone")
)

// step refuses a change when the session is gone. The caller has f.mu.
func (s *fakeSession) step() error {
	if s.cancelled {
		return errSessionAborted
	}
	if s.dead || !s.open {
		return errGone // as the firewall of Windows: a session that ended can do nothing
	}
	if s.cancelAt > 0 {
		s.cancelAt--
		if s.cancelAt == 0 {
			// The firewall ends the session itself, and says so. The
			// handle is still there: the session is open. What it did
			// not commit is gone, and the rules of a dynamic session
			// with it.
			s.cancelled = true
			s.roll()
			if s.dynamic {
				s.f.lose(s.made)
			}
			return errSessionAborted
		}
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

// undo remembers how a change of the transaction that runs is undone.
// The caller has f.mu.
func (s *fakeSession) undo(fn func()) {
	if s.txn != nil {
		s.txn = append(s.txn, fn)
	}
}

// roll undoes the change that was not committed, the last change first.
// The caller has f.mu.
func (s *fakeSession) roll() {
	for i := len(s.txn) - 1; i >= 0; i-- {
		s.txn[i]()
	}
	s.txn = nil
}

func (s *fakeSession) begin() error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	if s.txn != nil {
		return errRefused // one change at a time
	}
	s.txn = []func(){}
	s.after()
	return nil
}

func (s *fakeSession) commit() error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	if s.txn == nil {
		return errRefused
	}
	s.txn = nil
	// What is in the system is what there is after a change: the fewest
	// rules are counted here, and not in a change, which is not in the
	// system until it is committed.
	if n := len(s.f.rules); n < s.f.least {
		s.f.least = n
	}
	s.after()
	return nil
}

func (s *fakeSession) abort() error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	s.after()
	if s.f.failAbort {
		if s.f.breakOnAbortFail {
			s.open, s.dead, s.txn = false, true, nil
			if s.dynamic {
				s.f.lose(s.made)
			}
		}
		return errRefused
	}
	s.roll()
	return nil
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
	s.undo(func() { delete(s.f.providers, p.ID) })
	s.after()
	return nil
}

func (s *fakeSession) DeleteProvider(id wf.ProviderID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	p, there := s.f.providers[id]
	if !there {
		return errRefused
	}
	delete(s.f.providers, id)
	s.undo(func() { s.f.providers[id] = p })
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
	s.undo(func() { delete(s.f.sublayers, sl.ID) })
	s.after()
	return nil
}

func (s *fakeSession) DeleteSublayer(id wf.SublayerID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	sl, there := s.f.sublayers[id]
	if !there {
		return errRefused
	}
	// As the firewall: a sublayer that has a rule is not deleted.
	for _, r := range s.f.rules {
		if r.Sublayer == id {
			return errors.New("the object is referenced by other objects so cannot be deleted")
		}
	}
	delete(s.f.sublayers, id)
	s.undo(func() { s.f.sublayers[id] = sl })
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
	// As the firewall: a rule for the start of Windows is taken only
	// under a sublayer and a provider that stay, and it is never one that
	// stays itself.
	if r.BootTime && r.Persistent {
		return errors.New("the flags field contains an invalid value")
	}
	if r.BootTime && !(s.f.sublayers[r.Sublayer].Persistent && s.f.providers[r.Provider].Persistent) {
		return errors.New("the call tried to associate two objects with incompatible lifetimes")
	}
	if r.Action == wf.ActionPermit && !s.f.blockKeys()[key(r)] {
		s.f.permitBeforeBlock++
	}
	s.f.rules[r.ID] = r
	s.own(r.ID)
	s.undo(func() { delete(s.f.rules, r.ID) })
	s.after()
	return nil
}

func (s *fakeSession) DeleteRule(id wf.RuleID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return err
	}
	r, there := s.f.rules[id]
	if s.f.failRemove || !there ||
		(s.f.refuseKey != "" && r.Action == wf.ActionBlock && key(r) == s.f.refuseKey) {
		return errRefused
	}
	delete(s.f.rules, id)
	if r.Action == wf.ActionBlock && !s.f.blockKeys()[key(r)] && s.f.permitted(key(r)) {
		s.f.opened++
	}
	s.undo(func() { s.f.rules[id] = r })
	s.after()
	return nil
}

func (s *fakeSession) Rules(provider wf.ProviderID) ([]*wf.Rule, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return nil, err
	}
	if s.cantRead {
		return nil, errRefused
	}
	// As the firewall: the rules of one provider, and none of another.
	var rules []*wf.Rule
	for _, r := range s.f.rules {
		if r.Provider == provider {
			rules = append(rules, r)
		}
	}
	return rules, nil
}

func (s *fakeSession) Sublayers(providers ...wf.ProviderID) ([]*wf.Sublayer, error) {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if err := s.step(); err != nil {
		return nil, err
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
	if err := s.step(); err != nil {
		return nil, err
	}
	var providers []*wf.Provider
	for _, p := range s.f.providers {
		providers = append(providers, p)
	}
	return providers, nil
}

// Close ends the session. A change that was not committed goes with it,
// unless the firewall is broken (failAbort). A dynamic session takes what
// it made along, as Windows does when the process ends.
// ended says whether the session is gone.
func (s *fakeSession) ended() bool {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	return s.cancelled || !s.open
}

func (s *fakeSession) Close() error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if s.wontEnd {
		return errRefused
	}
	if s.cancelled {
		s.open = false
		return nil
	}
	if s.dead || !s.open {
		return nil
	}
	s.open = false
	if !s.f.failAbort {
		s.roll()
	}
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

func newFakeFirewall() *fakeFirewall {
	return &fakeFirewall{providers: map[wf.ProviderID]*wf.Provider{},
		sublayers: map[wf.SublayerID]*wf.Sublayer{}, rules: map[wf.RuleID]*wf.Rule{},
		least: 1 << 30, wontEndAt: -1}
}

// install makes the lock use f, and puts the lock of the process back at
// the end of the test.
func install(t *testing.T, f *fakeFirewall) {
	t.Helper()
	oldSession, oldReader := newSession, newReader
	open := func(dynamic bool) (session, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failOpen {
			return nil, errRefused
		}
		s := &fakeSession{f: f, dynamic: dynamic, open: true, wontEnd: len(f.sessions) == f.wontEndAt}
		f.sessions = append(f.sessions, s)
		return s, nil
	}
	newSession = open
	// A reading is made in a session of the stand-in too. As the
	// firewall's listing by provider, it does not give the rules for the
	// start of Windows: they are in the store of the start of Windows.
	newReader = func() (reader, error) {
		s, err := open(false)
		if err != nil {
			return nil, err
		}
		return &noTwins{s.(*fakeSession)}, nil
	}
	// The lock of a test before, if a loop of the test made one, is
	// forgotten: its rules are those of a firewall that is not asked any
	// more.
	forget()
	t.Cleanup(func() {
		newSession, newReader = oldSession, oldReader
		forget()
	})
}

// noTwins is a session of the stand-in as a reading sees it: the rules
// for the start of Windows are not in the list.
type noTwins struct {
	*fakeSession
}

func (n *noTwins) Rules(provider wf.ProviderID) ([]*wf.Rule, error) {
	rules, err := n.fakeSession.Rules(provider)
	var seen []*wf.Rule
	for _, r := range rules {
		if !r.BootTime {
			seen = append(seen, r)
		}
	}
	return seen, err
}

// forget makes this process have no rules on.
func forget() {
	mu.Lock()
	held, ending = nil, nil
	mu.Unlock()
}

// die is the end of the process: what its sessions did not commit is not
// in the system, the sessions are gone, and what they made dynamically
// with them. The caller has f.mu.
func (f *fakeFirewall) die() {
	for _, s := range f.sessions {
		if !s.open || s.dead {
			continue
		}
		s.roll()
		s.open, s.dead = false, true
		if s.dynamic {
			f.lose(s.made)
		}
	}
	f.dead = true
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
		if r.Action == wf.ActionBlock && !r.BootTime {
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

// nothingOf says whether no rule is there under a provider.
func (f *fakeFirewall) nothingOf(provider wf.ProviderID) bool {
	return f.of(provider) == 0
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

// covered says whether every family, way and place has a block of ours
// that is not for the start of Windows only: then, and only then, is a
// whole lock on.
func (f *fakeFirewall) covered() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.blockKeys()) == len(allKeys())
}

// wholeOrNone says whether the firewall has a whole lock or no rule at
// all: never part of one, and never two sets.
func (f *fakeFirewall) wholeOrNone() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	whole := len(f.rules) == size(false, true) || len(f.rules) == size(true, true)
	return len(f.rules) == 0 || (whole && len(f.blockKeys()) == len(allKeys()) &&
		len(f.providers) == 1 && len(f.sublayers) == 1)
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
		if r.Action == wf.ActionBlock && !r.BootTime {
			keys[key(r)] = true
		}
	}
	return len(keys) == len(allKeys())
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
	return n == size(m.stay, true) && len(f.rules) == size(m.stay, true) &&
		len(f.providers) == 1 && len(f.sublayers) == 1
}

// nothing says whether the firewall has nothing of ours.
func (f *fakeFirewall) nothing() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rules) == 0 && len(f.providers) == 0 && len(f.sublayers) == 0
}

// leftByAnOlder puts what a server before this one could leave into the
// firewall: the provider and the sublayer of the mode m, and the first k
// rules of a set, made one by one, the block first.
func (f *fakeFirewall) leftByAnOlder(t *testing.T, m mode, k int) {
	t.Helper()
	rules, err := makeRules(Options{Tunnel: 7, Stay: m.stay, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	if k > len(rules) {
		t.Fatalf("%d rules are asked for, and a set has %d", k, len(rules))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.providers[m.provider] = &wf.Provider{ID: m.provider, Persistent: m.stay}
	f.sublayers[m.sublayer] = &wf.Sublayer{ID: m.sublayer, Provider: m.provider, Persistent: m.stay,
		Weight: sublayerDepth}
	for _, r := range rules[:k] {
		r.Provider, r.Sublayer, r.Persistent = m.provider, m.sublayer, m.stay
		f.rules[r.ID] = r
	}
}

// leftByAnOldVersion is what a server of the version before S6-11 and
// S6-14 left: the sublayer of the weight 0, and a whole set without the
// twins for the start of Windows.
func (f *fakeFirewall) leftByAnOldVersion(t *testing.T, m mode) {
	t.Helper()
	rules, err := makeRules(Options{Tunnel: 7, Stay: m.stay, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	f.leftByAnOlder(t, m, 0)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sublayers[m.sublayer].Weight = 0
	for _, r := range rules {
		if r.BootTime {
			continue
		}
		r.Provider, r.Sublayer, r.Persistent = m.provider, m.sublayer, m.stay
		f.rules[r.ID] = r
	}
}

// counts is how often a permit was made without a block of its family
// and way, and how often a block went while a permit stayed without one.
func (f *fakeFirewall) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.permitBeforeBlock, f.opened
}

// waysBlocked is how many families and ways have a block of ours.
func (f *fakeFirewall) waysBlocked() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.blockKeys())
}

// read makes the n-th session of the firewall (from 0) able or unable to
// read its rules: a fault of reading, with the session open.
func (f *fakeFirewall) read(n int, can bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[n].cantRead = !can
}

// cancel makes the firewall end the n-th session of it (from 0) at its
// next at-th call, as it does when it aborts a session: the handle stays.
func (f *fakeFirewall) cancel(n, at int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[n].cancelAt = at
}

// ends makes the n-th session of the firewall (from 0) willing or not
// willing to end.
func (f *fakeFirewall) ends(n int, can bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[n].wontEnd = !can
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

// The rules of a set, with a hub and a tunnel: where the connection is
// made (4 blocks and 21 permits), where the packets go by (the same), and
// where a packet is forwarded (2 blocks and no permit). With the kill
// switch on come the twins for the start of Windows (S6-14): the rules
// where the packets go by that need no tunnel (4 blocks and 17 permits),
// and the blocks where a packet is forwarded (2).
const (
	connects = 25
	packets  = 25
	forwards = 2
	twins    = 23
)

// size is how many rules a set has.
func size(stay, tunnel bool) int {
	n := connects + packets + forwards
	if !tunnel {
		n -= 8 // the tunnel: 4 where the connection is made, 4 where the packets go by
	}
	if stay {
		n += twins
	}
	return n
}

func modeOf(stay bool) mode {
	if stay {
		return onMode
	}
	return offMode
}

// TestAFreshSetThatIsRefusedHalfWay: the "up" fails, and nothing of the
// set is in the system, with the kill switch off and with it on. What is
// on is said as off. The set that comes next is whole.
func TestAFreshSetThatIsRefusedHalfWay(t *testing.T) {
	for _, stay := range []bool{false, true} {
		for _, refused := range []int{1, 5, 10, 11, 20, size(stay, true)} {
			f := newFakeFirewall()
			install(t, f)
			f.failAddAt = refused
			on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub})
			if on || !errors.Is(err, errRefused) {
				t.Fatalf("stay %v, rule %d: Enable says on %v, %v; want off, and the refusal", stay, refused, on, err)
			}
			if !f.nothing() || f.openSessions() != 0 {
				t.Errorf("stay %v, rule %d: %d rules and %d objects are left, %d sessions are open; want none",
					stay, refused, f.total(), f.objects(), f.openSessions())
			}
			f.neverOpen(t, fmt.Sprintf("stay %v, rule %d", stay, refused))
			// The set that comes next is whole.
			f.failAddAt = 0
			if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
				t.Fatalf("stay %v, rule %d: the set that comes next: on %v, %v", stay, refused, on, err)
			}
			if !f.oneSet(modeOf(stay)) {
				t.Errorf("stay %v, rule %d: %d rules and %d objects are there; want one whole set",
					stay, refused, f.total(), f.objects())
			}
			if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() {
				t.Errorf("stay %v, rule %d: Disable says on %v, %v, and %d rules and %d objects are left; want off, nothing",
					stay, refused, on, err, f.total(), f.objects())
			}
		}
	}
}

// TestADeathAtEveryStepOfAFreshSet: the process dies after any one change
// of a first set, with the kill switch off and with it on. Before any
// other server runs, the firewall has the set whole or nothing: never
// part of it (R6-R01c). The next server has one whole set.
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
			if !died {
				break // the change ran whole
			}
			if !f.wholeOrNone() {
				t.Fatalf("stay %v, a death at change %d: %d rules, %d objects, %d families and ways blocked; want the set whole or nothing",
					stay, at, f.total(), f.objects(), f.waysBlocked())
			}
			if !stay && !f.nothing() {
				t.Fatalf("stay %v, a death at change %d: %d rules and %d objects are left; want none, they went with the process",
					stay, at, f.total(), f.objects())
			}
			on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub})
			if !on || err != nil || !f.oneSet(modeOf(stay)) || !f.whole() {
				t.Fatalf("stay %v, after a death at change %d: Enable says %v, %v; %d rules and %d objects are there; want on, nothing, one whole set",
					stay, at, on, err, f.total(), f.objects())
			}
			f.neverOpen(t, fmt.Sprintf("stay %v, after a death at change %d", stay, at))
		}
	}
}

// TestADeathAtEveryStepOfAChange: the kill switch is turned, or only the
// tunnel is new, while the tunnel is up, and the process dies after any
// one change of it. Before any other server runs, the firewall has what
// it had before the change, less what goes with the process, or what the
// change makes: a whole lock or none, never part of one and never two
// (R6-R01c). The next server has one whole set.
func TestADeathAtEveryStepOfAChange(t *testing.T) {
	for _, c := range []struct {
		from, to bool
		tunnel   uint64
	}{
		{false, true, 7}, {true, false, 7}, {true, true, 8}, {false, false, 8},
	} {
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
			if !died {
				break // the change ran whole
			}
			if !f.wholeOrNone() {
				t.Fatalf("%s, a death at change %d: %d rules, %d objects, %d families and ways blocked; want a whole lock or none",
					what, at, f.total(), f.objects(), f.waysBlocked())
			}
			on, err := (Locker{}).Enable(Options{Tunnel: c.tunnel, Stay: c.to, Hub: hub})
			if !on || err != nil || !f.oneSet(modeOf(c.to)) || !f.whole() {
				t.Fatalf("%s, after a death at change %d: Enable says %v, %v; %d rules and %d objects are there; want on, nothing, one whole set",
					what, at, on, err, f.total(), f.objects())
			}
			f.neverOpen(t, fmt.Sprintf("%s, after a death at change %d", what, at))
		}
	}
}

// TestAChangeThatIsRefusedKeepsTheRulesThatWereOn: the kill switch is
// turned while the tunnel is up, and the new set cannot be made. Nothing
// of the change is in the system: the old set is the lock, whole and
// alone, and Enable says that the rules are on (R6-R01a).
func TestAChangeThatIsRefusedKeepsTheRulesThatWereOn(t *testing.T) {
	for _, c := range []struct{ from, to bool }{{false, true}, {true, false}} {
		for _, refused := range []int{1, 9, 30} {
			f := newFakeFirewall()
			install(t, f)
			if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.from, Hub: hub}); !on || err != nil {
				t.Fatalf("%v to %v: the first set: on %v, %v", c.from, c.to, on, err)
			}
			before := modeOf(c.from)
			f.failAddAt = size(c.from, true) + refused
			on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.to, Hub: hub})
			if !on || !errors.Is(err, errRefused) {
				t.Errorf("%v to %v, rule %d: Enable says on %v, %v; want on, and the refusal", c.from, c.to, refused, on, err)
			}
			if got := f.of(before.provider); got != size(c.from, true) || f.total() != size(c.from, true) || !f.whole() || !f.covered() {
				t.Errorf("%v to %v, rule %d: the old set has %d rules and there are %d in all; want the whole old set, %d, and nothing else",
					c.from, c.to, refused, got, f.total(), size(c.from, true))
			}
			// The rules of the change that failed were never in the
			// system, and its session is gone. The session of the old
			// set is still open.
			if n := f.openSessions(); n != 1 || f.of(modeOf(c.to).provider) != 0 {
				t.Errorf("%v to %v, rule %d: %d sessions are open and %d rules are under the other mode; want the old set's session",
					c.from, c.to, refused, n, f.of(modeOf(c.to).provider))
			}
			if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() {
				t.Errorf("%v to %v, rule %d: Disable says on %v, %v, and %d rules and %d objects are left",
					c.from, c.to, refused, on, err, f.total(), f.objects())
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
		if f.least < min(size(c.from, true), size(c.to, true)) {
			t.Errorf("%v to %v: there were only %d rules after a change; want never less than %d",
				c.from, c.to, f.least, min(size(c.from, true), size(c.to, true)))
		}
		f.neverOpen(t, fmt.Sprintf("%v to %v", c.from, c.to))
		if !f.oneSet(modeOf(c.to)) || !f.whole() {
			t.Errorf("%v to %v: %d rules in all, %d under the provider of the new set, %d providers, %d sublayers; want %d, %d, 1, 1",
				c.from, c.to, f.total(), f.of(modeOf(c.to).provider), len(f.providers), len(f.sublayers),
				size(c.to, true), size(c.to, true))
		}
	}
}

// TestWhatADeadServerLeft: a whole set that stayed is replaced by one
// change, and is left alone when that is refused.
func TestWhatADeadServerLeft(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the first set: on %v, %v", on, err)
	}
	f.died()

	f.failAddAt = size(true, true) + 5
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || !errors.Is(err, errRefused) {
		t.Errorf("Enable says on %v, %v; want on, and the refusal", on, err)
	}
	if got := f.of(onMode.provider); got != size(true, true) || f.total() != size(true, true) || !f.covered() {
		t.Errorf("after the refusal %d rules of the kind that stays are there, %d in all; want the set that was left, %d, and nothing else",
			got, f.total(), size(true, true))
	}
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the new set: on %v, %v", on, err)
	}
	if !f.oneSet(onMode) || !f.whole() {
		t.Errorf("%d rules of the kind that stays are there, %d in all; want one whole set, %d",
			f.of(onMode.provider), f.total(), size(true, true))
	}
	if f.least < size(true, true) {
		t.Errorf("there were only %d rules after a change; want never less than %d",
			f.least, size(true, true))
	}

	// The server dies again, and the next one comes with the kill switch
	// off in config.json: the rules that stayed go for a set that goes
	// with the process, in one change.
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
	if !f.nothing() {
		t.Errorf("%d rules and %d objects are left after the process ended; want none", f.total(), f.objects())
	}
}

// TestWhatAnOlderServerLeftIsReplacedInOneChange: a server of before this
// one added its rules one by one, and could die after any of them. What
// it left (0 to 25 rules, with the provider and the sublayer) is replaced
// by the next change, whatever the next server asks for: one whole set
// and nothing else.
func TestWhatAnOlderServerLeftIsReplacedInOneChange(t *testing.T) {
	for _, to := range []bool{true, false} {
		for k := 0; k <= size(true, true); k++ {
			f := newFakeFirewall()
			install(t, f)
			f.leftByAnOlder(t, onMode, k)
			on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: to, Hub: hub})
			if !on || err != nil || !f.oneSet(modeOf(to)) || !f.covered() {
				t.Errorf("to %v, %d rules left: Enable says %v, %v; %d rules and %d objects are there, %d families and ways blocked; want on, nothing, one whole set",
					to, k, on, err, f.total(), f.objects(), f.waysBlocked())
				continue
			}
			if f.least < size(to, true) {
				t.Errorf("to %v, %d rules left: there were only %d rules after a change", to, k, f.least)
			}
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
	if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() {
		t.Fatalf("Disable says on %v, %v, and %d rules and %d objects are left; want off, nothing", on, err, f.total(), f.objects())
	}
	// With nothing there it is no failure.
	if on, err := (Locker{}).Disable(); on || err != nil {
		t.Errorf("Disable with nothing there says on %v, %v", on, err)
	}
}

// TestATeardownThatIsRefusedIsNotATeardown: one of the ten blocks cannot
// be taken off, and the other nine could. The teardown is not made: the
// lock is on, whole, Enable and Disable say so, and the next try takes
// it off. The same when the kill switch goes off and the old set cannot
// be taken off.
func TestATeardownThatIsRefusedIsNotATeardown(t *testing.T) {
	for _, way := range allKeys() {
		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
			t.Fatalf("the first set: on %v, %v", on, err)
		}
		f.refuseKey = way
		if on, err := (Locker{}).Disable(); !on || !errors.Is(err, errRefused) || !f.oneSet(onMode) {
			t.Errorf("%s: Disable says on %v, %v, and %d rules and %d objects are there; want on (the set is still whole), the refusal, one whole set",
				way, on, err, f.total(), f.objects())
		}
		if !f.covered() {
			t.Errorf("%s: after the refused Disable %d families and ways are blocked; want all ten", way, f.waysBlocked())
		}
		f.refuseKey = ""
		if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() {
			t.Errorf("%s: Disable after that says on %v, %v, and %d rules and %d objects are left; want off, nothing",
				way, on, err, f.total(), f.objects())
		}

		// The kill switch goes off while the tunnel is up: the new set
		// could be made, and the old one not taken off.
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
			t.Fatalf("%s: the set again: on %v, %v", way, on, err)
		}
		f.refuseKey = way
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: false, Hub: hub}); !on || !errors.Is(err, errRefused) {
			t.Errorf("%s: Enable says on %v, %v; want on (the old set is still the lock), and the refusal", way, on, err)
		}
		if !f.oneSet(onMode) || !f.covered() || f.openSessions() != 1 {
			t.Errorf("%s: after the refused change %d rules and %d objects are there, %d sessions are open; want the old set whole and alone, one session",
				way, f.total(), f.objects(), f.openSessions())
		}
		f.refuseKey = ""
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: false, Hub: hub}); !on || err != nil || !f.oneSet(offMode) {
			t.Errorf("%s: Enable after that says on %v, %v, and %d rules are there; want on, nothing, one whole set", way, on, err, f.total())
		}
	}
}

// TestADeathAtEveryStepOfATeardown: the lock goes off, and the process
// dies after any one change of it. Before any other server runs, the
// firewall has the set whole or nothing (R6-R01c). The next server,
// which comes with config.json saying the tunnel is down, has nothing.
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
		if !f.wholeOrNone() {
			t.Fatalf("a death at change %d of the teardown: %d rules, %d objects, %d families and ways blocked; want the set whole or nothing",
				at, f.total(), f.objects(), f.waysBlocked())
		}
		if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() {
			t.Fatalf("after a death at change %d of the teardown: Disable says on %v, %v, and %d rules and %d objects are left; want off, nothing",
				at, on, err, f.total(), f.objects())
		}
	}
}

// TestWhatIsOnIsReadWhenTheFirewallIsBroken (R6-R01d): a change fails,
// and the firewall does not drop what the change made so far, which this
// design leaves to the firewall. What is on is then read from it, and
// said as it is: on only where every family and way is blocked. It is
// never assumed.
func TestWhatIsOnIsReadWhenTheFirewallIsBroken(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)

	// A first set that stays, refused at a permit. The firewall keeps
	// the 12 rules that were made: the ten blocks and two permits.
	// Every family, way and place is blocked: a lock is on, not as asked.
	f.failAddAt, f.failAbort = 13, true
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || !errors.Is(err, errRefused) {
		t.Fatalf("Enable says on %v, %v; want on (read: every family and way is blocked), and the refusal", on, err)
	}
	if n, ways := f.total(), f.waysBlocked(); n != 12 || ways != 10 {
		t.Fatalf("%d rules are there and %d families and ways are blocked; want the 12 that were made, all 10 blocked", n, ways)
	}
	f.failAddAt, f.failAbort = 0, false
	if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() {
		t.Fatalf("Disable says on %v, %v; want off, nothing", on, err)
	}

	// A whole set that stays. The teardown takes nine blocks and every
	// permit off; the tenth block is refused, and the firewall does not
	// drop the change. A family, way and place is not blocked: no lock is on.
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil {
		t.Fatalf("the set: on %v, %v", on, err)
	}
	f.refuseKey, f.failAbort = "IPv6 inbound at connect", true
	if on, err := (Locker{}).Disable(); on || !errors.Is(err, errRefused) {
		t.Fatalf("Disable says on %v, %v; want off (read: a family and way is not blocked), and the refusal", on, err)
	}
	if n, ways := f.total(), f.waysBlocked(); n != 1 || ways != 1 {
		t.Fatalf("%d rules are there and %d families and ways are blocked; want the one block that was refused, 1 blocked", n, ways)
	}
	// The rule that is left goes when the firewall works again.
	f.failAbort, f.refuseKey = false, ""
	if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() {
		t.Fatalf("Disable after that says on %v, %v; want off, nothing", on, err)
	}
}

// TestAChangeThatFailsAndIsNotAbandoned (R6-R01e): a change of the set
// this process has on fails, and the firewall refuses to abandon it.
//
// The session is left as it is: it holds the rules of this process, and
// a dynamic one would take them with it if it ended. What is on is read,
// and the set is still there. When the fault clears, the next request
// abandons what was left and makes one whole set.
//
// And when the session is gone with the fault: then it is no longer the
// set of this process. What is on is read, as it is, and the next
// request works from there: one whole set, all ten blocks.
func TestAChangeThatFailsAndIsNotAbandoned(t *testing.T) {
	for _, stay := range []bool{false, true} {
		m := modeOf(stay)
		good := func(t *testing.T, f *fakeFirewall, what string) {
			t.Helper()
			if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || err != nil ||
				!f.oneSet(m) || !f.whole() || !f.covered() || f.openSessions() != 1 {
				t.Errorf("stay %v, %s: Enable says on %v, %v; %d rules and %d objects are there, %d sessions open; want on, nothing, one whole set with all ten blocks, one session",
					stay, what, on, err, f.total(), f.objects(), f.openSessions())
			}
		}

		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
			t.Fatalf("stay %v: the first set: on %v, %v", stay, on, err)
		}
		f.failAddAt, f.failAbort = size(stay, true)+9, true
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || !errors.Is(err, errRefused) {
			t.Fatalf("stay %v: the change that is not abandoned: on %v, %v; want on (read), and the refusal", stay, on, err)
		}
		if f.openSessions() != 1 || !f.covered() || f.of(m.provider) < size(stay, true) {
			t.Errorf("stay %v: after it %d sessions are open, %d families and ways blocked, %d rules of ours; want the session of the set still open, all ten blocked, the set still there",
				stay, f.openSessions(), f.waysBlocked(), f.of(m.provider))
		}
		// The fault clears.
		f.failAddAt, f.failAbort = 0, false
		good(t, f, "after the fault clears")

		// The session is gone with the fault.
		f = newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
			t.Fatalf("stay %v: the first set again: on %v, %v", stay, on, err)
		}
		f.failAddAt, f.failAbort, f.breakOnAbortFail = size(stay, true)+9, true, true
		on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub})
		if !errors.Is(err, errRefused) || on != f.covered() {
			t.Errorf("stay %v: the change whose session is gone: on %v, %v; want the refusal, and what the firewall has: on %v", stay, on, err, f.covered())
		}
		// A dynamic session took its rules; a persistent one left them.
		if stay != f.covered() || f.openSessions() != 0 {
			t.Errorf("stay %v: after it %d sessions are open and %d families and ways are blocked; want none, and %v",
				stay, f.openSessions(), f.waysBlocked(), stay)
		}
		// The fault clears: the next request works from what is there.
		f.failAddAt, f.failAbort, f.breakOnAbortFail = 0, false, false
		good(t, f, "after the session is gone and the fault clears")
	}
}

// TestASetWhoseRulesCannotBeReadIsNotDropped (R6-R01g): the session of
// the set this process has on is open, and its rules cannot be read: a
// change in it fails. That is no confirmed loss. The set is kept, with
// its session: a change that comes after the fault is made in it, and
// the teardown ends it, also while the rules cannot be read. No session
// is left behind.
func TestASetWhoseRulesCannotBeReadIsNotDropped(t *testing.T) {
	for _, stay := range []bool{false, true} {
		m := modeOf(stay)
		for _, c := range []struct {
			name     string
			notLeft  bool // the abandoning of the change is refused too
			teardown bool
			clear    bool // the fault clears first
		}{
			{"a change after the fault", false, false, true},
			{"a change after one that was not abandoned", true, false, true},
			{"the teardown after the fault", false, true, true},
			{"the teardown while the rules cannot be read", false, true, false},
		} {
			what := fmt.Sprintf("stay %v, %s", stay, c.name)
			f := newFakeFirewall()
			install(t, f)
			if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
				t.Fatalf("%s: the first set: on %v, %v", what, on, err)
			}
			// The session of the set (the first one made) cannot read
			// its rules; another session can.
			f.read(0, false)
			f.failAbort = c.notLeft
			if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || !errors.Is(err, errRefused) {
				t.Errorf("%s: the change: on %v, %v; want on (read by another session), and the error of reading", what, on, err)
			}
			// The set is kept, with its session: not dropped as lost.
			if n := f.openSessions(); n != 1 || !f.covered() || f.total() != size(stay, true) {
				t.Errorf("%s: after it %d sessions are open, %d families and ways are blocked, %d rules are there; want the session of the set, open, all ten blocked, the whole set",
					what, n, f.waysBlocked(), f.total())
			}
			if c.clear {
				f.read(0, true)
				f.failAbort = false
			}
			if !c.teardown {
				if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || err != nil ||
					!f.oneSet(m) || !f.whole() || !f.covered() || f.openSessions() != 1 {
					t.Errorf("%s: Enable says on %v, %v; %d rules and %d objects are there, %d sessions open; want on, nothing, one whole set, one session",
						what, on, err, f.total(), f.objects(), f.openSessions())
				}
				continue
			}
			if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() || f.openSessions() != 0 {
				t.Errorf("%s: Disable says on %v, %v, and %d rules and %d objects are left, %d sessions open; want off, nothing, no session",
					what, on, err, f.total(), f.objects(), f.openSessions())
			}
		}
	}
}

// TestACancelledSessionIsReleasedAndNotUsedAgain (R6-R01h): the firewall
// ends the session of the set this process has on, and says so, at the
// first call of a change or in the middle of one. The handle is still
// there and the session is open. That is a session gone, unlike one
// whose rules cannot be read: the handle is released, what is on is read
// as it is (the rules of a set that stays are still there), and the next
// request, the same one, makes one whole set from there.
func TestACancelledSessionIsReleasedAndNotUsedAgain(t *testing.T) {
	for _, stay := range []bool{false, true} {
		m := modeOf(stay)
		for _, at := range []int{1, 10} {
			what := fmt.Sprintf("stay %v, cancelled at call %d", stay, at)
			f := newFakeFirewall()
			install(t, f)
			if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
				t.Fatalf("%s: the first set: on %v, %v", what, on, err)
			}
			f.cancel(0, at)
			on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub})
			if !errors.Is(err, errSessionAborted) || on != f.covered() || on != stay {
				t.Errorf("%s: the change says on %v, %v; want the word that the session is gone, and what the firewall has: on %v", what, on, err, stay)
			}
			if n := f.openSessions(); n != 0 {
				t.Errorf("%s: %d sessions are still open after the change; want none: the handle that is stale is released", what, n)
			}
			// The same request again.
			if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || err != nil ||
				!f.oneSet(m) || !f.whole() || !f.covered() || f.openSessions() != 1 {
				t.Errorf("%s: asked again: Enable says on %v, %v; %d rules and %d objects are there, %d sessions open; want on, nothing, one whole set, one session",
					what, on, err, f.total(), f.objects(), f.openSessions())
			}
		}
	}
}

// TestASessionOfTheRulesOfBeforeThatWouldNotEnd (R6-R01i): the kill
// switch is turned while the tunnel is up, the change is committed, and
// the session of the rules of before will not end. From off to on that
// session holds rules that go with it: they stay on.
//
// Enable says both: the rules asked for are on (a Behind), and the
// session would not end. The session is kept, not left behind. The same
// request again ends it, and so does the teardown, also when the session
// will still not end then: what is said, and the next teardown ends it.
func TestASessionOfTheRulesOfBeforeThatWouldNotEnd(t *testing.T) {
	for _, c := range []struct{ from, to bool }{{false, true}, {true, false}} {
		// What is on after the change: the rules asked for, and those
		// of the session that would not end when they go with it.
		want := size(c.to, true)
		if !c.from {
			want += size(c.from, true) // the rules that go with the session that will not end
		}
		for _, next := range []string{"the same request again", "the teardown", "a teardown while it still will not end"} {
			what := fmt.Sprintf("%v to %v, then %s", c.from, c.to, next)
			f := newFakeFirewall()
			install(t, f)
			if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.from, Hub: hub}); !on || err != nil {
				t.Fatalf("%s: the first set: on %v, %v", what, on, err)
			}
			f.ends(0, false) // the session of the rules of before
			on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.to, Hub: hub})
			var behind *Behind
			if !on || !errors.As(err, &behind) || !errors.Is(err, errRefused) {
				t.Errorf("%s: Enable says on %v, %v; want on, and a Behind that says a session would not end", what, on, err)
			}
			if f.total() != want || f.of(modeOf(c.to).provider) != size(c.to, true) || f.openSessions() != 2 {
				t.Errorf("%s: %d rules are there, %d under the mode asked for, and %d sessions are open; want %d, %d, 2",
					what, f.total(), f.of(modeOf(c.to).provider), f.openSessions(), want, size(c.to, true))
			}
			switch next {
			case "the same request again":
				f.ends(0, true)
				if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: c.to, Hub: hub}); !on || err != nil ||
					!f.oneSet(modeOf(c.to)) || !f.whole() || f.openSessions() != 1 {
					t.Errorf("%s: Enable says on %v, %v; %d rules and %d objects are there, %d sessions open; want on, nothing, one whole set, one session",
						what, on, err, f.total(), f.objects(), f.openSessions())
				}
			case "the teardown":
				f.ends(0, true)
				if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() || f.openSessions() != 0 {
					t.Errorf("%s: Disable says on %v, %v, and %d rules and %d objects are left, %d sessions open; want off, nothing, none",
						what, on, err, f.total(), f.objects(), f.openSessions())
				}
			default:
				if on, err := (Locker{}).Disable(); on || !errors.Is(err, errRefused) || f.openSessions() != 1 {
					t.Errorf("%s: Disable says on %v, %v, and %d sessions are open; want off, the refusal, and the one session that will not end",
						what, on, err, f.openSessions())
				}
				// What would still not end is ended when it will.
				f.ends(0, true)
				if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() || f.openSessions() != 0 {
					t.Errorf("%s, then it will: Disable says on %v, %v, and %d rules and %d objects are left, %d sessions open; want off, nothing, none",
						what, on, err, f.total(), f.objects(), f.openSessions())
				}
			}
		}
	}
}

// TestWhatIsOnIsReadWhenTheRulesCannotEvenBeAskedFor (R6-R01f): a set
// of a server before this one is on, and this process has none. Enable
// fails before it changes anything: the options are not good, or the
// firewall cannot be opened. What is on is read, or said to be not
// known. It is never taken from what this process has.
func TestWhatIsOnIsReadWhenTheRulesCannotEvenBeAskedFor(t *testing.T) {
	for _, c := range []struct {
		left int
		on   bool
	}{{size(true, true), true}, {3, false}} {
		f := newFakeFirewall()
		install(t, f)
		f.leftByAnOlder(t, onMode, c.left)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true}); on != c.on || err == nil {
			t.Errorf("%d rules left, options not good: Enable says on %v, %v; want %v (read from the firewall), and the error", c.left, on, err, c.on)
		}
		f.failOpen = true
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); on ||
			!errors.Is(err, errRefused) || !strings.Contains(err.Error(), "is not known") {
			t.Errorf("%d rules left, firewall not opened: Enable says on %v, %v; want off, and that it is not known", c.left, on, err)
		}
		if f.total() != c.left {
			t.Errorf("%d rules left, and %d are there after nothing was asked of the firewall", c.left, f.total())
		}
		// Open again: what stayed is replaced by one whole set.
		f.failOpen = false
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: true, Hub: hub}); !on || err != nil || !f.oneSet(onMode) {
			t.Errorf("%d rules left, open again: Enable says on %v, %v; %d rules and %d objects are there; want on, nothing, one whole set",
				c.left, on, err, f.total(), f.objects())
		}
	}
}

// TestTheSessionOfAReadingIsEndedToo: a change fails, what is on is
// read, and the session of the reading will not end. That is said with
// the rest, and the session is kept: the teardown ends it (R6, ninth
// review).
func TestTheSessionOfAReadingIsEndedToo(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)
	f.failAddAt = 5
	f.wontEndAt = 1 // the session of the reading: the second one made
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); on ||
		!errors.Is(err, errRefused) || !strings.Contains(err.Error(), "would not end") {
		t.Errorf("Enable says on %v, %v; want off, the refusal of the change, and that the session of the reading would not end", on, err)
	}
	if n := f.openSessions(); n != 1 {
		t.Errorf("%d sessions are open; want the one that would not end", n)
	}
	f.ends(1, true)
	if on, err := (Locker{}).Disable(); on || err != nil || !f.nothing() || f.openSessions() != 0 {
		t.Errorf("Disable says on %v, %v, and %d sessions are open; want off, nothing, none", on, err, f.openSessions())
	}
}

// TestTheLibraryKeepsItsHandle: the library of the firewall still has
// the handle of its session where the transaction is started.
func TestTheLibraryKeepsItsHandle(t *testing.T) {
	if h, err := handleOf(&wf.Session{}); err != nil || h != 0 {
		t.Errorf("handleOf gave %d, %v; want the handle of a session that is not open: 0, and no error", h, err)
	}
}

// oursOnThisMachine is what the firewall of this machine has of ours:
// rules, sublayers and providers.
func oursOnThisMachine(t *testing.T) (int, int, int) {
	t.Helper()
	s, err := newSession(false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	n := 0
	for _, provider := range []wf.ProviderID{onMode.provider, offMode.provider} {
		rules, err := s.Rules(provider)
		if err != nil {
			t.Fatal(err)
		}
		n += len(rules)
	}
	sublayers, err := s.Sublayers(onMode.provider, offMode.provider)
	if err != nil {
		t.Fatal(err)
	}
	providers, err := s.Providers()
	if err != nil {
		t.Fatal(err)
	}
	p := 0
	for _, provider := range providers {
		if provider.ID == onMode.provider || provider.ID == offMode.provider {
			p++
		}
	}
	return n, len(sublayers), p
}

// TestHelperDiesInTheLock is no test. It is the process that dies in a
// change of the lock, before the rule that TUNTAP_LOCK_DIE_AT names: it
// is started by TestTheLockOnThisMachine.
func TestHelperDiesInTheLock(t *testing.T) {
	at, err := strconv.Atoi(os.Getenv("TUNTAP_LOCK_DIE_AT"))
	if err != nil || at == 0 {
		t.Skip("it is started by TestTheLockOnThisMachine")
	}
	switching := os.Getenv("TUNTAP_LOCK_DIE_IN_SWITCH") == "1"
	real := newSession
	newSession = func(dynamic bool) (session, error) {
		s, err := real(dynamic)
		if err != nil {
			return nil, err
		}
		if dynamic && switching {
			return s, nil // the set that goes with the process is made whole first
		}
		return &dyingSession{session: s, at: at}, nil
	}
	if switching {
		// The kill switch is turned on while the tunnel is up.
		(Locker{}).Enable(Options{Tunnel: 7, Stay: false, Hub: hub})
	}
	(Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub})
	os.Exit(0) // not reached: it dies in the change
}

// dyingSession is the session of a process that dies before its rule
// number at is made.
type dyingSession struct {
	session
	at    int
	added int
}

func (d *dyingSession) AddRule(r *wf.Rule) error {
	d.added++
	if d.added == d.at {
		os.Exit(0)
	}
	return d.session.AddRule(r)
}

// TestTheLockOnThisMachine puts the rules on and takes them off, with the
// real firewall of Windows. While they are on, nothing reaches this
// machine but the tunnel, the way to the hub and DHCP may, and a
// connection made before is cut: so it is run only when
// TUNTAP_LOCK_TEST is set, on a machine with a way back that is not a
// connection made before, and with the dead man's switch
// (TestHelperTakesTheLockOff) started in a process of its own, from a
// task of the scheduler. It is not started over a connection that it
// will cut: a task of the scheduler runs
//
//	set TUNTAP_LOCK_TEST=1 TUNTAP_LOCK_OFF_AFTER=240 TUNTAP_LOCK_ECHO=<host:port>
//	lock.test.exe -test.run ^TestHelperTakesTheLockOff$ -test.v
//	lock.test.exe -test.run ^TestTheLockOnThisMachine$ -test.v
//
// What else the test does is its choice, by TUNTAP_LOCK_OFF_AFTER (when
// the rules go whatever happens, in seconds; 45 without) and by three
// servers on another machine, each optional:
//
//	ECHO=<host:port>        TCP, answering with what it was sent: a
//	                        connection made before the lock goes on is
//	                        cut, and reset (S6-17)
//	HUB=<host:port>         UDP, answering too: it stands in for the
//	ELSEWHERE=<host:port>   hub, and with the other port it shows that
//	                        the exception to the hub is this user's
//	                        only, and for the hub only (S6-10): with
//	                        both, the test starts the same program as
//	                        SYSTEM, in a task of the scheduler
//
// A tunnel that is not there is named (LUID 7): what goes out there is
// nothing, and the test sees only what Windows keeps. Without HUB the hub
// is 203.0.113.1:51820, which is nobody's, and nothing is sent to it.
//
// It is also the proof on a real firewall that a change is one (R6-R01c):
// a change that is abandoned is not in the system, and a process that
// dies in a change, before any block, among the blocks and after them,
// leaves nothing of it.
func TestTheLockOnThisMachine(t *testing.T) {
	if os.Getenv("TUNTAP_LOCK_TEST") == "" {
		t.Skip("it runs only when TUNTAP_LOCK_TEST is set: it stops the network of this machine for a moment")
	}
	// The way back: whatever happens in the test, the rules go. A test
	// that hangs in a call of the firewall has the dead man's switch.
	after := 45 * time.Second
	if n, err := strconv.Atoi(os.Getenv("TUNTAP_LOCK_OFF_AFTER")); err == nil && n > 0 {
		after = time.Duration(n) * time.Second
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-time.After(after):
			(Locker{}).Disable()
		}
	}()

	// The hub of the lock: the one given, or one that is nobody's.
	theHub := hub
	if where := os.Getenv("TUNTAP_LOCK_HUB"); where != "" {
		theHub = netip.MustParseAddrPort(where)
	}

	// A connection made before the lock goes on (S6-17): it is cut when
	// the lock is on. The lock resets it: a new one is made when the lock
	// is off, and that is answered.
	var echo net.Conn
	if where := os.Getenv("TUNTAP_LOCK_ECHO"); where != "" {
		conn, err := net.DialTimeout("tcp", where, 5*time.Second)
		if err != nil {
			t.Fatalf("the connection to %s: %v", where, err)
		}
		echo = conn
		defer echo.Close()
		if err := answered(echo); err != nil {
			t.Fatalf("the server at %s does not answer: %v", where, err)
		}
	}

	// A change that is abandoned is not in the system.
	s, err := newSession(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.begin(); err != nil {
		t.Fatalf("beginning a change: %v", err)
	}
	if err := s.AddProvider(&wf.Provider{ID: onMode.provider, Name: onMode.name, Persistent: true}); err != nil {
		t.Fatalf("making a provider in a change: %v", err)
	}
	if err := s.abort(); err != nil {
		t.Fatalf("abandoning the change: %v", err)
	}
	s.Close()
	if n, sublayers, providers := oursOnThisMachine(t); n != 0 || sublayers != 0 || providers != 0 {
		t.Fatalf("after a change that was abandoned: %d rules, %d sublayers, %d providers of ours; want none", n, sublayers, providers)
	}

	// A process that dies in the change of the lock leaves nothing of it:
	// in a first set that stays, and in turning the kill switch on while
	// the tunnel is up (the rules that went with the process go with it,
	// and the change was not committed).
	for _, c := range []struct {
		switching bool
		at        []int
	}{
		{false, []int{1, 5, 10, 11, 50}},
		{true, []int{1, 5, 10, 11, 50}},
	} {
		for _, at := range c.at {
			cmd := exec.Command(self(), "-test.run", "^TestHelperDiesInTheLock$")
			cmd.Env = append(os.Environ(), "TUNTAP_LOCK_DIE_AT="+strconv.Itoa(at))
			if c.switching {
				cmd.Env = append(cmd.Env, "TUNTAP_LOCK_DIE_IN_SWITCH=1")
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("the process that dies before rule %d (turning the kill switch on %v): %v\n%s", at, c.switching, err, out)
			}
			n, sublayers, providers := oursOnThisMachine(t)
			t.Logf("RESULT: a process that died before rule %d (turning the kill switch on %v) left %d rules, %d sublayers, %d providers",
				at, c.switching, n, sublayers, providers)
			if n != 0 || sublayers != 0 || providers != 0 {
				t.Fatalf("a process that died before rule %d (turning the kill switch on %v) left %d rules, %d sublayers, %d providers of ours; want none: the change was not committed, and the rest went with the process",
					at, c.switching, n, sublayers, providers)
			}
		}
	}

	elsewhere := os.Getenv("TUNTAP_LOCK_ELSEWHERE")
	both := os.Getenv("TUNTAP_LOCK_HUB") != "" && elsewhere != ""

	for _, stay := range []bool{false, true} {
		// With the kill switch on, the same program as another user
		// (SYSTEM) sends under the lock too (S6-10): it is started once
		// the lock is on, and it finds where to send in a word.
		system := ""
		if stay && both {
			if err := startAsSystem(); err != nil {
				t.Fatalf("starting the same program as SYSTEM: %v", err)
			}
			defer exec.Command("schtasks", "/delete", "/tn", systemTask, "/f").Run()
			system = filepath.Join(filepath.Dir(self()), systemWord)
		}
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: theHub}); !on || err != nil {
			t.Fatalf("stay %v: enabling the lock: on %v, %v", stay, on, err)
		}
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: theHub}); !on || err != nil {
			t.Fatalf("stay %v: enabling the lock again: on %v, %v", stay, on, err)
		}
		if system != "" {
			// The word says where the hub and the other port are: a
			// task of the scheduler is given no variable of the
			// environment.
			if err := os.WriteFile(system, []byte(os.Getenv("TUNTAP_LOCK_HUB")+" "+elsewhere), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := runAsSystem(); err != nil {
				t.Fatalf("running the same program as SYSTEM: %v", err)
			}
		}
		n, sublayers, providers := oursOnThisMachine(t)
		if n != size(stay, true) || sublayers != 1 || providers != 1 {
			t.Errorf("stay %v: Windows has %d rules of ours in %d sublayers and %d providers; want %d in 1 and 1",
				stay, n, sublayers, providers, size(stay, true))
		}
		t.Logf("RESULT: with the kill switch on %v, Windows has %d rules of ours", stay, n)

		// What Disable takes off is what a change lists. Every rule that
		// was made has to be in that, and so has every one the test
		// counted. A rule that is not would stay in the sublayer, and the
		// firewall would refuse to take the sublayer off: the machine
		// would stay cut off (it did once, before this guard).
		if missing := notListed(t, modeOf(stay)); len(missing) != 0 {
			t.Fatalf("stay %v: %d rules of ours are not in what a change lists (%v): taken off by their identifiers now, "+
				"and the test stops here. The lock stays on until the dead man's switch comes", stay, len(missing), missing)
		}

		// What the firewall has is read as it is (S6-12), with the hub.
		state, err := (Locker{}).State()
		if err != nil || !state.On || state.Stays != stay || state.Hub != theHub {
			t.Errorf("stay %v: the state read from the firewall is %+v, %v; want on, stays %v, the hub %v", stay, state, err, stay, theHub)
		}
		t.Logf("RESULT: stay %v: the state read from the firewall: %+v", stay, state)

		// The sublayer is the highest, and the rules for the start of
		// Windows are there with the kill switch on (S6-11, S6-14).
		s, err := newSession(false)
		if err != nil {
			t.Fatal(err)
		}
		m := modeOf(stay)
		sl, err := s.Sublayers(m.provider)
		if err != nil || len(sl) != 1 {
			t.Errorf("stay %v: %d sublayers of ours, %v; want one", stay, len(sl), err)
		} else {
			t.Logf("RESULT: stay %v: the weight of the sublayer is %d", stay, sl[0].Weight)
			if sl[0].Weight != sublayerDepth {
				t.Errorf("stay %v: the weight of the sublayer is %d; want %d", stay, sl[0].Weight, sublayerDepth)
			}
		}
		rules, err := s.Rules(m.provider)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		boot := 0
		for _, r := range rules {
			if r.BootTime {
				boot++
			}
		}
		want := 0
		if stay {
			want = twins
		}
		t.Logf("RESULT: stay %v: Windows has %d rules of ours for the start of Windows", stay, boot)
		if boot != want {
			t.Errorf("stay %v: %d rules of ours are for the start of Windows; want %d", stay, boot, want)
		}

		// A connection made before is cut (S6-17): nothing comes back
		// while the lock is on.
		if echo != nil {
			err := answered(echo)
			t.Logf("RESULT: stay %v: a connection made before the lock, under the lock: %v", stay, err)
			if err == nil {
				t.Errorf("stay %v: the connection made before the lock goes on still answers under it", stay)
			}
		}

		// The exception to the hub is this user's only (S6-10): this
		// process, the one that made the lock, reaches the hub and
		// nowhere else; the same program as SYSTEM reaches neither.
		if both {
			mine, others := sendsTo(theHub.String(), portMine), sendsTo(elsewhere, portMine)
			t.Logf("RESULT: stay %v: this process had %d of %d answers from the hub and %d of %d from another port",
				stay, mine, sends, others, sends)
			if mine == 0 || others != 0 {
				t.Errorf("stay %v: this process had %d of %d answers from the hub and %d of %d from another port; want the hub answered and the other port not",
					stay, mine, sends, others, sends)
			}
			if stay {
				// The word was given: SYSTEM sends now.
				got := ""
				for i := 0; i < 150 && got == ""; i++ {
					time.Sleep(200 * time.Millisecond)
					if b, err := os.ReadFile(filepath.Join(filepath.Dir(self()), systemDone)); err == nil {
						got = string(b)
					}
				}
				t.Logf("RESULT: the same program as SYSTEM: %s", got)
				var its, other int
				if _, err := fmt.Sscanf(got, "hub %d elsewhere %d", &its, &other); err != nil || its != 0 || other != 0 {
					t.Errorf("the same program as SYSTEM had %q; want no answer from the hub and none from another port", got)
				}
			}
		}
		if on, err := (Locker{}).Disable(); on || err != nil {
			t.Fatalf("stay %v: disabling the lock: on %v, %v", stay, on, err)
		}
		n, sublayers, providers = oursOnThisMachine(t)
		if n != 0 || sublayers != 0 || providers != 0 {
			t.Errorf("stay %v: %d rules, %d sublayers and %d providers of ours are still there after Disable", stay, n, sublayers, providers)
		}
		// The connection that was cut is reset, and does not come back:
		// a new one is answered.
		if echo != nil {
			echo.Close()
			conn, err := net.DialTimeout("tcp", os.Getenv("TUNTAP_LOCK_ECHO"), 5*time.Second)
			if err != nil {
				t.Fatalf("stay %v: a new connection to the server: %v", stay, err)
			}
			echo = conn
			err = answered(echo)
			t.Logf("RESULT: stay %v: a new connection after the lock is off: %v", stay, err)
			if err != nil {
				t.Errorf("stay %v: a new connection does not answer after the lock is off: %v", stay, err)
			}
		}
	}
}

// The same program as another user (S6-10): the task of the scheduler
// that runs it as SYSTEM, and the two words it and the test exchange,
// next to the program (a task is given no variable of the environment).
const (
	systemTask = "tuntap-lock-test-system"
	systemWord = "lock-test-on.txt"
	systemDone = "lock-test-system.txt"
	portMine   = 40001 // where this process sends from
	portSystem = 40002 // where the other user sends from
	sends      = 5
)

// startAsSystem makes the task of the scheduler that runs the same program
// as SYSTEM (TestHelperSendsInTheLock), and runAsSystem runs it. This
// process has the rights of an administrator: a task as SYSTEM needs them.
func startAsSystem() error {
	dir := filepath.Dir(self())
	for _, f := range []string{systemWord, systemDone} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	run := `"` + self() + `" -test.run ^TestHelperSendsInTheLock$`
	out, err := exec.Command("schtasks", "/create", "/tn", systemTask, "/tr", run,
		"/sc", "once", "/st", "00:00", "/ru", "SYSTEM", "/rl", "HIGHEST", "/f").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func runAsSystem() error {
	if out, err := exec.Command("schtasks", "/run", "/tn", systemTask).CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

// sendsTo sends datagrams of UDP to where, each from the port port, and
// says how many had an answer.
func sendsTo(where string, port int) int {
	c, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", port))
	if err != nil {
		return 0
	}
	defer c.Close()
	to, err := net.ResolveUDPAddr("udp4", where)
	if err != nil {
		return 0
	}
	answers := 0
	for i := 0; i < sends; i++ {
		if _, err := c.WriteTo([]byte("tuntap lock test"), to); err != nil {
			continue
		}
		c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		if _, _, err := c.ReadFrom(make([]byte, 64)); err == nil {
			answers++
		}
	}
	return answers
}

// TestHelperSendsInTheLock is no test. It is the same program as SYSTEM,
// under the lock that TestTheLockOnThisMachine has on: it waits for the
// word of the test, sends to the hub and to another port, and writes what
// answered. What a blocked datagram gives is nothing: no error, and no
// answer.
func TestHelperSendsInTheLock(t *testing.T) {
	dir := filepath.Dir(self())
	word, done := filepath.Join(dir, systemWord), filepath.Join(dir, systemDone)
	// The word is there only when the test wrote it, just before it
	// started this.
	b, err := os.ReadFile(word)
	if err != nil {
		t.Skip("it is started by the scheduler, as SYSTEM, from TestTheLockOnThisMachine")
	}
	os.Remove(word)
	where := strings.Fields(string(b))
	if len(where) != 2 {
		os.WriteFile(done, []byte("the word is "+string(b)), 0o644)
		return
	}
	os.WriteFile(done, []byte(fmt.Sprintf("hub %d elsewhere %d", sendsTo(where[0], portSystem), sendsTo(where[1], portSystem))), 0o644)
}

// notListed takes off, by their identifiers, the rules this process made
// that a change would not list, and gives them: a sublayer with a rule in
// it is not taken off, and a whole lock would stay on. The caller has the
// lock on. The caller has no lock of the package: the function takes it.
func notListed(t *testing.T, m mode) []wf.RuleID {
	t.Helper()
	mu.Lock()
	mine := slices.Clone(held.rules)
	mu.Unlock()
	s, err := newSession(false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rules, err := s.Rules(m.provider)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[wf.RuleID]bool{}
	for _, r := range rules {
		listed[r.ID] = true
	}
	var missing []wf.RuleID
	for _, id := range mine {
		if !listed[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) != 0 {
		if err := change(s, func() error { return takeRules(s, missing) }); err != nil {
			t.Errorf("taking the rules a change does not list off by their identifiers: %v", err)
		}
	}
	return missing
}

// self is this program by its whole path: a process it starts is not
// looked for in the folder of work, and a task of the scheduler needs it.
func self() string {
	exe, _ := filepath.Abs(os.Args[0])
	return exe
}

// answered sends a word on the connection and waits for it back.
func answered(c net.Conn) error {
	if err := c.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		return err
	}
	if _, err := c.Write([]byte("tuntap\n")); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	got := make([]byte, 6)
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != "tuntap" {
		return fmt.Errorf("the server answers %q", got)
	}
	return nil
}
