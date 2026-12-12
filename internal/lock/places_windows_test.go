//go:build windows

package lock

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// The lock at its three places (S6-17, S6-04), the user on the exception
// to the hub (S6-10), the sublayer (S6-11), what the firewall has of the
// lock (S6-12), the rules for the start of Windows (S6-14), and how the
// rules are read (S6-15).

// names gives the rules of a set by name, for each family.
func names(rules []*wf.Rule) map[string][]*wf.Rule {
	by := map[string][]*wf.Rule{}
	for _, r := range rules {
		by[r.Name] = append(by[r.Name], r)
	}
	return by
}

// withoutTheProgram is the conditions of a rule as they are where the
// packets go by: no program and no user is named there.
func withoutTheProgram(conditions []*wf.Match) []*wf.Match {
	var rest []*wf.Match
	for _, m := range conditions {
		if m.Field != wf.FieldALEAppID && m.Field != wf.FieldALEUserID {
			rest = append(rest, m)
		}
	}
	return rest
}

// sameConditions says whether two rules have the same conditions, in the
// same order.
func sameConditions(a, b []*wf.Match) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if *a[i] != *b[i] {
			return false
		}
	}
	return true
}

// TestWhatIsPermittedIsAskedAtBothPlaces (S6-17, S6-04): a set blocks
// at the three places. What is permitted where a connection is made is
// permitted too where its packets go by, and it is the same, but for the
// program and its user, which are asked at the connection only. So a
// connection that was made before the lock goes on is cut, and nothing
// that was permitted stops working. Where a packet is forwarded nothing
// is permitted: a client forwards nothing.
func TestWhatIsPermittedIsAskedAtBothPlaces(t *testing.T) {
	for _, stay := range []bool{false, true} {
		rules, err := makeRules(Options{Tunnel: 7, Stay: stay, Hub: hub})
		if err != nil {
			t.Fatal(err)
		}
		by := names(rules)
		for name, rs := range by {
			connect := []*wf.Rule{}
			for _, r := range rs {
				if r.BootTime {
					continue
				}
				switch placeOf(r.Layer) {
				case "connect":
					connect = append(connect, r)
					continue
				case "forwarding":
					// A rule where a packet is forwarded is a block,
					// and nothing else.
					if r.Action != wf.ActionBlock || len(r.Conditions) != 0 {
						t.Errorf("stay %v: %q stands where a packet is forwarded and is no block of everything", stay, name)
					}
					continue
				}
				// Where the packets go by, each rule has its twin at
				// the connection, with the same conditions but for the
				// program and the user.
				var twin *wf.Rule
				for _, c := range rs {
					if !c.BootTime && placeOf(c.Layer) == "connect" && sameFamily(c.Layer, r.Layer) &&
						wayOf(c.Layer) == wayOf(r.Layer) {
						twin = c
					}
				}
				if twin == nil || !sameConditions(withoutTheProgram(twin.Conditions), r.Conditions) ||
					twin.Action != r.Action || twin.Weight != r.Weight {
					t.Errorf("stay %v: %q where the packets go by (%v) has no rule at the connection with the same conditions",
						stay, name, r.Layer)
				}
			}
			// And each rule at the connection, that is not a block,
			// has one where the packets go by.
			for _, c := range connect {
				if c.Action == wf.ActionBlock {
					continue
				}
				there := false
				for _, r := range rs {
					if !r.BootTime && placeOf(r.Layer) == "packets" && sameFamily(r.Layer, c.Layer) &&
						wayOf(r.Layer) == wayOf(c.Layer) {
						there = true
					}
				}
				if !there {
					t.Errorf("stay %v: %q is permitted at the connection only: it would stop working", stay, name)
				}
			}
		}
		// No program and no user is named where the packets go by, nor
		// where a packet is forwarded.
		for _, r := range rules {
			if placeOf(r.Layer) == "connect" {
				continue
			}
			for _, m := range r.Conditions {
				if m.Field == wf.FieldALEAppID || m.Field == wf.FieldALEUserID {
					t.Errorf("stay %v: %q (%v) names a program or a user where the packets go by", stay, r.Name, r.Layer)
				}
			}
		}
		// One block for each of the ten, that is not for the start of
		// Windows.
		blocks := map[string]int{}
		for _, r := range rules {
			if r.Action == wf.ActionBlock && !r.BootTime {
				blocks[key(r)]++
			}
		}
		if len(blocks) != len(allKeys()) {
			t.Errorf("stay %v: the blocks are %v; want one for each of %v", stay, blocks, allKeys())
		}
		for k, n := range blocks {
			if n != 1 {
				t.Errorf("stay %v: %d blocks at %s; want 1", stay, n, k)
			}
		}
	}
}

// TestTheWayToTheHubIsOfOneProtocol: the program is let through to the hub
// as UDP, which WireGuard uses, or as TCP, which the transport on SSH
// uses, and never as both. Nothing else of the rules changes with it.
func TestTheWayToTheHubIsOfOneProtocol(t *testing.T) {
	protocolOf := func(r *wf.Rule) (wf.IPProto, bool) {
		for _, c := range r.Conditions {
			if c.Field == wf.FieldIPProtocol {
				p, is := c.Value.(wf.IPProto)
				return p, is
			}
		}
		return 0, false
	}
	names := func(rules []*wf.Rule) []string {
		var out []string
		for _, r := range rules {
			if !strings.Contains(r.Name, hubRule) {
				out = append(out, r.Layer.String()+" "+r.Name)
			}
		}
		return out
	}
	var rest [][]string
	for _, c := range []struct {
		tcp  bool
		want wf.IPProto
	}{{false, wf.IPProtoUDP}, {true, wf.IPProtoTCP}} {
		for _, stay := range []bool{false, true} {
			rules, err := makeRules(Options{Tunnel: 7, Hub: hub, Stay: stay, TCP: c.tcp})
			if err != nil {
				t.Fatal(err)
			}
			toHub := 0
			for _, r := range rules {
				if !strings.Contains(r.Name, hubRule) {
					continue
				}
				toHub++
				if got, is := protocolOf(r); !is || got != c.want {
					t.Errorf("TCP %v, stay %v: %q is for the protocol %v (%v); want %v",
						c.tcp, stay, r.Name, got, is, c.want)
				}
				if r.Action != wf.ActionPermit {
					t.Errorf("%q is not a permit", r.Name)
				}
			}
			if want := map[bool]int{false: 4, true: 6}[stay]; toHub != want {
				t.Errorf("TCP %v, stay %v: %d rules are the way to the hub; want %d", c.tcp, stay, toHub, want)
			}
			if got := hubOf(rules); got != hub {
				t.Errorf("TCP %v, stay %v: the hub is read from the rules as %v; want %v", c.tcp, stay, got, hub)
			}
			if !stay {
				rest = append(rest, names(rules))
			}
		}
	}
	if !slices.Equal(rest[0], rest[1]) {
		t.Errorf("the rules that are not the way to the hub differ with the protocol:\n%v\n%v", rest[0], rest[1])
	}
}

// sameFamily and wayOf tell a family and a way of a layer.
func sameFamily(a, b wf.LayerID) bool {
	a4 := strings.Contains(a.String(), "V4")
	return a4 == strings.Contains(b.String(), "V4")
}

func wayOf(layer wf.LayerID) string {
	switch layer {
	case wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6, wf.LayerOutboundTransportV4, wf.LayerOutboundTransportV6:
		return "outbound"
	}
	return "inbound"
}

// TestTheExceptionToTheHubIsForThisUserOnly (S6-10): the rules that name
// the program name its user too, and the user is the one this program
// runs as, and no other. Where the packets go by neither is named. And
// without a user there is no lock.
func TestTheExceptionToTheHubIsForThisUserOnly(t *testing.T) {
	sid, err := userSID()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := makeRules(Options{Tunnel: 7, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	ours, others := 0, 0
	for _, r := range rules {
		user, program := false, false
		for _, m := range r.Conditions {
			switch m.Field {
			case wf.FieldALEUserID:
				user = true
				sd, is := m.Value.(*windows.SECURITY_DESCRIPTOR)
				if !is {
					t.Errorf("%q: the user is a %T; want a security descriptor", r.Name, m.Value)
					continue
				}
				// The right to match a filter (1), for this user, and
				// for no one else.
				dacl, _, err := sd.DACL()
				if err != nil || dacl.AceCount != 1 {
					t.Errorf("%q: the security descriptor has %d entries, %v; want one", r.Name, dacl.AceCount, err)
					continue
				}
				// The one entry is after the eight bytes of the list's head.
				allowed := (*windows.ACCESS_ALLOWED_ACE)(unsafe.Add(unsafe.Pointer(dacl), 8))
				if allowed.Mask != 1 || (*windows.SID)(unsafe.Pointer(&allowed.SidStart)).String() != sid {
					t.Errorf("%q: the entry gives %d to %s; want 1 (to match a filter) to %s, this user",
						r.Name, allowed.Mask, (*windows.SID)(unsafe.Pointer(&allowed.SidStart)), sid)
				}
			case wf.FieldALEAppID:
				program = true
			}
		}
		switch {
		case strings.Contains(r.Name, hubRule):
			ours++
			if placeOf(r.Layer) != "connect" {
				others++
			}
			if placeOf(r.Layer) == "connect" && (!user || !program) {
				t.Errorf("%q names the program %v and the user %v; want both, at the connection", r.Name, program, user)
			}
		case user || program:
			t.Errorf("%q names a program or a user, and is not the way to the hub", r.Name)
		}
	}
	// Out to the hub and its answers in, where the connection is made,
	// and the two where the packets go by.
	if ours != 4 || others != 2 {
		t.Errorf("%d rules are the way to the hub, %d of them where the packets go by; want 4 and 2", ours, others)
	}

	// Without a user there is no lock: the exception would be anyone's.
	old := userSID
	userSID = func() (string, error) { return "", errRefused }
	defer func() { userSID = old }()
	if _, err := makeRules(Options{Tunnel: 7, Hub: hub}); !errors.Is(err, errRefused) {
		t.Errorf("makeRules without a user gives %v; want the error of the user, and no rules", err)
	}
}

// TestTheSublayerIsTheHighestAndAnOldOneIsReplaced (S6-11): the sublayer
// of tuntap has the highest weight there is. One of the weight 0, left by
// a version before, is made again in the change that puts the lock on:
// the old rules go, and the sublayer, and the new ones come, all in one
// change. When the change is refused the old set is the lock, whole. And
// with nothing to replace the weight is right from the start.
func TestTheSublayerIsTheHighestAndAnOldOneIsReplaced(t *testing.T) {
	weight := func(f *fakeFirewall, m mode) uint16 {
		f.mu.Lock()
		defer f.mu.Unlock()
		if sl := f.sublayers[m.sublayer]; sl != nil {
			return sl.Weight
		}
		return 0
	}
	for _, stay := range []bool{false, true} {
		m := modeOf(stay)
		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
			t.Fatalf("stay %v: the first set: on %v, %v", stay, on, err)
		}
		// 65535 is the highest weight there is: the number itself is
		// wanted, and not the one the lock happens to name.
		if w := weight(f, m); w != 0xffff {
			t.Errorf("stay %v: the sublayer has the weight %d; want 65535, the highest there is", stay, w)
		}
	}
	for _, stay := range []bool{false, true} {
		m := modeOf(stay)
		// What a version before left: replaced in one change.
		f := newFakeFirewall()
		install(t, f)
		f.leftByAnOldVersion(t, m)
		before := f.total()
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || err != nil || !f.oneSet(m) || !f.whole() {
			t.Fatalf("stay %v: Enable says on %v, %v; %d rules and %d objects are there; want on, nothing, one whole set",
				stay, on, err, f.total(), f.objects())
		}
		if w := weight(f, m); w != sublayerDepth {
			t.Errorf("stay %v: the sublayer has the weight %d after the change; want %d", stay, w, sublayerDepth)
		}
		if f.least != size(stay, true) {
			t.Errorf("stay %v: there were %d rules after a change; want never less than a whole set, %d",
				stay, f.least, size(stay, true))
		}
		f.neverOpen(t, fmt.Sprintf("stay %v, a sublayer of the weight 0", stay))
		if f.openSessions() != 1 {
			t.Errorf("stay %v: %d sessions are open; want one", stay, f.openSessions())
		}

		// The change is refused while the old rules go: nothing of it is
		// in the system. The old set is the lock, whole, with its
		// sublayer; and Enable says that the lock is on.
		f = newFakeFirewall()
		install(t, f)
		f.leftByAnOldVersion(t, m)
		f.failRemove = true
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || !errors.Is(err, errRefused) {
			t.Errorf("stay %v: Enable says on %v, %v; want on (the old set is still the lock), and the refusal", stay, on, err)
		}
		if f.total() != before || !f.covered() || weight(f, m) != 0 || !f.wholeOrNone() {
			t.Errorf("stay %v: after the refusal %d rules are there, %d blocked, the weight of the sublayer is %d; want the old set whole, %d, and the weight 0",
				stay, f.total(), f.waysBlocked(), weight(f, m), before)
		}
		// A block that will not go is refused too, at the end.
		f.failRemove = false
		f.refuseKey = allKeys()[3]
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || !errors.Is(err, errRefused) || f.total() != before {
			t.Errorf("stay %v: a block that will not go: Enable says on %v, %v, and %d rules are there; want on, the refusal, %d",
				stay, on, err, f.total(), before)
		}
		f.refuseKey = ""
		if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: stay, Hub: hub}); !on || err != nil || !f.oneSet(m) {
			t.Errorf("stay %v: Enable after that says on %v, %v; %d rules and %d objects are there; want on, nothing, one whole set",
				stay, on, err, f.total(), f.objects())
		}
		if w := weight(f, m); w != sublayerDepth {
			t.Errorf("stay %v: the sublayer has the weight %d at the end; want %d", stay, w, sublayerDepth)
		}
	}
}

// TestTheStateIsReadFromTheFirewall (S6-12): what the firewall has of the
// lock is read from it, and not taken from what this process did. When
// the firewall drops the rules of a set that goes with the process, the
// state says that no lock is on. What a server before this one left is
// read with its hub. When the firewall cannot be asked, it is an error:
// what is on is not known.
func TestTheStateIsReadFromTheFirewall(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)
	if state, err := (Locker{}).State(); err != nil || state.On || state.Stays || state.Hub.IsValid() {
		t.Fatalf("with nothing there the state is %+v, %v; want no lock", state, err)
	}
	for _, stay := range []bool{false, true} {
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
			t.Fatalf("stay %v: the set: on %v, %v", stay, on, err)
		}
		state, err := (Locker{}).State()
		if err != nil || !state.On || state.Stays != stay || state.Hub != hub {
			t.Errorf("stay %v: the state is %+v, %v; want on, stays %v, the hub %v", stay, state, err, stay, hub)
		}
		if on, err := (Locker{}).Disable(); on || err != nil {
			t.Fatalf("stay %v: Disable says on %v, %v", stay, on, err)
		}
		if state, err := (Locker{}).State(); err != nil || state.On {
			t.Errorf("stay %v: after Disable the state is %+v, %v; want no lock", stay, state, err)
		}
	}

	// The firewall ends the session of a set that goes with the process,
	// as it does when the engine of the firewall is restarted: the rules
	// are gone, and no call of this process made them go.
	f = newFakeFirewall()
	install(t, f)
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: false, Hub: hub}); !on || err != nil {
		t.Fatalf("the set: on %v, %v", on, err)
	}
	f.mu.Lock()
	f.lose(f.sessions[0].made)
	f.mu.Unlock()
	if state, err := (Locker{}).State(); err != nil || state.On {
		t.Errorf("the state is %+v, %v after the firewall dropped the rules; want no lock", state, err)
	}
	// This process still believes it has them: the next request finds
	// the session gone, and makes one whole set.
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: false, Hub: hub}); !on || err != nil || !f.oneSet(offMode) {
		t.Errorf("Enable says on %v, %v; %d rules are there; want on, nothing, one whole set", on, err, f.total())
	}

	// What a server that died left, with another hub: it is read.
	f = newFakeFirewall()
	install(t, f)
	other := netip.MustParseAddrPort("198.51.100.7:51821")
	f.mu.Lock()
	f.providers[onMode.provider] = &wf.Provider{ID: onMode.provider, Persistent: true}
	f.sublayers[onMode.sublayer] = &wf.Sublayer{ID: onMode.sublayer, Provider: onMode.provider, Persistent: true,
		Weight: sublayerDepth}
	old, err := makeRules(Options{Tunnel: 0, Stay: true, Hub: other})
	f.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	for _, r := range old {
		r.Provider, r.Sublayer, r.Persistent = onMode.provider, onMode.sublayer, true
		f.rules[r.ID] = r
	}
	f.mu.Unlock()
	if state, err := (Locker{}).State(); err != nil || !state.On || !state.Stays || state.Hub != other {
		t.Errorf("the state is %+v, %v; want on, stays, the hub %v", state, err, other)
	}
	// The firewall cannot be asked: not known, and an error.
	f.failOpen = true
	if state, err := (Locker{}).State(); err == nil || state.On {
		t.Errorf("the state is %+v, %v with the firewall closed; want no lock said on, and the error", state, err)
	}
}

// TestTheRulesAreThereAtTheStartOfWindows (S6-14): with the kill switch
// on, every rule where the packets go by, and every block where they are
// forwarded, has a twin that is in force at the start of Windows. The
// twins need no tunnel: there is none then. None stands where a
// connection is made. Without the kill switch there is none, as the rules
// would not be there at the start of Windows at all.
func TestTheRulesAreThereAtTheStartOfWindows(t *testing.T) {
	for _, tunnel := range []uint64{0, 7} {
		rules, err := makeRules(Options{Tunnel: tunnel, Stay: true, Hub: hub})
		if err != nil {
			t.Fatal(err)
		}
		var boot []*wf.Rule
		for _, r := range rules {
			if r.BootTime {
				boot = append(boot, r)
				if placeOf(r.Layer) == "connect" {
					t.Errorf("%q is for the start of Windows and stands where a connection is made", r.Name)
				}
			}
		}
		if len(boot) != twins {
			t.Errorf("tunnel %d: %d rules are for the start of Windows; want %d", tunnel, len(boot), twins)
		}
		// Each rule that needs no tunnel has its twin: the same, where
		// the packets go by.
		for _, r := range rules {
			if r.BootTime || placeOf(r.Layer) == "connect" {
				continue
			}
			needsTunnel := false
			for _, m := range r.Conditions {
				needsTunnel = needsTunnel || m.Field == wf.FieldIPLocalInterface
			}
			twin := slices.ContainsFunc(boot, func(b *wf.Rule) bool {
				return b.Name == r.Name && b.Layer == r.Layer && sameConditions(b.Conditions, r.Conditions) &&
					b.Action == r.Action && b.Weight == r.Weight
			})
			if needsTunnel == twin {
				t.Errorf("tunnel %d: %q (%v) needs a tunnel %v and has a twin for the start of Windows %v",
					tunnel, r.Name, r.Layer, needsTunnel, twin)
			}
		}
		// The blocks come first among the twins too, at both places.
		seen := map[string]bool{}
		for _, r := range boot {
			if !seen[key(r)] {
				if r.Action != wf.ActionBlock {
					t.Errorf("tunnel %d: the first rule for the start of Windows at %s is %q; want the block", tunnel, key(r), r.Name)
				}
				seen[key(r)] = true
			}
		}
	}
	rules, err := makeRules(Options{Tunnel: 7, Stay: false, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.BootTime {
			t.Errorf("%q is for the start of Windows and the kill switch is off", r.Name)
		}
	}

	// The firewall takes a twin only under a provider and a sublayer
	// that stay (the stand-in says the same): with the kill switch on
	// they stay.
	for _, stay := range []bool{false, true} {
		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, Hub: hub}); !on || err != nil {
			t.Fatalf("stay %v: the set: on %v, %v", stay, on, err)
		}
		m := modeOf(stay)
		f.mu.Lock()
		sl, p := f.sublayers[m.sublayer], f.providers[m.provider]
		if sl.Persistent != stay || p.Persistent != stay {
			t.Errorf("stay %v: the sublayer stays %v and the provider %v; want %v for both", stay, sl.Persistent, p.Persistent, stay)
		}
		f.mu.Unlock()
	}
}

// TestWhatIsListedIsTheRulesOfOneProvider (S6-15): the lock reads the
// rules of its providers, one by one, and those of no other product. So a
// rule of another product is never in the way, whatever it names.
func TestWhatIsListedIsTheRulesOfOneProvider(t *testing.T) {
	f := newFakeFirewall()
	install(t, f)
	if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true, Hub: hub}); !on || err != nil || !f.oneSet(onMode) {
		t.Fatalf("Enable says on %v, %v; want on, nothing, one whole set", on, err)
	}
	if on, err := (Locker{}).Enable(Options{Tunnel: 8, Stay: false, Hub: hub}); !on || err != nil || !f.oneSet(offMode) || !f.nothingOf(onMode.provider) {
		t.Fatalf("Enable says on %v, %v; want on, and one whole set of the other mode", on, err)
	}
	// A rule of another product is there, naming a field and a value that
	// no library knows.
	other := wf.ProviderID{Data1: 0x71a0ffff}
	g, _ := windows.GenerateGUID()
	f.mu.Lock()
	f.rules[wf.RuleID(g)] = &wf.Rule{ID: wf.RuleID(g), Name: "a rule of another product", Provider: other,
		Layer: wf.LayerALEAuthConnectV4, Action: wf.ActionPermit,
		Conditions: []*wf.Match{{Field: wf.FieldID{Data1: 0x71a0fffe}, Op: wf.MatchType(9), Value: "nothing the library knows"}}}
	f.mu.Unlock()
	s, err := newSession(false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, m := range []mode{offMode, onMode} {
		rules, err := s.Rules(m.provider)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.Provider != m.provider {
				t.Errorf("%q is under another provider than the one asked", r.Name)
			}
		}
	}
	if rules, err := s.Rules(other); err != nil || len(rules) != 1 {
		t.Errorf("the other provider has %d rules, %v; want its one", len(rules), err)
	}
	if state, err := (Locker{}).State(); err != nil || !state.On || state.Hub != hub {
		t.Errorf("the state is %+v, %v with a rule of another product there; want on, the hub %v", state, err, hub)
	}
}

// TestTheStructuresAreThoseOfTheFirewall: the structures the rules are
// read through have the size the Windows SDK gives them (fwpmtypes.h,
// fwptypes.h), for a program of 64 bits, and every member stands where
// the SDK has it. Should the library or Windows change, this says so
// before a rule is read wrong.
func TestTheStructuresAreThoseOfTheFirewall(t *testing.T) {
	for _, c := range []struct {
		what      string
		got, want uintptr
	}{
		{"the size of a rule", unsafe.Sizeof(fwpmFilter{}), 200},
		{"a rule: where it is said", unsafe.Offsetof(fwpmFilter{}.tell), 24},
		{"a rule: the data of its provider", unsafe.Offsetof(fwpmFilter{}.providerData), 48},
		{"a rule: its context", unsafe.Offsetof(fwpmFilter{}.context), 152},
		{"a rule: what is reserved", unsafe.Offsetof(fwpmFilter{}.reserved), 168},
		{"a rule: its number in the kernel", unsafe.Offsetof(fwpmFilter{}.kernel), 176},
		{"a rule: its weight as it is", unsafe.Offsetof(fwpmFilter{}.effective), 184},
		{"the size of an action", unsafe.Sizeof(fwpmAction{}), 20},
		{"an action: its callout", unsafe.Offsetof(fwpmAction{}.callout), 4},
		{"the size of a blob", unsafe.Sizeof(fwpByteBlob{}), 16},
		{"a blob: its size", unsafe.Offsetof(fwpByteBlob{}.size), 0},
		{"a blob: its data", unsafe.Offsetof(fwpByteBlob{}.data), 8},
		{"the size of a condition", unsafe.Sizeof(fwpmCondition{}), 40},
		{"a condition: its value", unsafe.Offsetof(fwpmCondition{}.value), 24},
		{"the size of a value", unsafe.Sizeof(fwpValue{}), 16},
		{"a value: what it holds", unsafe.Offsetof(fwpValue{}.a), 8},
		{"the size of what rules are listed by", unsafe.Sizeof(fwpmFilterEnumTemplate{}), 72},
		{"what rules are listed by: its actions", unsafe.Offsetof(fwpmFilterEnumTemplate{}.actions), 56},
	} {
		if c.got != c.want {
			t.Errorf("%s is %d; want %d", c.what, c.got, c.want)
		}
	}
}

// number and pointer are values of a condition as the firewall gives
// them: a number, and a pointer to one. The pointer is written as one,
// through the same bytes seen with a pointer in them: written as a
// number, it is lost when the compiler keeps the structure in registers.
func number(kind uint32, n uint64) fwpValue {
	return fwpValue{kind: kind, a: uintptr(n)}
}

func pointer(kind uint32, p unsafe.Pointer) fwpValue {
	written := struct {
		kind uint32
		_    uint32
		a    unsafe.Pointer
	}{kind: kind, a: p}
	return *(*fwpValue)(unsafe.Pointer(&written))
}

// TestAValueIsReadAsItWasMade (S6-15): a value of a condition comes back
// as it was made, by every kind the lock makes. A kind that is not read
// is left out, and is no error.
func TestAValueIsReadAsItWasMade(t *testing.T) {
	addr6 := netip.MustParseAddr("2001:db8::1")
	b16 := addr6.As16()
	v4mask := struct{ addr, mask uint32 }{0xc0a80100, 0xffffff00} // 192.168.1.0/24
	v6mask := struct {
		addr   [16]byte
		length uint8
	}{addr6.As16(), 64}
	for _, c := range []struct {
		what  string
		field wf.FieldID
		value fwpValue
		want  any
		read  bool
	}{
		{"a protocol", wf.FieldIPProtocol, number(kindUint8, 17), uint8(17), true},
		{"a port", wf.FieldIPRemotePort, number(kindUint16, 51820), uint16(51820), true},
		{"an interface", wf.FieldIPLocalInterface, number(kindUint64, 7), uint64(7), true},
		{"a flag", wf.FieldFlags, number(kindUint32, 1), uint32(1), true},
		{"an address of IPv4", wf.FieldIPRemoteAddress, number(kindUint32, 0xc0a8018a), netip.MustParseAddr("192.168.1.138"), true},
		{"an address of IPv6", wf.FieldIPRemoteAddress, pointer(kindByteArray16, unsafe.Pointer(&b16)), addr6, true},
		{"a network of IPv4", wf.FieldIPLocalAddress, pointer(kindV4AddrMask, unsafe.Pointer(&v4mask)), netip.MustParsePrefix("192.168.1.0/24"), true},
		{"a network of IPv6", wf.FieldIPRemoteAddress, pointer(kindV6AddrMask, unsafe.Pointer(&v6mask)), netip.MustParsePrefix("2001:db8::/64"), true},
		{"a user", wf.FieldALEUserID, number(14, 1), nil, false},
		{"a program", wf.FieldALEAppID, number(12, 1), nil, false},
		{"nothing", wf.FieldIPLocalAddress, fwpValue{}, nil, false},
	} {
		got, read := readValue(c.field, &c.value)
		if read != c.read || (read && got != c.want) {
			t.Errorf("%s is read %v (%T) and said read %v; want %v (%T), read %v", c.what, got, got, read, c.want, c.want, c.read)
		}
	}
	// What the values point to is kept as numbers are (as the firewall
	// keeps them): what they point to is kept here until all is read.
	runtime.KeepAlive(b16)
	runtime.KeepAlive(v4mask)
	runtime.KeepAlive(v6mask)

	// A rule, as the firewall gives it: what is not read is left out.
	name := windows.StringToUTF16Ptr("permit outbound of the program to the hub (IPv4)")
	conditions := []fwpmCondition{
		{field: wf.FieldIPProtocol, match: 0, value: number(kindUint8, 17)},
		{field: wf.FieldALEUserID, match: 0, value: fwpValue{kind: 14}},
		{field: wf.FieldIPRemoteAddress, match: 0, value: number(kindUint32, 0xcb007101)},
		{field: wf.FieldIPRemotePort, match: 0, value: number(kindUint16, 51820)},
	}
	provider := wf.ProviderID{Data1: 1}
	r := readRule(&fwpmFilter{id: wf.RuleID{Data1: 9}, name: name, flags: ruleStays, provider: (*windows.GUID)(&provider),
		layer: wf.LayerALEAuthConnectV4, sublayer: wf.SublayerID{Data1: 3}, conditions: 4, list: &conditions[0],
		action: fwpmAction{kind: uint32(wf.ActionPermit)}, kernel: 77, weight: number(kindUint8, 15)})
	want := &wf.Rule{ID: wf.RuleID{Data1: 9}, KernelID: 77, Name: "permit outbound of the program to the hub (IPv4)",
		Layer: wf.LayerALEAuthConnectV4, Sublayer: wf.SublayerID{Data1: 3}, Provider: provider, Weight: 15,
		Action: wf.ActionPermit, Persistent: true,
		Conditions: []*wf.Match{
			{Field: wf.FieldIPProtocol, Op: 0, Value: uint8(17)},
			{Field: wf.FieldIPRemoteAddress, Op: 0, Value: netip.MustParseAddr("203.0.113.1")},
			{Field: wf.FieldIPRemotePort, Op: 0, Value: uint16(51820)},
		}}
	if fmt.Sprint(*r) != fmt.Sprint(*want) {
		t.Errorf("the rule is read %+v; want %+v", *r, *want)
	}
	// So the hub is found again.
	if got := hubOf([]*wf.Rule{r}); got != hub {
		t.Errorf("the hub is read as %v; want %v", got, hub)
	}
	if got := hubOf([]*wf.Rule{readRule(&fwpmFilter{id: wf.RuleID{Data1: 1}, name: windows.StringToUTF16Ptr("block outbound that is not allowed (IPv4)"),
		layer: wf.LayerALEAuthConnectV4, action: fwpmAction{kind: uint32(wf.ActionBlock)}})}); got.IsValid() {
		t.Errorf("a block gives the hub %v; want none", got)
	}
}

// TestALongPathIsAnErrorAndNotAPanic (S6-15): the library panics on a
// path that it cannot hand to the firewall. The lock says it cannot be
// made.
func TestALongPathIsAnErrorAndNotAPanic(t *testing.T) {
	for _, c := range []struct {
		units int
		long  bool
	}{{1, false}, {2046, false}, {2047, true}, {5000, true}} {
		if got := pathTooLong(strings.Repeat("é", c.units)); got != c.long {
			t.Errorf("a path of %d units is said too long %v; want %v", c.units, got, c.long)
		}
	}
	old := executable
	executable = func() (string, error) { return strings.Repeat("a", 2048), nil }
	defer func() { executable = old }()
	rules, err := makeRules(Options{Tunnel: 7, Hub: hub})
	if err == nil || rules != nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("makeRules with a long path gives %d rules and %v; want none, and that the path is too long", len(rules), err)
	}
}

// TestHelperTakesTheLockOff is no test. It is the dead man's switch of
// TestTheLockOnThisMachine, in a process of its own: it waits as long as
// TUNTAP_LOCK_OFF_AFTER says (in seconds) and takes every rule of tuntap
// off. It is started by hand, before the test, from a task of the
// scheduler: the test cuts every connection of the machine, this one too.
//
// It never gives up. A dead man's switch that stops trying is none: when
// the teardown of the lock could not take the twins for the start of
// Windows off (2026-12-12), one that tried twice left the machine cut
// off. It goes on every ten seconds until the firewall says that no whole
// lock is on.
func TestHelperTakesTheLockOff(t *testing.T) {
	after, err := strconv.Atoi(os.Getenv("TUNTAP_LOCK_OFF_AFTER"))
	if err != nil || after == 0 {
		t.Skip("it is started by hand, as the dead man's switch of TestTheLockOnThisMachine")
	}
	time.Sleep(time.Duration(after) * time.Second)
	for try := 1; ; try++ {
		on, err := (Locker{}).Disable()
		fmt.Printf("RESULT: the dead man's switch, try %d, %d s after it started: on %v, %v\n", try, after, on, err)
		if !on && err == nil {
			return
		}
		after += 10
		time.Sleep(10 * time.Second)
	}
}
