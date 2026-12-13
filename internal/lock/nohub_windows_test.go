//go:build windows

package lock

import (
	"os"
	"strings"
	"testing"

	"github.com/tailscale/wf"
)

// The lock when there is no tunnel between machines (M-Fixing, section
// 2.5): the program itself is let through, to every address.

// sizeWithoutHub is how many rules a set has with NoHub: the set of a hub
// without the 4 rules of its way (and 2 twins with the kill switch on),
// and with the 20 of the program: 10 where the connection is made, and
// 10 where the packets go by.
func sizeWithoutHub(stay, tunnel bool) int {
	n := size(stay, tunnel) + 20 - 4
	if stay {
		n -= 2
	}
	return n
}

// programRules are the rules of the program's permit: those that name the
// program, where the connection is made, and those that are theirs where
// the packets go by.
func programRules(t *testing.T, o Options) (mine, theirs []*wf.Rule) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := makeRules(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if !strings.Contains(r.Name, programRule) {
			continue
		}
		names := false
		for _, m := range r.Conditions {
			names = names || (m.Field == wf.FieldALEAppID && m.Value == appID)
		}
		if names {
			mine = append(mine, r)
		} else {
			theirs = append(theirs, r)
		}
	}
	return mine, theirs
}

// whereConnected says whether a rule stands where a connection is made.
func whereConnected(r *wf.Rule) bool {
	switch r.Layer {
	case wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6,
		wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6:
		return true
	}
	return false
}

// TestTheProgramIsLetThroughToEverythingWhenThereIsNoHub: the rules that
// name the program name no address: TCP and UDP, in both families, and the
// ping of IPv4 out and its answer in. They are this user's, and they stand
// on every interface but the tunnel. There are no others for the program,
// and no twin for the start of Windows.
func TestTheProgramIsLetThroughToEverythingWhenThereIsNoHub(t *testing.T) {
	for _, tunnel := range []uint64{7, 0} {
		for _, stay := range []bool{false, true} {
			mine, theirs := programRules(t, Options{Tunnel: tunnel, Stay: stay, NoHub: true})
			if len(mine) != 10 || len(theirs) != 10 {
				t.Fatalf("tunnel %d, stay %v: %d rules name the program and %d are theirs where the packets go by; want 10 and 10",
					tunnel, stay, len(mine), len(theirs))
			}
			seen := map[string]int{}
			for _, r := range append(append([]*wf.Rule{}, mine...), theirs...) {
				user, interfaceNamed := false, false
				for _, m := range r.Conditions {
					switch m.Field {
					case wf.FieldALEUserID:
						user = true
					case wf.FieldIPLocalInterface:
						interfaceNamed = true
						if m.Op != wf.MatchTypeNotEqual || m.Value != tunnel {
							t.Errorf("tunnel %d: %q says the interface is %v %v; want everything but the tunnel",
								tunnel, r.Name, m.Op, m.Value)
						}
					case wf.FieldIPRemoteAddress, wf.FieldIPLocalAddress:
						t.Errorf("%q names the field %v, and the permit of the program names no address", r.Name, m.Field)
					case wf.FieldIPRemotePort, wf.FieldIPLocalPort:
						// A port is told only as the type and the code of a
						// ping, and nowhere else.
						if !strings.Contains(r.Name, "ping") {
							t.Errorf("%q names the field %v, and the permit of the program names no port", r.Name, m.Field)
						}
					}
				}
				// The tunnel is named on every rule, and not when there is none.
				if interfaceNamed != (tunnel != 0) {
					t.Errorf("tunnel %d: %q names an interface %v times", tunnel, r.Name, interfaceNamed)
				}
				// The program and its user are named where the connection
				// is made, and nowhere else (S6-10). No twin.
				if !whereConnected(r) && user || r.BootTime {
					t.Errorf("%q names the user %v where the connection is made %v, and is for the start of Windows %v",
						r.Name, user, whereConnected(r), r.BootTime)
				}
				if r.Action != wf.ActionPermit || r.Weight != weightOurs {
					t.Errorf("%q is %v with the weight %d; want a permit of the highest weight", r.Name, r.Action, r.Weight)
				}
				seen[r.Name+" "+key(r)]++
			}
			// Each kind, family and way (the name) has a rule at each
			// place where it stands (the key): TCP and UDP in both
			// families, a ping out and its answer in, of IPv4. So
			// 4 x 2 and 2, at two places, and each once.
			if len(seen) != 20 {
				t.Errorf("tunnel %d, stay %v: the rules of the program are %d different ones; want 20", tunnel, stay, len(seen))
			}
			for k, n := range seen {
				if n != 1 {
					t.Errorf("tunnel %d, stay %v: %q is there %d times", tunnel, stay, k, n)
				}
			}
		}
	}
}

// TestThePermitOfTheProgramHasNoTwin: with the kill switch on, the set
// has the twins it had for the rest, and two fewer than with a hub.
func TestThePermitOfTheProgramHasNoTwin(t *testing.T) {
	for _, tunnel := range []bool{true, false} {
		for _, stay := range []bool{false, true} {
			var id uint64
			if tunnel {
				id = 7
			}
			rules, err := makeRules(Options{Tunnel: id, Stay: stay, NoHub: true})
			if err != nil {
				t.Fatal(err)
			}
			boot := 0
			for _, r := range rules {
				if r.BootTime {
					boot++
				}
			}
			wantBoot := 0
			if stay {
				wantBoot = twins - 2
			}
			if len(rules) != sizeWithoutHub(stay, tunnel) || boot != wantBoot {
				t.Errorf("tunnel %v, stay %v: %d rules (%d for the start of Windows); want %d (%d)",
					tunnel, stay, len(rules), boot, sizeWithoutHub(stay, tunnel), wantBoot)
			}
		}
	}
}

// TestTheHubIsNotAskedWhenThereIsNone: without NoHub a lock is not made,
// and with it a hub that is given is in no rule.
func TestTheHubIsNotAskedWhenThereIsNone(t *testing.T) {
	if _, err := makeRules(Options{Tunnel: 7}); err == nil {
		t.Errorf("makeRules made a lock with neither a hub nor NoHub")
	}
	mine, theirs := programRules(t, Options{Tunnel: 7, NoHub: true, Hub: hub, TCP: true})
	if len(mine) != 10 || len(theirs) != 10 {
		t.Fatalf("with a hub given and NoHub: %d rules name the program and %d are theirs; want 10 and 10: the hub is not asked",
			len(mine), len(theirs))
	}
	for _, r := range append(mine, theirs...) {
		for _, m := range r.Conditions {
			// What the hub would have named: its address, and its port
			// (but for the code of a ping).
			if m.Field == wf.FieldIPRemoteAddress || m.Field == wf.FieldIPRemotePort &&
				!strings.Contains(r.Name, "ping") || m.Value == hub.Addr() {
				t.Errorf("%q names the field %v with %v, and there is no hub", r.Name, m.Field, m.Value)
			}
		}
	}
}

// TestAPingIsAnEchoRequestOutAndItsReplyIn: the two rules of ICMP are of
// IPv4 alone, and they name the type and the code as the firewall tells
// them (the type is the local port, the code the remote one).
func TestAPingIsAnEchoRequestOutAndItsReplyIn(t *testing.T) {
	mine, _ := programRules(t, Options{Tunnel: 7, NoHub: true})
	pings := map[wf.LayerID]*wf.Rule{}
	for _, r := range mine {
		for _, m := range r.Conditions {
			if m.Field == wf.FieldIPProtocol && m.Value == wf.IPProtoICMP {
				pings[r.Layer] = r
			}
		}
	}
	want := map[wf.LayerID]uint16{
		wf.LayerALEAuthConnectV4: echoRequest, wf.LayerALEAuthRecvAcceptV4: echoReply}
	if len(pings) != len(want) {
		t.Fatalf("%d rules of the program are of ICMP (%v); want %d: the request out, the reply in, and of IPv4 alone",
			len(pings), pings, len(want))
	}
	for layer, typ := range want {
		var got, code uint16
		for _, m := range pings[layer].Conditions {
			if p, is := m.Value.(uint16); is {
				if m.Field == wf.FieldIPLocalPort {
					got = p
				}
				if m.Field == wf.FieldIPRemotePort {
					code = p
				}
			}
		}
		if got != typ || code != 0 {
			t.Errorf("%q: the type is %d and the code %d; want type %d and code 0", pings[layer].Name, got, code, typ)
		}
	}
}

// TestALockWithoutAHubGoesOnAndOffWhole: Enable and Disable with NoHub
// are one change, as with a hub, and the state that is read names no hub.
func TestALockWithoutAHubGoesOnAndOffWhole(t *testing.T) {
	for _, stay := range []bool{false, true} {
		f := newFakeFirewall()
		install(t, f)
		if on, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay, NoHub: true}); !on || err != nil {
			t.Fatalf("stay %v: enabling the lock without a hub: on %v, %v", stay, on, err)
		}
		if f.total() != sizeWithoutHub(stay, true) || f.least != sizeWithoutHub(stay, true) {
			t.Errorf("stay %v: the firewall has %d rules, and the fewest after a change were %d; want %d at every moment",
				stay, f.total(), f.least, sizeWithoutHub(stay, true))
		}
		state, err := (Locker{}).State()
		if err != nil || !state.On || state.Stays != stay || state.Hub.IsValid() {
			t.Errorf("stay %v: the state is %+v, %v; want on, stays %v, and no hub (the hub read is %v)",
				stay, state, err, stay, state.Hub)
		}
		if on, err := (Locker{}).Disable(); on || err != nil {
			t.Fatalf("stay %v: disabling the lock: on %v, %v", stay, on, err)
		}
		if !f.nothing() {
			t.Errorf("stay %v: rules are left after Disable", stay)
		}
	}
}
