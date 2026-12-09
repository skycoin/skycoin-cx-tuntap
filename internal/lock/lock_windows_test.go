//go:build windows

package lock

import (
	"os"
	"testing"
	"time"

	"github.com/tailscale/wf"
)

// The rules of the lock, before Windows sees them.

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
		rules, err := makeRules(Options{Tunnel: 7, Stay: stay})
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
			if r.Provider != providerID || r.Sublayer != sublayerID {
				t.Errorf("rule %q is not of the provider and the sublayer of tuntap", r.Name)
			}
			if r.Persistent != stay {
				t.Errorf("stay %v: rule %q is persistent %v", stay, r.Name, r.Persistent)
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
		// 3 permits on every family and way, DHCP, the neighbour
		// discovery of IPv6, and the block: 6 + 2 + 2 = 10 of IPv4 and
		// 6 + 2 + 7 + 2 = 17 of IPv6.
		if seen["IPv4 outbound"]+seen["IPv4 inbound"] != 10 ||
			seen["IPv6 outbound"]+seen["IPv6 inbound"] != 17 || len(rules) != 27 {
			t.Errorf("there are %d rules (%v); want 27: 10 of IPv4 and 17 of IPv6", len(rules), seen)
		}
	}
}

// TestTheLastRuleOfEachWayBlocksEverything: with no condition.
func TestTheLastRuleOfEachWayBlocksEverything(t *testing.T) {
	rules, err := makeRules(Options{Tunnel: 7})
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
	// The tunnel and this program are permitted, on every family and way,
	// with the address of the tunnel and the name the firewall gives this
	// program.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	appID, err := wf.AppID(exe)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, ours := 0, 0
	for _, r := range rules {
		for _, c := range r.Conditions {
			if c.Field == wf.FieldIPLocalInterface && c.Value == uint64(7) && r.Action == wf.ActionPermit {
				tunnel++
			}
			if c.Field == wf.FieldALEAppID && c.Value == appID && r.Action == wf.ActionPermit {
				ours++
			}
		}
	}
	if tunnel != 4 || ours != 4 {
		t.Errorf("the tunnel is permitted in %d rules and this program in %d; want 4 and 4", tunnel, ours)
	}
	// Nothing permits a port outside the tunnel but DHCP: DNS outside
	// the tunnel is stopped. (The rules of the neighbour discovery name
	// a port for the code of ICMP, which is no port.)
	for _, r := range rules {
		icmpv6 := false
		for _, c := range r.Conditions {
			icmpv6 = icmpv6 || c.Value == wf.IPProtoICMPV6
		}
		for _, c := range r.Conditions {
			if r.Action == wf.ActionPermit && !icmpv6 && c.Field == wf.FieldIPRemotePort &&
				c.Value != uint16(67) && c.Value != uint16(547) {
				t.Errorf("%q permits remote port %v", r.Name, c.Value)
			}
		}
	}
}

// TestWithoutATunnelNothingGoesThroughIt: the tunnel has a rule only
// when there is one (the tunnel is not up, and the kill switch is on).
func TestWithoutATunnelNothingGoesThroughIt(t *testing.T) {
	rules, err := makeRules(Options{Stay: true})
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
	if len(rules) != 23 { // 27 without the 4 of the tunnel
		t.Errorf("there are %d rules; want 23", len(rules))
	}
}

// TestTheLockOnThisMachine puts the rules on and takes them off, with the
// real firewall of Windows. While they are on, nothing reaches this
// machine but what the tunnel and DHCP may: so it is run only when
// TUNTAP_LOCK_TEST is set, and on a machine with a way back.
//
//	set TUNTAP_LOCK_TEST=1
//	go test -run TestTheLockOnThisMachine -v ./internal/lock
//
// A tunnel that is not there is named (LUID 7): what goes out there is
// nothing, and the test sees only what Windows keeps.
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
		case <-time.After(20 * time.Second):
			(Locker{}).Disable()
		}
	}()
	for _, stay := range []bool{false, true} {
		if err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay}); err != nil {
			t.Fatalf("stay %v: enabling the lock: %v", stay, err)
		}
		if err := (Locker{}).Enable(Options{Tunnel: 7, Stay: stay}); err != nil {
			t.Fatalf("stay %v: enabling the lock again: %v", stay, err)
		}
		s, err := wf.New(&wf.Options{Name: sessionName})
		if err != nil {
			t.Fatal(err)
		}
		ours, err := rulesOf(s)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		if len(ours) != 27 {
			t.Errorf("stay %v: Windows has %d rules of ours; want 27", stay, len(ours))
		}
		t.Logf("RESULT: with the kill switch on %v, Windows has %d rules of ours", stay, len(ours))
		if err := (Locker{}).Disable(); err != nil {
			t.Fatalf("stay %v: disabling the lock: %v", stay, err)
		}
		s, err = wf.New(&wf.Options{Name: sessionName})
		if err != nil {
			t.Fatal(err)
		}
		ours, err = rulesOf(s)
		s.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(ours) != 0 {
			t.Errorf("stay %v: %d rules of ours are still there after Disable", stay, len(ours))
		}
	}
}
