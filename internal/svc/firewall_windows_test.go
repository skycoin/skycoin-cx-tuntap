//go:build windows

package svc

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/device"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/wintuntest"
)

// TestTheGUIDsAreThoseOfTheFirewall: they are from netfw.idl of the Windows
// SDK, written out by hand. This needs no rights.
func TestTheGUIDsAreThoseOfTheFirewall(t *testing.T) {
	for _, tt := range []struct {
		name string
		got  windows.GUID
		want string
	}{
		{"the class of the policy", classPolicy2, "{e2b3c97f-6ae1-41ac-817a-f6f92166d7dd}"},
		{"the interface of the policy", ifacePolicy2, "{98325047-c671-4174-8d81-defcd3f03186}"},
		{"the class of a rule", classRule, "{2c5bc43e-3369-4c33-ab0c-be9469677af4}"},
		{"the interface of a rule", ifaceRule, "{af230d27-baba-4e42-aced-f524f22cfce2}"},
		{"the interface of the rules", ifaceRules, "{9c4c6277-5027-441e-afae-ca1f542da009}"},
	} {
		if got := tt.got.String(); !strings.EqualFold(got, tt.want) {
			t.Errorf("%s is %s, want %s", tt.name, got, tt.want)
		}
	}
}

// TestARuleIsTheWantedRuleOnlyWhenItIsAllOfIt: the rule stays as it is
// only when every part of it is what tuntap makes. A rule that somebody
// changed is made anew. A rule that is off is not the wanted one either:
// the first run on Windows made a rule that was off, since a new rule is
// off, and it looked like the wanted one to this test.
func TestARuleIsTheWantedRuleOnlyWhenItIsAllOfIt(t *testing.T) {
	wanted := ruleProps{enabled: true, protocol: udp, direction: ruleInbound,
		action: ruleAllow, profiles: everyProfile, ports: "51820"}
	if !wanted.isRuleFor(51820) {
		t.Fatalf("%+v is not taken for the rule of the port 51820", wanted)
	}
	if wanted.isRuleFor(51821) {
		t.Error("the rule of the port 51820 is taken for the one of 51821")
	}
	for name, changed := range map[string]ruleProps{
		"off": {protocol: udp, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile, ports: "51820"},
		"another protocol": {enabled: true, protocol: 6, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile, ports: "51820"},
		"outbound": {enabled: true, protocol: udp, direction: 2,
			action: ruleAllow, profiles: everyProfile, ports: "51820"},
		"another action": {enabled: true, protocol: udp, direction: ruleInbound,
			action: 0, profiles: everyProfile, ports: "51820"},
		"one profile": {enabled: true, protocol: udp, direction: ruleInbound,
			action: ruleAllow, profiles: 2, ports: "51820"},
		"other ports": {enabled: true, protocol: udp, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile, ports: "51820-51821"},
	} {
		if changed.isRuleFor(51820) {
			t.Errorf("a rule with %s is taken for the wanted rule: %+v", name, changed)
		}
	}
}

// TestTheRuleOfTheTunnelIsTheWantedRuleOnlyWhenItIsAllOfIt: as for the rule
// of a hub. For that adapter only: a rule for every adapter would let in
// what arrives on the other networks of the machine, where no filter of
// tuntap stands.
func TestTheRuleOfTheTunnelIsTheWantedRuleOnlyWhenItIsAllOfIt(t *testing.T) {
	wanted := ruleProps{enabled: true, protocol: anyProtocol, direction: ruleInbound,
		action: ruleAllow, profiles: everyProfile, interfaces: []string{"tuntap"}}
	if !wanted.isTunnelRuleFor("tuntap") {
		t.Fatalf("%+v is not taken for the rule of the adapter tuntap", wanted)
	}
	if wanted.isTunnelRuleFor("tuntap2") {
		t.Error("the rule of the adapter tuntap is taken for the one of tuntap2")
	}
	for name, changed := range map[string]ruleProps{
		"off": {protocol: anyProtocol, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile, interfaces: []string{"tuntap"}},
		"one protocol": {enabled: true, protocol: udp, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile, interfaces: []string{"tuntap"}},
		"outbound": {enabled: true, protocol: anyProtocol, direction: 2,
			action: ruleAllow, profiles: everyProfile, interfaces: []string{"tuntap"}},
		"another action": {enabled: true, protocol: anyProtocol, direction: ruleInbound,
			action: 0, profiles: everyProfile, interfaces: []string{"tuntap"}},
		"one profile": {enabled: true, protocol: anyProtocol, direction: ruleInbound,
			action: ruleAllow, profiles: 2, interfaces: []string{"tuntap"}},
		"another adapter": {enabled: true, protocol: anyProtocol, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile, interfaces: []string{"Ethernet"}},
		"every adapter": {enabled: true, protocol: anyProtocol, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile, interfaces: []string{"*"}},
		"no adapter read": {enabled: true, protocol: anyProtocol, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile},
		"one adapter more": {enabled: true, protocol: anyProtocol, direction: ruleInbound,
			action: ruleAllow, profiles: everyProfile,
			interfaces: []string{"Ethernet", "tuntap"}},
	} {
		if changed.isTunnelRuleFor("tuntap") {
			t.Errorf("a rule with %s is taken for the wanted rule: %+v", name, changed)
		}
	}
}

// TestComErrorSaysWhatItIs: a Windows error, as COM carries it, is that
// error; the rest is said as the number it is. Nothing is said in words
// that only an English system has.
func TestComErrorSaysWhatItIs(t *testing.T) {
	err := comError(0x80070002) // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
	if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		!strings.Contains(err.Error(), "0x80070002") {
		t.Errorf("comError gives %v, want the error that says that there is no such thing", err)
	}
	if err := comError(0x80070005); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Errorf("comError gives %v, want the error that access is denied", err)
	}
	if got := comError(0x80040154).Error(); got != "0x80040154" {
		t.Errorf("comError gives %q for a code of another kind", got)
	}
}

// The tests below make a rule in the firewall of this machine. They run
// only when TUNTAP_SERVICE_TEST is set, and need administrator rights:
//
//	set TUNTAP_SERVICE_TEST=1
//	go test -run "TestFirewallRule|TestTunnelFirewallRule" -v ./internal/svc
//
// TestFirewallRuleOfAHubOnSSH: a hub whose transport is the one on SSH
// listens on a TCP port, and its rule is for that. A hub has one rule: the
// one for TCP goes in the place of the one for UDP, and the other way
// round.
func TestFirewallRuleOfAHubOnSSH(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it changes the firewall of this machine")
	}
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights")
	}
	f := Firewall{}
	if err := f.RemoveRule(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.RemoveRule(); err != nil {
			t.Errorf("taking the rule away after the test: %v", err)
		}
	})
	before := countOfRules(t)
	if err := f.AllowHubTCP(51820); err != nil {
		t.Fatalf("making the rule: %v", err)
	}
	props, found := theRule(t)
	if !found || !props.isTCPRuleFor(51820) || props.isRuleFor(51820) {
		t.Fatalf("the rule is %+v (found: %v), want the rule of the TCP port 51820", props, found)
	}
	t.Logf("RESULT SSH: the firewall has the rule %q: %+v", Name, props)
	if out := netshSays(t, Name); out != "" {
		t.Logf("netsh says:\n%s", out)
	}
	// The transport is changed to WireGuard: the rule is for UDP, and
	// there is one. And back.
	if err := f.AllowHub(51820); err != nil {
		t.Fatal(err)
	}
	if props, found = theRule(t); !found || !props.isRuleFor(51820) {
		t.Errorf("after AllowHub the rule is %+v (found: %v), want the one of the UDP port", props, found)
	}
	if err := f.AllowHubTCP(51821); err != nil {
		t.Fatal(err)
	}
	if props, found = theRule(t); !found || !props.isTCPRuleFor(51821) {
		t.Errorf("after AllowHubTCP the rule is %+v (found: %v), want the one of the TCP port 51821", props, found)
	}
	if got := countOfRules(t); got != before+1 {
		t.Errorf("there are %d rules, want %d: one, and not two", got, before+1)
	}
	if err := f.AllowHubTCP(0); err == nil {
		t.Error("a rule for the port 0 was made")
	}
	// What install does for the config it finds.
	cfg := state.DefaultConfig()
	cfg.Role, cfg.Port, cfg.Transport = state.RoleHub, 51822, state.TransportSSH
	if err := firewallFor(cfg); err != nil {
		t.Fatal(err)
	}
	if props, found = theRule(t); !found || !props.isTCPRuleFor(51822) {
		t.Errorf("for a hub on SSH the rule is %+v (found: %v), want the one of the TCP port 51822", props, found)
	}
	cfg.Transport = state.TransportWireGuard
	if err := firewallFor(cfg); err != nil {
		t.Fatal(err)
	}
	if props, found = theRule(t); !found || !props.isRuleFor(51822) {
		t.Errorf("for a hub on WireGuard the rule is %+v (found: %v), want the one of the UDP port 51822", props, found)
	}
}

// TestFirewallRule makes the rule, and takes it away. The rule is on: one
// that is off lets no client in, and netsh says whether it is. Made again
// for the same port, the rule stays as it is. Made for another port, there
// is one rule and not two. Changed by somebody, or switched off, it is made
// anew.
func TestFirewallRule(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it changes the firewall of this machine")
	}
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights")
	}
	f := Firewall{}
	// Whatever an earlier run left, there is no rule now.
	if err := f.RemoveRule(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.RemoveRule(); err != nil {
			t.Errorf("taking the rule away after the test: %v", err)
		}
	})

	before := countOfRules(t)
	if err := f.AllowHub(51820); err != nil {
		t.Fatalf("making the rule: %v", err)
	}
	props, found := theRule(t)
	if !found || !props.enabled {
		t.Fatalf("the rule is %+v (found: %v): it must be on, or no client comes in",
			props, found)
	}
	if !props.isRuleFor(51820) {
		t.Fatalf("the rule is %+v, want the rule of the UDP port 51820", props)
	}
	t.Logf("RESULT M2: the firewall has the rule %q: %+v", Name, props)
	if out := netshSays(t, Name); out != "" {
		t.Logf("netsh says:\n%s", out)
	}

	// Made again for the same port, the rule stays as it is.
	if err := f.AllowHub(51820); err != nil {
		t.Fatalf("making the rule again: %v", err)
	}
	if got := countOfRules(t); got != before+1 {
		t.Errorf("after making the rule again there are %d rules, want %d: one, and not two", got, before+1)
	}

	// Another port: the rule is made anew, and there is still one.
	if err := f.AllowHub(51821); err != nil {
		t.Fatalf("making the rule for another port: %v", err)
	}
	if props, found = theRule(t); !found || !props.isRuleFor(51821) {
		t.Errorf("the rule is %+v (found: %v), want the rule of the UDP port 51821", props, found)
	}
	if got := countOfRules(t); got != before+1 {
		t.Errorf("after another port there are %d rules, want %d: one, and not two", got, before+1)
	}

	// Changed by somebody: made anew. The rule is for the private profile
	// only now.
	setRuleByHand(t, ruleSetProfiles, 2)
	if props, found = theRule(t); !found || props.isRuleFor(51821) {
		t.Fatalf("the rule was not changed by hand: %+v", props)
	}
	if err := f.AllowHub(51821); err != nil {
		t.Fatalf("making the rule anew after it was changed: %v", err)
	}
	if props, found = theRule(t); !found || !props.isRuleFor(51821) {
		t.Errorf("the rule is %+v (found: %v), want the one of tuntap again", props, found)
	}

	// Switched off by somebody: made anew, and on.
	setRuleByHand(t, ruleSetEnabled, 0)
	if props, found = theRule(t); !found || props.enabled {
		t.Fatalf("the rule was not switched off by hand: %+v", props)
	}
	if err := f.AllowHub(51821); err != nil {
		t.Fatalf("making the rule anew after it was switched off: %v", err)
	}
	if props, found = theRule(t); !found || !props.isRuleFor(51821) {
		t.Errorf("the rule is %+v (found: %v), want the one of tuntap again, and on",
			props, found)
	}
	if got := countOfRules(t); got != before+1 {
		t.Errorf("after the rule was switched off and made anew there are %d rules, want %d",
			got, before+1)
	}

	// Two rules of the name, made by hand (S4-11): Windows takes a second
	// rule with the name of a first, and Item gives only the last. Both go
	// before the wanted one comes: there is one rule, and it is for the
	// port. A first one left would let in what it lets in, unchecked.
	addRuleByHand(t, Name, 6) // TCP, to every port
	addRuleByHand(t, Name, anyProtocol)
	if got := countOfRules(t); got != before+3 {
		t.Fatalf("with two rules made by hand there are %d rules, want %d", got, before+3)
	}
	if err := f.AllowHub(51821); err != nil {
		t.Fatalf("making the rule anew over two of its name: %v", err)
	}
	if props, found = theRule(t); !found || !props.isRuleFor(51821) {
		t.Errorf("the rule is %+v (found: %v), want the one of tuntap again", props, found)
	}
	if got := countOfRules(t); got != before+1 {
		t.Errorf("after making the rule anew over two of its name there are %d rules, want %d: one",
			got, before+1)
	}
	t.Logf("RESULT S4-11: two rules named %q made by hand, then AllowHub: %d rules of the firewall, want %d: the one of tuntap, and no other with the name",
		Name, countOfRules(t), before+1)

	// Away, and away again.
	if err := f.RemoveRule(); err != nil {
		t.Fatal(err)
	}
	if _, found = theRule(t); found {
		t.Error("the rule is still there after it was taken away")
	}
	if got := countOfRules(t); got != before {
		t.Errorf("after taking the rule away there are %d rules, want %d", got, before)
	}
	if err := f.RemoveRule(); err != nil {
		t.Errorf("taking away a rule that is not there gave %v", err)
	}
}

// TestTunnelFirewallRule is TestFirewallRule for the rule of the tunnel
// (R2-02): what comes in on the adapter that is named. The adapter is made
// first, as the service makes it, and the rule right after it: the firewall
// refuses the name of an adapter that is not there, so it has to know this
// one at once. That is tried four times, and said in the log. Made again
// for the same adapter, the rule stays as it is. Changed by somebody, or
// switched off, it is made anew. It makes the adapter and takes it away
// again, so the service must not be up while it runs.
func TestTunnelFirewallRule(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it changes the firewall of this machine")
	}
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights")
	}
	const adapter = "tuntap"
	f := Firewall{}
	// Whatever an earlier run left, there is no rule now.
	if err := f.RemoveTunnelRule(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.RemoveTunnelRule(); err != nil {
			t.Errorf("taking the rule away after the test: %v", err)
		}
	})
	// The adapter goes away after the test, however it ended.
	var dev tun.Device
	t.Cleanup(func() {
		if dev != nil {
			if err := dev.Close(); err != nil {
				t.Errorf("taking the adapter %q away after the test: %v", adapter, err)
			}
		}
	})

	before := countOfRules(t)
	dev = makeTheAdapter(t, adapter, 1)
	if err := f.AllowTunnel(adapter); err != nil {
		t.Fatalf("making the rule right after the adapter was made: %v", err)
	}
	props, found := theRuleNamed(t, tunnelRuleName, true)
	if !found || !props.enabled {
		t.Fatalf("the rule is %+v (found: %v): it must be on, or nothing comes in", props, found)
	}
	if !props.isTunnelRuleFor(adapter) {
		t.Fatalf("the rule is %+v, want the rule of the tunnel adapter %s", props, adapter)
	}
	t.Logf("RESULT M3: the firewall has the rule %q: %+v", tunnelRuleName, props)
	if out := netshSays(t, tunnelRuleName); out != "" {
		t.Logf("netsh says:\n%s", out)
	}

	// Made again for the same adapter, the rule stays as it is.
	if err := f.AllowTunnel(adapter); err != nil {
		t.Fatalf("making the rule again: %v", err)
	}
	if got := countOfRules(t); got != before+1 {
		t.Errorf("after making the rule again there are %d rules, want %d: one, and not two", got, before+1)
	}

	// Changed by somebody, to UDP only: made anew, for every protocol.
	setRuleByHandNamed(t, tunnelRuleName, ruleSetProtocol, udp)
	if props, found = theRuleNamed(t, tunnelRuleName, true); !found || props.isTunnelRuleFor(adapter) {
		t.Fatalf("the rule was not changed by hand: %+v", props)
	}
	if err := f.AllowTunnel(adapter); err != nil {
		t.Fatalf("making the rule anew after it was changed: %v", err)
	}
	if props, found = theRuleNamed(t, tunnelRuleName, true); !found || !props.isTunnelRuleFor(adapter) {
		t.Errorf("the rule is %+v (found: %v), want the one of tuntap again", props, found)
	}

	// Switched off by somebody: made anew, and on.
	setRuleByHandNamed(t, tunnelRuleName, ruleSetEnabled, 0)
	if props, found = theRuleNamed(t, tunnelRuleName, true); !found || props.enabled {
		t.Fatalf("the rule was not switched off by hand: %+v", props)
	}
	if err := f.AllowTunnel(adapter); err != nil {
		t.Fatalf("making the rule anew after it was switched off: %v", err)
	}
	if props, found = theRuleNamed(t, tunnelRuleName, true); !found || !props.isTunnelRuleFor(adapter) {
		t.Errorf("the rule is %+v (found: %v), want the one of tuntap again, and on", props, found)
	}
	if got := countOfRules(t); got != before+1 {
		t.Errorf("after the rule was changed and made anew there are %d rules, want %d", got, before+1)
	}

	// A rule of the name for every adapter, made by hand (S4-11): it would
	// let in what comes in on the other networks of the machine, where no
	// filter of tuntap stands. The firewall gives its adapters as none,
	// and Item, with two of the name, gives only the last. Both go before
	// the wanted one comes.
	addRuleByHand(t, tunnelRuleName, anyProtocol)
	addRuleByHand(t, tunnelRuleName, udp)
	if props, found = theRuleNamed(t, tunnelRuleName, true); !found || len(props.interfaces) != 0 {
		t.Fatalf("the rule made by hand is %+v (found: %v), want one for every adapter: no adapters named",
			props, found)
	}
	if got := countOfRules(t); got != before+3 {
		t.Fatalf("with two rules made by hand there are %d rules, want %d", got, before+3)
	}
	if err := f.AllowTunnel(adapter); err != nil {
		t.Fatalf("making the rule anew over rules made by hand for every adapter: %v", err)
	}
	if props, found = theRuleNamed(t, tunnelRuleName, true); !found || !props.isTunnelRuleFor(adapter) {
		t.Errorf("the rule is %+v (found: %v), want the one of tuntap again, for %s only", props, found, adapter)
	}
	if got := countOfRules(t); got != before+1 {
		t.Errorf("after making the rule anew over two made by hand there are %d rules, want %d: one",
			got, before+1)
	}
	t.Logf("RESULT S4-11: two rules named %q made by hand, one for every adapter, then AllowTunnel: %+v; %d rules of the firewall, want %d",
		tunnelRuleName, props, countOfRules(t), before+1)

	// Taking the rule away takes every one with the name: two made by hand
	// are not left behind one.
	addRuleByHand(t, tunnelRuleName, anyProtocol)
	addRuleByHand(t, tunnelRuleName, udp)
	if err := f.RemoveTunnelRule(); err != nil {
		t.Fatalf("taking two rules of the name away: %v", err)
	}
	if got := countOfRules(t); got != before {
		t.Errorf("after taking the rule and two made by hand away there are %d rules, want %d", got, before)
	}
	if err := f.AllowTunnel(adapter); err != nil {
		t.Fatal(err)
	}

	// Away, and away again. The rule of a hub is another one: taking the
	// rule of the tunnel away leaves a rule of a hub, and the other way.
	if err := f.AllowHub(51820); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveRule(); err != nil {
		t.Fatal(err)
	}
	if _, found = theRuleNamed(t, tunnelRuleName, true); !found {
		t.Error("taking the rule of a hub away took the rule of the tunnel too")
	}
	if err := f.RemoveTunnelRule(); err != nil {
		t.Fatal(err)
	}
	if _, found = theRuleNamed(t, tunnelRuleName, true); found {
		t.Error("the rule is still there after it was taken away")
	}
	if got := countOfRules(t); got != before {
		t.Errorf("after taking the rule away there are %d rules, want %d", got, before)
	}
	if err := f.RemoveTunnelRule(); err != nil {
		t.Errorf("taking away a rule that is not there gave %v", err)
	}

	// Both at once: two rules, and then none.
	if err := f.AllowHub(51820); err != nil {
		t.Fatal(err)
	}
	if err := f.AllowTunnel(adapter); err != nil {
		t.Fatal(err)
	}
	if got := countOfRules(t); got != before+2 {
		t.Errorf("with both rules there are %d rules, want %d", got, before+2)
	}
	if err := f.RemoveRules(); err != nil {
		t.Fatal(err)
	}
	if got := countOfRules(t); got != before {
		t.Errorf("after taking both rules away there are %d rules, want %d", got, before)
	}

	// Three times more, as at every "down" and "up": the adapter is made
	// anew, and the rule right after it.
	for try := 2; try <= 4; try++ {
		closeTheAdapter(t, &dev, adapter)
		if err := f.RemoveTunnelRule(); err != nil {
			t.Fatal(err)
		}
		dev = makeTheAdapter(t, adapter, try)
		if err := f.AllowTunnel(adapter); err != nil {
			t.Fatalf("try %d: making the rule right after the adapter was made: %v", try, err)
		}
		if props, found = theRuleNamed(t, tunnelRuleName, true); !found || !props.isTunnelRuleFor(adapter) {
			t.Errorf("try %d: the rule is %+v (found: %v), want the rule of the tunnel adapter %s",
				try, props, found, adapter)
		}
	}
}

// What a rule says of itself is read by the tests, to see what the firewall
// has: tuntap itself does not read a rule before it goes (ensureRule).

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

// isTCPRuleFor says whether the rule is the one of a hub whose transport
// is the one on SSH: as isRuleFor, for TCP.
func (r ruleProps) isTCPRuleFor(port uint16) bool {
	return r.enabled && r.protocol == tcp && r.direction == ruleInbound &&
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

// makeTheAdapter makes the adapter, as the service does, and says in the
// log how long that took. The caller closes it with closeTheAdapter.
func makeTheAdapter(t *testing.T, adapter string, try int) tun.Device {
	t.Helper()
	// A test program has no wintun.dll next to it, as tuntap.exe
	// has, unless a test puts it there.
	wintuntest.BringDLL(t)
	began := time.Now()
	dev, err := device.Open(adapter, 1420)
	if err != nil {
		t.Fatalf("try %d: making the adapter %q: %v", try, adapter, err)
	}
	t.Logf("RESULT M3: try %d: the adapter %q was made in %v; the rule is made right after it",
		try, adapter, time.Since(began).Round(time.Millisecond))
	return dev
}

// closeTheAdapter takes the adapter away, as the service does when the
// adapter goes down.
func closeTheAdapter(t *testing.T, dev *tun.Device, adapter string) {
	t.Helper()
	old := *dev
	*dev = nil
	if err := old.Close(); err != nil {
		t.Fatalf("taking the adapter %q away: %v", adapter, err)
	}
}

// addRuleByHand adds a rule with the name as another program can: on,
// inbound, in every profile, allowing, for every port and every adapter.
// It is what an administrator's tool or an older version of tuntap leaves.
func addRuleByHand(t *testing.T, name string, protocol int32) {
	t.Helper()
	err := withCOM(func() error {
		rule, err := newRuleNamed(name, "made by hand, for a test", "the protocol",
			func(rule *comObject) error { return rule.call(ruleSetProtocol, uintptr(protocol)) })
		if err != nil {
			return err
		}
		defer rule.release()
		return withRules(func(rules *comObject) error { return rules.add(rule) })
	})
	if err != nil {
		t.Fatalf("making the rule %q by hand: %v", name, err)
	}
}

// theRule is what the rule of a hub says of itself, and whether it is
// there.
func theRule(t *testing.T) (ruleProps, bool) {
	return theRuleNamed(t, Name, false)
}

// theRuleNamed is what the rule with the name says of itself, and whether
// it is there. With interfaces, the adapters it is for are read too.
func theRuleNamed(t *testing.T, ruleName string, interfaces bool) (ruleProps, bool) {
	t.Helper()
	var props ruleProps
	found := false
	err := withCOM(func() error {
		rules, err := firewallRules()
		if err != nil {
			return err
		}
		defer rules.release()
		name, err := newBSTR(ruleName)
		if err != nil {
			return err
		}
		defer freeBSTR(name)
		rule, err := rules.item(name)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		props, err = rule.props(interfaces)
		rule.release()
		return err
	})
	if err != nil {
		t.Fatalf("asking the firewall for the rule: %v", err)
	}
	return props, found
}

// countOfRules is how many rules the firewall has.
func countOfRules(t *testing.T) int32 {
	t.Helper()
	var n int32
	err := withCOM(func() error {
		rules, err := firewallRules()
		if err != nil {
			return err
		}
		defer rules.release()
		n, err = rules.count()
		return err
	})
	if err != nil {
		t.Fatalf("asking the firewall for its rules: %v", err)
	}
	return n
}

// setRuleByHand changes the rule as an administrator can in the firewall:
// the property at is given the value. For example the private profile only
// (ruleSetProfiles, 2), or off (ruleSetEnabled, 0).
func setRuleByHand(t *testing.T, at int, value uintptr) {
	setRuleByHandNamed(t, Name, at, value)
}

// setRuleByHandNamed is setRuleByHand for the rule with the name.
func setRuleByHandNamed(t *testing.T, ruleName string, at int, value uintptr) {
	t.Helper()
	err := withCOM(func() error {
		rules, err := firewallRules()
		if err != nil {
			return err
		}
		defer rules.release()
		name, err := newBSTR(ruleName)
		if err != nil {
			return err
		}
		defer freeBSTR(name)
		rule, err := rules.item(name)
		if err != nil {
			return err
		}
		defer rule.release()
		return rule.call(at, value)
	})
	if err != nil {
		t.Fatalf("changing the rule by hand: %v", err)
	}
}

// netshSays is what netsh says of the rule, in the language of the
// system. It is for the log of the test, and says nothing where netsh
// is not there.
func netshSays(t *testing.T, ruleName string) string {
	t.Helper()
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return ""
	}
	out, err := exec.Command(filepath.Join(system, "netsh.exe"), "advfirewall",
		"firewall", "show", "rule", "name="+ruleName).CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return string(out)
}
