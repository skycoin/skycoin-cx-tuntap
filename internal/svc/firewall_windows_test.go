//go:build windows

package svc

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/skycoin/tuntap/internal/state"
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
//	go test -run TestFirewallRule -v ./internal/svc
//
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
	if out := netshSays(t); out != "" {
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

// theRule is what the rule of tuntap says of itself, and whether it is
// there.
func theRule(t *testing.T) (ruleProps, bool) {
	t.Helper()
	var props ruleProps
	found := false
	err := withCOM(func() error {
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
		rule, err := rules.item(name)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		props, err = rule.props()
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
	t.Helper()
	err := withCOM(func() error {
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
func netshSays(t *testing.T) string {
	t.Helper()
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return ""
	}
	out, err := exec.Command(filepath.Join(system, "netsh.exe"), "advfirewall",
		"firewall", "show", "rule", "name="+Name).CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return string(out)
}
