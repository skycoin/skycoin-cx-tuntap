package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/state"
)

// The rule of the tunnel goes with the adapter (S4-12): it is for an
// adapter, and it is not left to match whatever is made with its name.

// TestTheRuleOfTheTunnelGoesWithTheAdapter: "down" takes the rule of the
// tunnel away with the adapter, and a server that stops takes it away too.
func TestTheRuleOfTheTunnelGoesWithTheAdapter(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if asked := firewall.tunnels(); !slices.Equal(asked, []string{te.e.adapter}) || firewall.tunnelGone() != 0 {
		t.Fatalf("after up the rule was asked for %v and taken away %d times; want once for %q, and never away",
			asked, firewall.tunnelGone(), te.e.adapter)
	}
	if err := te.e.Down(ctx); err != nil {
		t.Fatalf("down: %v", err)
	}
	if te.e.device() != nil {
		t.Fatalf("the adapter is still up after down")
	}
	if firewall.tunnelGone() != 1 {
		t.Errorf("after down the rule of the tunnel was taken away %d times; want once: it goes with the adapter",
			firewall.tunnelGone())
	}

	// When the server stops, the adapter goes, and the rule with it.
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	te.e.stopAdapter()
	if te.e.device() != nil || firewall.tunnelGone() != 2 {
		t.Errorf("after the server stopped the adapter is %v and the rule was taken away %d times; "+
			"want no adapter, and twice in all", te.e.device(), firewall.tunnelGone())
	}
}

// TestARuleOfTheTunnelThatCannotBeTakenAwayIsSaid: the adapter goes down
// all the same, and "down" says that the rule is still there.
func TestARuleOfTheTunnelThatCannotBeTakenAwayIsSaid(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	firewall.mu.Lock()
	firewall.goneRefused = errors.New("access is denied")
	firewall.mu.Unlock()
	err := te.e.Down(ctx)
	if err == nil || !strings.Contains(err.Error(), "firewall rule of the tunnel") ||
		!strings.Contains(err.Error(), "access is denied") {
		t.Errorf("down gives %v; want the error that says the rule of the tunnel stays", err)
	}
	if te.e.device() != nil {
		t.Errorf("the adapter is still up after down, although the rule stayed")
	}
}

// TestAtAStartWithTheTunnelDownTheRuleOfTheTunnelGoes: a server that died
// left the rule, as nothing took the adapter down in order. The next server
// takes the rule away at its start, with the tunnel down, on a client as on
// a hub. A rule that cannot be taken away is a warning.
func TestAtAStartWithTheTunnelDownTheRuleOfTheTunnelGoes(t *testing.T) {
	for _, role := range []struct {
		name string
		cfg  func(bool) state.Config
	}{{"a client", clientConfig},
		{"a hub", func(up bool) state.Config { return hubConfig(up) }}} {
		te := newTestEngine(t, role.cfg(false))
		firewall := &fakeFirewall{goneRefused: errors.New("access is denied")}
		te.e.opts.Firewall = firewall
		runEngine(t, te)
		waitFor(t, "the rule of the tunnel taken away", func() bool { return firewall.tunnelGone() == 1 })
		// The warning is written after the firewall answered: it is
		// waited for, and not read in the moment between the two.
		waitFor(t, "the warning of the rule that stays", func() bool { return te.e.Status().Warning != "" })
		if st := te.e.Status(); !strings.Contains(st.Warning, "firewall rule of the tunnel") ||
			!strings.Contains(st.Warning, "access is denied") {
			t.Errorf("%s: with a rule that stays, the warning is %q; want that it says the rule of the tunnel",
				role.name, st.Warning)
		}
		// No tunnel came up: the rule was not made, and a hub's port was
		// not opened.
		if len(firewall.tunnels()) != 0 || len(firewall.asked()) != 0 {
			t.Errorf("%s: at a start with the tunnel down the rule of the tunnel was asked for %v "+
				"and the rule of a hub for %v; want neither", role.name, firewall.tunnels(), firewall.asked())
		}
	}
}

// TestAtAStartWithTheTunnelUpTheRuleIsMadeWithTheAdapter: nothing is taken
// away before the adapter is there.
func TestAtAStartWithTheTunnelUpTheRuleIsMadeWithTheAdapter(t *testing.T) {
	te := newTestEngine(t, clientConfig(true))
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	runEngine(t, te)
	waitFor(t, "the tunnel up", func() bool { return te.e.Status().State == api.StateUp })
	if firewall.tunnelGone() != 0 || len(firewall.tunnels()) != 1 {
		t.Errorf("at a start with the tunnel up the rule was taken away %d times and asked for %v; "+
			"want never, and once", firewall.tunnelGone(), firewall.tunnels())
	}
}
