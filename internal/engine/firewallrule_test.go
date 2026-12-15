package engine

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
)

// The rule of the adapter goes with the adapter (S4-12): it is for an
// adapter, and it is not left to match whatever is made with its name.

// TestTheRuleOfTheTunnelGoesWithTheAdapter: "down" takes the rule of the
// adapter away with the adapter, and a server that stops takes it away too.
func TestTheRuleOfTheTunnelGoesWithTheAdapter(t *testing.T) {
	te := newTestEngine(t, downConfig())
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
		t.Errorf("after down the rule of the adapter was taken away %d times; want once: it goes with the adapter",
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
	te := newTestEngine(t, downConfig())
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
	if err == nil || !strings.Contains(err.Error(), "firewall rule of the adapter") ||
		!strings.Contains(err.Error(), "access is denied") {
		t.Errorf("down gives %v; want the error that says the rule of the adapter stays", err)
	}
	if te.e.device() != nil {
		t.Errorf("the adapter is still up after down, although the rule stayed")
	}
}

// TestAtAStartWithTheAdapterDownTheRuleOfTheAdapterGoes: a server that
// died left the rule, as nothing took the adapter down in order. The next
// server takes the rule away at its start, with the adapter down. A rule
// that cannot be taken away is a warning.
func TestAtAStartWithTheAdapterDownTheRuleOfTheAdapterGoes(t *testing.T) {
	te := newTestEngine(t, downConfig())
	firewall := &fakeFirewall{goneRefused: errors.New("access is denied")}
	te.e.opts.Firewall = firewall
	runEngine(t, te)
	waitFor(t, "the rule of the adapter taken away", func() bool { return firewall.tunnelGone() == 1 })
	// The warning is written after the firewall answered: it is
	// waited for, and not read in the moment between the two.
	waitFor(t, "the warning of the rule that stays", func() bool { return te.e.Status().Warning != "" })
	if st := te.e.Status(); !strings.Contains(st.Warning, "firewall rule of the adapter") ||
		!strings.Contains(st.Warning, "access is denied") {
		t.Errorf("with a rule that stays, the warning is %q; want that it says the rule of the adapter", st.Warning)
	}
	// No adapter came up: the rule was not made.
	if asked := firewall.tunnels(); len(asked) != 0 {
		t.Errorf("at a start with the adapter down the rule of the adapter was asked for %v; want none", asked)
	}
}

// TestAtAStartWithTheAdapterUpTheRuleIsMadeWithTheAdapter: the rule of
// the adapter is not taken away before the adapter is there. (The rule of
// a hub's port, of a program of before, is: stack_test.go.)
func TestAtAStartWithTheAdapterUpTheRuleIsMadeWithTheAdapter(t *testing.T) {
	te := newTestEngine(t, upConfig())
	firewall := &fakeFirewall{}
	te.e.opts.Firewall = firewall
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
	if firewall.tunnelGone() != 0 || len(firewall.tunnels()) != 1 {
		t.Errorf("at a start with the adapter up the rule was taken away %d times and asked for %v; "+
			"want never, and once", firewall.tunnelGone(), firewall.tunnels())
	}
}
