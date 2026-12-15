package engine

import (
	"bytes"
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// A rule with a protocol and a port through the engine (playbook,
// M-Fixing, part 2; docs/design/M-Fixing.md, section 3).

// tcpToAllowed is a segment of TCP from the machine, port 51000, to a port
// of the allowed address.
func tcpToAllowed(port uint16) []byte {
	packet := make([]byte, 52) // IPv4 header, TCP header, 12 bytes
	packet[0] = 4<<4 | 5
	packet[2], packet[3] = 0, 52
	packet[8], packet[9] = 64, 6
	copy(packet[12:], netip.MustParseAddr("10.10.0.2").AsSlice())
	copy(packet[16:], netip.MustParseAddr(hubAddress).AsSlice())
	packet[20], packet[21], packet[22], packet[23] = 51000>>8, 51000&0xff, byte(port>>8), byte(port&0xff)
	packet[32] = 5 << 4
	return packet
}

// TestARuleWithAPortIsAddedAndRemovedThroughTheEngine: a rule that says a
// protocol and a port goes where any rule goes, at once: to the filter,
// to the status and to config.json. The filter judges by the port at the
// other end, deny wins, and the lists are there after a restart. A rule is
// the same in another spelling.
func TestARuleWithAPortIsAddedAndRemovedThroughTheEngine(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	to443, to80 := tcpToAllowed(443), tcpToAllowed(80)
	passes := func(want bool, packet []byte, what string) {
		t.Helper()
		dev.packets <- packet
		got := readThrough(t, flt)
		if want && !bytes.Equal(got, packet) {
			t.Fatalf("%s: the packet did not pass: %x", what, got)
		}
		if !want && got != nil {
			t.Fatalf("%s: the packet passed: %x", what, got)
		}
	}

	passes(false, to443, "with nothing allowed")
	if err := te.e.AddRule(ctx, api.ListAllow, "0.0.0.0/0 tcp 443"); err != nil {
		t.Fatalf("allow add gave %v", err)
	}
	passes(true, to443, "after tcp 443 was allowed")
	passes(false, to80, "after tcp 443 was allowed alone")
	if err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.0/24 tcp 443"); err != nil {
		t.Fatalf("deny add gave %v", err)
	}
	passes(false, to443, "after the port was denied: deny wins")

	want := api.FilterStatus{Default: "deny", Allow: []string{"0.0.0.0/0 tcp 443"},
		Deny: []string{"10.10.0.0/24 tcp 443"}}
	if got := te.e.Status().Filter; !slices.Equal(got.Allow, want.Allow) ||
		!slices.Equal(got.Deny, want.Deny) || got.Default != want.Default {
		t.Errorf("the status says %+v, want %+v", got, want)
	}
	if got := te.e.Rules(api.ListAllow); !slices.Equal(got, want.Allow) {
		t.Errorf("the allow list is %v, want %v", got, want.Allow)
	}
	if got := te.store.cfg.Filter; !slices.Equal(got.Allow, []state.Rule{aRule("0.0.0.0/0 tcp 443")}) ||
		!slices.Equal(got.Deny, []state.Rule{aRule("10.10.0.0/24 tcp 443")}) {
		t.Errorf("config.json keeps %+v", got)
	}
	// The same rule in another spelling is there already.
	err := te.e.AddRule(ctx, api.ListAllow, "0.0.0.0/0 tcp 0443")
	if apiCode(err) != http.StatusConflict || !strings.Contains(err.Error(), "0.0.0.0/0 tcp 443") {
		t.Errorf("a rule that is there already, in another spelling, gave %v; want conflict", err)
	}
	// "conns" says what was seen, with the ports.
	if got := connLines(te.e.Conns()); !slices.ContainsFunc(got, func(line string) bool {
		return strings.HasPrefix(line, "deny out tcp 10.10.0.2 -> 10.10.0.1 51000 -> 443 ")
	}) {
		t.Errorf("the table does not show the segment to port 443 as denied: %v", got)
	}

	// After a restart, the adapter down and up, the lists are the same.
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev, flt = te.lastDev(), filterOf(t, te)
	dev.packets = make(chan []byte, 4)
	if got := te.e.Status().Filter; !slices.Equal(got.Allow, want.Allow) || !slices.Equal(got.Deny, want.Deny) {
		t.Errorf("after the restart the status says %+v, want %+v", got, want)
	}
	passes(false, to443, "after the restart")

	// Taken away in another spelling: it goes from the filter and from
	// config.json.
	if err := te.e.RemoveRule(ctx, api.ListDeny, "10.10.0.0/24 tcp 443-443"); err != nil {
		t.Fatalf("deny remove gave %v", err)
	}
	passes(true, to443, "after the deny rule was taken away")
	if err := te.e.RemoveRule(ctx, api.ListAllow, "0.0.0.0/0 tcp 443"); err != nil {
		t.Fatal(err)
	}
	passes(false, to443, "after nothing is allowed again")
	if got := te.store.cfg.Filter; len(got.Allow) != 0 || len(got.Deny) != 0 {
		t.Errorf("config.json keeps %+v, want empty lists", got)
	}
	if err := te.e.RemoveRule(ctx, api.ListAllow, "0.0.0.0/0 tcp 443"); apiCode(err) != http.StatusNotFound {
		t.Errorf("a rule that is not there gave %v; want not found", err)
	}
}

// TestTheWordsOfControlTakeARuleOfThreeWords: a CX program asks for a
// rule with a protocol and a port as the playbook writes it, in three
// words or in one. It is asked about as any change of the lists, and
// comes back in a list as it is kept.
func TestTheWordsOfControlTakeARuleOfThreeWords(t *testing.T) {
	te := newTestEngine(t, downConfig())
	tell := func(text, want string) {
		t.Helper()
		if got := ask(te, text, allWords...); got != want {
			t.Errorf("%q is answered %q, want %q", text, got, want)
		}
	}
	tell("deny add 0.0.0.0/0 tcp 80", "ok")
	tell("deny add  0.0.0.0/0   udp  6881-6999", "ok")
	tell("allow add 10.0.0.0/8 icmp", "ok")
	tell("allow add fd00::/64 udp 53", "ok")
	tell("deny list", "ok 2 0.0.0.0/0 tcp 80 0.0.0.0/0 udp 6881-6999")
	tell("allow list", "ok 2 10.0.0.0/8 icmp fd00::/64 udp 53")
	// Taken out in another spelling.
	tell("deny remove 0.0.0.0/0 tcp 080", "ok")
	tell("deny list", "ok 1 0.0.0.0/0 udp 6881-6999")
	// A rule that is none is an error that says why.
	tell("allow add 10.0.0.0/8 443", "error the word after an address or a network is a protocol, "+
		"\"tcp\", \"udp\" or \"icmp\", and a port comes after it: \"10.0.0.0/8 tcp 443\"")
	// Without the word "lists" the change is refused, as any other.
	if got := ask(te, "deny add 0.0.0.0/0 tcp 443", cxmgr.ControlStatus); !strings.HasPrefix(got, "refused ") {
		t.Errorf("without the word lists, %q is answered %q; want it refused", "deny add 0.0.0.0/0 tcp 443", got)
	}
}
