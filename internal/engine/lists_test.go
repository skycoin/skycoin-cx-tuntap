package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/state"
)

// The tests of M3: the filter around the adapter, the lists, and the
// connection table (docs/design/M3-allow-deny-lists.md).

// The addresses of the tests: this machine is at 10.10.0.2, its hub at
// 10.10.0.1, and another machine at 10.10.0.3.
const otherAddress = "10.10.0.3"

// aRule is a rule as the state folder keeps it.
func aRule(text string) state.Rule {
	r, err := filter.ParseRule(text)
	if err != nil {
		panic(err)
	}
	return state.Rule(r)
}

// ping is an echo request from src to dst.
func ping(dst, src string) []byte {
	return tuntest.Ping(netip.MustParseAddr(dst), netip.MustParseAddr(src))
}

// filterOf is the filter the transport of the adapter was started with.
func filterOf(t *testing.T, te *testEngine) *filter.Device {
	t.Helper()
	tr := te.lastTransport()
	if tr == nil || tr.dev == nil {
		t.Fatal("no transport was started")
	}
	flt, ok := tr.dev.(*filter.Device)
	if !ok {
		t.Fatalf("the transport was started with a %T, and not with the filter", tr.dev)
	}
	return flt
}

// readThrough reads once from the filter, as WireGuard does: into a buffer
// with the room in front that it leaves. It gives the packet that passed,
// or nil when none did.
func readThrough(t *testing.T, flt *filter.Device) []byte {
	t.Helper()
	bufs, sizes := [][]byte{make([]byte, 1500)}, []int{0}
	n, err := flt.Read(bufs, sizes, 16)
	if err != nil || n > 1 {
		t.Fatalf("Read gave %d, %v", n, err)
	}
	if n == 0 {
		return nil
	}
	return bytes.Clone(bufs[0][16 : 16+sizes[0]])
}

// writeThrough writes one packet to the filter, as WireGuard does: in a
// buffer with the room in front that it leaves.
func writeThrough(t *testing.T, flt *filter.Device, packet []byte) {
	t.Helper()
	buf := make([]byte, 16+len(packet))
	copy(buf[16:], packet)
	if n, err := flt.Write([][]byte{buf}, 16); err != nil || n > 1 {
		t.Fatalf("Write gave %d, %v", n, err)
	}
}

// onePacket says whether got is the one packet want.
func onePacket(got [][]byte, want []byte) bool {
	return len(got) == 1 && bytes.Equal(got[0], want)
}

// connLines is what "conns" says, one entry per line.
func connLines(conns []api.Conn) []string {
	out := make([]string, 0, len(conns))
	for _, c := range conns {
		line := fmt.Sprintf("%s %s %s %s -> %s", c.Verdict, c.Direction,
			c.Protocol, c.Src, c.Dst)
		if c.SrcPort != 0 || c.DstPort != 0 {
			line += fmt.Sprintf(" %d -> %d", c.SrcPort, c.DstPort)
		}
		if c.Fragment {
			line += " fragment"
		}
		out = append(out, fmt.Sprintf("%s %d pkts", line, c.Packets))
	}
	return out
}

// TestUpGivesTheTransportTheFilterAndNeverTheAdapter: the transport is
// started with the filter around the adapter, with the lists of the config
// (playbook, section 5.1: "No path from the adapter to the transport skips
// the filter").
func TestUpGivesTheTransportTheFilterAndNeverTheAdapter(t *testing.T) {
	cfg := downConfig()
	cfg.Filter.Allow = []state.Rule{aRule(hubAddress)}
	te := newTestEngine(t, cfg)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	dev, tr := te.lastDev(), te.lastTransport()
	flt := filterOf(t, te)
	if _, isAdapter := tr.dev.(*fakeDev); isAdapter {
		t.Fatal("the transport was started with the adapter itself")
	}
	// The network configuration got the adapter itself, as before: it
	// needs the Wintun adapter to find it on Windows.
	if applied, _ := te.net.calls(); applied != 1 {
		t.Errorf("the network was set %d times, want once", applied)
	}

	// What leaves: one packet to the allowed address, one to another.
	dev.packets = make(chan []byte, 4)
	toHub, toOther := ping(hubAddress, "10.10.0.2"), ping(otherAddress, "10.10.0.2")
	dev.packets <- toOther
	if got := readThrough(t, flt); got != nil {
		t.Errorf("a packet to an address that is not allowed left: %x", got)
	}
	dev.packets <- toHub
	if got := readThrough(t, flt); !bytes.Equal(got, toHub) {
		t.Errorf("a packet to the allowed address did not leave as it was: %x", got)
	}
	// What arrives: one packet from the allowed address, one from another.
	fromOther, fromHub := ping("10.10.0.2", otherAddress), ping("10.10.0.2", hubAddress)
	writeThrough(t, flt, fromOther)
	if got := dev.wrote(); len(got) != 0 {
		t.Errorf("a packet from an address that is not allowed arrived: %x", got)
	}
	writeThrough(t, flt, fromHub)
	if got := dev.wrote(); !onePacket(got, fromHub) {
		t.Errorf("a packet from the allowed address did not arrive as it was: %x", got)
	}

	// "conns" shows what passed and what did not, the newest first.
	want := []string{
		"allow in icmp 10.10.0.1 -> 10.10.0.2 1 pkts",
		"deny in icmp 10.10.0.3 -> 10.10.0.2 1 pkts",
		"allow out icmp 10.10.0.2 -> 10.10.0.1 1 pkts",
		"deny out icmp 10.10.0.2 -> 10.10.0.3 1 pkts",
	}
	if got := connLines(te.e.Conns()); !slices.Equal(got, want) {
		t.Errorf("the connections are\n got %v\nwant %v", got, want)
	}

	// The table goes with the adapter.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Conns(); got == nil || len(got) != 0 {
		t.Errorf("after down the connections are %+v, want an empty list", got)
	}
}

// TestARuleIsAddedAndRemovedThroughTheEngine: a rule that is added goes to
// the filter at once and to config.json, so that it is there after a
// restart. A rule that is removed goes from both. The whole path of a
// packet says so.
func TestARuleIsAddedAndRemovedThroughTheEngine(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	toHub := ping(hubAddress, "10.10.0.2")

	// Nothing is allowed: nothing leaves.
	dev.packets <- toHub
	if got := readThrough(t, flt); got != nil {
		t.Fatalf("a packet left although nothing is allowed: %x", got)
	}

	// Added: it goes to the filter, to the status and to config.json.
	if err := te.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatalf("allow add gave %v", err)
	}
	dev.packets <- toHub
	if got := readThrough(t, flt); !bytes.Equal(got, toHub) {
		t.Fatalf("a packet did not leave after its address was allowed: %x", got)
	}
	want := api.FilterStatus{Default: "deny", Allow: []string{hubAddress + "/32"},
		Deny: []string{}}
	if got := te.e.Status().Filter; !slices.Equal(got.Allow, want.Allow) ||
		!slices.Equal(got.Deny, want.Deny) || got.Default != want.Default {
		t.Errorf("the status says %+v, want %+v", got, want)
	}
	if got := te.e.Rules(api.ListAllow); !slices.Equal(got, want.Allow) {
		t.Errorf("the allow list is %v, want %v", got, want.Allow)
	}
	if got := te.e.Rules(api.ListDeny); len(got) != 0 {
		t.Errorf("the deny list is %v, want nothing", got)
	}
	if got := te.store.cfg.Filter; got.Default != state.DefaultDeny ||
		!slices.Equal(got.Allow, []state.Rule{aRule(hubAddress)}) || len(got.Deny) != 0 {
		t.Errorf("config.json keeps %+v", got)
	}

	// Denied inside the allowed: deny wins, from the next packet on.
	if err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.0/24"); err != nil {
		t.Fatalf("deny add gave %v", err)
	}
	dev.packets <- toHub
	if got := readThrough(t, flt); got != nil {
		t.Fatalf("a packet left after its address was denied: %x", got)
	}
	// The lists are in one order: that of the filter.
	if err := te.e.AddRule(ctx, api.ListDeny, "10.99.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, "10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Status().Filter; !slices.Equal(got.Deny,
		[]string{"10.10.0.0/24", "10.99.0.0/16"}) ||
		!slices.Equal(got.Allow, []string{"10.0.0.0/8", "10.10.0.1/32"}) {
		t.Errorf("the status says %+v, want both lists in the order of the filter", got)
	}

	// Removed, with the address as it was given: it goes from the filter
	// and from config.json.
	if err := te.e.RemoveRule(ctx, api.ListDeny, "10.10.0.0/24"); err != nil {
		t.Fatalf("deny remove gave %v", err)
	}
	dev.packets <- toHub
	if got := readThrough(t, flt); !bytes.Equal(got, toHub) {
		t.Fatalf("a packet did not leave after the deny rule was taken away: %x", got)
	}
	if err := te.e.RemoveRule(ctx, api.ListAllow, "10.10.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := te.e.RemoveRule(ctx, api.ListAllow, "10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	dev.packets <- toHub
	if got := readThrough(t, flt); got != nil {
		t.Fatalf("a packet left after nothing is allowed again: %x", got)
	}
	if got := te.store.cfg.Filter; len(got.Allow) != 0 ||
		!slices.Equal(got.Deny, []state.Rule{aRule("10.99.0.0/16")}) {
		t.Errorf("config.json keeps %+v", got)
	}
}

// TestWhatARuleRequestRefuses: what cannot be used (400), what is there
// already (409) and what is not there (404). Nothing of it comes to the
// filter or to config.json.
func TestWhatARuleRequestRefuses(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	before := te.store.cfg.Filter

	for _, tc := range []struct {
		name string
		list api.List
		rule string
		code int
		want string
	}{
		{"a rule that is neither an address nor a network", api.ListAllow, "10.10.0.300",
			http.StatusBadRequest, "neither an address nor a network"},
		{"an address with a port after a colon, which is no rule", api.ListDeny, "10.10.0.1:5201",
			http.StatusBadRequest, "neither an address nor a network"},
		{"a port without a protocol", api.ListDeny, "10.0.0.0/8 443",
			http.StatusBadRequest, `is a protocol, "tcp", "udp" or "icmp"`},
		{"a port with icmp", api.ListDeny, "10.0.0.0/8 icmp 8",
			http.StatusBadRequest, "icmp has no port"},
		{"a row whose first port is after its last", api.ListDeny, "0.0.0.0/0 udp 6999-6881",
			http.StatusBadRequest, "after its last one"},
		{"a rule with bits after the network", api.ListDeny, "10.10.0.9/24",
			http.StatusBadRequest, "has bits after the network"},
		{"a rule in the IPv6 form of an IPv4 address", api.ListAllow, "::ffff:10.10.0.1",
			http.StatusBadRequest, "write it as 10.10.0.1"},
		{"a text that is far too long", api.ListAllow, strings.Repeat("1", 5000),
			http.StatusBadRequest, "longer than any rule"},
		{"a list that is not", api.List("block"), "10.10.0.1",
			http.StatusBadRequest, `there is no list "block"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := te.e.AddRule(ctx, tc.list, tc.rule)
			if apiCode(err) != tc.code || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("add gave %v (code %d), want code %d and %q in it",
					err, apiCode(err), tc.code, tc.want)
			}
			err = te.e.RemoveRule(ctx, tc.list, tc.rule)
			if apiCode(err) != tc.code {
				t.Fatalf("remove gave %v (code %d), want code %d",
					err, apiCode(err), tc.code)
			}
		})
	}
	// A rule the list has already: 409 for "add", and it stays.
	err := te.e.AddRule(ctx, api.ListAllow, hubAddress)
	if apiCode(err) != http.StatusConflict ||
		!strings.Contains(err.Error(), "the allow list has the rule 10.10.0.1/32 already") {
		t.Errorf("add of a rule that is there gave %v (code %d), want 409", err, apiCode(err))
	}
	err = te.e.RemoveRule(ctx, api.ListAllow, otherAddress)
	if apiCode(err) != http.StatusNotFound ||
		!strings.Contains(err.Error(), "the allow list has no rule 10.10.0.3/32") {
		t.Errorf("remove of a rule that is not there gave %v (code %d), want 404", err, apiCode(err))
	}
	// Nothing of what was refused came to the filter or to the file.
	if got := te.store.cfg.Filter; got.Default != before.Default ||
		!slices.Equal(got.Allow, before.Allow) || !slices.Equal(got.Deny, before.Deny) {
		t.Errorf("config.json keeps %+v, want %+v", got, before)
	}
	toHub := ping(hubAddress, "10.10.0.2")
	dev.packets <- toHub
	if got := readThrough(t, flt); !bytes.Equal(got, toHub) {
		t.Errorf("the filter was changed by what was refused: %x", got)
	}
}

// TestARuleChangedWhileTheAdapterIsDownChangesOnlyConfigJSON: there is no
// filter to give it to. The next "up" gives the filter what the file says.
func TestARuleChangedWhileTheAdapterIsDownChangesOnlyConfigJSON(t *testing.T) {
	te := newTestEngine(t, downConfig())
	runEngine(t, te)
	waitFor(t, "the config", func() bool { return te.e.Status().MTU != 0 })
	ctx := context.Background()

	if got := te.e.Conns(); got == nil || len(got) != 0 {
		t.Errorf("while the adapter is down the connections are %+v, want an empty list", got)
	}
	if err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.0/24"); err != nil {
		t.Fatalf("deny add while the adapter is down gave %v", err)
	}
	if len(te.trs) != 0 {
		t.Errorf("%d transports were made although the adapter is down", len(te.trs))
	}
	want := api.FilterStatus{Default: "deny", Allow: []string{},
		Deny: []string{"10.10.0.0/24"}}
	if st := te.e.Status(); st.State != api.StateDown ||
		!slices.Equal(st.Filter.Deny, want.Deny) || !slices.Equal(st.Filter.Allow, want.Allow) {
		t.Errorf("the status is %+v, want down and the lists %+v", st, want)
	}

	// "up" gives the filter what the file says.
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	te.lastDev().packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	te.lastDev().packets <- ping(hubAddress, "10.10.0.2")
	if got := readThrough(t, flt); got != nil {
		t.Errorf("a packet to the denied range left: %x", got)
	}
}

// TestARuleIsNotSavedWhenConfigJSONCannotBeSaved: the file and the filter
// keep the same lists. When config.json cannot be saved, the filter gets
// its old lists back.
func TestARuleIsNotSavedWhenConfigJSONCannotBeSaved(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	toHub := ping(hubAddress, "10.10.0.2")

	te.store.setErr = errors.New("the disk is full")
	err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.0/24")
	if err == nil || !strings.Contains(err.Error(), "saving the lists") ||
		!strings.Contains(err.Error(), "disk is full") {
		t.Fatalf("deny add gave %v", err)
	}
	// The filter has the lists of the file back: the hub is still allowed.
	dev.packets <- toHub
	if got := readThrough(t, flt); !bytes.Equal(got, toHub) {
		t.Errorf("after the save failed the filter kept the lists that were not saved: %x", got)
	}
	if st := te.e.Status(); st.State != api.StateUp {
		t.Errorf("the status is %+v, want up: a change that is not saved leaves the adapter as it is", st)
	}
	if st := te.e.Status(); !slices.Equal(st.Filter.Deny, []string{}) ||
		!slices.Equal(st.Filter.Allow, []string{"10.10.0.1/32"}) {
		t.Errorf("the status says %+v, want the lists of the file", st.Filter)
	}
}

// TestAHandEditOfTheFileWaitsForUpThoughARuleIsChanged: an administrator
// edits config.json by hand while the adapter is up. The edit applies at the
// next "up", as the guide says, and no change through the CLI applies it. A
// rule that is added goes to the lists the filter has and to the lists of
// the file, each as it is. After a save that failed, the filter has the
// lists it had, and not those of the file (S3-01).
func TestAHandEditOfTheFileWaitsForUpThoughARuleIsChanged(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev := te.lastDev()
	dev.packets = make(chan []byte, 8)
	flt := filterOf(t, te)
	toOther, toRange := ping(otherAddress, "10.10.0.2"), ping("10.20.0.5", "10.10.0.2")

	// By hand, since the adapter came up: the default "allow", and a rule
	// for another range. None of it is applied: the filter was made with
	// the default "deny" and no rule.
	edited := downConfig()
	edited.Up = true
	edited.Filter.Default = state.DefaultAllow
	edited.Filter.Allow = []state.Rule{aRule("10.20.0.0/16")}
	te.store.cfg = edited

	// A rule is denied. The filter keeps the default it was made with: a
	// packet to an address in neither list does not pass.
	if err := te.e.AddRule(ctx, api.ListDeny, "10.10.0.8"); err != nil {
		t.Fatalf("deny add gave %v", err)
	}
	dev.packets <- toOther
	if got := readThrough(t, flt); got != nil {
		t.Errorf("a change through the CLI applied a hand edit of the file: "+
			"a packet to %s left, %x", otherAddress, got)
	}
	if st := te.e.Status().Filter; st.Default != "deny" ||
		!slices.Equal(st.Allow, []string{}) ||
		!slices.Equal(st.Deny, []string{"10.10.0.8/32"}) {
		t.Errorf("the status says %+v, want the default deny, no allow rule "+
			"and the one deny rule", st)
	}
	// The file keeps the hand edit, and has the rule.
	if got := te.store.cfg.Filter; got.Default != state.DefaultAllow ||
		!slices.Equal(got.Allow, []state.Rule{aRule("10.20.0.0/16")}) ||
		!slices.Equal(got.Deny, []state.Rule{aRule("10.10.0.8")}) {
		t.Errorf("config.json keeps %+v, want the hand edit and the deny rule", got)
	}

	// The rule of the file that is not applied is not "there already": it
	// goes to the filter, and the file stays as it is.
	if err := te.e.AddRule(ctx, api.ListAllow, "10.20.0.0/16"); err != nil {
		t.Fatalf("allow add of a rule that the file has and the filter has not gave %v", err)
	}
	dev.packets <- toRange
	if got := readThrough(t, flt); !bytes.Equal(got, toRange) {
		t.Errorf("a packet to the range that was allowed did not leave: %x", got)
	}
	if got := te.store.cfg.Filter.Allow; !slices.Equal(got, []state.Rule{aRule("10.20.0.0/16")}) {
		t.Errorf("config.json has the allow list %v, want the rule once", got)
	}

	// The save fails: the filter has the lists it had back, and not those
	// of the file, which say "allow".
	te.store.setErr = errors.New("the disk is full")
	err := te.e.AddRule(ctx, api.ListDeny, otherAddress)
	if err == nil || !strings.Contains(err.Error(), "saving the lists") ||
		!strings.Contains(err.Error(), "disk is full") {
		t.Fatalf("deny add with a file that cannot be saved gave %v", err)
	}
	dev.packets <- toOther
	if got := readThrough(t, flt); got != nil {
		t.Errorf("after a save that failed the filter has the lists of the "+
			"file: a packet to %s left, %x", otherAddress, got)
	}
	if st := te.e.Status().Filter; st.Default != "deny" ||
		!slices.Equal(st.Deny, []string{"10.10.0.8/32"}) {
		t.Errorf("after a save that failed the status says %+v, want the lists "+
			"the filter has", st)
	}
	te.store.setErr = nil

	// "down" and "up" apply what the file says.
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	dev, flt = te.lastDev(), filterOf(t, te)
	dev.packets = make(chan []byte, 8)
	dev.packets <- toOther
	if got := readThrough(t, flt); !bytes.Equal(got, toOther) {
		t.Errorf("after down and up the hand edit is not applied: a packet to "+
			"%s did not leave, %x", otherAddress, got)
	}
	// The rule whose save failed is in neither, as the file has it not.
	if st := te.e.Status().Filter; st.Default != "allow" ||
		!slices.Equal(st.Allow, []string{"10.20.0.0/16"}) ||
		!slices.Equal(st.Deny, []string{"10.10.0.8/32"}) {
		t.Errorf("after down and up the status says %+v, want the lists of the file", st)
	}
}

// TestWhatDecidesThatARuleIsThereIsTheFilter: while the adapter is up, the
// lists of the filter say whether a rule is there already or is not there.
// Not the file, which may have been edited by hand since the adapter came
// up (S3-01).
func TestWhatDecidesThatARuleIsThereIsTheFilter(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatal(err)
	}
	// By hand: the rule is out of the file, and another one is in.
	edited := te.store.cfg
	edited.Filter.Allow = []state.Rule{aRule(otherAddress)}
	te.store.cfg = edited

	err := te.e.AddRule(ctx, api.ListAllow, hubAddress)
	if apiCode(err) != http.StatusConflict {
		t.Errorf("add of a rule that the filter has and the file has not gave "+
			"%v (code %d), want 409", err, apiCode(err))
	}
	err = te.e.RemoveRule(ctx, api.ListAllow, otherAddress)
	if apiCode(err) != http.StatusNotFound {
		t.Errorf("remove of a rule that the file has and the filter has not "+
			"gave %v (code %d), want 404", err, apiCode(err))
	}

	// The rule the filter has goes, although the file has it not. The file
	// is as it was.
	dev := te.lastDev()
	dev.packets = make(chan []byte, 4)
	flt := filterOf(t, te)
	if err := te.e.RemoveRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatalf("remove of a rule that the filter has gave %v", err)
	}
	toHub := ping(hubAddress, "10.10.0.2")
	dev.packets <- toHub
	if got := readThrough(t, flt); got != nil {
		t.Errorf("the rule is applied still: a packet to the hub left, %x", got)
	}
	if st := te.e.Status().Filter; len(st.Allow) != 0 {
		t.Errorf("the status says %+v, want no allow rule", st)
	}
	if got := te.store.cfg.Filter.Allow; !slices.Equal(got, []state.Rule{aRule(otherAddress)}) {
		t.Errorf("config.json has the allow list %v, want only the rule that was "+
			"put there by hand", got)
	}
}

// TestUpRemovesTheAdapterWhenTheFilterCannotBeMade: the lists are checked
// when config.json is read, so this needs a config that was not checked.
// Then nothing passes, rather than everything: the adapter is not made,
// and what was made is gone again.
func TestUpRemovesTheAdapterWhenTheFilterCannotBeMade(t *testing.T) {
	te := newTestEngine(t, downConfig())
	cfg := downConfig()
	cfg.Filter.Deny = []state.Rule{{Net: netip.MustParsePrefix("10.10.0.9/24")}}
	te.store.mu.Lock()
	te.store.cfg = cfg
	te.store.mu.Unlock()
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "making the filter") ||
		!strings.Contains(err.Error(), "bits after the network") {
		t.Fatalf("up gave %v", err)
	}
	if dev := te.lastDev(); dev == nil || !dev.isClosed() {
		t.Error("the adapter is still there although the filter could not be made")
	}
	if tr := te.lastTransport(); tr == nil || !tr.isClosed() {
		t.Error("the transport is still there although the filter could not be made")
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Adapter != "" ||
		!strings.Contains(st.Error, "making the filter") {
		t.Errorf("the status is %+v", st)
	}
}

// TestTheStatusSaysTheListsTheAdapterWasMadeWith: an administrator edits
// config.json while the adapter is up. "status" says what is applied, and
// "down" and "up" apply the change.
func TestTheStatusSaysTheListsTheAdapterWasMadeWith(t *testing.T) {
	te := newTestEngine(t, downConfig())
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(te.log.String(), "up already with the lists") {
		t.Errorf("the log says that the lists changed although they did not:\n%s", te.log.String())
	}
	changed := downConfig()
	changed.Filter.Allow = []state.Rule{aRule(hubAddress)}
	te.store.mu.Lock()
	te.store.cfg = changed
	te.store.mu.Unlock()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Status().Filter; len(got.Allow) != 0 {
		t.Errorf("the status says %+v; it must say the lists the adapter was made with", got)
	}
	if !strings.Contains(te.log.String(), `"down" and "up" apply them`) {
		t.Errorf("the log does not say how the change is applied:\n%s", te.log.String())
	}
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := te.e.Status().Filter; !slices.Equal(got.Allow, []string{"10.10.0.1/32"}) {
		t.Errorf("after down and up the status says %+v", got)
	}
}

// TestConnsSayWhatWasSeen: the fields of one entry, as the API sends them.
func TestConnsSayWhatWasSeen(t *testing.T) {
	cfg := downConfig()
	cfg.Filter.Default = state.DefaultAllow // everything is allowed but what the deny list has
	cfg.Filter.Deny = []state.Rule{aRule(otherAddress)}
	te := newTestEngine(t, cfg)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	flt := filterOf(t, te)
	writeThrough(t, flt, ping("10.10.0.2", otherAddress)) // denied: from another machine

	conns := te.e.Conns()
	if len(conns) != 1 {
		t.Fatalf("the connections are %+v, want one", conns)
	}
	c := conns[0]
	if c.Verdict != api.VerdictDeny || c.Direction != api.DirectionIn ||
		c.Protocol != "icmp" || c.ICMP != "echo request" ||
		c.Src != otherAddress || c.Dst != "10.10.0.2" || c.SrcPort != 0 ||
		c.Fragment || c.Packets != 1 || c.Bytes != 32 {
		t.Errorf("the connection is %+v", c)
	}
	for _, when := range []string{c.FirstSeen, c.LastSeen} {
		if _, err := time.Parse(time.RFC3339, when); err != nil {
			t.Errorf("%q is not RFC 3339: %v", when, err)
		}
	}
	// A TCP segment: with its ports. The newest comes first.
	writeThrough(t, flt, tcpFromHub())
	conns = te.e.Conns()
	if want := []string{
		"allow in tcp 10.10.0.1 -> 10.10.0.2 5201 -> 51000 1 pkts",
		"deny in icmp 10.10.0.3 -> 10.10.0.2 1 pkts",
	}; !slices.Equal(connLines(conns), want) {
		t.Errorf("the connections are %v, want %v", connLines(conns), want)
	}
	// A second packet of the first connection is counted where it belongs.
	writeThrough(t, flt, ping("10.10.0.2", otherAddress))
	conns = te.e.Conns()
	if want := []string{
		"deny in icmp 10.10.0.3 -> 10.10.0.2 2 pkts",
		"allow in tcp 10.10.0.1 -> 10.10.0.2 5201 -> 51000 1 pkts",
	}; !slices.Equal(connLines(conns), want) {
		t.Errorf("the connections are %v, want %v", connLines(conns), want)
	}
}

// tcpFromHub is a TCP segment from the hub, port 5201, to this machine.
func tcpFromHub() []byte {
	packet := make([]byte, 52) // IPv4 header, TCP header, 12 bytes
	packet[0] = 4<<4 | 5
	packet[2], packet[3] = 0, 52
	packet[8], packet[9] = 64, 6
	copy(packet[12:], netip.MustParseAddr(hubAddress).AsSlice())
	copy(packet[16:], netip.MustParseAddr("10.10.0.2").AsSlice())
	packet[20], packet[21], packet[22], packet[23] = 5201>>8, 5201&0xff, 51000>>8, 51000&0xff
	packet[32] = 5 << 4
	return packet
}

// wirePair is a hub and a client with the real transport, as two machines
// are (see TestTwoEnginesTalkOverWireGuard). The lists are those of the
// configs: a new installation, so nothing passes until a rule allows it.
type wirePair struct {
	hub, client *testEngine
	toHub       []byte // an echo request from the client to the hub
	toClient    []byte // and one from the hub to the client
}

func newWirePair(t *testing.T) *wirePair {
	return newWirePairWith(t, nil)
}

// newWirePairWith is newWirePair after both changed the two configs, as
// long as the adapter is down: a second address of each, for example.
func newWirePairWith(t *testing.T, both func(hub, client *state.Config)) *wirePair {
	t.Helper()
	port := freeUDPPort(t)
	hubCfg := hubConfig(false)
	hubCfg.Port = port
	clientCfg := clientConfig(false)
	if both != nil {
		both(&hubCfg, &clientCfg)
	}
	p := &wirePair{hub: newWireEngine(t, hubCfg)}
	ctx := context.Background()
	if err := p.hub.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	clientCfg.Peers[0].PublicKey = p.hub.e.Status().PublicKey
	clientCfg.Peers[0].Endpoint = fmt.Sprintf("127.0.0.1:%d", port)
	p.client = newWireEngine(t, clientCfg)
	if err := p.client.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	// The client is a peer of the hub, added as the CLI adds it: with
	// its second address when it has one.
	peer := api.PeerConfig{PublicKey: p.client.e.Status().PublicKey, Address: "10.10.0.2"}
	if second := clientCfg.SecondAddress; second.IsValid() {
		if second.Is4() {
			peer.Address4 = second.String()
		} else {
			peer.Address6 = second.String()
		}
	}
	if err := p.hub.e.AddPeer(ctx, peer); err != nil {
		t.Fatalf("adding the client as a peer of the hub: %v", err)
	}
	p.toHub = ping(hubAddress, "10.10.0.2")
	p.toClient = ping("10.10.0.2", hubAddress)
	return p
}

// send gives a packet to the adapter of one machine, as its system does.
func (p *wirePair) send(t *testing.T, toHub bool) {
	t.Helper()
	from := p.hub
	if toHub {
		from = p.client
	}
	select {
	case from.tunnel().Outbound <- map[bool][]byte{true: p.toHub, false: p.toClient}[toHub]:
	case <-time.After(5 * time.Second):
		t.Fatal("the adapter took no packet")
	}
}

// nothingComes waits and fails when a packet comes out of the tunnel at
// either machine.
func (p *wirePair) nothingComes(t *testing.T) {
	t.Helper()
	for _, end := range []*testEngine{p.hub, p.client} {
		select {
		case got := <-end.tunnel().Inbound:
			t.Fatalf("a packet came out of the tunnel at the %s: %x", end.e.Status().Role, got)
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// comes waits for the packet want to come out of the tunnel at the hub
// (toHub) or at the client.
func (p *wirePair) comes(t *testing.T, toHub bool) {
	t.Helper()
	end, want := p.hub, p.toHub
	if !toHub {
		end, want = p.client, p.toClient
	}
	select {
	case got := <-end.tunnel().Inbound:
		if !bytes.Equal(got, want) {
			t.Fatalf("another packet came out of the tunnel than was sent:\n%x\n%x", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no packet came out of the tunnel")
	}
}

// ping6 is an echo request of ICMPv6 from src to dst, both of IPv6: what
// tuntest.Ping makes for IPv4.
func ping6(dst, src netip.Addr) []byte {
	const (
		ipv6Size       = 40
		icmpv6Size     = 8
		nextHeaderICMP = 58
		echoRequest    = 128
	)
	payload := []byte{0x13, 0x37, 0, 0}
	pkt := make([]byte, ipv6Size+icmpv6Size+len(payload))
	pkt[0] = 0x60 // the version, and nothing of the rest of the field
	binary.BigEndian.PutUint16(pkt[4:], uint16(icmpv6Size+len(payload)))
	pkt[6], pkt[7] = nextHeaderICMP, 64
	copy(pkt[8:], of16(src))
	copy(pkt[24:], of16(dst))
	message := pkt[ipv6Size:]
	message[0] = echoRequest
	copy(message[icmpv6Size:], payload)
	// The checksum is over a header that is not sent (RFC 8200, section
	// 8.1) and over the message.
	var pseudo [40]byte
	copy(pseudo[0:16], of16(src))
	copy(pseudo[16:32], of16(dst))
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(message)))
	pseudo[39] = nextHeaderICMP
	binary.BigEndian.PutUint16(message[2:],
		^uint16(sum16(pseudo[:], sum16(message, 0))))
	return pkt
}

// sum16 is the sum of the 16-bit words of buf, as the internet checksum
// (RFC 1071) folds them: with initial as what was summed before.
func sum16(buf []byte, initial uint32) uint32 {
	v := initial
	for i := 0; i+1 < len(buf); i += 2 {
		v += uint32(binary.BigEndian.Uint16(buf[i:]))
	}
	if len(buf)%2 == 1 {
		v += uint32(buf[len(buf)-1]) << 8
	}
	for v>>16 != 0 {
		v = (v >> 16) + (v & 0xffff)
	}
	return v
}

// of16 is an address of IPv6 as its 16 bytes.
func of16(a netip.Addr) []byte {
	v := a.As16()
	return v[:]
}

// TestTwoMachinesWithTwoAddressesReachEachOtherInBothFamilies (R6-02):
// each machine has an address of IPv4 and one of IPv6. A packet passes in
// either family, each way; and a peer is still only the addresses it has:
// without the second address of the client, the hub takes no IPv6 packet
// from it.
func TestTwoMachinesWithTwoAddressesReachEachOtherInBothFamilies(t *testing.T) {
	const hubAddress6 = "fd00::1"
	p := newWirePairWith(t, func(hub, client *state.Config) {
		hub.SecondAddress = netip.MustParseAddr(hubAddress6)
		client.SecondAddress = netip.MustParseAddr("fd00::2")
		// The client knows its hub by both addresses too.
		client.Peers[0].SecondAddress = hub.SecondAddress
		// The tunnel has a network of each family, or no machine could
		// send to the address of a peer in it (R6, found on a machine).
		hub.Routes = append(slices.Clone(hub.Routes), netip.MustParsePrefix("fd00::/64"))
		client.Routes = append(slices.Clone(client.Routes), netip.MustParsePrefix("fd00::/64"))
		if err := hub.Validate(); err != nil {
			t.Fatalf("the config of the hub is not valid: %v", err)
		}
		if err := client.Validate(); err != nil {
			t.Fatalf("the config of the client is not valid: %v", err)
		}
	})
	ctx := context.Background()
	for _, tc := range []struct {
		te    *testEngine
		rules []string
	}{{p.hub, []string{"10.10.0.2", "fd00::2"}},
		{p.client, []string{hubAddress, hubAddress6}}} {
		for _, rule := range tc.rules {
			if err := tc.te.e.AddRule(ctx, api.ListAllow, rule); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The adapter of each got both addresses, and the status says both.
	for _, te := range []*testEngine{p.hub, p.client} {
		address4, address6 := te.net.applied[0].ByFamily()
		if address4.Addr().String() != te.e.Status().Address ||
			address6.Addr().String() != te.e.Status().Address6 {
			t.Errorf("on the %s the adapter got %s and %s, and the status says %s and %s; want the same two",
				te.e.Status().Role, address4, address6, te.e.Status().Address, te.e.Status().Address6)
		}
	}

	// Of IPv4, each way.
	p.bothDirections(t)

	// Of IPv6, each way.
	p.toHub = ping6(netip.MustParseAddr(hubAddress6), netip.MustParseAddr("fd00::2"))
	p.toClient = ping6(netip.MustParseAddr("fd00::2"), netip.MustParseAddr(hubAddress6))
	p.bothDirections(t)

	// A peer is still only the addresses it has. The hub has the client
	// again, without its second address: an IPv6 packet from the client
	// is not taken from it, although the lists of the hub would let it
	// pass.
	if err := p.hub.e.RemovePeer(ctx, p.client.e.Status().PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := p.hub.e.AddPeer(ctx, api.PeerConfig{
		PublicKey: p.client.e.Status().PublicKey, Address: "10.10.0.2"}); err != nil {
		t.Fatal(err)
	}
	// The hub forgot the session of the client, and a client only asks
	// for a new one when it starts: it restarts, as after a boot.
	if err := p.client.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.client.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	// Of IPv4 it passes, client to hub: the tunnel is up.
	p.toHub = ping(hubAddress, "10.10.0.2")
	p.send(t, true)
	p.comes(t, true)
	// Of IPv6 it does not.
	p.toHub = ping6(netip.MustParseAddr(hubAddress6), netip.MustParseAddr("fd00::2"))
	p.send(t, true)
	p.nothingComes(t)
}

// bothDirections sends a ping each way and wants it to come out at the
// other end.
func (p *wirePair) bothDirections(t *testing.T) {
	t.Helper()
	p.send(t, true)
	p.comes(t, true)
	p.send(t, false)
	p.comes(t, false)
}

// TestADeniedAddressIsNotReachedInEitherDirectionAndAnAllowedOneIs: two
// machines with the real transport (playbook, M3, "done when"). The lists
// are changed while the tunnel runs, and a change works at once.
func TestADeniedAddressIsNotReachedInEitherDirectionAndAnAllowedOneIs(t *testing.T) {
	p := newWirePair(t)
	ctx := context.Background()

	// A new installation: nothing is allowed, so nothing passes, in
	// either direction.
	p.send(t, true)
	p.send(t, false)
	p.nothingComes(t)

	// An allowed address can be reached: one rule on each machine, and
	// the tunnel passes from the next packet on.
	if err := p.hub.e.AddRule(ctx, api.ListAllow, "10.10.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := p.client.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatal(err)
	}
	p.bothDirections(t)
	waitFor(t, "the handshakes", func() bool {
		return len(p.hub.e.Status().Peers) == 1 &&
			p.hub.e.Status().Peers[0].LastHandshake != "" &&
			p.client.e.Status().Peers[0].LastHandshake != ""
	})

	// "conns" shows allowed and denied attempts, on both machines.
	for _, te := range []*testEngine{p.hub, p.client} {
		lines := connLines(te.e.Conns())
		allowed, denied := 0, 0
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "allow in icmp"):
				allowed++
			case strings.HasPrefix(line, "deny out icmp"):
				denied++
			}
		}
		if allowed != 1 || denied != 1 {
			t.Errorf("on the %s the connections are %v, want one allowed attempt that arrived and one denied that left",
				te.e.Status().Role, lines)
		}
	}

	// A denied address cannot be reached, in either direction: a denied
	// range around the allowed address, and deny wins.
	if err := p.hub.e.AddRule(ctx, api.ListDeny, "10.10.0.0/24"); err != nil {
		t.Fatal(err)
	}
	p.send(t, false) // the hub to the client: denied when it leaves the hub
	p.send(t, true)  // the client to the hub: denied when it arrives at the hub
	p.nothingComes(t)

	// The rule goes: it passes again, at once.
	if err := p.hub.e.RemoveRule(ctx, api.ListDeny, "10.10.0.0/24"); err != nil {
		t.Fatal(err)
	}
	p.bothDirections(t)
}

// TestTheListsAreThereAfterARestart: a rule is saved in config.json, and
// the filter of the next "up" is made with it (playbook, M3: "still there
// after a restart"). The client restarts here: it shakes hands again at
// once, where a hub that restarted has to wait for its clients.
func TestTheListsAreThereAfterARestart(t *testing.T) {
	p := newWirePair(t)
	ctx := context.Background()
	if err := p.hub.e.AddRule(ctx, api.ListAllow, "10.10.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := p.client.e.AddRule(ctx, api.ListAllow, hubAddress); err != nil {
		t.Fatal(err)
	}
	p.bothDirections(t)

	// The client denies its hub, and restarts: the adapter down and up,
	// as after a boot.
	if err := p.client.e.AddRule(ctx, api.ListDeny, hubAddress); err != nil {
		t.Fatal(err)
	}
	if err := p.client.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.client.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := p.client.e.Status().Filter; !slices.Equal(got.Allow, []string{"10.10.0.1/32"}) ||
		!slices.Equal(got.Deny, []string{"10.10.0.1/32"}) {
		t.Errorf("after the restart the status says %+v, want both lists as they were saved", got)
	}
	p.send(t, true)
	p.nothingComes(t)

	// The rule goes, and the tunnel passes again.
	if err := p.client.e.RemoveRule(ctx, api.ListDeny, hubAddress); err != nil {
		t.Fatal(err)
	}
	p.bothDirections(t)
}

// BenchmarkPacketsThroughTheTunnel is the work of a packet through the
// whole path: out of the adapter of the client, through the filter, through
// WireGuard, and into the adapter of the hub. Two engines with the real
// transport, on one machine. b.N is the number of packets, of 1400 bytes,
// with empty lists and the default allow.
//
// It is what M3 compares with M2: the same benchmark on the commit before
// the filter, and on this one, on the same machine.
func BenchmarkPacketsThroughTheTunnel(b *testing.B) {
	port := freeUDPPortB(b)
	hubCfg := hubConfig(false)
	hubCfg.Port = port
	hubCfg.Filter.Default = state.DefaultAllow
	hub := newWireEngine(b, hubCfg)
	ctx := context.Background()
	if err := hub.e.Up(ctx); err != nil {
		b.Fatal(err)
	}
	clientCfg := clientConfig(false)
	clientCfg.Filter.Default = state.DefaultAllow
	clientCfg.Peers[0].PublicKey = hub.e.Status().PublicKey
	clientCfg.Peers[0].Endpoint = fmt.Sprintf("127.0.0.1:%d", port)
	client := newWireEngine(b, clientCfg)
	if err := client.e.Up(ctx); err != nil {
		b.Fatal(err)
	}
	if err := hub.e.AddPeer(ctx, api.PeerConfig{
		PublicKey: client.e.Status().PublicKey, Address: "10.10.0.2"}); err != nil {
		b.Fatal(err)
	}
	packet := bigPing()
	// The tunnel has to shake hands first.
	client.tunnel().Outbound <- packet
	select {
	case <-hub.tunnel().Inbound:
	case <-time.After(10 * time.Second):
		b.Fatal("no packet came out of the tunnel")
	}

	const batch = 128 // packets in flight at once
	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	b.ResetTimer()
	for i := 0; i < b.N; i += batch {
		n := min(batch, b.N-i)
		for j := 0; j < n; j++ {
			select {
			case client.tunnel().Outbound <- packet:
			case <-time.After(5 * time.Second):
				b.Fatal("the adapter took no packet")
			}
		}
		for j := 0; j < n; j++ {
			select {
			case <-hub.tunnel().Inbound:
			case <-time.After(10 * time.Second):
				b.Fatal("no packet came out of the tunnel")
			}
		}
	}
}

// bigPing is an echo request of 1400 bytes from the client to the hub.
func bigPing() []byte {
	packet := tuntest.Ping(netip.MustParseAddr(hubAddress), netip.MustParseAddr("10.10.0.2"))
	return append(packet, make([]byte, 1400-len(packet))...)
}

// freeUDPPortB is freeUDPPort for a benchmark.
func freeUDPPortB(b *testing.B) int {
	b.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Skipf("this system gives no UDP socket to test with: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	return port
}
