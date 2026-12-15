package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun/tuntest"
)

// What a rule of the deny list drops, with the real stack and a program that
// decides (docs/design/M-Fixing.md, section 4.6): it is in "conns", and
// nobody is asked of it.

// countedConns is the table as lines: theConns, with the type of a ping and
// the packets.
func countedConns(te *testEngine) []string {
	lines := theConns(te)
	for n, c := range te.e.Conns() {
		lines[n] = fmt.Sprintf("%s %s by %s, %d packets", c.Verdict, c.Direction, lines[n], c.Packets)
		if c.ICMP != "" {
			lines[n] += ", " + c.ICMP
		}
	}
	slices.Sort(lines)
	return lines
}

// comesOut fails when a packet comes out of the adapter in a while.
func comesOut(t *testing.T, adapter *tuntest.ChannelTUN) {
	t.Helper()
	select {
	case got := <-adapter.Inbound:
		t.Errorf("a packet came out of the adapter: % x", got)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestWhatTheDenyListDropsIsInConns: a connection of TCP, one of UDP and a
// ping to an address that the deny list names each have one entry, with every
// packet that was dropped. The program that decides is asked of none, and no
// socket is made. What the stack does not carry has no entry, also when a
// rule names it.
func TestWhatTheDenyListDropsIsInConns(t *testing.T) {
	denied, other := netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("203.0.113.6")
	te, tree := deciderThatWaits(t, 5000)
	te.mu.Lock()
	others := te.sockets
	te.sockets = func(o *forward.Options) {
		others(o)
		o.ListenPacket = func(_ string, _ *net.UDPAddr, to netip.Addr) (net.PacketConn, error) {
			t.Errorf("a socket was asked for, to %s", to)
			return nil, net.ErrClosed
		}
	}
	te.mu.Unlock()
	ctx := context.Background()
	for _, rule := range []string{denied.String(), "224.0.0.0/4", "255.255.255.255", "198.51.100.255"} {
		if err := te.e.AddRule(ctx, api.ListDeny, rule); err != nil {
			t.Fatal(err)
		}
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	for range 3 { // Windows sends a SYN again that nobody answers
		adapter.Outbound <- segment(me, denied, 40000, 80, 1000, 0, 0x02, nil)
	}
	for seq := range uint16(2) {
		adapter.Outbound <- udpTo(denied, me, 40001, 53, []byte("question"))
		adapter.Outbound <- echoOfMachine(me, denied, 0x1234, seq)
	}
	for _, all := range []string{"224.0.0.251", "255.255.255.255", "198.51.100.255"} {
		adapter.Outbound <- udpTo(netip.MustParseAddr(all), me, 5353, 5353, []byte("who is there"))
	}
	comesOut(t, adapter)
	want := []string{
		"deny out by deny icmp 10.10.0.2:0 to 203.0.113.5:0, 2 packets, echo request",
		"deny out by deny tcp 10.10.0.2:40000 to 203.0.113.5:80, 3 packets",
		"deny out by deny udp 10.10.0.2:40001 to 203.0.113.5:53, 2 packets",
	}
	if got := countedConns(te); !slices.Equal(got, want) {
		t.Errorf("the table is\n got %q\nwant %q", got, want)
	}
	// The first question of all is of the connection that no rule names.
	adapter.Outbound <- udpTo(other, me, 40002, 53, []byte("question"))
	line := tree.expectStdin(t, "ask ", 5*time.Second)
	if !strings.HasPrefix(line, "ask 1 ") || !strings.Contains(line, other.String()) {
		t.Errorf("the first question is %q; want that of %s", line, other)
	}
}

// TestAProgramIsToldOfWhatTheDenyListDrops: the events of the kind "conns"
// say "open" of a connection that the deny list drops, once, and "close"
// when its entry is gone, as of every other. The word of the verdict is
// "deny".
func TestAProgramIsToldOfWhatTheDenyListDrops(t *testing.T) {
	denied := netip.MustParseAddr("203.0.113.5")
	te := portsRig(t)
	ctx := context.Background()
	if err := te.e.AddRule(ctx, api.ListDeny, denied.String()+" tcp 80"); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	seen := te.e.look(allKinds)
	told := func(what string, want ...string) {
		t.Helper()
		now := te.e.look(allKinds)
		_, changes := eventLines(seen, now)
		seen = now
		if got := linesOf(changes); !slices.Equal(got, want) {
			t.Errorf("%s a program reads\n %q\nwant\n %q", what, got, want)
		}
	}
	syn := func() {
		te.adapter().Outbound <- segment(me, denied, 40000, 80, 1000, 0, 0x02, nil)
		comesOut(t, te.adapter())
	}
	syn()
	told("at the first SYN", "conns: event conn open deny out tcp 10.10.0.2 40000 203.0.113.5 80")
	syn()
	told("at the second SYN")
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	told("when the table is gone", "tunnel: event tunnel down",
		"conns: event conn close deny out tcp 10.10.0.2 40000 203.0.113.5 80")
}

// TestARuleThatClosesAnOpenConnectionLeavesOneEntry: datagrams of an open
// flow go on while the rule comes that names it. Whatever the filter drops
// before the engine has closed the flow, the connection has one entry at the
// end, denied by the deny list, and the events say the change of it once.
func TestARuleThatClosesAnOpenConnectionLeavesOneEntry(t *testing.T) {
	web := netip.MustParseAddr("203.0.113.5")
	cfg := downConfig()
	cfg.Filter.Default = state.DefaultAllow
	te := newRealEngine(t, cfg)
	sock := udpSockets(te)
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	adapter := te.adapter()
	datagram := udpTo(web, me, 40001, 53, []byte("question"))
	adapter.Outbound <- datagram
	askedOn(t, sock)
	before := te.e.look(allKinds)

	stop, stopped, crossed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(crossed)
		for {
			select {
			case <-sock.sent:
			case <-stopped:
				return
			}
		}
	}()
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case adapter.Outbound <- datagram:
			}
		}
	}()
	if err := te.e.AddRule(ctx, api.ListDeny, web.String()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the flow to end", func() bool { return openFlows(te, 53) == 0 })
	close(stop)
	<-stopped
	<-crossed
	lines := theConns(te)
	if want := []string{"deny udp 10.10.0.2:40001 to 203.0.113.5:53"}; !slices.Equal(lines, want) {
		t.Errorf("the table is\n got %q\nwant %q", lines, want)
	}
	_, changes := eventLines(before, te.e.look(allKinds))
	want := []string{
		"conns: event conn close default out udp 10.10.0.2 40001 203.0.113.5 53",
		"conns: event conn open deny out udp 10.10.0.2 40001 203.0.113.5 53",
	}
	if got := linesOf(changes); !slices.Equal(got, want) {
		t.Errorf("a program reads\n %q\nwant\n %q", got, want)
	}
}
