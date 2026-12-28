package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun/tuntest"
)

// The flows of UDP that came to an open port, and the opening that they
// came by (ports.go; docs/design/M-Fixing.md, section 5.3).

// tuntapAddress is the address of tuntap in the network of the adapter,
// where the open ports are.
var tuntapAddress = netip.MustParseAddr("10.10.0.1")

// portsRig is an engine with the real stack and real sockets on the
// loopback. The programs that open ports are names alone: what they say is
// given to the engine as the manager gives it, and every port on the
// loopback is theirs.
func portsRig(t *testing.T) *testEngine {
	t.Helper()
	te := newRealEngine(t, downConfig())
	udpSockets(te)
	others := te.sockets
	te.sockets = func(o *forward.Options) {
		others(o)
		o.ListenPacket = func(network string, at *net.UDPAddr, _ netip.Addr) (net.PacketConn, error) {
			return net.ListenUDP(network, at)
		}
	}
	te.e.checkListener = func(string, uint64, string, uint16) (bool, error) { return true, nil }
	return te
}

// asks gives the engine a command of the instance, and wants "ok".
func asks(t *testing.T, te *testEngine, instance, text string) {
	t.Helper()
	got := te.e.control(cxmgr.Command{Instance: instance, May: []string{cxmgr.ControlPorts}, Text: text})
	if got != "ok" {
		t.Fatalf("%s: %q gave %q; want ok", instance, text, got)
	}
}

// exchange sends a datagram from the machine to the open port, waits for the
// answer, and gives the port that the program saw it come from: a flow has
// one for as long as it lives.
func exchange(t *testing.T, adapter *tuntest.ChannelTUN, srcPort, port uint16,
	want string, from chan uint16) uint16 {
	t.Helper()
	adapter.Outbound <- udpTo(tuntapAddress, me, srcPort, port, []byte("hi"))
	got, ok := readUDPReply(t, adapter, tuntapAddress, port, srcPort, 5*time.Second)
	if !ok || string(got) != want+"hi" {
		t.Fatalf("port %d answered %q (%v); want %q", port, got, ok, want+"hi")
	}
	return <-from
}

// openFlows is how many flows of UDP of the port the engine has.
func openFlows(te *testEngine, port uint16) int {
	te.e.decidedMu.Lock()
	defer te.e.decidedMu.Unlock()
	n := 0
	for _, one := range te.e.decided {
		if one.q.Proto == forward.ProtoUDP && one.q.DstPort == port {
			n++
		}
	}
	return n
}

// TestTheFlowsOfAnOpenPortEndWithIt: the program closes its port, or its
// process ends. The flows that came to the port end with it, at once, and
// not when the next datagram crosses; those of another port of the same
// program go on until their own ends (R-Fixing-17).
func TestTheFlowsOfAnOpenPortEndWithIt(t *testing.T) {
	own, _, from, done := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "one:")
	defer done()
	te := portsRig(t)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	asks(t, te, "one", fmt.Sprintf("port open udp 8081 %d", own))
	asks(t, te, "one", fmt.Sprintf("port open udp 8082 %d", own))
	exchange(t, te.adapter(), 45001, 8081, "one:", from)
	exchange(t, te.adapter(), 45002, 8082, "one:", from)

	asks(t, te, "one", "port close udp 8081")
	waitFor(t, "the flow of the closed port to end", func() bool { return openFlows(te, 8081) == 0 })
	if got := openFlows(te, 8082); got != 1 {
		t.Errorf("the other port has %d flows; want the one it had", got)
	}
	// What the manager says when a process ended.
	te.e.closeInstancePorts("one", 0)
	waitFor(t, "the flow of the ended process to end", func() bool { return openFlows(te, 8082) == 0 })
}

// TestADatagramToAClosedPortIsNotSaidToPass: the entry that the open port made
// says "deny" once a datagram of the same source finds the port closed, and
// "allow" again when it is open again (R-Fixing-34). A source that comes to the
// closed port alone has no entry.
func TestADatagramToAClosedPortIsNotSaidToPass(t *testing.T) {
	own, _, from, done := startEchoUDP(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, "one:")
	defer done()
	te := portsRig(t)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	verdict := func(srcPort uint16) string {
		for _, c := range te.e.Conns() {
			if c.SrcPort == srcPort {
				return c.Verdict + " by " + c.By
			}
		}
		return "none"
	}
	open := fmt.Sprintf("port open udp 8081 %d", own)
	asks(t, te, "one", open)
	exchange(t, te.adapter(), 45001, 8081, "one:", from)
	if got := verdict(45001); got != "allow by one" {
		t.Errorf("while the port is open its entry says %q; want that one allowed it", got)
	}
	asks(t, te, "one", "port close udp 8081")
	waitFor(t, "the flow of the closed port to end", func() bool { return openFlows(te, 8081) == 0 })
	for _, srcPort := range []uint16{45009, 45001} {
		te.adapter().Outbound <- udpTo(tuntapAddress, me, srcPort, 8081, []byte("hi"))
	}
	waitFor(t, "the entry to say that nothing passes", func() bool { return verdict(45001) == "deny by one" })
	if got := verdict(45009); got != "none" {
		t.Errorf("who came to the closed port alone has the entry %q; want none", got)
	}
	asks(t, te, "one", open)
	exchange(t, te.adapter(), 45001, 8081, "one:", from)
	if got := verdict(45001); got != "allow by one" {
		t.Errorf("after the port was opened again its entry says %q; want that one allowed it", got)
	}
}

// betweenStack is the stack, with a moment of the test between the closing
// of a port in the engine and the end of its flows.
type betweenStack struct {
	*adapterStack
	between func()
}

func (b *betweenStack) ForgetUDPPort(opening uint64) {
	if b.between != nil {
		b.between()
	}
	b.adapterStack.ForgetUDPPort(opening)
}

// TestTheNextOpeningOfAPortKeepsItsFlows: an instance closes its port, and
// another opens the same one before the flows of the first were ended. The
// flow that came to the second goes on (R-Fixing-22).
func TestTheNextOpeningOfAPortKeepsItsFlows(t *testing.T) {
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	ownOne, _, fromOne, doneOne := startEchoUDP(t, "udp4", loopback, "one:")
	defer doneOne()
	ownTwo, _, fromTwo, doneTwo := startEchoUDP(t, "udp4", loopback, "two:")
	defer doneTwo()
	te := portsRig(t)
	var between *betweenStack
	te.e.opts.Stack = func(tunnel uint64, o forward.Options) (Stack, error) {
		st, err := te.makeStack(tunnel, o)
		if err != nil {
			return nil, err
		}
		between = &betweenStack{adapterStack: st.(*adapterStack)}
		return between, nil
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	asks(t, te, "one", fmt.Sprintf("port open udp 8081 %d", ownOne))
	exchange(t, te.adapter(), 45001, 8081, "one:", fromOne)

	var first uint16
	between.between = func() {
		asks(t, te, "two", fmt.Sprintf("port open udp 8081 %d", ownTwo))
		first = exchange(t, te.adapter(), 45002, 8081, "two:", fromTwo)
	}
	asks(t, te, "one", "port close udp 8081")

	waitFor(t, "the flow of the first opening alone to end", func() bool { return openFlows(te, 8081) == 1 })
	if again := exchange(t, te.adapter(), 45002, 8081, "two:", fromTwo); again != first {
		t.Errorf("the program saw the flow come from port %d, and then from %d; want one flow that goes on",
			first, again)
	}
}

// TestAPortThatClosedAsTheFlowCame: the port closes after the engine
// answered, and before the stack knows the flow by its opening. Nothing ends
// the flow from outside then; it finds that its opening is gone (R-Fixing-22).
func TestAPortThatClosedAsTheFlowCame(t *testing.T) {
	te := portsRig(t)
	asks(t, te, "one", "port open udp 8081 9")
	q := forward.Question{ID: 1, Proto: forward.ProtoUDP, Src: me, SrcPort: 45001,
		Dst: tuntapAddress, DstPort: 8081}
	first := te.e.openPort(q)
	if first.Action != forward.ActionProcess || first.VerifyListener == nil || !first.VerifyListener() {
		t.Fatalf("the open port answered %+v; want its program", first)
	}
	asks(t, te, "one", "port close udp 8081")
	if first.VerifyListener() {
		t.Error("the port is closed, and the flow that came to it may go on")
	}
	asks(t, te, "one", "port open udp 8081 9")
	second := te.e.openPort(q)
	if first.VerifyListener() || !second.VerifyListener() || first.Opening == second.Opening {
		t.Errorf("after it was opened again: the first flow may go on %v, the second %v, the openings are %d and %d; "+
			"want false, true, and two", first.VerifyListener(), second.VerifyListener(), first.Opening, second.Opening)
	}
}
