package engine

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
)

// Whose port it is, asked of Windows itself, for a program in the job of its
// instance (owner.go; docs/design/M-Fixing.md, sections 5.1 and 5.3).

// realPort has the process of the instance open a port of UDP on the
// loopback, and lets Windows say whose it is.
func realPort(t testing.TB, te *testEngine, tree *scriptedTree) uint16 {
	t.Helper()
	tree.mu.Lock()
	tree.onListen = tree.Tree.(cxmgr.PortOwner).OwnsListener
	tree.mu.Unlock()
	te.e.checkListener = nil
	tree.say("__UDP__")
	var own uint16
	if _, err := fmt.Sscanf(tree.expectStdin(t, "UDP ", 15*time.Second), "UDP %d", &own); err != nil {
		t.Fatal(err)
	}
	return own
}

// TestAFlowEndsWithItsProcessOnWindows: a flow that was answered with
// "process" goes to the port of the program and comes back. The instance is
// stopped, and the flow has ended.
func TestAFlowEndsWithItsProcessOnWindows(t *testing.T) {
	te, sys, _ := processRig(t)
	tree := sys.latest("proc")
	own := realPort(t, te, tree)
	givenFlow(t, te, tree, 42001, own)
	for range 20 {
		te.adapter().Outbound <- udpTo(processWeb, me, 42001, 5353, []byte("hi"))
		if got, ok := readUDPReply(t, te.adapter(), processWeb, 5353, 42001, 5*time.Second); !ok || string(got) != "one:hi" {
			t.Fatalf("the program answered %q (%v); want one:hi", got, ok)
		}
	}
	if _, err := te.e.CXStop("proc"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the flow to end", func() bool { return openFlows(te, 5353) == 0 })
}

// BenchmarkWhosePortForADatagram is what the look at the owner of a port
// costs a datagram that crosses to or from a program: "asked each time" is
// the look that asks Windows, which what makes a flow takes, and "a datagram"
// the one that a datagram takes. "busy" is a machine with a thousand more
// sockets in the table that Windows gives.
func BenchmarkWhosePortForADatagram(b *testing.B) {
	te, sys, _ := processRig(b)
	own := realPort(b, te, sys.latest("proc"))
	var procID uint64
	for id := range uint64(100) {
		if te.e.cx.IsProcess("proc", id) {
			procID = id
		}
	}
	if got := te.e.control(cxmgr.Command{Instance: "proc", ProcID: procID,
		May: []string{cxmgr.ControlPorts}, Text: fmt.Sprintf("port open udp 8081 %d", own)}); got != "ok" {
		b.Fatalf("the port was not opened: %q", got)
	}
	answer := te.e.openPort(forward.Question{ID: 1, Proto: forward.ProtoUDP, Src: me,
		SrcPort: 45001, Dst: tuntapAddress, DstPort: 8081})
	if answer.VerifyListener == nil || answer.VerifyDatagram == nil {
		b.Fatalf("the open port answered %+v; want its program", answer)
	}
	looks := func(name string) {
		for _, one := range []struct {
			name string
			look func() bool
		}{{"asked each time", answer.VerifyListener}, {"a datagram", answer.VerifyDatagram}} {
			b.Run(one.name+name, func(b *testing.B) {
				for b.Loop() {
					if !one.look() {
						b.Fatal("the port of the program is not its own")
					}
				}
			})
		}
	}
	looks("")
	for range 1000 {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		defer c.Close()
	}
	looks(", busy")
}
