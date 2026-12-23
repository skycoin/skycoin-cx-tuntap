//go:build darwin

package filter

import (
	"bytes"
	"errors"
	"log"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// What the machine sends to its own address on the adapter goes back into
// the adapter before the lists see it (loop_darwin.go). The adapter is
// pipeDev, whose Write keeps what went back.

// wentBack says whether what Write wrote is those packets, as they were:
// each in a buffer that ends with it (pipeDev keeps what follows the
// offset of the write).
func wentBack(wrote [][]byte, pkts ...[]byte) bool {
	return samePackets(wrote, pkts)
}

// toOwn are three packets of the machine to its own address on the adapter
// (here): a ping, a segment of TCP of a connection to itself, and one from
// another address of the machine.
var toOwn = [][]byte{
	ping(here, here),
	ip4(here, here, protoTCP, tcp(51000, 7007)),
	ip4("192.168.71.127", here, protoUDP, udp(51000, 53, 0)),
}

// TestWhatGoesToTheMachinesOwnAddressGoesBack: the lists would drop it, and
// are not asked. It goes back into the adapter as it was, the table says
// nothing of it, and the packet after it is passed on.
func TestWhatGoesToTheMachinesOwnAddressGoesBack(t *testing.T) {
	// The lists deny the machine's own address: asked, they would drop them.
	d, inner := newFilter(t, 1, Rules{Default: Allow, Deny: rules(here, "192.168.71.0/24")})
	d.LoopBack([]netip.Addr{addr(here)})
	onward := tcp4() // to the other end of the adapter
	inner.give(toOwn[0], toOwn[1], toOwn[2], onward)
	if got := readOnce(t, d, 1); !samePackets(got, [][]byte{onward}) {
		t.Errorf("the packets that passed are %s; want %s alone", said(got), said([][]byte{onward}))
	}
	if wrote := inner.wrote(); !wentBack(wrote, toOwn...) {
		t.Errorf("what went back into the adapter is %d packets, %s; want the three to the machine's own "+
			"address, as they were", len(wrote), said(wrote))
	}
	for _, c := range d.Conns() {
		if c.Dst == addr(here) {
			t.Errorf("the table says of a packet to the machine's own address %+v; want nothing of it: "+
				"the connection stays on the machine", c)
		}
	}
}

// TestWhatGoesToAnotherAddressPasses: the address of tuntap in the network
// of the adapter, and another machine there, pass as before. The address of
// the machine of IPv6 goes back like the one of IPv4.
func TestWhatGoesToAnotherAddressPasses(t *testing.T) {
	d, inner := newFilter(t, 1, Rules{Default: Allow})
	d.LoopBack([]netip.Addr{addr(here), addr(src6)})
	own6 := ip6(src6, src6, protoTCP, tcp(51000, 7007))
	others := [][]byte{ping(there, here), tcp4(), udp6()}
	inner.give(append([][]byte{own6}, others...)...)
	for _, want := range others {
		if got := readOnce(t, d, 1); !samePackets(got, [][]byte{want}) {
			t.Errorf("the packets that passed are %s; want %s", said(got), said([][]byte{want}))
		}
	}
	if wrote := inner.wrote(); !wentBack(wrote, own6) {
		t.Errorf("what went back into the adapter is %s; want the one to the machine's own address of IPv6",
			said(wrote))
	}
}

// TestNothingGoesBackWhileNoAddressWasNamed: LoopBack is what turns it on.
// Until then a packet to the machine's own address is one like any other.
func TestNothingGoesBackWhileNoAddressWasNamed(t *testing.T) {
	d, inner := newFilter(t, 2, Rules{Default: Allow})
	inner.give(toOwn[0], toOwn[1])
	if got := readOnce(t, d, 2); !samePackets(got, toOwn[:2]) {
		t.Errorf("the packets that passed are %s; want %s", said(got), said(toOwn[:2]))
	}
	if wrote := inner.wrote(); len(wrote) != 0 {
		t.Errorf("%s went back into the adapter; want nothing", said(wrote))
	}
}

// TestAReadOfOwnPacketsAloneWaitsForTheNext: when every packet of a read
// went back, the read does not end: it waits for what comes next.
func TestAReadOfOwnPacketsAloneWaitsForTheNext(t *testing.T) {
	d, inner := newFilter(t, 1, Rules{Default: Allow})
	d.LoopBack([]netip.Addr{addr(here)})
	inner.give(toOwn[0], toOwn[1])
	type answer struct {
		got [][]byte
		err error
	}
	answers := make(chan answer, 1)
	go func() {
		bufs, sizes := make([][]byte, 1), make([]int, 1)
		bufs[0] = make([]byte, bufferSize)
		n, err := d.Read(bufs, sizes, readOffset)
		a := answer{err: err}
		for i := 0; i < n; i++ {
			a.got = append(a.got, bytes.Clone(bufs[i][readOffset:readOffset+sizes[i]]))
		}
		answers <- a
	}()
	// While nothing else comes, the read waits; the two went back.
	select {
	case a := <-answers:
		t.Fatalf("the read ended with %s, %v while only what goes back came", said(a.got), a.err)
	case <-time.After(100 * time.Millisecond):
	}
	if wrote := inner.wrote(); !wentBack(wrote, toOwn[0], toOwn[1]) {
		t.Errorf("what went back into the adapter is %s; want the two to the machine's own address", said(wrote))
	}
	onward := tcp4()
	inner.give(onward)
	select {
	case a := <-answers:
		if a.err != nil || !samePackets(a.got, [][]byte{onward}) {
			t.Errorf("the read gave %s, %v; want %s alone", said(a.got), a.err, said([][]byte{onward}))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read did not end after a packet came")
	}
}

// TestWhenItCannotGoBackThePacketAloneIsLost: the packets after it pass,
// the read says no error, for an error of it ends the adapter; and the log
// says it, once.
func TestWhenItCannotGoBackThePacketAloneIsLost(t *testing.T) {
	var said strings.Builder
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	d, inner := newFilter(t, 1, Rules{Default: Allow})
	d.LoopBack([]netip.Addr{addr(here)})
	inner.mu.Lock()
	inner.writeErr = errors.New("no buffer space available")
	inner.mu.Unlock()
	onward := tcp4()
	inner.give(toOwn[0], toOwn[1], onward)
	if got := readOnce(t, d, 1); !samePackets(got, [][]byte{onward}) {
		t.Errorf("after two packets that could not go back the read gave %d packets; want the one after them", len(got))
	}
	if n := strings.Count(said.String(), "no buffer space available"); n != 1 {
		t.Errorf("the log says it %d times; want once:\n%s", n, said.String())
	}
}

// TestInABatchTheOthersMoveUp: with batches, what stays moves up into the
// places of what went back, in the buffers of the caller.
func TestInABatchTheOthersMoveUp(t *testing.T) {
	inner := newPipe(2, 64)
	d, err := New(inner, Rules{Default: Allow})
	if err != nil {
		t.Fatal(err)
	}
	d.LoopBack([]netip.Addr{addr(here)})
	// The first read gets two that go back, and reads on: the next two pass.
	inner.give(toOwn[0], toOwn[1], tcp4(), udp6())
	got := readOnce(t, d, 2)
	if !samePackets(got, [][]byte{tcp4(), udp6()}) {
		t.Errorf("the packets that passed are %s; want the two that were not to the machine's own address",
			said(got))
	}
	if wrote := inner.wrote(); !wentBack(wrote, toOwn[0], toOwn[1]) {
		t.Errorf("what went back into the adapter is %s; want the two to the machine's own address", said(wrote))
	}
	// One that goes back before one that stays, in one read: the one that
	// stays is the first then.
	inner.give(ping(here, here), tcp4())
	if got := readOnce(t, d, 2); !samePackets(got, [][]byte{tcp4()}) {
		t.Errorf("the packets that passed are %s; want the TCP segment alone, first", said(got))
	}
	// And one that goes back after one that stays.
	inner.give(udp6(), ping(here, here))
	if got := readOnce(t, d, 2); !samePackets(got, [][]byte{udp6()}) {
		t.Errorf("the packets that passed are %s; want the datagram alone", said(got))
	}
}

// TestDestinationReadsTheAddressOfEitherFamily.
func TestDestinationReadsTheAddressOfEitherFamily(t *testing.T) {
	for _, c := range []struct {
		packet []byte
		want   string
	}{
		{tcp4(), dst4},
		{udp6(), dst6},
		{ip4(src4, here, protoTCP, tcp(1, 2)), here},
		{[]byte("not IP at all, and longer than a header"), "invalid IP"},
		{tcp4()[:16], "invalid IP"},
	} {
		if got := destination(c.packet).String(); got != c.want {
			t.Errorf("the destination of %x is %q; want %q", c.packet, got, c.want)
		}
	}
}
