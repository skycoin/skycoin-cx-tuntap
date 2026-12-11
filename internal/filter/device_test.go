package filter

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	wgdevice "golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// The tests of the filter around an adapter. The adapter is pipeDev: what
// the channel adapter of WireGuard does, and with batches.

// Where WireGuard puts a packet in the buffer it gives the adapter: for
// Read, after the header of the transport message; for Write, at the
// start of the content.
const (
	readOffset   = wgdevice.MessageTransportHeaderSize
	writeOffset  = wgdevice.MessageTransportOffsetContent
	bufferSize   = readOffset + 1500
	hub, client  = "10.10.0.1", "10.10.0.2"
	otherMachine = "10.10.0.3"
)

// pipeDev is an adapter of the tests. Read gives the packets it was
// given, up to batch at a time, as the system gives them to a tunnel.
// Write keeps what it wrote. It is safe for use from more than one
// goroutine, as the adapters of package tun are.
type pipeDev struct {
	batch  int
	in     chan []byte
	events chan tun.Event
	// again, when it is set, is the packet every Read gives: for a
	// benchmark. drop makes Write keep nothing, for the same reason.
	// shortBy makes Read say of every packet that it is that much
	// shorter than what it copied into the buffer.
	again   []byte
	drop    bool
	shortBy int

	mu      sync.Mutex
	out     [][]byte // what Write wrote, without the room in front
	closed  bool
	readErr error // what every Read gives after its packets
	reads   int   // how many Reads came
}

func newPipe(batch int, room int) *pipeDev {
	return &pipeDev{batch: batch, in: make(chan []byte, room),
		events: make(chan tun.Event, 1)}
}

func (d *pipeDev) File() *os.File           { return nil }
func (d *pipeDev) Events() <-chan tun.Event { return d.events }
func (d *pipeDev) BatchSize() int           { return d.batch }
func (d *pipeDev) MTU() (int, error)        { return 1420, nil }
func (d *pipeDev) Name() (string, error)    { return "pipe0", nil }

func (d *pipeDev) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	d.mu.Lock()
	closed, err := d.closed, d.readErr
	d.reads++
	d.mu.Unlock()
	if closed {
		return 0, os.ErrClosed
	}
	if d.again != nil {
		sizes[0] = copy(bufs[0][offset:], d.again)
		return 1, nil
	}
	pkt, ok := <-d.in
	if !ok {
		return 0, os.ErrClosed
	}
	for n := 0; ; {
		sizes[n] = copy(bufs[n][offset:], pkt) - d.shortBy
		n++
		if n == d.batch {
			return n, err
		}
		select {
		case pkt = <-d.in:
		default:
			return n, err
		}
	}
}

func (d *pipeDev) Write(bufs [][]byte, offset int) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, os.ErrClosed
	}
	if !d.drop {
		for _, buf := range bufs {
			d.out = append(d.out, bytes.Clone(buf[offset:]))
		}
	}
	return len(bufs), nil
}

func (d *pipeDev) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	close(d.events)
	return nil
}

// give queues packets for the next Reads, as the system gives them to
// the tunnel.
func (d *pipeDev) give(pkts ...[]byte) {
	for _, pkt := range pkts {
		d.in <- pkt
	}
}

// wrote is what Write wrote since it was asked last.
func (d *pipeDev) wrote() [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.out
	d.out = nil
	return out
}

func (d *pipeDev) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

// newFilter is the filter around a new adapter, with rules.
func newFilter(t *testing.T, batch int, rules Rules) (*Device, *pipeDev) {
	t.Helper()
	inner := newPipe(batch, 64)
	d, err := New(inner, rules)
	if err != nil {
		t.Fatal(err)
	}
	return d, inner
}

// readOnce reads once from the filter, as WireGuard does: into buffers
// with the room in front that it leaves. It gives the packets that
// passed.
func readOnce(t *testing.T, d *Device, batch int) [][]byte {
	t.Helper()
	bufs, sizes := make([][]byte, batch), make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, bufferSize)
	}
	n, err := d.Read(bufs, sizes, readOffset)
	if err != nil {
		t.Fatalf("Read gave %v", err)
	}
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, bytes.Clone(bufs[i][readOffset:readOffset+sizes[i]]))
	}
	return out
}

// writeOnce writes packets to the filter, as WireGuard does: each in a
// buffer with the room in front that it leaves.
func writeOnce(t *testing.T, d *Device, pkts ...[]byte) int {
	t.Helper()
	bufs := make([][]byte, 0, len(pkts))
	for _, pkt := range pkts {
		buf := make([]byte, writeOffset+len(pkt))
		copy(buf[writeOffset:], pkt)
		bufs = append(bufs, buf)
	}
	n, err := d.Write(bufs, writeOffset)
	if err != nil {
		t.Fatalf("Write gave %v", err)
	}
	return n
}

// samePackets says whether the two lists hold the same packets.
func samePackets(got, want [][]byte) bool {
	return slices.EqualFunc(got, want, bytes.Equal)
}

// said is the packets as text: "protocol source -> destination".
func said(pkts [][]byte) []string {
	out := make([]string, 0, len(pkts))
	for _, pkt := range pkts {
		var p Packet
		if err := p.Parse(pkt); err != nil {
			out = append(out, fmt.Sprintf("not IP: %x", pkt))
			continue
		}
		out = append(out, fmt.Sprintf("%s %s -> %s", ProtocolName(p.Proto), p.Src, p.Dst))
	}
	return out
}

var allowTheHub = Rules{Allow: rules(hub)}

// TestTheFilterPassesWhatTheListsAllowInBothDirections: a packet to an
// allowed address leaves, one to another does not; a packet from an
// allowed address arrives, one from another does not. The address that is
// matched is the one at the other end (docs/design, section 3).
func TestTheFilterPassesWhatTheListsAllowInBothDirections(t *testing.T) {
	d, inner := newFilter(t, 1, allowTheHub)

	// Leaving: the destination is matched.
	toHub := ping(hub, client)
	toOther := ping(otherMachine, client)
	inner.give(toHub, toOther)
	if got := readOnce(t, d, 1); !samePackets(got, [][]byte{toHub}) {
		t.Errorf("of two packets leaving, one to the allowed address and one to another, passed %v", said(got))
	}
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Errorf("a packet to an address that is not allowed left: %v", said(got))
	}

	// Arriving: the source is matched.
	fromHub := ping(client, hub)
	fromOther := ping(client, otherMachine)
	if n := writeOnce(t, d, fromHub, fromOther); n != 1 {
		t.Errorf("Write said %d of two packets written, want 1", n)
	}
	if got := inner.wrote(); !samePackets(got, [][]byte{fromHub}) {
		t.Errorf("of two packets arriving, one from the allowed address and one from another, the adapter got %v", said(got))
	}

	// What came and went is in the table, each direction its own entry:
	// the two that arrived are the newest, and in the order a batch
	// gives them, the last of the batch first.
	want := []string{
		"deny in icmp 10.10.0.3 -> 10.10.0.2 type 8 code 0 1 pkts 28 B",
		"allow in icmp 10.10.0.1 -> 10.10.0.2 type 8 code 0 1 pkts 28 B",
		"deny out icmp 10.10.0.2 -> 10.10.0.3 type 8 code 0 1 pkts 28 B",
		"allow out icmp 10.10.0.2 -> 10.10.0.1 type 8 code 0 1 pkts 28 B",
	}
	if got := connLines(d.Conns()); !slices.Equal(got, want) {
		t.Errorf("the table is\n got %v\nwant %v", got, want)
	}
}

// connLines is what the table says, one entry per line.
func connLines(conns []Conn) []string {
	out := make([]string, 0, len(conns))
	for _, c := range conns {
		line := fmt.Sprintf("%v %v %s %s -> %s", c.Verdict, c.Direction,
			ProtocolName(c.Proto), c.Src, c.Dst)
		if c.SrcPort != 0 || c.DstPort != 0 {
			line += fmt.Sprintf(" %d -> %d", c.SrcPort, c.DstPort)
		}
		if c.ICMPType != 0 || c.ICMPCode != 0 {
			line += fmt.Sprintf(" type %d code %d", c.ICMPType, c.ICMPCode)
		}
		if c.Fragment {
			line += " fragment"
		}
		out = append(out, fmt.Sprintf("%s %d pkts %d B", line, c.Packets, c.Bytes))
	}
	return out
}

// TestADeniedClientIsForwardedNothing (S6-05): a packet that a hub
// forwards is asked of the lists at both of its ends. A client whose
// address is in the deny list gets nothing through the hub, to the
// internet or back from it, and what it tried is in the table as denied.
// At the client's end only a deny counts: with the default "deny", a
// client is forwarded what its packets may reach, though its own address
// is in no allow list.
func TestADeniedClientIsForwardedNothing(t *testing.T) {
	const web, elsewhere = "203.0.113.5", "203.0.113.6"
	d, _ := newFilter(t, 1, Rules{Default: Deny, Allow: rules("0.0.0.0/0"), Deny: rules(client)})
	defer d.Close()
	for _, c := range []struct {
		name   string
		packet []byte
		dir    Direction
		want   bool
	}{
		{"of the denied client, going out", ping(web, client), Out, false},
		{"to the denied client, coming back", ping(client, web), In, false},
		{"of another client, going out", ping(web, otherMachine), Out, true},
		{"to another client, coming back", ping(otherMachine, web), In, true},
	} {
		if got := d.Forwarded(c.packet, c.dir); got != c.want {
			t.Errorf("Forwarded said %v of the packet %s; want %v", got, c.name, c.want)
		}
	}
	want := []string{
		"allow in icmp 203.0.113.5 -> 10.10.0.3 type 8 code 0 1 pkts 28 B",
		"allow out icmp 10.10.0.3 -> 203.0.113.5 type 8 code 0 1 pkts 28 B",
		"deny in icmp 203.0.113.5 -> 10.10.0.2 type 8 code 0 1 pkts 28 B",
		"deny out icmp 10.10.0.2 -> 203.0.113.5 type 8 code 0 1 pkts 28 B",
	}
	if got := connLines(d.Conns()); !slices.Equal(got, want) {
		t.Errorf("the table is\n got %v\nwant %v", got, want)
	}

	// A deny of a network of the tunnel denies its clients too, and with
	// the default "allow" as with "deny".
	for _, r := range []Rules{
		{Default: Deny, Allow: rules("0.0.0.0/0"), Deny: rules("10.10.0.0/24")},
		{Default: Allow, Deny: rules(client)},
	} {
		d.SetRules(r)
		if d.Forwarded(ping(web, client), Out) || d.Forwarded(ping(client, web), In) {
			t.Errorf("a denied client is forwarded with %v; want nothing", r)
		}
	}

	// Only what may be reached is asked of the allow list: the client's
	// address is in none, and what goes to the one address allowed passes.
	d.SetRules(Rules{Default: Deny, Allow: rules(web)})
	if !d.Forwarded(ping(web, client), Out) || !d.Forwarded(ping(client, web), In) {
		t.Errorf("a client that is not denied is forwarded nothing to %s; want it forwarded", web)
	}
	if d.Forwarded(ping(elsewhere, client), Out) || d.Forwarded(ping(client, elsewhere), In) {
		t.Errorf("a client is forwarded to %s, which is not allowed; want nothing", elsewhere)
	}
}

func TestAFilterWithNoRulePassesNothing(t *testing.T) {
	// The zero value of Rules: the default is deny and the lists are
	// empty. Nothing passes, in either direction.
	d, inner := newFilter(t, 1, Rules{})
	pkt := ping(hub, client)
	inner.give(pkt)
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Errorf("a packet passed a filter with no rule: %v", said(got))
	}
	if n := writeOnce(t, d, pkt); n != 0 {
		t.Errorf("Write said %d for a filter with no rule", n)
	}
	if got := inner.wrote(); len(got) != 0 {
		t.Errorf("the adapter got %v from a filter with no rule", said(got))
	}
}

// TestTheDefaultAllowPassesAllButTheDenyList.
func TestTheDefaultAllowPassesAllButTheDenyList(t *testing.T) {
	d, inner := newFilter(t, 1, Rules{Default: Allow, Deny: rules(otherMachine)})
	toHub, toOther := ping(hub, client), ping(otherMachine, client)
	inner.give(toOther)
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Errorf("with one address denied, %v left", said(got))
	}
	inner.give(toHub)
	if got := readOnce(t, d, 1); !samePackets(got, [][]byte{toHub}) {
		t.Errorf("with the default allow, %v left of a packet to an address that is not denied", said(got))
	}
	fromHub, fromOther := ping(client, hub), ping(client, otherMachine)
	writeOnce(t, d, fromHub, fromOther)
	if got := inner.wrote(); !samePackets(got, [][]byte{fromHub}) {
		t.Errorf("the adapter got %v, want only the packet from the hub", said(got))
	}
}

// TestWhatCannotBeParsedIsDroppedWhateverTheListsSay: not IP, too short,
// cut off, a bad version. They are not in the connection table either
// (playbook, M3; docs/design, section 2).
func TestWhatCannotBeParsedIsDroppedWhateverTheListsSay(t *testing.T) {
	everything := Rules{Default: Allow, Allow: rules("0.0.0.0/0", "::/0")}
	d, inner := newFilter(t, 1, everything)
	whole := ping(hub, client)
	otherVersion := bytes.Clone(whole)
	otherVersion[0] = 5 << 4
	bad := [][]byte{
		nil,
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // as an Ethernet header would begin
		whole[:19],                           // shorter than an IP header
		whole[:24],                           // IP, but cut off
		otherVersion,                         // IP of a version that is neither 4 nor 6
	}
	for _, pkt := range bad {
		inner.give(pkt)
		if got := readOnce(t, d, 1); len(got) != 0 {
			t.Errorf("%x passed the filter, and it cannot be parsed", pkt)
		}
		if n := writeOnce(t, d, pkt); n != 0 {
			t.Errorf("Write passed %x, and it cannot be parsed", pkt)
		}
	}
	if got := inner.wrote(); len(got) != 0 {
		t.Errorf("the adapter got %v", said(got))
	}
	if got := d.Conns(); len(got) != 0 {
		t.Errorf("the table has what cannot be parsed: %v", connLines(got))
	}
	// The packet that is whole passes: the test said something.
	inner.give(whole)
	if got := readOnce(t, d, 1); !samePackets(got, [][]byte{whole}) {
		t.Errorf("a whole packet did not pass: %v", said(got))
	}
}

// TestTheSizeOfTheAdapterSaysWhereThePacketEnds: what is in the buffer
// after the packet is not passed on with it.
func TestTheSizeOfTheAdapterSaysWhereThePacketEnds(t *testing.T) {
	d, inner := newFilter(t, 1, allowTheHub)
	pkt := ping(hub, client)
	inner.shortBy = 4
	inner.give(append(bytes.Clone(pkt), 9, 9, 9, 9))
	if got := readOnce(t, d, 1); !samePackets(got, [][]byte{pkt}) {
		t.Errorf("the packet that passed is not the one of the size the adapter gave: %x", got)
	}
}

// TestSetRulesTakesEffectAtOnce: the next packet after a change is matched
// against the new lists. A change that cannot be used changes nothing.
func TestSetRulesTakesEffectAtOnce(t *testing.T) {
	d, inner := newFilter(t, 1, Rules{}) // nothing passes
	pkt := ping(hub, client)

	inner.give(pkt)
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Fatalf("a packet passed before anything was allowed: %v", said(got))
	}
	if err := d.SetRules(allowTheHub); err != nil {
		t.Fatal(err)
	}
	inner.give(pkt)
	if got := readOnce(t, d, 1); !samePackets(got, [][]byte{pkt}) {
		t.Fatalf("a packet did not pass after its address was allowed: %v", said(got))
	}
	// Allowed, and then denied: deny wins from the next packet on.
	if err := d.SetRules(Rules{Allow: rules(hub), Deny: rules("10.10.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	inner.give(pkt)
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Errorf("a packet passed after its address was denied: %v", said(got))
	}

	// A change that cannot be used is refused, and the lists stay.
	err := d.SetRules(Rules{Default: Allow, Deny: []netip.Prefix{netip.MustParsePrefix("10.10.0.9/24")}})
	if err == nil || !strings.Contains(err.Error(), "bits after the network") {
		t.Fatalf("SetRules gave %v, want the error of the rule", err)
	}
	inner.give(pkt)
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Errorf("a refused change changed the lists: %v passed", said(got))
	}
}

// TestNewRefusesRulesThatCannotBeUsed.
func TestNewRefusesRulesThatCannotBeUsed(t *testing.T) {
	inner := newPipe(1, 1)
	if _, err := New(nil, Rules{}); err == nil {
		t.Error("New made a filter around no adapter")
	}
	if _, err := New(inner, Rules{Allow: rules("10.10.0.1", "10.10.0.1")}); err == nil ||
		!strings.Contains(err.Error(), "twice") {
		t.Errorf("New gave %v for a rule that is twice in a list", err)
	}
	if inner.isClosed() {
		t.Error("New closed the adapter because the rules could not be used")
	}
}

// TestReadMovesThePacketsThatPassToTheFront: a batch of four, of which two
// are dropped. WireGuard takes the first n buffers, so those must hold the
// two that passed, and nothing may be written outside them.
func TestReadMovesThePacketsThatPassToTheFront(t *testing.T) {
	d, inner := newFilter(t, 4, allowTheHub)
	toHub, toOther := ping(hub, client), ping(otherMachine, client)
	inner.give(toOther, toHub, toOther, toHub)
	got := readOnce(t, d, 4)
	if !samePackets(got, [][]byte{toHub, toHub}) {
		t.Errorf("of four packets passed %v", said(got))
	}
	// All allowed: nothing moves, and a full batch comes through.
	inner.give(toHub, toHub, toHub, toHub)
	if got := readOnce(t, d, 4); len(got) != 4 {
		t.Errorf("of four allowed packets passed %d", len(got))
	}
	// All dropped: none.
	inner.give(toOther, toOther, toOther, toOther)
	if got := readOnce(t, d, 4); len(got) != 0 {
		t.Errorf("of four dropped packets passed %v", said(got))
	}
}

// TestReadSaysWhatTheAdapterSaid: an error of the adapter is WireGuard's
// to see, with the packets that came before it.
func TestReadSaysWhatTheAdapterSaid(t *testing.T) {
	d, inner := newFilter(t, 2, Rules{Default: Allow})
	toHub := ping(hub, client)
	inner.give(toHub, toHub)
	inner.mu.Lock()
	inner.readErr = errors.New("the ring of the adapter is corrupt")
	inner.mu.Unlock()
	bufs, sizes := [][]byte{make([]byte, bufferSize), make([]byte, bufferSize)}, make([]int, 2)
	n, err := d.Read(bufs, sizes, readOffset)
	if n != 2 || err == nil || err.Error() != "the ring of the adapter is corrupt" {
		t.Errorf("Read gave %d, %v; want 2 packets and the error of the adapter", n, err)
	}
	// A closed adapter: nothing passes, and the error is said.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := d.Read(bufs, sizes, readOffset); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Errorf("Read on a closed adapter gave %d, %v, want 0 and os.ErrClosed", n, err)
	}
	buf := make([]byte, writeOffset+len(toHub))
	copy(buf[writeOffset:], toHub)
	if n, err := d.Write([][]byte{buf}, writeOffset); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Errorf("Write on a closed adapter gave %d, %v, want 0 and os.ErrClosed", n, err)
	}
}

// TestWriteDropsInABatchAndLeavesTheListOfTheCaller: of three packets, the
// adapter gets the two that pass. The list the caller gave is not changed.
func TestWriteDropsInABatchAndLeavesTheListOfTheCaller(t *testing.T) {
	d, inner := newFilter(t, 1, allowTheHub)
	fromHub, fromOther := ping(client, hub), ping(client, otherMachine)
	bufs := make([][]byte, 0, 3)
	for _, pkt := range [][]byte{fromHub, fromOther, fromHub} {
		buf := make([]byte, writeOffset+len(pkt))
		copy(buf[writeOffset:], pkt)
		bufs = append(bufs, buf)
	}
	before := slices.Clone(bufs)
	n, err := d.Write(bufs, writeOffset)
	if err != nil || n != 2 {
		t.Fatalf("Write gave %d, %v; want 2 and no error", n, err)
	}
	if !slices.EqualFunc(bufs, before, bytes.Equal) {
		t.Error("Write changed the list of the caller")
	}
	if got := inner.wrote(); !samePackets(got, [][]byte{fromHub, fromHub}) {
		t.Errorf("the adapter got %v", said(got))
	}
}

// TestWriteOfWhatIsDroppedAloneDoesNotTouchTheAdapter.
func TestWriteOfWhatIsDroppedAloneDoesNotTouchTheAdapter(t *testing.T) {
	d, inner := newFilter(t, 1, Rules{})
	if n := writeOnce(t, d, ping(client, otherMachine)); n != 0 {
		t.Errorf("Write said %d, want 0", n)
	}
	if got := inner.wrote(); len(got) != 0 {
		t.Errorf("the adapter got %v", said(got))
	}
}

// TestCloseClosesTheAdapter: the transport closes the adapter when it
// closes, and it closes the filter. The connection table can still be
// read.
func TestCloseClosesTheAdapter(t *testing.T) {
	d, inner := newFilter(t, 1, allowTheHub)
	inner.give(ping(hub, client))
	readOnce(t, d, 1)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if !inner.isClosed() {
		t.Error("Close did not close the adapter")
	}
	if err := d.Close(); err != nil {
		t.Errorf("a second Close gave %v", err)
	}
	if got := d.Conns(); len(got) != 1 {
		t.Errorf("after Close the table says %v, want the one entry", connLines(got))
	}
}

func TestTheRestIsTheAdapters(t *testing.T) {
	d, inner := newFilter(t, 4, allowTheHub)
	if d.BatchSize() != 4 {
		t.Errorf("BatchSize is %d, want the 4 of the adapter", d.BatchSize())
	}
	if mtu, err := d.MTU(); err != nil || mtu != 1420 {
		t.Errorf("MTU gave %d, %v", mtu, err)
	}
	if name, err := d.Name(); err != nil || name != "pipe0" {
		t.Errorf("Name gave %q, %v", name, err)
	}
	if d.File() != nil {
		t.Error("File is not that of the adapter")
	}
	// The events are those of the adapter, from the channel it gave.
	inner.events <- tun.EventUp
	if event := <-d.Events(); event != tun.EventUp {
		t.Errorf("the event is %v", event)
	}
}

// BenchmarkRead and BenchmarkWrite are the work of the filter per packet:
// a TCP segment of 1400 bytes, five rules and the connection table. b.N
// is the number of packets.
func BenchmarkRead(b *testing.B) {
	set := Rules{Allow: rules("10.10.0.0/24", "10.20.0.0/16", "fd00::/64"),
		Deny: rules("10.10.9.0/24", "192.0.2.0/24")}
	for _, tc := range []struct {
		name   string
		remote string
	}{
		{"allowed by a rule", hub},
		{"denied by a rule", "10.10.9.1"},
		{"denied by the default", "203.0.113.1"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			inner := newPipe(1, 1)
			d, err := New(inner, set)
			if err != nil {
				b.Fatal(err)
			}
			inner.again = bigPacket(tc.remote, client)
			bufs, sizes := [][]byte{make([]byte, bufferSize)}, []int{0}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := d.Read(bufs, sizes, readOffset); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkWrite(b *testing.B) {
	inner := newPipe(1, 1)
	d, err := New(inner, allowTheHub)
	if err != nil {
		b.Fatal(err)
	}
	inner.drop = true
	pkt := bigPacket(client, hub)
	buf := make([]byte, writeOffset+len(pkt))
	copy(buf[writeOffset:], pkt)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := d.Write([][]byte{buf}, writeOffset); err != nil {
			b.Fatal(err)
		}
	}
}

// bigPacket is a TCP segment of 1400 bytes, from src to dst.
func bigPacket(dst, src string) []byte {
	payload := make([]byte, 1400-ipv4HeaderLen-tcpHeaderLen)
	return ip4(src, dst, protoTCP, append(tcp(51000, 443), payload...))
}
