package filter

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"
)

// parsed is what Parse reads of a packet.
func parsed(t testing.TB, pkt []byte) Packet {
	t.Helper()
	var p Packet
	if err := p.Parse(pkt); err != nil {
		t.Fatalf("the packet cannot be parsed: %v\n%x", err, pkt)
	}
	return p
}

// ping is an echo request from src to dst.
func ping(dst, src string) []byte {
	return ip4(src, dst, protoICMP, icmp4(icmpEchoRequest, 0, 1, 1))
}

// aPacket is a TCP segment of connection number i: from "10.<a>.<b>.1"
// to "10.<a>.<b>.2", where i is 256 a + b.
func aPacket(i int) Packet {
	var p Packet
	if err := p.Parse(ip4(fmt.Sprintf("10.%d.%d.1", i/256, i%256),
		fmt.Sprintf("10.%d.%d.2", i/256, i%256), protoTCP, tcp(1000, 80))); err != nil {
		panic(err)
	}
	return p
}

// smallTable is a connection table as the tests need it: it expires an
// entry that nothing was seen of for timeout, and it is cleaned whenever
// it is asked.
func smallTable(max int, timeout time.Duration) *table {
	t := newTable()
	t.max, t.timeout, t.sweepEvery = max, timeout, 0
	return t
}

// connsOf is what the table says at now, as one line per entry.
func connsOf(t *testing.T, tbl *table, now time.Time) []string {
	t.Helper()
	var lines []string
	for _, c := range tbl.conns(now) {
		lines = append(lines, fmt.Sprintf("%v %v %s -> %s %d pkts", c.Verdict,
			c.Direction, c.Src, c.Dst, c.Packets))
	}
	return lines
}

// start is the time the tests count from.
var start = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func TestTheTableCountsWhatIsSeenOfAConnection(t *testing.T) {
	tbl := smallTable(10, time.Minute)
	p := parsed(t, tcp4())
	for i := 0; i < 5; i++ {
		tbl.add(&p, Out, Allow, start.Add(time.Duration(i)*time.Second))
	}
	conns := tbl.conns(start.Add(10 * time.Second))
	if len(conns) != 1 {
		t.Fatalf("the table has %d entries, want 1", len(conns))
	}
	c := conns[0]
	want := Conn{Verdict: Allow, Direction: Out, Proto: protoTCP,
		Src: addr(src4), Dst: addr(dst4), SrcPort: 51000, DstPort: 5201,
		FirstSeen: start, LastSeen: start.Add(4 * time.Second),
		Packets: 5, Bytes: 5 * 40}
	if c != want {
		t.Errorf("the entry is\n got %+v\nwant %+v", c, want)
	}
}

func TestTheTableHasAnEntryForEachDirectionAndEachVerdict(t *testing.T) {
	tbl := smallTable(10, time.Minute)
	out := parsed(t, tcp4()) // 10.10.0.2 -> 10.10.0.1
	in := parsed(t, ip4(dst4, src4, protoTCP, tcp(5201, 51000)))

	tbl.add(&out, Out, Allow, start)
	tbl.add(&in, In, Allow, start)
	// The lists change, and the same connection is denied from then on.
	tbl.add(&out, Out, Deny, start.Add(time.Second))
	tbl.add(&out, Out, Deny, start.Add(2*time.Second))

	want := []string{
		"deny out 10.10.0.2 -> 10.10.0.1 2 pkts",
		"allow in 10.10.0.1 -> 10.10.0.2 1 pkts",
		"allow out 10.10.0.2 -> 10.10.0.1 1 pkts",
	}
	if got := connsOf(t, tbl, start.Add(3*time.Second)); !slicesEqual(got, want) {
		t.Errorf("the table is\n got %v\nwant %v", got, want)
	}
}

// TestTheTableIsNewestFirst, and says a fragment and an ICMP message as
// what they are.
func TestTheTableIsNewestFirst(t *testing.T) {
	tbl := smallTable(10, time.Minute)
	first := parsed(t, ping(dst4, src4))
	tbl.add(&first, Out, Deny, start)
	second := parsed(t, ip6(src6, dst6, protoICMPv6, icmp4(icmpv6EchoRequest, 0, 1, 1)))
	tbl.add(&second, Out, Deny, start.Add(time.Second))
	third := parsed(t, ip4(src4, dst4, protoUDP, udp(1, 2, 0)[:6],
		func(p []byte) { binary.BigEndian.PutUint16(p[6:8], 1<<3|1) }))
	tbl.add(&third, Out, Deny, start.Add(2*time.Second))

	conns := tbl.conns(start.Add(3 * time.Second))
	if len(conns) != 3 {
		t.Fatalf("the table has %d entries, want 3", len(conns))
	}
	// The third is a fragment that is not the first one: it has no ports.
	if want := (Conn{Verdict: Deny, Direction: Out, Proto: protoUDP,
		Src: addr(src4), Dst: addr(dst4), Fragment: true,
		FirstSeen: start.Add(2 * time.Second), LastSeen: start.Add(2 * time.Second),
		Packets: 1, Bytes: 26}); conns[0] != want {
		t.Errorf("the first entry is\n got %+v\nwant %+v", conns[0], want)
	}
	if conns[1].ICMPType != icmpv6EchoRequest || conns[1].Proto != protoICMPv6 {
		t.Errorf("the second entry is %+v, want the echo request of ICMPv6", conns[1])
	}
	if conns[2].ICMPType != icmpEchoRequest {
		t.Errorf("the third entry is %+v, want the echo request of ICMP", conns[2])
	}
}

// TestTheTwoWaysOfTheSameAddressesAreTwoEntries: a packet that leaves and
// one that arrives are never counted together, although they have the same
// addresses and ports (R3-01).
func TestTheTwoWaysOfTheSameAddressesAreTwoEntries(t *testing.T) {
	tbl := smallTable(10, time.Minute)
	out := parsed(t, tcp4()) // 10.10.0.2:51000 -> 10.10.0.1:5201, leaving
	in := parsed(t, tcp4())  // the same addresses and ports, arriving
	tbl.add(&out, Out, Allow, start)
	tbl.add(&in, In, Allow, start.Add(time.Second))
	tbl.add(&out, Out, Allow, start.Add(2*time.Second))
	want := []string{
		"allow out 10.10.0.2 -> 10.10.0.1 2 pkts",
		"allow in 10.10.0.2 -> 10.10.0.1 1 pkts",
	}
	if got := connsOf(t, tbl, start.Add(3*time.Second)); !slicesEqual(got, want) {
		t.Errorf("the table is\n got %v\nwant %v", got, want)
	}
}

// TestAnEntrySaysTheTypeOfICMPAsWhatItIs: an echo request and an echo
// reply by name, any other type by its numbers, and nothing for a protocol
// that is not ICMP.
func TestAnEntrySaysTheTypeOfICMPAsWhatItIs(t *testing.T) {
	tests := []struct {
		conn Conn
		want string
	}{
		{Conn{Proto: protoICMP, ICMPType: icmpEchoRequest}, "echo request"},
		{Conn{Proto: protoICMPv6, ICMPType: icmpv6EchoReply}, "echo reply"},
		{Conn{Proto: protoICMPv6, ICMPType: icmpv6EchoRequest}, "echo request"},
		{Conn{Proto: protoICMP, ICMPType: 3, ICMPCode: 1}, "type 3, code 1"},
		// A packet of IPv6 whose source is in the IPv6 form of an IPv4
		// address: its entry has the IPv4 address, and is ICMPv6 all the
		// same.
		{Conn{Proto: protoICMPv6, Src: addr(src4), ICMPType: icmpv6EchoRequest},
			"echo request"},
		{Conn{Proto: protoTCP, ICMPType: icmpEchoRequest}, ""},
		{Conn{Proto: protoUDP, ICMPType: icmpv6EchoReply}, ""},
		{Conn{}, ""},
	}
	for _, tt := range tests {
		if got := tt.conn.ICMPText(); got != tt.want {
			t.Errorf("%+v says %q, want %q", tt.conn, got, tt.want)
		}
	}
}

func TestAFullTableLetsTheEntryNotSeenForTheLongestGo(t *testing.T) {
	tbl := smallTable(3, time.Hour)
	a, b, c, d := aPacket(1), aPacket(2), aPacket(3), aPacket(4)
	tbl.add(&a, Out, Allow, start)
	tbl.add(&b, Out, Allow, start.Add(time.Second))
	tbl.add(&c, Out, Allow, start.Add(2*time.Second))
	// a is seen again: now b is the one not seen for the longest.
	tbl.add(&a, Out, Allow, start.Add(3*time.Second))
	tbl.add(&d, Out, Allow, start.Add(4*time.Second))

	want := []string{
		"allow out 10.0.4.1 -> 10.0.4.2 1 pkts",
		"allow out 10.0.1.1 -> 10.0.1.2 2 pkts",
		"allow out 10.0.3.1 -> 10.0.3.2 1 pkts",
	}
	if got := connsOf(t, tbl, start.Add(5*time.Second)); !slicesEqual(got, want) {
		t.Errorf("the table is\n got %v\nwant %v", got, want)
	}
}

// TestAnEntryExpires: one that nothing was seen of for longer than the
// timeout goes, however full the table is.
func TestAnEntryExpires(t *testing.T) {
	tbl := smallTable(100, time.Minute)
	old := aPacket(1)
	tbl.add(&old, Out, Allow, start)
	fresh := aPacket(2)
	tbl.add(&fresh, Out, Allow, start.Add(2*time.Minute))
	want := []string{"allow out 10.0.2.1 -> 10.0.2.2 1 pkts"}
	if got := connsOf(t, tbl, start.Add(2*time.Minute)); !slicesEqual(got, want) {
		t.Errorf("the table is\n got %v\nwant %v", got, want)
	}
	// Just before the timeout the entry is still there.
	tbl = smallTable(100, time.Minute)
	tbl.add(&old, Out, Allow, start)
	if got := connsOf(t, tbl, start.Add(time.Minute-time.Nanosecond)); len(got) != 1 {
		t.Errorf("an entry that is not a minute old expired: %v", got)
	}
	if got := connsOf(t, tbl, start.Add(time.Minute)); len(got) != 0 {
		t.Errorf("an entry that is a minute old did not expire: %v", got)
	}
}

// TestTheTableIsCleanedAtMostOnceInAWhile: cleaning walks the whole tail
// of the table, and not every packet may pay for that.
func TestTheTableIsCleanedAtMostOnceInAWhile(t *testing.T) {
	tbl := newTable() // the values of the filter
	if tbl.max != MaxConns || tbl.timeout != ConnTimeout || tbl.sweepEvery != connSweep {
		t.Fatalf("the table is made with %d, %v and %v", tbl.max, tbl.timeout, tbl.sweepEvery)
	}
	tbl.timeout = 10 * time.Second
	old := aPacket(1)
	tbl.add(&old, Out, Allow, start)
	// Two third of a minute later the first has expired, but nobody
	// cleaned the table: it is cleaned at most once in the minute.
	other := aPacket(2)
	tbl.add(&other, Out, Allow, start.Add(55*time.Second))
	if got := connsOf(t, tbl, start.Add(55*time.Second)); len(got) != 2 {
		t.Errorf("the table was cleaned before the minute: %v", got)
	}
	// After the minute it is cleaned, by whoever comes.
	third := aPacket(3)
	tbl.add(&third, Out, Allow, start.Add(61*time.Second))
	want := []string{
		"allow out 10.0.3.1 -> 10.0.3.2 1 pkts",
		"allow out 10.0.2.1 -> 10.0.2.2 1 pkts",
	}
	if got := connsOf(t, tbl, start.Add(61*time.Second)); !slicesEqual(got, want) {
		t.Errorf("the table is\n got %v\nwant %v", got, want)
	}
}

// TestTheTableOfTheFilterHoldsItsMaximum: a flood of packets from many
// addresses makes no more entries than MaxConns (playbook, section 8.2).
func TestTheTableOfTheFilterHoldsItsMaximum(t *testing.T) {
	tbl := newTable()
	for i := 0; i < MaxConns+500; i++ {
		p := aPacket(i)
		tbl.add(&p, Out, Deny, start)
	}
	if got := len(tbl.conns(start)); got != MaxConns {
		t.Errorf("after %d connections the table has %d entries, want %d",
			MaxConns+500, got, MaxConns)
	}
}

func TestATableWithNothingSaysAnEmptyList(t *testing.T) {
	if got := newTable().conns(start); got == nil || len(got) != 0 {
		t.Errorf("an empty table gives %v, want an empty list and not nil", got)
	}
	// A table that may hold nothing holds nothing.
	none := smallTable(0, time.Minute)
	p := aPacket(1)
	none.add(&p, Out, Allow, start)
	if got := none.conns(start); len(got) != 0 {
		t.Errorf("a table of no entries has %v", got)
	}
}

// TestTheTableFromManyGoroutines: the adapter is read and written from
// more than one goroutine, as the stack behind the adapter does, and the
// table is asked for meanwhile. With the race detector, nothing may be
// seen twice.
func TestTheTableFromManyGoroutines(t *testing.T) {
	tbl := smallTable(200, time.Minute)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			// A source of random numbers of its own: one is not safe for
			// more than one goroutine.
			random := rand.New(rand.NewPCG(1, uint64(g)))
			for i := 0; i < 2000; i++ {
				p := aPacket(random.IntN(400))
				p.SrcPort = uint16(random.IntN(7))
				tbl.add(&p, Direction(random.IntN(2)), Verdict(random.IntN(2)),
					start.Add(time.Duration(i)*time.Millisecond))
				if i%100 == 0 {
					tbl.conns(start.Add(10 * time.Second))
				}
			}
		}(g)
	}
	wg.Wait()
	// Asked while nothing expired: two seconds after the start.
	conns := tbl.conns(start.Add(10 * time.Second))
	if len(conns) == 0 || len(conns) > 200 {
		t.Errorf("the table has %d entries", len(conns))
	}
	// What the list holds and what the map holds is one thing.
	tbl.mu.Lock()
	tbl.sweepLocked(start.Add(10 * time.Second)) // what conns did
	n := 0
	for e := tbl.head; e != nil; e = e.next {
		if tbl.entries[e.key] != e {
			t.Errorf("an entry of the list is not in the map: %+v", e.key)
		}
		n++
	}
	if n != len(tbl.entries) {
		t.Errorf("the list has %d entries and the map %d", n, len(tbl.entries))
	}
	tbl.mu.Unlock()
	// The same connection has one entry, whatever goroutine counted it.
	seen := map[connKey]int{}
	for _, c := range conns {
		p := Packet{Src: c.Src, Dst: c.Dst, SrcPort: c.SrcPort, DstPort: c.DstPort, Proto: c.Proto}
		k := p.key(c.Direction, c.Verdict)
		seen[k]++
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("a connection (%v) has %d entries", k, n)
		}
	}
}

// TestDecidedICMPCountsRequestsAndReplies: an ICMP connection is decided
// once (without an ICMP type), and both outbound echo requests and inbound
// echo replies after the verdict count into that single entry (R-Fixing-16).
func TestDecidedICMPCountsRequestsAndReplies(t *testing.T) {
	tbl := smallTable(10, time.Minute)
	k := connKey2{proto: protoICMP, src: addr(src4), dst: addr(dst4)}
	tbl.decided(k, true, "decide", "", start)

	req := parsed(t, ping(dst4, src4))
	tbl.counted(&req, Out, start.Add(time.Second))
	rep := parsed(t, ip4(dst4, src4, protoICMP, icmp4(icmpEchoReply, 0, 1, 1)))
	tbl.counted(&rep, In, start.Add(2*time.Second))

	conns := tbl.conns(start.Add(3 * time.Second))
	if len(conns) != 1 {
		t.Fatalf("the table has %d entries; want 1", len(conns))
	}
	c := conns[0]
	if c.Packets != 2 || c.Bytes != uint64(req.Length+rep.Length) {
		t.Errorf("counted %d packets / %d bytes; want 2 / %d",
			c.Packets, c.Bytes, req.Length+rep.Length)
	}
	if c.ICMPType != icmpEchoRequest {
		t.Errorf("ICMPType is %d; want echo request (%d)", c.ICMPType, icmpEchoRequest)
	}
}

// slicesEqual says whether two lists of text are the same.
func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
