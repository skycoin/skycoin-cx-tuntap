package filter

import (
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"
)

// What the deny list drops, when the filter judges by connection
// (DecideConnections): the stack behind the filter does not see it, and the
// filter itself says in the table what became of it (docs/design/M-Fixing.md,
// section 4.6).

// byConnection is a filter that judges by connection, with a deny list.
func byConnection(t *testing.T, batch int, deny ...string) (*Device, *pipeDev) {
	t.Helper()
	d, inner := newFilter(t, batch, Rules{Default: Allow, Deny: rules(deny...)})
	d.DecideConnections()
	t.Cleanup(func() { d.Close() })
	return d, inner
}

// whoLines is what the table says: connLines, with who decided and where the
// connection went.
func whoLines(conns []Conn) []string {
	lines := connLines(conns)
	for i, c := range conns {
		lines[i] = "by " + c.By + ": " + lines[i]
		if c.To != "" {
			lines[i] += " to " + c.To
		}
	}
	return lines
}

// keyOf is the connection of a packet, as the one who decides names it.
func keyOf(t testing.TB, pkt []byte) Key {
	t.Helper()
	p := parsed(t, pkt)
	return Key{Proto: p.Proto, Src: p.Src, Dst: p.Dst, SrcPort: p.SrcPort, DstPort: p.DstPort}
}

// TestADeniedConnectionIsInTheTable: a new connection that a rule of the deny
// list names goes nowhere and has one entry: "deny", by the deny list, on the
// way out. Every packet of it that was dropped is counted into it, the first
// one and the SYN that Windows sends again too.
func TestADeniedConnectionIsInTheTable(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		packet     []byte
		want       string
	}{
		{"TCP", "0.0.0.0/0 tcp 80", ip4(here, there, protoTCP, tcp(50000, 80)),
			"by deny: deny out tcp 10.10.0.2 -> 10.10.0.1 50000 -> 80 3 pkts 120 B"},
		{"UDP", there + " udp", ip4(here, there, protoUDP, udp(50000, 53, 4)),
			"by deny: deny out udp 10.10.0.2 -> 10.10.0.1 50000 -> 53 3 pkts 96 B"},
		{"a ping", there, ping(there, here),
			"by deny: deny out icmp 10.10.0.2 -> 10.10.0.1 type 8 code 0 3 pkts 84 B"},
		{"TCP of IPv6", dst6, ip6(src6, dst6, protoTCP, tcp(50000, 443)),
			"by deny: deny out tcp " + src6 + " -> " + dst6 + " 50000 -> 443 3 pkts 180 B"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, inner := byConnection(t, 1, tc.rule)
			for range 3 {
				inner.give(tc.packet)
				if got := readOnce(t, d, 1); len(got) != 0 {
					t.Errorf("what the deny list names came through: %v", said(got))
				}
			}
			if got := whoLines(d.Conns()); !slices.Equal(got, []string{tc.want}) {
				t.Errorf("the table is\n got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// TestWhatMakesNoEntry: only what the stack would have carried has an entry.
// A packet that the stack does not carry, one that comes back, the stack's
// own answer, and a later fragment, which is of no connection that can be
// named, are dropped and are in no table. So is a packet that no rule names
// and of which nobody decided.
func TestWhatMakesNoEntry(t *testing.T) {
	later := func(p []byte) { binary.BigEndian.PutUint16(p[6:8], 1<<3) }
	d, inner := byConnection(t, 1, there, "224.0.0.0/4", otherMachine+" udp")
	d.Carry(&carrierOf{
		carries: func(dst string) bool { return dst != "224.0.0.251" },
		own:     func(src string) bool { return src == there },
	})
	for _, tc := range []struct {
		name   string
		packet []byte
		passes bool
	}{
		{"to a group", ip4(here, "224.0.0.251", protoUDP, udp(5353, 5353, 4)), false},
		{"a later fragment", ip4(here, there, protoUDP, udp(1, 2, 0), later), false},
		{"a later fragment that a rule with a protocol names",
			ip4(here, otherMachine, protoUDP, udp(1, 2, 0), later), false},
		{"of which nobody decided", ip4(here, otherMachine, protoTCP, tcp(50000, 443)), true},
	} {
		inner.give(tc.packet)
		if got := readOnce(t, d, 1); (len(got) == 1) != tc.passes {
			t.Errorf("a packet %s passed: %v; want %v", tc.name, len(got) == 1, tc.passes)
		}
		if got := whoLines(d.Conns()); len(got) != 0 {
			t.Errorf("a packet %s is in the table: %q", tc.name, got)
		}
	}
	for _, tc := range []struct {
		name   string
		packet []byte
	}{
		{"that the stack itself answers", ip4(there, here, protoTCP, tcp(80, 50000))},
		{"that comes back", ip4(otherMachine, here, protoUDP, udp(53, 50000, 4))},
	} {
		if n := writeOnce(t, d, tc.packet); n != 0 {
			t.Errorf("a packet %s came in from an address that the deny list names", tc.name)
		}
		if got := whoLines(d.Conns()); len(got) != 0 {
			t.Errorf("a packet %s is in the table: %q", tc.name, got)
		}
	}
}

// TestTheFirstFragmentIsOfItsConnection: the first fragment has the ports, so
// it is counted into the entry, and the fragments after it are not.
func TestTheFirstFragmentIsOfItsConnection(t *testing.T) {
	first := ip4(here, there, protoUDP, udp(50000, 53, 8),
		func(p []byte) { binary.BigEndian.PutUint16(p[6:8], 1<<13) })
	later := ip4(here, there, protoUDP, udp(50000, 53, 8),
		func(p []byte) { binary.BigEndian.PutUint16(p[6:8], 2) })
	d, inner := byConnection(t, 2, there+" udp")
	inner.give(first, later)
	if got := readOnce(t, d, 2); len(got) != 0 {
		t.Errorf("a fragment came through: %v", said(got))
	}
	want := []string{"by deny: deny out udp 10.10.0.2 -> 10.10.0.1 50000 -> 53 1 pkts 36 B"}
	if got := whoLines(d.Conns()); !slices.Equal(got, want) {
		t.Errorf("the table is\n got %q\nwant %q", got, want)
	}
}

// TestAnOpenConnectionThatARuleClosesHasOneEntry: the rule comes while the
// connection is open. What the filter drops before the engine closes the
// connection goes into its entry, which says where it went as before, and
// what the engine writes then is what the entry says.
func TestAnOpenConnectionThatARuleClosesHasOneEntry(t *testing.T) {
	packet := ip4(here, there, protoTCP, tcp(50000, 443))
	d, inner := byConnection(t, 1)
	d.DecidedTo(keyOf(t, packet), true, "relay", "192.0.2.7:8443")
	inner.give(packet)
	readOnce(t, d, 1)
	entry := "deny out tcp 10.10.0.2 -> 10.10.0.1 50000 -> 443 %d pkts %d B to 192.0.2.7:8443"
	table := func(want, when string) {
		t.Helper()
		if got := whoLines(d.Conns()); !slices.Equal(got, []string{want}) {
			t.Errorf("%s the table is\n got %q\nwant %q", when, got, want)
		}
	}
	table("by relay: allow out tcp 10.10.0.2 -> 10.10.0.1 50000 -> 443 1 pkts 40 B to 192.0.2.7:8443",
		"while it is open")

	if err := d.SetRules(Rules{Default: Allow, Deny: rules(there)}); err != nil {
		t.Fatal(err)
	}
	inner.give(packet)
	readOnce(t, d, 1)
	table("by deny: "+fmt.Sprintf(entry, 2, 80), "after a packet was dropped")

	// The engine closes it (reask), and writes what it always writes.
	d.DecidedTo(keyOf(t, packet), false, "engine", "192.0.2.7:8443")
	table("by engine: "+fmt.Sprintf(entry, 2, 80), "after the engine closed it")
	inner.give(packet)
	readOnce(t, d, 1)
	table("by deny: "+fmt.Sprintf(entry, 3, 120), "after one more packet")
}

// TestAConnectionThatIsRefusedLaterSaysSo: its entry keeps who let it through and
// where it went, and says that it passes no more. What has no entry gets none.
func TestAConnectionThatIsRefusedLaterSaysSo(t *testing.T) {
	packet, other := ip4(here, there, protoUDP, udp(50000, 53, 8)), ip4(here, there, protoUDP, udp(50001, 53, 8))
	d, inner := byConnection(t, 1)
	d.DecidedTo(keyOf(t, packet), true, "relay", "127.0.0.1:5353")
	inner.give(packet)
	readOnce(t, d, 1)
	d.Refused(keyOf(t, packet))
	d.Refused(keyOf(t, other))
	want := []string{"by relay: deny out udp 10.10.0.2 -> 10.10.0.1 50000 -> 53 1 pkts 36 B to 127.0.0.1:5353"}
	if got := whoLines(d.Conns()); !slices.Equal(got, want) {
		t.Errorf("the table is\n got %q\nwant %q", got, want)
	}
}

// TestManyDeniedConnections: a program tries many connections that the deny
// list names. The table keeps its limit, and the entries that were not seen
// for the longest make room, whoever decided of them. An open connection with
// traffic keeps its entry; one that is idle loses it, and its next packet is
// counted nowhere, for nothing is decided of it again.
func TestManyDeniedConnections(t *testing.T) {
	d, inner := byConnection(t, 1, there)
	d.table.max = 64
	busy := ip4(here, otherMachine, protoTCP, tcp(40000, 443))
	idle := ip4(here, otherMachine, protoTCP, tcp(40001, 443))
	for _, open := range [][]byte{idle, busy} {
		d.Decided(keyOf(t, open), true, ByDefault)
	}
	for n := range 1000 {
		inner.give(ip4(here, there, protoTCP, tcp(uint16(50000+n), 443)))
		readOnce(t, d, 1)
		if n%20 == 0 {
			inner.give(busy)
			if got := readOnce(t, d, 1); len(got) != 1 {
				t.Fatal("a packet of the open connection did not pass")
			}
		}
	}
	has := func(port uint16) (there bool) {
		return slices.ContainsFunc(d.Conns(), func(c Conn) bool { return c.SrcPort == port })
	}
	if got := len(d.Conns()); got != 64 {
		t.Errorf("the table has %d entries; want its limit, 64", got)
	}
	if !has(50999) || has(50000) {
		t.Errorf("the last connection is in the table: %v, the first: %v; want the last alone", has(50999), has(50000))
	}
	if !has(40000) || has(40001) {
		t.Errorf("the open connection with traffic is in the table: %v, the idle one: %v; want the first alone",
			has(40000), has(40001))
	}
	inner.give(idle)
	if got := readOnce(t, d, 1); len(got) != 1 {
		t.Error("the idle connection lost its entry, and its packets do not pass any more")
	}
	if has(40001) {
		t.Error("a packet made an entry of a connection that nobody decided of again")
	}
	// The engine closes it, or decides of it again: the entry is back.
	d.Decided(keyOf(t, idle), false, ByDeny)
	if !has(40001) {
		t.Error("the idle connection has no entry after the engine closed it")
	}
}

// TestADeniedConnectionStaysForTheTimeOfTheTable: its entry goes ten minutes
// after the last packet of it, as every entry does.
func TestADeniedConnectionStaysForTheTimeOfTheTable(t *testing.T) {
	tbl := newTable()
	if tbl.max != 4096 || tbl.timeout != 10*time.Minute {
		t.Fatalf("the table holds %d entries for %v; want 4096 for ten minutes", tbl.max, tbl.timeout)
	}
	p := parsed(t, ping(dst4, src4))
	tbl.denied(&p, start)
	tbl.denied(&p, start.Add(9*time.Minute))
	if got := tbl.conns(start.Add(18 * time.Minute)); len(got) != 1 || got[0].Packets != 2 || !got[0].FirstSeen.Equal(start) {
		t.Errorf("nine minutes after its last packet the table has %+v; want its entry, with two packets", got)
	}
	if got := tbl.conns(start.Add(19 * time.Minute)); len(got) != 0 {
		t.Errorf("ten minutes after its last packet the table has %+v; want nothing", got)
	}
	// A packet that comes after that is a new entry.
	tbl.denied(&p, start.Add(20*time.Minute))
	if got := tbl.conns(start.Add(20 * time.Minute)); len(got) != 1 || got[0].Packets != 1 {
		t.Errorf("after one more packet the table has %+v; want a new entry", got)
	}
	// A table that may hold nothing holds nothing.
	none := smallTable(0, time.Minute)
	none.denied(&p, start)
	if got := none.conns(start); len(got) != 0 {
		t.Errorf("a table of no entries has %v", got)
	}
}

// TestAPingIsAnEchoRequest: what is decided of is always an echo request, and
// the entry says so from the decision on, whatever comes after it: also when
// no second packet comes, when the lists close it, and when it is decided of
// again. The request and the answer are of the one entry.
func TestAPingIsAnEchoRequest(t *testing.T) {
	request := parsed(t, ping(dst4, src4))
	answer := parsed(t, ip4(dst4, src4, protoICMP, icmp4(icmpEchoReply, 0, 1, 1)))
	four := connKey2{proto: protoICMP, src: addr(src4), dst: addr(dst4)}
	six := connKey2{proto: protoICMPv6, src: addr(src6), dst: addr(dst6)}
	for _, tc := range []struct {
		name    string
		key     connKey2
		does    func(tbl *table)
		packets uint64
		verdict Verdict
	}{
		{"allowed", four, func(tbl *table) {
			tbl.decided(four, true, ByDefault, "", start)
		}, 0, Allow},
		{"allowed, and answered", four, func(tbl *table) {
			tbl.decided(four, true, ByDefault, "", start)
			tbl.counted(&answer, In, start)
			tbl.counted(&request, Out, start)
			tbl.counted(&answer, In, start)
		}, 3, Allow},
		{"blocked by the default", four, func(tbl *table) {
			tbl.decided(four, false, ByDefault, "", start)
		}, 0, Deny},
		{"closed by the lists", four, func(tbl *table) {
			tbl.decided(four, true, ByAllow, "", start)
			tbl.counted(&request, Out, start)
			tbl.counted(&answer, In, start)
			tbl.decided(four, false, ByDeny, "", start)
		}, 2, Deny},
		{"asked again", four, func(tbl *table) {
			tbl.decided(four, false, ByDefault, "", start)
			tbl.decided(four, true, "relay", "", start)
			tbl.counted(&answer, In, start)
		}, 1, Allow},
		{"named by the deny list", four, func(tbl *table) {
			tbl.denied(&request, start)
		}, 1, Deny},
		{"of IPv6", six, func(tbl *table) {
			tbl.decided(six, false, ByDefault, "", start)
		}, 0, Deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tbl := smallTable(10, time.Minute)
			tc.does(tbl)
			conns := tbl.conns(start)
			if len(conns) != 1 {
				t.Fatalf("the table has %d entries; want one", len(conns))
			}
			if c := conns[0]; c.ICMPText() != "echo request" || c.Packets != tc.packets || c.Verdict != tc.verdict {
				t.Errorf("the entry is %q, %v, with %d packets; want \"echo request\", %v, with %d",
					c.ICMPText(), c.Verdict, c.Packets, tc.verdict, tc.packets)
			}
		})
	}
	// A connection of TCP has no type.
	tbl := smallTable(10, time.Minute)
	tbl.decided(connKey2{proto: protoTCP, src: addr(src4), dst: addr(dst4)}, true, ByDefault, "", start)
	if c := tbl.conns(start)[0]; c.ICMPType != 0 || c.ICMPText() != "" {
		t.Errorf("a connection of TCP has the type %d, %q", c.ICMPType, c.ICMPText())
	}
}
