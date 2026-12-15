package filter

import (
	"errors"
	"testing"
)

// FuzzParse gives the parser whatever the source of fuzzing makes of the
// seed packets: bytes changed, cut off and added. Parse must not panic,
// whatever comes, and must give one of its three errors or a packet that
// is sound (playbook, M3: "A fuzz test of the parser runs for 10 minutes
// without a crash"; section 8.2: "The parser was fuzzed and never reads
// outside the packet").
//
//	go test -fuzz=FuzzParse -fuzztime=10m ./internal/filter
//
// Without -fuzz, as tools/check runs it, the seed packets alone are
// checked.
func FuzzParse(f *testing.F) {
	for _, pkt := range seedPackets() {
		f.Add(pkt)
		for cut := range pkt {
			f.Add(pkt[:cut])
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var p Packet
		err := p.Parse(data)
		switch {
		case err == nil:
		case errors.Is(err, ErrNotIP), errors.Is(err, ErrTruncated),
			errors.Is(err, ErrMalformed):
			return
		default:
			t.Fatalf("Parse gave another error than its three: %v", err)
		}
		if !sound(data, &p) {
			t.Fatalf("Parse read this of a packet, which cannot be:\n%x\n%+v",
				data, p)
		}
	})
}

// fuzzRules are two rule sets for FuzzFilter: one that allows a few
// networks and denies all else, and one that allows all and denies a few.
var fuzzRules = []Rules{
	{Allow: rules("10.10.0.0/24", "fd00::/64", "0.0.0.0/0"),
		Deny: rules("10.10.9.0/24", "10.0.0.0/8", "fd00::/8")},
	{Default: Allow, Deny: rules("10.10.9.0/24", "fd00::/8")},
}

// FuzzFilter gives whatever comes through the whole path of a packet: out
// of the adapter and into it, with both kinds of rule set, judged by packet
// and by connection. Nothing in it may panic, and a packet that is not sound
// must not reach the adapter or come out of the filter. By connection, the
// table has at most one entry of one packet: that of a connection that the
// deny list names, on its way out.
func FuzzFilter(f *testing.F) {
	for _, pkt := range seedPackets() {
		f.Add(pkt, false, uint8(0))
		f.Add(pkt, true, uint8(1))
		f.Add(pkt, false, uint8(2))
	}
	f.Fuzz(func(t *testing.T, data []byte, in bool, which uint8) {
		inner := newPipe(4, 8)
		d, err := New(inner, fuzzRules[int(which)%len(fuzzRules)])
		if err != nil {
			t.Fatal(err)
		}
		connections := which&2 != 0
		if connections {
			d.DecideConnections()
		}
		var passed [][]byte
		if in {
			writeOnce(t, d, data)
			passed = inner.wrote()
		} else {
			inner.give(data)
			passed = readOnce(t, d, 4)
		}
		for _, pkt := range passed {
			var p Packet
			if p.Parse(pkt) != nil {
				t.Fatalf("a packet that cannot be parsed passed the filter:\n%x\nof\n%x", pkt, data)
			}
		}
		for _, c := range d.Conns() {
			if connections && (in || len(passed) != 0 || c.Verdict != Deny || c.By != ByDeny ||
				c.Direction != Out || c.Fragment || c.Packets != 1) {
				t.Fatalf("a packet made this entry (in %v, passed %d):\n%x\n%+v", in, len(passed), data, c)
			}
		}
	})
}
