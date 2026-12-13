package filter

import (
	"slices"
	"testing"
)

// What stands behind the adapter when it is not a tunnel (Carrier): the
// stack of the program itself (M-Fixing, part 1).

// carrierOf is what stands behind the adapter in a test: it says what a
// test gives for a packet, by where that goes.
type carrierOf struct {
	carries func(string) bool
	own     func(string) bool
}

func (c *carrierOf) Carried(packet []byte) bool {
	var p Packet
	if err := p.Parse(packet); err != nil {
		return false
	}
	return c.carries(p.Dst.String())
}

func (c *carrierOf) Own(packet []byte) bool {
	var p Packet
	if err := p.Parse(packet); err != nil {
		return false
	}
	return c.own(p.Src.String())
}

// TestWhatTheStackDoesNotCarryIsNotAskedOfTheLists: behind the adapter of
// a machine with no tunnel there is the stack of the program, which sends
// only some packets on. What it does not carry crosses nothing: the lists
// are not asked, and "conns" has no line of it, allowed or denied.
func TestWhatTheStackDoesNotCarryIsNotAskedOfTheLists(t *testing.T) {
	for _, r := range []Rules{
		{Default: Allow},
		{Default: Deny, Allow: rules(hub)},
	} {
		d, inner := newFilter(t, 2, r)
		d.Carry(&carrierOf{carries: func(dst string) bool { return dst == hub }})
		toHub, toOther := ping(hub, client), ping(otherMachine, client)
		inner.give(toHub, toOther)
		if got := readOnce(t, d, 2); !samePackets(got, [][]byte{toHub}) {
			t.Errorf("with %v: of a packet the stack carries and one it does not, passed %v", r, said(got))
		}
		want := []string{
			"allow out icmp 10.10.0.2 -> 10.10.0.1 type 8 code 0 1 pkts 28 B",
		}
		if got := connLines(d.Conns()); !slices.Equal(got, want) {
			t.Errorf("with %v: the table is\n got %v\nwant %v", r, got, want)
		}
		d.Close()
	}

	// Without a carrier, as with a tunnel, every packet that passes the
	// lists is the transport's.
	d, inner := newFilter(t, 1, Rules{Default: Allow})
	inner.give(ping(otherMachine, client))
	if got := readOnce(t, d, 1); len(got) != 1 {
		t.Errorf("with a tunnel behind the adapter a packet to %s did not pass", otherMachine)
	}
	d.Close()
}

// TestTheStacksOwnAnswerIsJudgedAndNotCounted: the answer that the stack
// gives itself is asked of the lists like every answer, and it is no
// connection from anywhere: it is in no table.
func TestTheStacksOwnAnswerIsJudgedAndNotCounted(t *testing.T) {
	own := &carrierOf{own: func(src string) bool { return src == client }}
	for _, c := range []struct {
		rules     Rules
		ownPasses bool
	}{
		{Rules{Default: Allow}, true},
		{Rules{Default: Allow, Deny: rules(client)}, false},
		{Rules{Default: Deny, Allow: rules(otherMachine)}, false},
	} {
		d, inner := newFilter(t, 1, c.rules)
		d.Carry(own)
		answer, fromTheInternet := ping(client, client), ping(client, otherMachine)
		want := [][]byte{fromTheInternet}
		if c.ownPasses {
			want = [][]byte{answer, fromTheInternet}
		}
		if n := writeOnce(t, d, answer, fromTheInternet); n != len(want) {
			t.Errorf("with %v: of the stack's own answer and one of the internet, %d passed; want %d",
				c.rules, n, len(want))
		}
		if got := inner.wrote(); !samePackets(got, want) {
			t.Errorf("with %v: the adapter got %v; want %v", c.rules, said(got), said(want))
		}
		// Only the answer of the internet is a connection. It is in the
		// table; the stack's own answer is not, whichever way the lists
		// judged it.
		wantLines := []string{
			"allow in icmp 10.10.0.3 -> 10.10.0.2 type 8 code 0 1 pkts 28 B",
		}
		if got := connLines(d.Conns()); !slices.Equal(got, wantLines) {
			t.Errorf("with %v: the table is\n got %v\nwant %v", c.rules, got, wantLines)
		}
		d.Close()
	}
}

// TestCarryAsksNobodyOfATunnel: nil is a tunnel, and what the filter had
// is forgotten.
func TestCarryAsksNobodyOfATunnel(t *testing.T) {
	d, inner := newFilter(t, 1, Rules{Default: Allow})
	d.Carry(&carrierOf{carries: func(string) bool { return false }})
	inner.give(ping(hub, client))
	if got := readOnce(t, d, 1); len(got) != 0 {
		t.Errorf("a packet passed that the stack does not carry: %v", said(got))
	}
	d.Carry(nil)
	inner.give(ping(hub, client))
	if got := readOnce(t, d, 1); len(got) != 1 {
		t.Errorf("with a tunnel behind the adapter again, a packet did not pass: %v", said(got))
	}
	d.Close()
}

var _ Carrier = (*carrierOf)(nil)
