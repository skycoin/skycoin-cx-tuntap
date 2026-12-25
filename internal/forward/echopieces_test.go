package forward

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
)

// A ping that is larger than a packet of the adapter comes in fragments. It
// goes on whole, once, through the filter, and its answer comes back whole.
// One that the deny list names does not.
func TestALargePingCrosses(t *testing.T) {
	r := newRig(t)
	denied := filter.Rule{Net: netip.PrefixFrom(dns, 32)}
	r.lists = &lists{Device: r.adapt}
	flt, err := filter.New(r.lists,
		filter.Rules{Default: filter.Allow, Deny: []filter.Rule{denied}})
	if err != nil {
		t.Fatal(err)
	}
	r.real = flt
	o := r.options(nil)
	o.Local, o.Adapter = []netip.Addr{machine}, adapterNet
	l, err := New(flt, o)
	if err != nil {
		t.Fatal(err)
	}
	r.own(t, l)
	flt.Carry(l)
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte("0123456789abcdef"), 125)
	parts := fragmentsOf(pingPacket(machine, web, 7, 1, payload), 1400)
	if len(parts) != 2 {
		t.Fatalf("the ping is cut in %d fragments; want 2", len(parts))
	}
	r.send(parts[1]) // alone it is of no ping
	for _, part := range append(fragmentsOf(pingPacket(machine, dns, 8, 1, payload), 1400), parts...) {
		r.send(part)
	}
	if !r.raw.waitSent(1) {
		t.Fatal("the ping was not sent on")
	}
	sent, to, _ := r.raw.wrote()
	if len(sent) != 1 || to[0] != web || !bytes.Equal(sent[0][8:], payload) {
		t.Fatalf("%d messages were sent on to %v; want the whole ping once", len(sent), to)
	}
	r.raw.given <- rawReply{web, append([]byte{echoReply, 0}, sent[0][2:]...)}
	if got := echoOutOf(t, r.written(t, 1)[0]); got.id != 7 || !bytes.Equal(got.payload, payload) {
		t.Errorf("the machine got the id %d and %d bytes; want 7 and %d", got.id, len(got.payload), len(payload))
	}
}

func TestEchoPieces(t *testing.T) {
	now := time.Now()
	ping := func(number uint16, size int) []byte {
		p := pingPacket(machine, web, 1, 1, make([]byte, size))
		binary.BigEndian.PutUint16(p[4:6], number)
		return p
	}
	// add gives the fragments one after the other, and says how many
	// packets got whole.
	add := func(p echoPieces, at time.Time, parts ...[]byte) (whole int) {
		for _, part := range parts {
			if got := p.add(part, at); got != nil {
				whole++
				if more, _ := fragmentOf(got); more || foldedSum(got[:20], 0) != 0xffff {
					t.Errorf("the whole packet has the header % x", got[:20])
				}
			}
		}
		return whole
	}
	parts := fragmentsOf(ping(1, 100), 40)

	t.Run("in order", func(t *testing.T) {
		p := echoPieces{}
		if add(p, now, parts...) != 1 || len(p) != 0 {
			t.Errorf("it did not get whole; %d wait", len(p))
		}
	})
	t.Run("with a hole, out of order, and twice", func(t *testing.T) {
		for _, bad := range [][][]byte{
			{parts[0], parts[2]}, {parts[1], parts[0], parts[2]}, {parts[0], parts[1], parts[1], parts[2]},
		} {
			p := echoPieces{}
			if add(p, now, bad...) != 0 || len(p) != 0 {
				t.Errorf("a packet got whole, or %d wait", len(p))
			}
		}
	})
	t.Run("too late", func(t *testing.T) {
		p := echoPieces{}
		if add(p, now, parts[0], parts[1])+add(p, now.Add(echoPiecesWithin), parts[2]) != 0 || len(p) != 0 {
			t.Errorf("a packet got whole, or %d wait", len(p))
		}
	})
	t.Run("two at a time", func(t *testing.T) {
		p, others := echoPieces{}, fragmentsOf(ping(2, 100), 40)
		if add(p, now, parts[0], others[0], others[1], parts[1], parts[2], others[2]) != 2 {
			t.Error("they did not both get whole")
		}
	})
	t.Run("many", func(t *testing.T) {
		p := echoPieces{}
		for n := range uint16(1000) {
			add(p, now, fragmentsOf(ping(n, 100), 40)[0])
		}
		if len(p) != maxEchoPieces {
			t.Errorf("%d wait; want %d at the most", len(p), maxEchoPieces)
		}
		// Room comes with the time.
		if add(p, now.Add(echoPiecesWithin), parts...) != 1 {
			t.Error("a ping after them did not get whole")
		}
	})
	t.Run("longer than a packet can be", func(t *testing.T) {
		p, whole := echoPieces{}, 0
		part := fragmentsOf(ping(3, 3000), 1480)[0]
		for offset := 0; offset < 1<<16; offset += 1480 {
			next := slices.Clone(part)
			binary.BigEndian.PutUint16(next[6:8], flagMore|uint16(offset/8)&offsetMask)
			whole += add(p, now, next)
		}
		if whole != 0 || len(p) != 0 {
			t.Errorf("%d got whole, and %d wait", whole, len(p))
		}
	})
	t.Run("no echo request, and broken headers", func(t *testing.T) {
		p := echoPieces{}
		reply := slices.Clone(parts[0])
		reply[20] = echoReply
		long := slices.Clone(parts[0])
		binary.BigEndian.PutUint16(long[2:4], 9000)
		header := slices.Clone(parts[0])
		header[0] = 0x4f // a header of 60 bytes, which is all there is
		if add(p, now, reply, long, header, parts[0][:19], nil) != 0 || len(p) != 0 {
			t.Errorf("a packet got whole, or %d wait", len(p))
		}
	})
}

// Whatever comes, nothing of it is read past its end, and what gets whole is
// a packet that says its own length.
func FuzzEchoPieces(f *testing.F) {
	for _, part := range fragmentsOf(pingPacket(machine, web, 1, 1, make([]byte, 100)), 40) {
		f.Add(part, part)
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		p := echoPieces{}
		for _, part := range [][]byte{a, b, a} {
			got := p.add(part, time.Now())
			if got != nil && int(binary.BigEndian.Uint16(got[2:4])) != len(got) {
				t.Errorf("a packet of %d bytes says % x", len(got), got[2:4])
			}
		}
	})
}
