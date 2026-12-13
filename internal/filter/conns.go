package filter

import (
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

// The size of the connection table, and how long an entry stays
// (docs/design/M3-allow-deny-lists.md, section 6).
const (
	// MaxConns is how many entries the connection table holds. When it is
	// full, the entry that was not seen for the longest makes room. So a
	// flood of packets from many addresses cannot use up the memory of the
	// server (playbook, section 8.2).
	MaxConns = 4096
	// ConnTimeout is how long an entry stays when no packet of its
	// connection is seen any more.
	ConnTimeout = 10 * time.Minute
	// connSweep is how often at the most the table is cleaned of the
	// entries that expired.
	connSweep = time.Minute
)

// Direction says which way a packet went through the filter.
type Direction uint8

const (
	// Out is a packet that leaves the machine: the filter read it from the
	// adapter, on its way to the internet. The address that is matched is
	// its destination.
	Out Direction = iota
	// In is a packet that arrives: the filter writes it to the adapter.
	// The address that is matched is its source.
	In
)

// String is the direction as the API and the CLI say it.
func (d Direction) String() string {
	if d == In {
		return "in"
	}
	return "out"
}

// Conn is one entry of the connection table (playbook, M3): one direction
// of one connection, and what was seen of it.
//
// The other direction of a connection is an entry of its own, whatever
// its addresses: a packet that leaves and one that arrives are never
// counted together, even when they have the same addresses and ports
// (R3-01). So every entry has one verdict, and a connection that was
// allowed and then denied is two entries: one for the packets that
// passed, and one for those that did not.
type Conn struct {
	Verdict   Verdict
	Direction Direction
	Proto     uint8
	Src, Dst  netip.Addr
	// SrcPort and DstPort are the ports of TCP and of UDP. They are 0 for
	// every other protocol, and for a fragment that is not the first one.
	SrcPort, DstPort uint16
	// ICMPType and ICMPCode are the type and the code of ICMP and of
	// ICMPv6. They are 0 for every other protocol.
	ICMPType, ICMPCode  uint8
	Fragment            bool
	FirstSeen, LastSeen time.Time
	Packets, Bytes      uint64
}

// ICMPText is how the type of an entry is said when the protocol is ICMP
// or ICMPv6: "echo request", "echo reply", or "type 3, code 1". "" for
// every other protocol.
func (c Conn) ICMPText() string {
	if c.Proto != protoICMP && c.Proto != protoICMPv6 {
		return ""
	}
	switch c.ICMPType {
	case icmpEchoRequest, icmpv6EchoRequest:
		return "echo request"
	case icmpEchoReply, icmpv6EchoReply:
		return "echo reply"
	}
	return "type " + strconv.Itoa(int(c.ICMPType)) + ", code " +
		strconv.Itoa(int(c.ICMPCode))
}

// connKey is what makes an entry: a connection in one direction, and the
// verdict that its packets got. The direction is part of it, so that a
// packet that leaves and one that arrives with the same addresses and
// ports are two entries (R3-01).
type connKey struct {
	verdict            Verdict
	in                 bool
	proto              uint8
	src, dst           netip.Addr
	srcPort, dstPort   uint16
	icmpType, icmpCode uint8
}

// key is the entry a packet belongs to: the packet as it was read, in the
// way it went, with the verdict that it got.
func (p *Packet) key(dir Direction, verdict Verdict) connKey {
	return connKey{verdict: verdict, in: dir == In, proto: p.Proto,
		src: p.Src, dst: p.Dst,
		srcPort: p.SrcPort, dstPort: p.DstPort,
		icmpType: p.ICMPType, icmpCode: p.ICMPCode}
}

// connEntry is one entry of the table. The table keeps all of them in one
// list: the entry seen last is first, and the one not seen for the longest
// is last.
type connEntry struct {
	key            connKey
	in             bool
	fragment       bool
	first, last    time.Time
	packets, bytes uint64
	prev, next     *connEntry
}

// table is the connection table (playbook, M3). It has a maximum size, and
// entries that nothing was seen of for a while expire.
//
// The table has no goroutine. It is cleaned of the entries that expired
// when a packet comes or when somebody asks for it, at most once in
// sweepEvery. So nothing of it outlives the filter (rule C3).
//
// It is safe for use from more than one goroutine: the stack behind the
// adapter reads the adapter and writes to it from more than one of its
// own.
type table struct {
	// max is how many entries the table holds, timeout how long an entry
	// stays without a packet, and sweepEvery how often at the most it is
	// cleaned. The tests make them small.
	max        int
	timeout    time.Duration
	sweepEvery time.Duration

	mu         sync.Mutex
	entries    map[connKey]*connEntry
	head, tail *connEntry // of the list of all entries; nil when there is none
	swept      time.Time  // when the table was cleaned last
}

func newTable() *table {
	return &table{max: MaxConns, timeout: ConnTimeout, sweepEvery: connSweep}
}

// add counts a packet: p is what was read of it, in the way it went, with
// the verdict it got, seen at now.
func (t *table) add(p *Packet, dir Direction, verdict Verdict, now time.Time) {
	if t.max <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)

	key := p.key(dir, verdict)
	e, there := t.entries[key]
	if !there {
		if t.entries == nil {
			t.entries = make(map[connKey]*connEntry)
		}
		if len(t.entries) >= t.max {
			// The table is full: the entry that was not seen for the
			// longest makes room, and its memory is used again.
			e = t.tail
			delete(t.entries, e.key)
			t.unlink(e)
		} else {
			e = new(connEntry)
		}
		e.key, e.first = key, now
		e.in, e.fragment = dir == In, p.Fragment
		e.packets, e.bytes = 0, 0
		t.entries[key] = e
	} else {
		t.unlink(e)
	}
	e.last = now
	e.packets++
	e.bytes += uint64(p.Length)
	t.pushFront(e)
}

// conns returns the table as it is at now: the entry seen last first. The
// entries that expired are not in it.
func (t *table) conns(now time.Time) []Conn {
	t.mu.Lock()
	t.sweepLocked(now)
	out := make([]Conn, 0, len(t.entries))
	for e := t.head; e != nil; e = e.next {
		out = append(out, Conn{
			Verdict: e.key.verdict, Direction: directionOf(e.in),
			Proto: e.key.proto, Src: e.key.src, Dst: e.key.dst,
			SrcPort: e.key.srcPort, DstPort: e.key.dstPort,
			ICMPType: e.key.icmpType, ICMPCode: e.key.icmpCode,
			Fragment: e.fragment, FirstSeen: e.first, LastSeen: e.last,
			Packets: e.packets, Bytes: e.bytes,
		})
	}
	t.mu.Unlock()
	// Two goroutines give a packet its time before one of them comes
	// first with the earlier one. So the list can be off by a few entries,
	// and it is put right here, where it is read and not where every
	// packet pays for it.
	if !slices.IsSortedFunc(out, func(a, b Conn) int {
		return b.LastSeen.Compare(a.LastSeen)
	}) {
		slices.SortFunc(out, func(a, b Conn) int {
			return b.LastSeen.Compare(a.LastSeen)
		})
	}
	return out
}

func directionOf(in bool) Direction {
	if in {
		return In
	}
	return Out
}

// sweepLocked takes the entries that expired out of the table, at most
// once in sweepEvery. They are at the end of the list. The caller has the
// mutex.
func (t *table) sweepLocked(now time.Time) {
	if now.Sub(t.swept) < t.sweepEvery {
		return
	}
	t.swept = now
	for t.tail != nil && now.Sub(t.tail.last) >= t.timeout {
		e := t.tail
		t.unlink(e)
		delete(t.entries, e.key)
	}
}

// unlink takes e out of the list.
func (t *table) unlink(e *connEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		t.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		t.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

// pushFront puts e in front of the list.
func (t *table) pushFront(e *connEntry) {
	e.next = t.head
	if t.head != nil {
		t.head.prev = e
	} else {
		t.tail = e
	}
	t.head = e
}
