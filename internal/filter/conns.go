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

// Conn is one entry of the connection table (playbook, M3): one
// connection, and what was seen of it.
//
// Before M-Fixing, part 3, an entry was one direction of one connection,
// with the verdict that its packets got; now it is one connection, when
// the filter decides by connection (DecideConnections), and both
// directions of it are counted into it. What was decided is in Allow and
// By.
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
	ICMPType, ICMPCode uint8
	Fragment           bool
	// By is who decided of the connection, when somebody did: the allow
	// list, the deny list, the default, or the name of the instance that
	// decides or opened the port. "" when nobody did: the filter decided by
	// packet, as before part 3.
	By string
	// To is where the connection went when it was forwarded or processed
	// (including open ports): "<addr>:<port>", e.g. "192.0.2.7:8443" or
	// "127.0.0.1:7007" (M-Fixing, part 4, section 4.6). "" otherwise.
	To                  string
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
// ports are two entries (R3-01). It is the key of the table of packets,
// which is what the filter keeps when nothing behind the adapter decides
// by connection (DecideConnections).
type connKey struct {
	verdict            Verdict
	in                 bool
	proto              uint8
	src, dst           netip.Addr
	srcPort, dstPort   uint16
	icmpType, icmpCode uint8
}

// connKey2 is a connection as the one who decides by connection names it:
// what both ends are, and no direction and no verdict, for the entries of
// the decisions (connLive). The entries of the two tables are in one list,
// so that the sweep and the order of "conns" are as they were.
type connKey2 struct {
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
	live           connKey2 // what the connection is, when it was decided
	decided        bool     // an entry of a decision (connLive), not of a packet
	allow          bool     // what was decided: the packets pass, or not
	by             string   // who decided: a list, the default, or an instance
	to             string   // where a forward/process/open-port connection went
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

	mu      sync.Mutex
	entries map[connKey]*connEntry
	// live is the entries of the connections that somebody decided
	// (connLive). It is there only when the filter decides by connection
	// (DecideConnections), and entries is not then.
	live       map[connKey2]*connEntry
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
	out := make([]Conn, 0, len(t.entries)+len(t.live))
	for e := t.head; e != nil; e = e.next {
		conn := Conn{
			Direction: directionOf(e.in),
			Proto:     e.key.proto, Src: e.key.src, Dst: e.key.dst,
			SrcPort: e.key.srcPort, DstPort: e.key.dstPort,
			ICMPType: e.key.icmpType, ICMPCode: e.key.icmpCode,
			Fragment: e.fragment, FirstSeen: e.first, LastSeen: e.last,
			Packets: e.packets, Bytes: e.bytes,
		}
		if e.decided {
			conn.Verdict = verdictOf(e.allow)
			conn.By = e.by
			conn.To = e.to
			conn.Direction = Out // the connection went out, as it was asked
		} else {
			conn.Verdict = e.key.verdict
		}
		out = append(out, conn)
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

// verdictOf is the verdict of what was decided: the packets pass, or not.
func verdictOf(allow bool) Verdict {
	if allow {
		return Allow
	}
	return Deny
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
		if e.decided {
			delete(t.live, e.live)
			continue
		}
		delete(t.entries, e.key)
	}
}

// decided notes what was decided of a connection, by whom, and where it went
// when forwarded or processed (to): the entry is made, or what an entry of
// the connection said is changed (a second ping of the same ends, or a
// connection that the lists closed). The packets of both directions are
// counted into the entry from here on.
func (t *table) decided(k connKey2, allow bool, by, to string, now time.Time) {
	if t.max <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.decidedLocked(k, allow, by, to, now)
}

// denied notes a packet that leaves the machine and that the deny list
// names: the filter drops it, and nobody behind the filter is asked of its
// connection, so the filter itself says what became of it. The entry is the
// one that decided makes for the same connection, and the packet is counted
// into it, the first one too.
//
// The connection may have been open when the rule came: the entry that it has
// is changed, and the one who decided of it changes it again as the connection
// is closed. Where it went stays in the entry.
func (t *table) denied(p *Packet, now time.Time) {
	if t.max <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	k := connKey2{
		proto: p.Proto, src: p.Src, dst: p.Dst,
		srcPort: p.SrcPort, dstPort: p.DstPort,
	}
	to := ""
	if e, there := t.live[k]; there {
		to = e.to
	}
	e := t.decidedLocked(k, false, ByDeny, to, now)
	e.packets++
	e.bytes += uint64(p.Length)
}

// refused notes that nothing of the connection k passes any more, when it has an
// entry. Who decided of it, and where it went, stay in the entry. One that has
// no entry gets none.
func (t *table) refused(k connKey2) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, there := t.live[k]; there {
		e.allow = false
	}
}

// decidedLocked is the entry of the connection k with what was decided of
// it, seen at now. The caller has the mutex, and the table holds at least
// one entry.
func (t *table) decidedLocked(k connKey2, allow bool, by, to string, now time.Time) *connEntry {
	t.sweepLocked(now)
	e, there := t.live[k]
	if !there {
		if t.live == nil {
			t.live = make(map[connKey2]*connEntry)
		}
		if len(t.live) >= t.max {
			// The table is full: the entry that was not seen for the
			// longest makes room.
			e = t.tail
			if e.decided {
				delete(t.live, e.live)
			} else {
				delete(t.entries, e.key)
			}
			t.unlink(e)
		} else {
			e = new(connEntry)
		}
		e.decided, e.live = true, k
		e.in = false
		e.fragment = false
		e.first = now
		e.packets, e.bytes = 0, 0
		t.live[k] = e
	} else {
		t.unlink(e)
	}
	e.allow, e.by, e.to = allow, by, to
	e.key = connKey{
		proto: k.proto, src: k.src, dst: k.dst,
		srcPort: k.srcPort, dstPort: k.dstPort,
		icmpType: k.icmpType, icmpCode: k.icmpCode,
	}
	// A question of ICMP has no type, for the request and the answer are of
	// one connection (counted). What is decided of is an echo request: no
	// other message of ICMP goes on.
	switch k.proto {
	case protoICMP:
		e.key.icmpType = icmpEchoRequest
	case protoICMPv6:
		e.key.icmpType = icmpv6EchoRequest
	}
	e.last = now
	t.pushFront(e)
	return e
}

// counted counts a packet into the entry of its connection, when there is
// one: the packet as it was read, in the way it went. A packet of the
// other direction is counted into the same entry, by its other end. A
// packet of no connection that was decided is counted nowhere.
func (t *table) counted(p *Packet, dir Direction, now time.Time) {
	// A pair of pings is one connection: its request and its answer carry
	// types of their own, and the entry was decided with the type 0 that
	// a question of ICMP has. The key of a packet of ICMP says no type,
	// so that both count into the entry (R-Fixing-16). The entry says that
	// it is an echo request from the decision on (decidedLocked).
	icmp := p.Proto == protoICMP || p.Proto == protoICMPv6
	first := connKey2{
		proto: p.Proto, src: p.Src, dst: p.Dst,
		srcPort: p.SrcPort, dstPort: p.DstPort,
	}
	second := connKey2{
		proto: p.Proto, src: p.Dst, dst: p.Src,
		srcPort: p.DstPort, dstPort: p.SrcPort,
	}
	if !icmp {
		first.icmpType, first.icmpCode = p.ICMPType, p.ICMPCode
		second.icmpType, second.icmpCode = p.ICMPType, p.ICMPCode
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, there := t.live[first]
	if !there {
		e, there = t.live[second]
	}
	if !there {
		return
	}
	t.unlink(e)
	e.last = now
	e.packets++
	e.bytes += uint64(p.Length)
	t.pushFront(e)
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
