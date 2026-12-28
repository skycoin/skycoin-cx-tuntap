package filter

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Device is the filter around an adapter, and is a tun.Device itself
// (playbook, section 5.1).
//
// The stack behind the adapter gets a Device and never the adapter. So
// every packet between the adapter and the stack passes the lists here: in
// Read, on its way from the system to the internet, and in Write, on its
// way back. A packet that is dropped is gone before the other side sees
// it. What the machine sends to its own address on the adapter goes to
// neither side, and the lists are not asked of it (LoopBack).
//
// The filter judges by packet, or by connection (DecideConnections). By
// packet, every packet is asked of both lists and the default, and the
// table has an entry for each direction and verdict. By connection, the
// filter asks the deny list alone of every packet; what was decided of a
// connection is told to it (Decided), the table has one entry for the
// connection, and the packets of both directions are counted into it
// (M-Fixing, part 3, sections 4.1 and 4.6). A connection that the deny list
// names is dropped here, and nobody behind the filter hears of it: the
// filter makes its entry itself. The connection of any other packet that
// was never decided is not in the table: a packet that belongs to no
// connection that the stack took goes nowhere.
//
// A Device is safe for use from more than one goroutine.
type Device struct {
	dev    tun.Device
	events <-chan tun.Event
	batch  int

	// rules is the rule set of the moment. SetRules puts a whole new one
	// there in one step, so a packet is matched against one whole rule set,
	// and never against half of a change.
	rules atomic.Pointer[ruleSet]
	// carrier is what stands behind the adapter (see Carrier). nil: then
	// nothing is asked, and every packet that the lists passed crosses.
	carrier atomic.Pointer[carrierBox]
	// byConnection says that what stands behind the adapter decides by
	// connection (DecideConnections): the filter asks the deny list alone
	// of every packet, and the table keeps what was decided.
	byConnection atomic.Bool
	table        *table
	// own is the addresses of the machine on the adapter, as LoopBack said
	// them. They are kept where the kernel does not loop back itself
	// (loop.go).
	own []netip.Addr
	// saidLost is when the log said last that a packet to one of them was
	// lost (loop.go), in nanoseconds; 0 for never.
	saidLost atomic.Int64
}

// Key is a connection as who decides names it: its protocol, and its two
// ends as the question of it names them, the one of the machine first
// (M-Fixing, part 3, section 4.4). The ports are 0 for a protocol that
// has none.
type Key struct {
	Proto              uint8
	Src, Dst           netip.Addr
	SrcPort, DstPort   uint16
	ICMPType, ICMPCode uint8
}

// key2 is the connection as the table keeps it.
func (k Key) key2() connKey2 {
	return connKey2{
		proto: k.Proto, src: k.Src.Unmap(), dst: k.Dst.Unmap(),
		srcPort: k.SrcPort, dstPort: k.DstPort,
		icmpType: k.ICMPType, icmpCode: k.ICMPCode,
	}
}

// Carrier is what stands behind the adapter: the stack of the program
// itself (M-Fixing, part 1, package forward). The stack sends only some of
// the packets on: TCP, UDP and a ping of IPv4. So the filter asks the
// carrier first, and the table of the connections ("conns") has only what
// crosses.
type Carrier interface {
	// Carried says whether the stack sends a packet that leaves the machine
	// on, or answers it itself. One that it does not carry is dropped
	// before the lists say anything of it: as one that is not IP, it is in
	// no table, for nothing crosses.
	Carried(packet []byte) bool
	// Own says whether a packet that comes back to the adapter is the
	// stack's own answer, and not one from anywhere. The lists say of it
	// what they say of every answer, and it is in no table: it is no
	// connection from anywhere.
	Own(packet []byte) bool
}

// carrierBox keeps a Carrier as one that may be nil.
type carrierBox struct{ carrier Carrier }

// Carry makes c say of a packet whether the stack behind the adapter takes
// it (see Carrier). nil says that nothing is asked: the tests of the lists
// alone do that. It is asked once, before the adapter is read.
func (d *Device) Carry(c Carrier) { d.carrier.Store(&carrierBox{c}) }

// DecideConnections makes the filter judge by connection, as part 3 of
// M-Fixing has it: the deny list alone is asked of every packet, and what
// is decided of a connection is told to the filter with Decided. It is
// said once, before the adapter is read, and cannot be taken back: the
// adapter of a program that decides is never judged by packet again.
func (d *Device) DecideConnections() { d.byConnection.Store(true) }

// Decided notes what was decided of the connection k: what happens to its
// packets, and who decided. An entry is made for it, or what an entry of
// the same connection said is changed. It is asked where the connection is
// taken, and again when the lists changed and the decision stands.
func (d *Device) Decided(k Key, allow bool, by string) {
	d.DecidedTo(k, allow, by, "")
}

// DecidedTo is Decided with where a forwarded, processed or open-port
// connection went (M-Fixing, part 4, section 4.6).
func (d *Device) DecidedTo(k Key, allow bool, by, to string) {
	d.table.decided(k.key2(), allow, by, to, time.Now())
}

// Refused notes that the connection k, when it has an entry, is refused from now
// on by the one who let it through: an open port was closed. No entry is made.
func (d *Device) Refused(k Key) { d.table.refused(k.key2()) }

// Verdicts says what the lists of the moment say of one end of a
// connection: its address, its protocol and its port, as the question of
// section 4.4 names them. denied says that the deny list names it, allowed
// that the allow list does. What neither names gets the default, which the
// one who decides knows.
func (d *Device) Verdicts(dst netip.Addr, proto uint8, port uint16) (denied, allowed bool) {
	set := d.rules.Load()
	var p Packet
	p.Proto, p.Dst, p.DstPort = proto, dst, port
	remote := dst.Unmap()
	return listed(set.deny, remote, &p, port), listed(set.allow, remote, &p, port)
}

// Default is the default of the lists of the moment: what a connection
// that no rule names does. What a connection that is open does when the
// default is changed by hand in the file is asked of it again at the next
// "up", as the file says.
func (d *Device) Default() Verdict {
	return d.rules.Load().def
}

// carried says what stands behind the adapter, or nil when nothing does.
func (d *Device) carried() Carrier {
	if box := d.carrier.Load(); box != nil {
		return box.carrier
	}
	return nil
}

// New returns the filter around dev, with rules. The rules are checked
// before anything is made of them.
//
// dev is handed over: from now on the filter is the one to close it, and
// Close closes the adapter with it.
func New(dev tun.Device, rules Rules) (*Device, error) {
	if dev == nil {
		return nil, errors.New("the filter needs an adapter")
	}
	if err := rules.Check(); err != nil {
		return nil, fmt.Errorf("the rules of the filter: %w", err)
	}
	// Both are asked once. A Device must say the same batch size for as
	// long as it lives (see tun.Device), and the events come from the one
	// channel all along.
	batch, events := dev.BatchSize(), dev.Events()
	d := &Device{dev: dev, events: events, batch: batch, table: newTable()}
	d.rules.Store(compile(rules))
	return d, nil
}

// SetRules makes rules the rule set, all of it at once: the default and
// both lists (playbook, M3). The next packet is matched against the new
// ones, whichever thread it comes in, and no packet sees half of a change.
//
// When rules cannot be used, the filter keeps the rule set it has, and
// says what is wrong.
func (d *Device) SetRules(rules Rules) error {
	if err := rules.Check(); err != nil {
		return fmt.Errorf("the rules of the filter: %w", err)
	}
	d.rules.Store(compile(rules))
	return nil
}

// Ahead is the room the adapter needs before each packet (tun.Ahead).
func (d *Device) Ahead() int { return tun.Ahead(d.dev) }

// Read is the read of the adapter, without the packets that the lists
// drop (see tun.Device). What the adapter said, including its error, is
// said here too: the packets it gave are those that passed. On macOS, what
// the machine sends to its own address on the adapter goes back into it
// first, and is not among them (LoopBack).
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < d.Ahead() {
		return 0, io.ErrShortBuffer // the adapter would look before the buffer
	}
	n, err := d.read(bufs, sizes, offset)
	return d.passOut(bufs, sizes, offset, n), err
}

// passOut is the filter over the n packets that the adapter read: a packet
// that leaves the machine. It returns how many are passed on. Those are
// then the first of bufs: a packet that stays moves up into the place of
// one that was dropped, by its bytes, so that every buffer stays where the
// caller put it.
func (d *Device) passOut(bufs [][]byte, sizes []int, offset, n int) int {
	if n <= 0 {
		return max(n, 0)
	}
	set, now := d.rules.Load(), time.Now()
	var p Packet
	kept := 0
	for i := 0; i < n; i++ {
		size := sizes[i]
		if size <= 0 || offset < 0 || offset >= len(bufs[i]) ||
			size > len(bufs[i])-offset {
			continue // what the adapter says is not in the buffer
		}
		packet := bufs[i][offset : offset+size]
		// What the stack behind the adapter does not send on crosses
		// nothing: the lists are not asked (Carrier).
		if c := d.carried(); c != nil && !c.Carried(packet) {
			continue
		}
		if !d.passes(&p, packet, Out, set, now, true) {
			continue
		}
		if i != kept {
			if len(bufs[kept])-offset < size {
				continue // it does not fit where it would go: not passed on
			}
			copy(bufs[kept][offset:], packet)
			sizes[kept] = size
		}
		kept++
	}
	return kept
}

// Write is the write to the adapter, without the packets that the lists
// drop (see tun.Device). A packet here comes from the stack, on its way to
// the system.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	set, now := d.rules.Load(), time.Now()
	var (
		p    Packet
		kept [][]byte // nil while every packet is passed on
	)
	for i, buf := range bufs {
		// The caller says where the packet starts in the buffer, and it
		// ends with the buffer.
		if offset < 0 || offset >= len(buf) {
			if kept == nil {
				kept = append(make([][]byte, 0, len(bufs)), bufs[:i]...)
			}
			continue
		}
		// The stack's own answer is judged like every answer, and is not
		// counted (Carrier).
		counted := true
		if c := d.carried(); c != nil && c.Own(buf[offset:]) {
			counted = false
		}
		if !d.passes(&p, buf[offset:], In, set, now, counted) {
			if kept == nil {
				kept = append(make([][]byte, 0, len(bufs)), bufs[:i]...)
			}
			continue
		}
		if kept != nil {
			kept = append(kept, buf)
		}
	}
	if kept != nil {
		bufs = kept // the list of the caller is not changed
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	return d.dev.Write(bufs, offset)
}

// passes says whether a packet goes on, and counts it in the connection
// table. dir says which way it goes, and so which address and which port
// are the ones at the other end. counted says whether it is one of a
// connection (Carrier).
//
// By connection (DecideConnections), the deny list alone is asked of the
// packet, and the packet is counted into the entry of its connection, when
// there is one: what was decided of the connection is in the table
// already, and what was decided of no connection is counted nowhere. A
// packet that leaves and that the deny list names makes the entry of its
// connection: the stack does not see it. A later fragment makes none, for
// it has no port and is of no connection that can be named, and neither does
// a packet that comes back.
func (d *Device) passes(p *Packet, packet []byte, dir Direction,
	set *ruleSet, now time.Time, counted bool) bool {
	if err := p.Parse(packet); err != nil {
		// Not IP, or a header that cannot be parsed: dropped, whatever the
		// lists say. It is not in the table: nothing is known of it.
		return false
	}
	remote := p.Dst
	if dir == In {
		remote = p.Src
	}
	if d.byConnection.Load() {
		if listed(set.deny, remote, p, endPort(p, dir)) {
			if dir == Out && !p.Fragment {
				d.table.denied(p, now)
			}
			return false
		}
		d.table.counted(p, dir, now)
		return true
	}
	verdict := set.verdict(remote, p, endPort(p, dir))
	if counted {
		d.table.add(p, dir, verdict, now)
	}
	return verdict == Allow
}

// endPort is the port at the other end of a packet, as remote is its
// address (passes): where a connection of the machine goes to when the
// packet leaves, and where it comes from when it comes back. It is 0 for
// a protocol without ports and for a fragment that is not the first one,
// which a rule with a port does not name.
func endPort(p *Packet, dir Direction) uint16 {
	if dir == In {
		return p.SrcPort
	}
	return p.DstPort
}

// Conns returns the connection table as it is now, the entry seen last first
// (playbook, M3): one entry for each connection, or by packet, one for each
// direction of each connection.
func (d *Device) Conns() []Conn {
	return d.table.conns(time.Now())
}

// Close closes the adapter (see tun.Device). The filter is closed with it:
// nothing more passes, and what was in the connection table is still
// asked for.
func (d *Device) Close() error { return d.dev.Close() }

// A Device is a tun.Device, as the stack behind the adapter gets it.
var _ tun.Device = (*Device)(nil)

// File, MTU, Name, Events and BatchSize are those of the adapter.
func (d *Device) File() *os.File           { return d.dev.File() }
func (d *Device) MTU() (int, error)        { return d.dev.MTU() }
func (d *Device) Name() (string, error)    { return d.dev.Name() }
func (d *Device) Events() <-chan tun.Event { return d.events }
func (d *Device) BatchSize() int           { return d.batch }
