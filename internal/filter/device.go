package filter

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Device is the filter around an adapter, and is a tun.Device itself
// (playbook, section 5.1).
//
// The transport gets a Device and never the adapter. So every packet
// between the adapter and the transport passes the lists here: in Read, on
// its way from the system to the peers, and in Write, on its way back. A
// packet that is dropped is gone before the other side sees it.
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
	// carrier is what stands behind the adapter when it is not a tunnel
	// (see Carrier). nil then: a tunnel takes every packet that passed.
	carrier atomic.Pointer[carrierBox]
	table   *table
}

// Carrier is what stands behind the adapter of a machine that has no tunnel
// to other machines: the stack of the program itself (M-Fixing, part 1,
// package forward). A tunnel takes every packet that the lists passed. The
// stack sends only some on: TCP, UDP and a ping of IPv4. So the filter asks
// the carrier first, and the table of the connections ("conns") has only
// what crosses, as it has on a hub (package forward, toInternet).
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
// it (see Carrier). nil says that a tunnel is behind the adapter, as
// before. It is asked once, before the adapter is read.
func (d *Device) Carry(c Carrier) { d.carrier.Store(&carrierBox{c}) }

// carried says what stands behind the adapter, or nil for a tunnel.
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
	// long as it lives (see tun.Device), and WireGuard reads the events
	// from the channel it was given.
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

// Read is the read of the adapter, without the packets that the lists
// drop (see tun.Device). What the adapter said, including its error, is
// said here too: the packets it gave are those that passed.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.dev.Read(bufs, sizes, offset)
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
		// nothing: the lists are not asked, as on a hub (Carrier).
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
// drop (see tun.Device). A packet here arrives from a peer, on its way to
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

// Forwarded says whether a packet that a hub forwards for a client goes
// on (M6): what is neither for the hub nor for another machine of the
// tunnel, and goes to the internet in the name of the hub. It is checked
// as a packet of a program of the hub would be, and counted like one: by
// where it goes when it goes out (Out), by where it comes from when it
// comes back (In).
//
// The client is asked too (S6-05): a packet is asked of both of its ends,
// and a client whose address is in the deny list is forwarded nothing,
// whichever way. So "deny add" of the address of a client on a hub cuts
// it off from the hub and from the internet. At the client's end only a
// deny counts: the default and the allow list say what may be reached,
// and not who may ask, so that a hub whose default is "deny" forwards as
// it did for the clients it does not deny. The packet is counted once,
// with the verdict it got.
//
// Each end is asked as the filter asks the other end of a packet (passes):
// by its address, and for a rule with a port by the port of that end.
func (d *Device) Forwarded(packet []byte, dir Direction) bool {
	set, now := d.rules.Load(), time.Now()
	var p Packet
	if err := p.Parse(packet); err != nil {
		return false // not in the table: nothing is known of it (see passes)
	}
	remote, client := p.Dst, p.Src
	remotePort, clientPort := p.DstPort, p.SrcPort
	if dir == In {
		remote, client = p.Src, p.Dst
		remotePort, clientPort = p.SrcPort, p.DstPort
	}
	verdict := set.verdict(remote, &p, remotePort)
	if set.denied(client, &p, clientPort) {
		verdict = Deny
	}
	d.table.add(&p, dir, verdict, now)
	return verdict == Allow
}

// passes says whether a packet goes on, and counts it in the connection
// table. dir says which way it goes, and so which address and which port
// are the ones at the other end. counted says whether it is one of a
// connection (Carrier).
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

// Conns returns the connection table as it is now: one entry for each
// direction of each connection, the one seen last first (playbook, M3).
func (d *Device) Conns() []Conn {
	return d.table.conns(time.Now())
}

// Close closes the adapter (see tun.Device). The filter is closed with it:
// nothing more passes, and what was in the connection table is still
// asked for.
func (d *Device) Close() error { return d.dev.Close() }

// A Device is a tun.Device, as the transport gets it.
var _ tun.Device = (*Device)(nil)

// File, MTU, Name, Events and BatchSize are those of the adapter.
func (d *Device) File() *os.File           { return d.dev.File() }
func (d *Device) MTU() (int, error)        { return d.dev.MTU() }
func (d *Device) Name() (string, error)    { return d.dev.Name() }
func (d *Device) Events() <-chan tun.Event { return d.events }
func (d *Device) BatchSize() int           { return d.batch }
