package filter

import (
	"io"
	"log"
	"net/netip"
	"slices"
	"time"
)

// What the machine sends to its own address on the adapter, where the
// kernel does not loop it back itself (kernelLoopsBack): macOS.
//
// The filter writes the packet back into the adapter at once, as if it had
// come from the wire: the kernel delivers it, as the others deliver what
// they loop back inside themselves. The lists are not asked and the table
// says nothing of it: where the kernel does it, the packet never crosses
// the adapter, and so never crosses the lists.

// LoopBack tells the filter the addresses of the machine on the adapter, as
// config.json has them. From then on what the machine sends to one of them
// is written back into the adapter as it is read (read). It is said once,
// before the adapter is read. Where the kernel loops back itself it says
// nothing.
func (d *Device) LoopBack(own []netip.Addr) {
	if kernelLoopsBack {
		return
	}
	d.own = slices.Clone(own)
}

// read is the read of the adapter (Read): what the machine sends to its
// own address on the adapter is written back first, and is not among the
// packets given. When every packet of a read was, the next read is waited
// for in its place.
func (d *Device) read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for len(d.own) > 0 {
		n, err := d.dev.Read(bufs, sizes, offset)
		if n <= 0 {
			return n, err
		}
		var (
			back  [][]byte // what goes back into the adapter
			wasTo = make([]bool, n)
		)
		for i := 0; i < n; i++ {
			size := sizes[i]
			if size <= 0 || offset < 0 || offset >= len(bufs[i]) || size > len(bufs[i])-offset {
				// What the adapter says is not in the buffer: nothing is
				// written back of this read, and Read says of it what it
				// says of every such one.
				return n, err
			}
			packet := bufs[i][offset : offset+size]
			if slices.Contains(d.own, destination(packet)) {
				// The buffers of a read are longer than their packets, and
				// the adapter takes one that ends with its packet
				// (tun.Device): the packet gets a buffer of its own.
				buf := make([]byte, offset+size)
				copy(buf[offset:], packet)
				back, wasTo[i] = append(back, buf), true
			}
		}
		if len(back) == 0 {
			return n, err
		}
		wrote, werr := d.dev.Write(back, offset)
		if werr == nil && wrote != len(back) {
			werr = io.ErrShortWrite
		}
		if werr != nil {
			// The packets are lost, as packets on a network are, and who sent
			// them sends them again. The adapter goes on: when it is gone, its
			// next read says so.
			d.sayLost(werr)
		}
		// Those that stay move up into the places of those that went back,
		// by their bytes: every buffer stays where the caller put it.
		kept := 0
		for i := 0; i < n; i++ {
			if wasTo[i] {
				continue
			}
			size := sizes[i]
			if i != kept {
				if len(bufs[kept])-offset < size {
					return 0, io.ErrShortBuffer // it does not fit where it would go
				}
				copy(bufs[kept][offset:], bufs[i][offset:offset+size])
				sizes[kept] = size
			}
			kept++
		}
		if kept > 0 || err != nil {
			return kept, err
		}
	}
	return d.dev.Read(bufs, sizes, offset)
}

// destination is the address a packet of IP goes to. It is not valid when
// the packet is not one of IP.
func destination(packet []byte) netip.Addr {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		return netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})
	case len(packet) >= 40 && packet[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(packet[24:40]))
	}
	return netip.Addr{}
}

// lostEvery is how often sayLost says something at most.
const lostEvery = time.Minute

// sayLost says in the log that what the machine sent to its own address on
// the adapter could not be written back, and is lost.
func (d *Device) sayLost(err error) {
	now := time.Now().UnixNano()
	last := d.saidLost.Load()
	if last != 0 && now-last < int64(lostEvery) || !d.saidLost.CompareAndSwap(last, now) {
		return
	}
	log.Printf("a packet that the machine sent to its own address on the adapter is lost: "+
		"writing it back into the adapter: %v", err)
}
