//go:build windows || darwin

package netcfg

import (
	"fmt"
	"net/netip"
)

// Interface is the interface that carries dst, as a socket is bound with
// it: its index, of a copy of the table of routes that is read again when
// the system says that the table changed. The error is errNoWay when the
// machine has no way to dst without the adapter.
func (b *Bound) Interface(dst netip.Addr) (uint32, error) {
	if err := b.watch(); err != nil {
		return 0, err
	}
	ipv4 := dst.Unmap().Is4()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stale.Swap(false) || b.unwatched() {
		b.table4, b.table6 = nil, nil
	}
	table := &b.table6
	if ipv4 {
		table = &b.table4
	}
	if *table == nil {
		read, err := routesOf(ipv4)
		if err != nil {
			return 0, err
		}
		*table = read
	}
	index, ok := carried(*table, b.tunnel, dst)
	if !ok {
		return 0, fmt.Errorf("%w: %s", errNoWay, dst)
	}
	return index, nil
}
