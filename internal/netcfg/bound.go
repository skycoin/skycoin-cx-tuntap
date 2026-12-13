package netcfg

import "net/netip"

// What keeps the sockets of tuntap itself on the network card while the
// adapter has the route to everything (M-Fixing, part 1). By the routes
// alone a socket of tuntap would go into the adapter and come back to
// the stack that sent it. So every socket that the stack opens to send
// something on is bound to the interface of the way out, before it
// connects. The choice of the interface is made here, without Windows,
// so that a test can follow it; the socket itself is bound in
// bound_windows.go (rule C1).

// carried is the interface that carries addr when the routes of the
// adapter (iface tunnel) are passed over: its index, as a socket option
// names it. table is the routes of the family of addr. false when the
// machine has no way to addr without the adapter.
func carried(table []forward, tunnel uint64, addr netip.Addr) (uint32, bool) {
	best, _, ok := wayOutside(table, tunnel, addr.Unmap())
	return best.index, ok && best.index != 0
}
