//go:build darwin

package netcfg

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The table of routes of macOS, read from the kernel: what the sockets of
// the stack are bound by (bound_darwin.go), what is taken off the adapter
// (netcfg_darwin.go), and the routes of the local networks
// (localnets_darwin.go).
//
// The table is asked for with sysctl, as "netstat -r" asks for it, and
// without cgo: sysctl resolves the name "net.route.0.0" to no numbers on
// macOS, so the numbers are given. The kernel answers with the messages
// of its routing socket, one after the other (bsd/net/rtsock.c,
// sysctl_dumpentry and rt_msg2):
//
//	rt_msghdr   92 bytes: the length of the message, its type, the index
//	            of the interface, the flags, and which addresses follow
//	            (a test reads the length of a message the kernel wrote)
//	addresses   after it, each with the length it names, rounded up to
//	            four bytes. A mask that is all zeroes has the length 0,
//	            and takes four bytes.
//
// A route is a message of the type RTM_GET, which is 4 on macOS and not
// as in the BSDs. The dump has the addresses of the interfaces too, as
// other types of message: they are passed over.
//
// No other account can change what is read: the kernel writes it. It is
// checked at every step, and a message that is not as the kernel writes
// it ends the reading with an error, instead of a route that is not there.

// netRoute is the request for the whole table, of both families. The
// first two numbers are the top of every request (CTL_NET, PF_ROUTE), the
// third the node under which the kernel answers, then the family (0 is
// every family), the operation (NET_RT_DUMP), and its argument.
var netRoute = [6]int32{4, 17, 0, 0, unix.NET_RT_DUMP, 0}

// rtMsgHeader is sizeof(struct rt_msghdr) on a machine of 64 bits: up to
// the metrics, which are 14 numbers of 4 bytes.
const rtMsgHeader = 92

// The flags of a route that say what it is for (sys/net/route.h).
const (
	rtfUp      = 0x1       // RTF_UP: the route can be used
	rtfReject  = 0x8       // RTF_REJECT: the kernel answers that there is no way
	rtfIfscope = 0x1000000 // RTF_IFSCOPE: for a socket bound to one interface
)

// dumpRoutes asks the kernel for its table and returns what it wrote. A
// test stands in for it.
var dumpRoutes = dumpKernelRoutes

// dumpKernelRoutes is dumpRoutes: two calls of sysctl, the first for how
// much there is, the second to read it.
func dumpKernelRoutes() ([]byte, error) {
	mib := netRoute
	size := uintptr(0)
	_, _, errno := unix.Syscall6(unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
		0, uintptr(unsafe.Pointer(&size)), 0, 0)
	if errno != 0 {
		return nil, fmt.Errorf("asking for the table of routes: %w", errno)
	}
	// The table can grow in between the two calls. The kernel answers ENOMEM
	// then: there is some room more than it asked for, and it is asked again
	// with twice the room, a few times.
	room := size + size/8 + 4096
	for try := 1; ; try++ {
		buf := make([]byte, room)
		size = room
		_, _, errno = unix.Syscall6(unix.SYS___SYSCTL,
			uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, 0)
		if errno == 0 {
			return buf[:size], nil
		}
		if errno != unix.ENOMEM || try == dumpTries {
			return nil, fmt.Errorf("reading the table of routes: %w", errno)
		}
		room *= 2
	}
}

// dumpTries is how often the table is asked for while it grows.
const dumpTries = 5

// routeEntry is one route of the table, as the kernel has it.
type routeEntry struct {
	// to is the network of the route, with its mask.
	to netip.Prefix
	// iface is the interface the route goes out of: its index, as the
	// socket options of macOS name it (IP_BOUND_IF).
	iface uint32
	// scoped says that the route is for sockets bound to its interface
	// alone (RTF_IFSCOPE).
	scoped bool
}

// readRoutes reads the table of the machine: every route that is up, with
// the network it is for and the interface it goes out of. A route that
// the kernel takes as a refusal (RTF_REJECT) is left out: by it nothing
// goes out, as by none.
func readRoutes() ([]routeEntry, error) {
	data, err := dumpRoutes()
	if err != nil {
		return nil, err
	}
	return parseRoutes(data)
}

// parseRoutes reads the messages of the kernel: one routeEntry for each
// route that is up. A message that is not as the kernel writes it is an
// error, and not a route.
func parseRoutes(data []byte) ([]routeEntry, error) {
	var out []routeEntry
	for len(data) > 0 {
		if len(data) < rtMsgHeader {
			return nil, fmt.Errorf("the table of routes ends in a message of %d bytes", len(data))
		}
		size := int(binary.NativeEndian.Uint16(data[:2]))
		if size < rtMsgHeader || size > len(data) {
			return nil, fmt.Errorf("a message of the table of routes has %d bytes, and %d are left: "+
				"the table changed as it was read", size, len(data))
		}
		msg := data[:size]
		data = data[size:]
		if msg[3] != unix.RTM_GET {
			continue // an address or an interface: the dump has those too
		}
		flags := binary.NativeEndian.Uint32(msg[8:12])
		if flags&(rtfUp|rtfReject) != rtfUp {
			continue // it is down, or the kernel refuses it
		}
		dst, mask, err := routeAddresses(msg)
		if err != nil {
			return nil, err
		}
		if !dst.IsValid() {
			continue // not an address of IP, as a link is: no route for a socket
		}
		if mask < 0 {
			mask = dst.BitLen() // the kernel wrote no mask: a route to one address
		}
		if mask > dst.BitLen() {
			return nil, fmt.Errorf("the route to %s has a mask of %d bits", dst, mask)
		}
		out = append(out, routeEntry{
			to:     netip.PrefixFrom(dst, mask).Masked(),
			iface:  uint32(binary.NativeEndian.Uint16(msg[4:6])),
			scoped: flags&rtfIfscope != 0,
		})
	}
	return out, nil
}

// routeAddresses returns the destination of the route of msg and the
// length of its mask, or -1 when the kernel wrote no mask: the route is
// for one address then (RTF_HOST).
func routeAddresses(msg []byte) (dst netip.Addr, mask int, err error) {
	addrs := binary.NativeEndian.Uint32(msg[12:16])
	off := rtMsgHeader
	var maskSA []byte
	for bit := 0; bit < 8; bit++ {
		if addrs&(1<<bit) == 0 {
			continue
		}
		if off >= len(msg) {
			return netip.Addr{}, 0, fmt.Errorf("the addresses of a route end before they should: "+
				"%d bytes of %d", off, len(msg))
		}
		l := int(msg[off])
		// The length the kernel wrote, rounded up to four bytes; a length
		// of 0 is four bytes too (rt_msg2, ROUNDUP32).
		step := max((l+3)&^3, 4)
		if off+step > len(msg) || l > step {
			return netip.Addr{}, 0, fmt.Errorf("an address of a route has %d bytes, and %d are "+
				"left of the message", l, len(msg)-off)
		}
		switch bit {
		case unix.RTAX_DST:
			dst = sockAddr(msg[off : off+l])
		case unix.RTAX_NETMASK:
			maskSA = msg[off : off+l]
		}
		off += step
	}
	if off != len(msg) {
		return netip.Addr{}, 0, fmt.Errorf("the addresses of a route end at byte %d of %d: the "+
			"kernel writes them in another way than here", off, len(msg))
	}
	if maskSA == nil {
		return dst, -1, nil
	}
	// The mask is read by the family of the destination: the kernel writes
	// the mask of a route to one address (a clone) with no family of its
	// own, as was seen on a Mac.
	return dst, maskBits(maskSA, dst), nil
}

// sockAddr reads an address of the kernel: of IPv4 (sockaddr_in) or of
// IPv6 (sockaddr_in6), without the zone of the scope that it may name. An
// address of another family gives none.
func sockAddr(sa []byte) netip.Addr {
	switch {
	case len(sa) >= 16 && sa[1] == syscall.AF_INET:
		return netip.AddrFrom4([4]byte(sa[4:8]))
	case len(sa) >= 28 && sa[1] == syscall.AF_INET6:
		return netip.AddrFrom16([16]byte(sa[8:24]))
	}
	return netip.Addr{}
}

// maskBits is the length of the mask the kernel wrote for a route to dst,
// as it writes it: as many bytes as the mask needs, from the left. A mask
// with no byte is all zeroes: the mask of the route to everything.
func maskBits(sa []byte, dst netip.Addr) int {
	if len(sa) == 0 {
		return 0
	}
	off := 4 // the address of sockaddr_in
	if dst.Is6() {
		off = 8 // the address of sockaddr_in6
	}
	if len(sa) <= off {
		return 0 // the length names no byte of the mask
	}
	bits := 0
	for _, b := range sa[off:] {
		if b == 0xff {
			bits += 8
			continue
		}
		for m := byte(0x80); m != 0 && b&m != 0; m >>= 1 {
			bits++
		}
		break // what follows the first byte that is not all ones is zeroes
	}
	return bits
}

// forwards is the table as the sockets of the stack read it (wayOutside).
// A route for sockets bound to one interface alone loses to a route for
// every socket of the same length: that is the one a socket goes by
// unless it is bound.
//
// tunnels are the interfaces that are a point-to-point link, as a utun is.
// macOS keeps a route to everything of IPv6 on each utun of its own, for
// sockets bound to it alone. Those are no way to the internet, and they are
// left out: on a network without IPv6 they are the only ones there are, and
// tuntap took one of them for the way. The same of a card stays: it is the
// way while macOS has not made the card the first of the machine yet.
func forwards(table []routeEntry, tunnels map[uint32]bool) []forward {
	out := make([]forward, 0, len(table))
	for _, r := range table {
		if r.scoped && r.to.Bits() == 0 && tunnels[r.iface] {
			continue
		}
		f := forward{to: r.to, iface: uint64(r.iface), index: r.iface}
		if r.scoped {
			f.metric = 1
		}
		out = append(out, f)
	}
	return out
}

// pointToPoint are the interfaces of the machine that are a point-to-point
// link (forwards).
func pointToPoint() (map[uint32]bool, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("reading the interfaces of the machine: %w", err)
	}
	out := map[uint32]bool{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagPointToPoint != 0 {
			out[uint32(iface.Index)] = true
		}
	}
	return out, nil
}
