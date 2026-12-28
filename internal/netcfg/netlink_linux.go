//go:build !android

package netcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What the network code asks of the kernel of Linux, on a socket of netlink
// (rtnetlink(7)): links, addresses, routes and rules. There is no program of
// the system in between, and no library: what is needed is little, and each
// question is one message.
//
// Every question has a socket of its own, which is closed with the answer:
// nothing is shared, and nothing has to be kept.

// answerWithin is how long the kernel may take to answer. It answers at
// once, and an "up" that waits for it must not hang.
const answerWithin = 10 // seconds

// attribute is one attribute of a message: its number, and what it holds.
type attribute struct {
	kind  uint16
	value []byte
}

func number(kind uint16, value uint32) attribute {
	return attribute{kind, binary.NativeEndian.AppendUint32(nil, value)}
}

func address(kind uint16, a netip.Addr) attribute { return attribute{kind, a.AsSlice()} }

// message is the bytes of a message after its header: head is the structure
// of its kind, and the attributes follow, each at a multiple of 4 bytes.
func message(head []byte, attributes ...attribute) []byte {
	b := append([]byte(nil), head...)
	for _, a := range attributes {
		b = binary.NativeEndian.AppendUint16(b, uint16(4+len(a.value)))
		b = binary.NativeEndian.AppendUint16(b, a.kind)
		b = append(b, a.value...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	return b
}

// bytesOf is the structure v as the kernel reads it.
func bytesOf[T unix.RtMsg | unix.IfAddrmsg | unix.IfInfomsg](v *T) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(v)), unsafe.Sizeof(*v))
}

// ask sends one message to the kernel, and gives what it answers: the
// entries of a table for a dump, and nothing for a change. The error is the
// number that the kernel gave, so that errors.Is finds it.
//
// A test stands in for it.
var ask = askKernel

func askKernel(kind, flags uint16, body []byte) ([]syscall.NetlinkMessage, error) {
	return untilWhole(func() ([]syscall.NetlinkMessage, error) { return askOnce(kind, flags, body) })
}

// errChanged says that a table changed while the kernel wrote it out: entries may
// be missing in the answer.
var errChanged = errors.New("the table of the kernel changed while it was read")

// untilWhole reads a table again when it changed meanwhile. One that changes each
// time is an error: what is missing in it is not known.
func untilWhole(read func() ([]syscall.NetlinkMessage, error)) (answer []syscall.NetlinkMessage, err error) {
	for i := range 10 {
		time.Sleep(time.Duration(i) * 5 * time.Millisecond)
		if answer, err = read(); !errors.Is(err, errChanged) {
			break
		}
	}
	return answer, err
}

// noFamily says that err is the answer of a kernel that has not the family: a
// machine can be started without IPv6.
func noFamily(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP)
}

func askOnce(kind, flags uint16, body []byte) (answer []syscall.NetlinkMessage, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("opening a socket of netlink: %w", err)
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO,
		&unix.Timeval{Sec: answerWithin}); err != nil {
		return nil, err
	}
	msg := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(body))
	const sequence = 1
	binary.NativeEndian.PutUint32(msg[0:], uint32(unix.SizeofNlMsghdr+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], kind)
	binary.NativeEndian.PutUint16(msg[6:], flags|unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(msg[8:], sequence)
	if err := unix.Sendto(fd, append(msg, body...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	return readAnswer(fd, flags, sequence)
}

// readAnswer reads the answer to the question with that number and those flags.
func readAnswer(fd int, flags uint16, sequence uint32) (answer []syscall.NetlinkMessage, err error) {
	dump, changed := flags&unix.NLM_F_DUMP == unix.NLM_F_DUMP, false
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("waiting for the answer of the kernel: %w", err)
		}
		// Each message has a copy of its own: the buffer is used again.
		messages, err := syscall.ParseNetlinkMessage(append([]byte(nil), buf[:n]...))
		if err != nil {
			return nil, fmt.Errorf("reading the answer of the kernel: %w", err)
		}
		for _, m := range messages {
			if m.Header.Seq != sequence {
				continue
			}
			changed = changed || dump && m.Header.Flags&unix.NLM_F_DUMP_INTR != 0
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				if changed {
					return nil, errChanged
				}
				return answer, nil
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return nil, errors.New("the kernel gave an error that cannot be read")
				}
				if number := int32(binary.NativeEndian.Uint32(m.Data)); number != 0 {
					return nil, unix.Errno(-number)
				}
				return answer, nil // the change is made
			}
			answer = append(answer, m)
			// The answer to a question about one entry is one message, and
			// nothing ends it.
			if flags&(unix.NLM_F_DUMP|unix.NLM_F_ACK) == 0 {
				return answer, nil
			}
		}
	}
}

// attributesOf reads the attributes that stand after the first size bytes
// of data, by their number.
func attributesOf(data []byte, size int) map[uint16][]byte {
	found := map[uint16][]byte{}
	for b := data[min(size, len(data)):]; len(b) >= 4; {
		length := int(binary.NativeEndian.Uint16(b))
		if length < 4 || length > len(b) {
			break
		}
		// The two highest bits say how the attribute is written.
		found[binary.NativeEndian.Uint16(b[2:])&0x3fff] = b[4:length]
		b = b[min((length+3)&^3, len(b)):]
	}
	return found
}

// numberIn is the number that the attribute kind holds: 0 when there is
// none.
func numberIn(attributes map[uint16][]byte, kind uint16) uint32 {
	if v := attributes[kind]; len(v) == 4 {
		return binary.NativeEndian.Uint32(v)
	}
	return 0
}

// addressIn is the address that an attribute holds, when it is one of the
// family.
func addressIn(value []byte, ipv4 bool) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(value)
	return a, ok && a.Is4() == ipv4
}

// familyOf is the number of the family for the kernel.
func familyOf(ipv4 bool) uint8 {
	if ipv4 {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// kernelRoute is one route of the kernel, of any of its tables.
type kernelRoute struct {
	to    netip.Prefix
	table uint32
	// kind is unix.RTN_UNICAST for a route to a network, and another number
	// for one that is for the machine itself, or that refuses.
	kind uint8
	oif  uint32
	// copied says that it is a copy that the kernel made of a route. The
	// answer to a question for one way of IPv4 (wayOf) always is.
	copied bool
}

// readKernelRoutes reads the routes of a family, of every table.
func readKernelRoutes(ipv4 bool) ([]kernelRoute, error) {
	found, err := ask(unix.RTM_GETROUTE, unix.NLM_F_DUMP,
		message(bytesOf(&unix.RtMsg{Family: familyOf(ipv4)})))
	if err != nil {
		return nil, fmt.Errorf("reading the routes of the machine: %w", err)
	}
	var routes []kernelRoute
	for _, m := range found {
		// A copy that the kernel keeps for itself is no route of a table.
		if r, ok := routeIn(m, ipv4); ok && !r.copied {
			routes = append(routes, r)
		}
	}
	return routes, nil
}

// routeIn reads one route as the kernel writes it. false for what is none of
// the family, and for one to a network that is not said.
func routeIn(m syscall.NetlinkMessage, ipv4 bool) (kernelRoute, bool) {
	if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg ||
		m.Data[0] != familyOf(ipv4) {
		return kernelRoute{}, false
	}
	bits, table, kind := int(m.Data[1]), uint32(m.Data[4]), m.Data[7]
	attributes := attributesOf(m.Data, unix.SizeofRtMsg)
	if t := numberIn(attributes, unix.RTA_TABLE); t != 0 {
		table = t
	}
	to := netip.IPv6Unspecified()
	if ipv4 {
		to = netip.IPv4Unspecified()
	}
	if a, ok := addressIn(attributes[unix.RTA_DST], ipv4); ok {
		to = a
	} else if bits > 0 {
		return kernelRoute{}, false // it would be read as one to everything
	}
	prefix := netip.PrefixFrom(to, bits)
	return kernelRoute{to: prefix, table: table, kind: kind,
		oif:    numberIn(attributes, unix.RTA_OIF),
		copied: binary.NativeEndian.Uint32(m.Data[8:])&unix.RTM_F_CLONED != 0}, prefix.IsValid()
}

// wayOf asks the kernel which interface a socket with the mark would send
// to dst from. The kernel looks through its rules and tables, as it does for
// the socket itself.
func wayOf(dst netip.Addr, mark uint32) (uint32, error) {
	dst = dst.Unmap().WithZone("")
	found, err := ask(unix.RTM_GETROUTE, 0, message(
		bytesOf(&unix.RtMsg{Family: familyOf(dst.Is4()), Dst_len: uint8(dst.BitLen())}),
		address(unix.RTA_DST, dst), number(unix.RTA_MARK, mark)))
	if err != nil {
		return 0, err
	}
	for _, m := range found {
		if r, ok := routeIn(m, dst.Is4()); ok && r.oif != 0 {
			return r.oif, nil
		}
	}
	return 0, unix.ENETUNREACH
}

// change asks the kernel for a change, and waits until it is made.
func change(kind, flags uint16, body []byte) error {
	_, err := ask(kind, flags|unix.NLM_F_ACK, body)
	return err
}

// setLink sets the MTU of the interface, and puts it up.
func setLink(index, mtu uint32) error {
	link := unix.IfInfomsg{Family: unix.AF_UNSPEC, Index: int32(index), Flags: unix.IFF_UP, Change: unix.IFF_UP}
	var with []attribute
	if mtu != 0 {
		with = append(with, number(unix.IFLA_MTU, mtu))
	}
	return change(unix.RTM_NEWLINK, 0, message(bytesOf(&link), with...))
}

// addressMessage is the message that gives the interface the address, or
// that takes it off.
func addressMessage(index uint32, a netip.Prefix) []byte {
	head := unix.IfAddrmsg{Family: familyOf(a.Addr().Is4()), Prefixlen: uint8(a.Bits()), Index: index}
	if a.Addr().Is6() {
		// Nobody else can have the address: the adapter is a link of this
		// machine alone. So it is not asked for first, and is there at once.
		head.Flags = unix.IFA_F_NODAD
	}
	return message(bytesOf(&head), address(unix.IFA_LOCAL, a.Addr()), address(unix.IFA_ADDRESS, a.Addr()))
}

// addressesOn reads the addresses of a family that the interface has. The
// link-local ones of IPv6 are of the kernel, and are left out.
func addressesOn(index uint32, ipv4 bool) ([]netip.Prefix, error) {
	found, err := ask(unix.RTM_GETADDR, unix.NLM_F_DUMP,
		message(bytesOf(&unix.IfAddrmsg{Family: familyOf(ipv4)})))
	if err != nil {
		return nil, fmt.Errorf("reading the addresses of the adapter: %w", err)
	}
	var on []netip.Prefix
	for _, m := range found {
		if m.Header.Type != unix.RTM_NEWADDR || len(m.Data) < unix.SizeofIfAddrmsg ||
			m.Data[0] != familyOf(ipv4) || binary.NativeEndian.Uint32(m.Data[4:]) != index {
			continue
		}
		attributes := attributesOf(m.Data, unix.SizeofIfAddrmsg)
		value := attributes[unix.IFA_LOCAL]
		if value == nil {
			value = attributes[unix.IFA_ADDRESS]
		}
		if a, ok := addressIn(value, ipv4); ok && !a.IsLinkLocalUnicast() {
			on = append(on, netip.PrefixFrom(a, int(m.Data[1])))
		}
	}
	return on, nil
}

// routeMessage is the message of a route to the network on the interface, in
// the table of tuntap.
//
// Its scope is the one of a route to somewhere else, and not of a link. When
// somebody gives the machine a route by a router and does not name the card
// ("ip route add default via 192.168.1.1"), the kernel looks for the link
// that has the router, by all its rules. With the scope of a link it would
// find the adapter, which has everything, and put the route of the machine
// on it.
func routeMessage(index uint32, to netip.Prefix) []byte {
	head := unix.RtMsg{Family: familyOf(to.Addr().Is4()), Dst_len: uint8(to.Bits()),
		Table: unix.RT_TABLE_UNSPEC, Protocol: unix.RTPROT_STATIC, Scope: unix.RT_SCOPE_UNIVERSE,
		Type: unix.RTN_UNICAST}
	with := []attribute{number(unix.RTA_TABLE, Table), number(unix.RTA_OIF, index)}
	if to.Bits() > 0 {
		with = append(with, address(unix.RTA_DST, to.Addr()))
	}
	return message(bytesOf(&head), with...)
}

// ruleMessage is the message of the rule of tuntap: what has not the mark of
// tuntap asks the table of tuntap. A rule has a head of the same form as a
// route, with what it does in the place of the type.
func ruleMessage(ipv4 bool) []byte {
	head := unix.RtMsg{Family: familyOf(ipv4), Table: unix.RT_TABLE_UNSPEC,
		Type: unix.FR_ACT_TO_TBL, Flags: unix.FIB_RULE_INVERT}
	return message(bytesOf(&head), number(unix.FRA_PRIORITY, rulePriority),
		number(unix.FRA_TABLE, Table), number(unix.FRA_FWMARK, Mark), number(unix.FRA_FWMASK, MarkMask))
}

// hasRule says whether the rule of tuntap is there for the family.
func hasRule(ipv4 bool) (bool, error) {
	found, err := ask(unix.RTM_GETRULE, unix.NLM_F_DUMP,
		message(bytesOf(&unix.RtMsg{Family: familyOf(ipv4)})))
	if err != nil {
		return false, fmt.Errorf("reading the rules of the routes: %w", err)
	}
	for _, m := range found {
		if m.Header.Type != unix.RTM_NEWRULE || len(m.Data) < unix.SizeofRtMsg || m.Data[0] != familyOf(ipv4) {
			continue
		}
		attributes := attributesOf(m.Data, unix.SizeofRtMsg)
		if m.Data[7] == unix.FR_ACT_TO_TBL &&
			binary.NativeEndian.Uint32(m.Data[8:])&unix.FIB_RULE_INVERT != 0 &&
			numberIn(attributes, unix.FRA_PRIORITY) == rulePriority &&
			numberIn(attributes, unix.FRA_TABLE) == Table &&
			numberIn(attributes, unix.FRA_FWMARK) == Mark &&
			numberIn(attributes, unix.FRA_FWMASK) == MarkMask {
			return true, nil
		}
	}
	return false, nil
}

// addRule makes the rule of tuntap for the family. One that is there is
// left, and is no error.
func addRule(ipv4 bool) error {
	if there, err := hasRule(ipv4); err != nil || there {
		return err
	}
	err := change(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, ruleMessage(ipv4))
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("making the rule that asks the routes of the adapter first: %w", err)
	}
	return nil
}

// deleteRule takes the rule of tuntap away. One that is not there is no
// error, and neither is a kernel without the family.
func deleteRule(ipv4 bool) error {
	err := change(unix.RTM_DELRULE, 0, ruleMessage(ipv4))
	if err != nil && !errors.Is(err, unix.ENOENT) && !noFamily(err) {
		return fmt.Errorf("taking the rule of the routes of the adapter away: %w", err)
	}
	return nil
}

// addKernelRoute makes the route to the network on the interface, in the
// table of tuntap.
func addKernelRoute(index uint32, to netip.Prefix) error {
	if err := change(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_REPLACE,
		routeMessage(index, to)); err != nil {
		return fmt.Errorf("making the route to %s: %w", to, err)
	}
	return nil
}

// deleteKernelRoute takes it off. One that is gone is no error.
func deleteKernelRoute(index uint32, to netip.Prefix) error {
	err := change(unix.RTM_DELROUTE, 0, routeMessage(index, to))
	if err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("taking the route to %s off: %w", to, err)
	}
	return nil
}

// routesOfOurs are the routes of a family that the interface has in the
// table of tuntap.
func routesOfOurs(index uint32, ipv4 bool) ([]netip.Prefix, error) {
	all, err := readKernelRoutes(ipv4)
	if err != nil {
		return nil, err
	}
	var ours []netip.Prefix
	for _, r := range all {
		if r.table == Table && r.oif == index && r.kind == unix.RTN_UNICAST {
			ours = append(ours, r.to)
		}
	}
	return ours, nil
}
