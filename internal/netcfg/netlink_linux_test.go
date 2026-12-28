//go:build !android

package netcfg

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// What the kernel is asked, and how its answers are read. The questions that
// change something need root, and are in netcfg_linux_root_test.go.

// asked is one message that a test caught in the place of the kernel.
type asked struct {
	kind, flags uint16
	body        []byte
}

// kernelStandsIn answers in the place of the kernel, and keeps what it was
// asked.
func kernelStandsIn(t *testing.T, answer func(asked) ([]syscall.NetlinkMessage, error)) *[]asked {
	t.Helper()
	var all []asked
	ask = func(kind, flags uint16, body []byte) ([]syscall.NetlinkMessage, error) {
		q := asked{kind, flags, body}
		all = append(all, q)
		return answer(q)
	}
	t.Cleanup(func() { ask = askKernel })
	return &all
}

// fromKernel is a message as the kernel writes it.
func fromKernel(kind uint16, body []byte) syscall.NetlinkMessage {
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: kind}, Data: body}
}

// TestTheKernelIsRead: the real kernel, which answers a question of anybody.
// The loopback is on every machine.
func TestTheKernelIsRead(t *testing.T) {
	const loopback = 1
	routes, err := readKernelRoutes(true)
	if err != nil {
		t.Fatal(err)
	}
	const localTable, kindLocal = unix.RT_TABLE_LOCAL, unix.RTN_LOCAL
	if !slices.ContainsFunc(routes, func(r kernelRoute) bool {
		return r.to.Contains(netip.MustParseAddr("127.0.0.1")) && r.table == localTable && r.kind == kindLocal && r.oif == loopback
	}) {
		t.Errorf("the routes of IPv4 have none to the loopback: %+v", routes)
	}
	if index, err := wayOf(netip.MustParseAddr("127.0.0.1"), Mark); err != nil || index != loopback {
		t.Errorf("the way to 127.0.0.1 is by the interface %d, %v; want %d", index, err, loopback)
	}
	if on, err := addressesOn(loopback, true); err != nil || !slices.Contains(on, netip.MustParsePrefix("127.0.0.1/8")) {
		t.Errorf("the loopback has the addresses %v, %v", on, err)
	}
	if _, err := hasRule(true); err != nil {
		t.Errorf("reading the rules: %v", err)
	}
	if err := change(unix.RTM_NEWLINK, 0, message(bytesOf(&unix.IfInfomsg{Index: 1 << 30}))); err == nil {
		t.Error("a change of an interface that is not there gave no error")
	}
}

// TestARouteIsReadAsItIsWritten: what a route of tuntap is written as is
// read as the same route.
func TestARouteIsReadAsItIsWritten(t *testing.T) {
	for _, to := range []string{"0.0.0.0/0", "10.10.0.0/24", "192.0.2.7/32", "::/0", "2001:db8::/33"} {
		want := netip.MustParsePrefix(to)
		body := routeMessage(7, want)
		if len(body)%4 != 0 {
			t.Errorf("%s: the message has %d bytes, and the kernel wants a multiple of 4", to, len(body))
		}
		got, ok := routeIn(fromKernel(unix.RTM_NEWROUTE, body), want.Addr().Is4())
		if !ok || got != (kernelRoute{to: want, table: Table, kind: unix.RTN_UNICAST, oif: 7}) {
			t.Errorf("%s is read as %+v, %v", to, got, ok)
		}
		if _, ok := routeIn(fromKernel(unix.RTM_NEWROUTE, body), !want.Addr().Is4()); ok {
			t.Errorf("%s is read as a route of the other family", to)
		}
		if body[6] != unix.RT_SCOPE_UNIVERSE {
			t.Errorf("%s has the scope %d: with the one of a link, a route of the machine by a router would go to the adapter", to, body[6])
		}
	}
}

// TestTheRuleIsKnownAgain: the rule is found by all it says, and made once.
func TestTheRuleIsKnownAgain(t *testing.T) {
	ours := ruleMessage(true)
	other := slices.Clone(ours)
	other[8] = 0 // without "not"
	var have []syscall.NetlinkMessage
	all := kernelStandsIn(t, func(q asked) ([]syscall.NetlinkMessage, error) {
		if q.kind == unix.RTM_GETRULE {
			return have, nil
		}
		return nil, nil
	})
	for _, c := range []struct {
		what  string
		rules []syscall.NetlinkMessage
		made  bool
	}{
		{"no rule", nil, true},
		{"the rule of another", []syscall.NetlinkMessage{fromKernel(unix.RTM_NEWRULE, other)}, true},
		{"the rule of the other family", []syscall.NetlinkMessage{fromKernel(unix.RTM_NEWRULE, ruleMessage(false))}, true},
		{"ours", []syscall.NetlinkMessage{fromKernel(unix.RTM_NEWRULE, other), fromKernel(unix.RTM_NEWRULE, ours)}, false},
	} {
		have, *all = c.rules, nil
		if err := addRule(true); err != nil {
			t.Errorf("%s: %v", c.what, err)
		}
		if made := len(*all) == 2 && (*all)[1].kind == unix.RTM_NEWRULE; made != c.made {
			t.Errorf("%s: the rule was made: %v; want %v", c.what, made, c.made)
		}
	}
}

// TestWhatIsGoneIsNoError: what is to be taken away and is not there is no
// error, and a refusal is one.
func TestWhatIsGoneIsNoError(t *testing.T) {
	var says error
	kernelStandsIn(t, func(asked) ([]syscall.NetlinkMessage, error) { return nil, says })
	to := netip.MustParsePrefix("10.10.0.0/24")
	for _, c := range []struct {
		says        error
		rule, route bool // whether it is an error of the rule, and of the route
	}{
		{nil, false, false},
		{unix.ENOENT, false, true},
		{unix.EAFNOSUPPORT, false, true},
		{unix.ESRCH, true, false},
		{unix.ENODEV, true, false},
		{unix.EPERM, true, true},
	} {
		says = c.says
		if err := deleteRule(false); (err != nil) != c.rule || (err != nil && !errors.Is(err, c.says)) {
			t.Errorf("the rule, with %v: %v", c.says, err)
		}
		if err := deleteKernelRoute(7, to); (err != nil) != c.route || (err != nil && !errors.Is(err, c.says)) {
			t.Errorf("the route, with %v: %v", c.says, err)
		}
	}
}

// TestAKernelWithoutIPv6: an adapter of IPv4 alone comes up and goes down there;
// a route of IPv6 is refused, and so is what another error hides.
func TestAKernelWithoutIPv6(t *testing.T) {
	var says error
	kernelStandsIn(t, func(asked) ([]syscall.NetlinkMessage, error) { return nil, says })
	a := &onLinux{name: "tuntap", index: 7}
	for _, says = range []error{unix.EAFNOSUPPORT, unix.EOPNOTSUPP} {
		if err := a.SetRoutes(false, nil); err != nil {
			t.Errorf("no routes of IPv6, with %v: %v", says, err)
		}
		if err := a.SetRoutes(false, []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}); !errors.Is(err, says) {
			t.Errorf("a route of IPv6, with %v: %v", says, err)
		}
	}
	says = unix.EPERM
	if err := a.SetRoutes(false, nil); !errors.Is(err, says) {
		t.Errorf("with %v: %v", says, err)
	}
}

// TestATableThatChangesIsReadAgain: the kernel says in its answer that the table
// changed meanwhile, in any message of it.
func TestATableThatChangesIsReadAgain(t *testing.T) {
	const sequence = 1
	route := routeMessage(7, netip.MustParsePrefix("10.10.0.0/24"))
	read := func(flags uint16, messages ...syscall.NetlinkMessage) ([]syscall.NetlinkMessage, error) {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = errors.Join(unix.Close(pair[0]), unix.Close(pair[1])) }()
		for _, m := range messages {
			b := binary.NativeEndian.AppendUint32(nil, uint32(unix.SizeofNlMsghdr+len(m.Data)))
			b = binary.NativeEndian.AppendUint16(b, m.Header.Type)
			b = binary.NativeEndian.AppendUint16(b, m.Header.Flags)
			b = binary.NativeEndian.AppendUint32(b, sequence)
			if _, err := unix.Write(pair[1], append(append(b, 0, 0, 0, 0), m.Data...)); err != nil {
				t.Fatal(err)
			}
		}
		return readAnswer(pair[0], flags, sequence)
	}
	whole, cut := fromKernel(unix.RTM_NEWROUTE, route), fromKernel(unix.RTM_NEWROUTE, route)
	cut.Header.Flags = unix.NLM_F_MULTI | unix.NLM_F_DUMP_INTR
	done, cutDone := fromKernel(unix.NLMSG_DONE, make([]byte, 4)), fromKernel(unix.NLMSG_DONE, make([]byte, 4))
	cutDone.Header.Flags = unix.NLM_F_DUMP_INTR
	if answer, err := read(unix.NLM_F_DUMP, whole, whole, done); err != nil || len(answer) != 2 {
		t.Errorf("a whole table: %d entries, %v", len(answer), err)
	}
	for what, messages := range map[string][]syscall.NetlinkMessage{
		"an entry": {cut, whole, done}, "the end": {whole, cutDone}} {
		if answer, err := read(unix.NLM_F_DUMP, messages...); !errors.Is(err, errChanged) || answer != nil {
			t.Errorf("%s says that the table changed: %d entries, %v", what, len(answer), err)
		}
	}
	if answer, err := read(0, cut); err != nil || len(answer) != 1 {
		t.Errorf("the answer about one entry: %d, %v", len(answer), err)
	}

	reads, changes := 0, 2
	table := func() ([]syscall.NetlinkMessage, error) {
		if reads++; reads <= changes {
			return nil, errChanged
		}
		return []syscall.NetlinkMessage{whole}, nil
	}
	if answer, err := untilWhole(table); err != nil || len(answer) != 1 || reads != 3 {
		t.Errorf("a table that changed twice: %d entries, %v, after %d reads", len(answer), err, reads)
	}
	reads, changes = 0, 1000
	if _, err := untilWhole(table); !errors.Is(err, errChanged) || reads != 10 {
		t.Errorf("a table that changes always: %v, after %d reads", err, reads)
	}
}

// TestARouteThatDoesNotSayWhereto is none, and not one to everything.
func TestARouteThatDoesNotSayWhereto(t *testing.T) {
	for _, bits := range []uint8{0, 24} {
		head := unix.RtMsg{Family: unix.AF_INET, Dst_len: bits, Type: unix.RTN_UNICAST}
		for what, body := range map[string][]byte{"none": message(bytesOf(&head)),
			"half of one": message(bytesOf(&head), attribute{unix.RTA_DST, []byte{10, 10}})} {
			if r, ok := routeIn(fromKernel(unix.RTM_NEWROUTE, body), true); ok != (bits == 0) {
				t.Errorf("%d bits and %s: %+v, %v", bits, what, r, ok)
			}
		}
	}
}

// TestNoWayIsSaidAsNoWay: the stack asks for a way, and tells "none" from an
// error (errNoWay).
func TestNoWayIsSaidAsNoWay(t *testing.T) {
	var says error
	kernelStandsIn(t, func(asked) ([]syscall.NetlinkMessage, error) { return nil, says })
	dst := netip.MustParseAddr("2001:db8::1")
	for err, none := range map[error]bool{nil: true, unix.ENETUNREACH: true, unix.EHOSTUNREACH: true,
		unix.EACCES: true, unix.EINVAL: true, unix.EAFNOSUPPORT: true, unix.EPERM: false, unix.ENOBUFS: false} {
		says = err
		if _, got := NewBound(0).Interface(dst); got == nil || errors.Is(got, errNoWay) != none {
			t.Errorf("with %v from the kernel: %v; no way: want %v", err, got, none)
		}
	}
}

// FuzzTheMessagesOfTheKernel: no answer, however it is cut, takes the server
// down.
func FuzzTheMessagesOfTheKernel(f *testing.F) {
	f.Add(uint16(unix.RTM_NEWROUTE), routeMessage(7, netip.MustParsePrefix("10.10.0.0/24")))
	f.Add(uint16(unix.RTM_NEWROUTE), routeMessage(7, netip.MustParsePrefix("2001:db8::/32")))
	f.Add(uint16(unix.RTM_NEWRULE), ruleMessage(true))
	f.Add(uint16(unix.RTM_NEWADDR), addressMessage(7, netip.MustParsePrefix("10.10.0.2/32")))
	// The family is IPv6, and the address one of IPv4.
	mixed := unix.RtMsg{Family: unix.AF_INET6, Dst_len: 32}
	f.Add(uint16(unix.RTM_NEWROUTE), message(bytesOf(&mixed), address(unix.RTA_DST, netip.MustParseAddr("192.0.2.1"))))
	f.Fuzz(func(t *testing.T, kind uint16, body []byte) {
		ask = func(uint16, uint16, []byte) ([]syscall.NetlinkMessage, error) {
			return []syscall.NetlinkMessage{fromKernel(kind, body)}, nil
		}
		defer func() { ask = askKernel }()
		for _, ipv4 := range []bool{true, false} {
			routes, err := readKernelRoutes(ipv4)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range routes {
				if !r.to.IsValid() || r.to.Addr().Is4() != ipv4 {
					t.Errorf("a route to %v", r.to)
				}
			}
			on, aerr := addressesOn(7, ipv4)
			_, rerr := hasRule(ipv4)
			if err := errors.Join(aerr, rerr); err != nil {
				t.Fatal(err, on)
			}
		}
	})
}
