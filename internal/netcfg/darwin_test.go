//go:build darwin

package netcfg

import (
	"context"
	"encoding/binary"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// The tests of this file need no rights: the tools of the system are
// stood in for, and what is asked of the kernel is only read. What only
// root can do is in root_test.go.

// fakeTools stands in for the tools of the system (runTool) and keeps what
// they were asked. answer says what a tool answers; nil: all goes well.
type fakeTools struct {
	mu     sync.Mutex
	calls  []string
	answer func(tool string, args []string) (string, error)
}

// use makes f the tools for the test, and stands in for scutil too, so
// that nothing is asked of the machine.
func (f *fakeTools) use(t *testing.T) {
	t.Helper()
	old, oldScript := runTool, runToolScript
	runTool = f.run
	runToolScript = func(tool, _ string) (string, error) {
		f.mu.Lock()
		f.calls = append(f.calls, tool+" (a script)")
		f.mu.Unlock()
		return "", nil
	}
	t.Cleanup(func() { runTool, runToolScript = old, oldScript })
}

func (f *fakeTools) run(tool string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, tool+" "+strings.Join(args, " "))
	f.mu.Unlock()
	if f.answer != nil {
		return f.answer(tool, args)
	}
	return "", nil
}

// asked returns what the tools were asked.
func (f *fakeTools) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// notAUtun is a device for the tests: the routes made are kept by it.
type notAUtun struct{}

func (*notAUtun) File() *os.File                         { return nil }
func (*notAUtun) Read([][]byte, []int, int) (int, error) { return 0, errors.New("not an adapter") }
func (*notAUtun) Write([][]byte, int) (int, error)       { return 0, errors.New("not an adapter") }
func (*notAUtun) MTU() (int, error)                      { return 0, errors.New("not an adapter") }
func (*notAUtun) Name() (string, error)                  { return "", errors.New("not an adapter") }
func (*notAUtun) Events() <-chan tun.Event               { return nil }
func (*notAUtun) Close() error                           { return nil }
func (*notAUtun) BatchSize() int                         { return 1 }

// adapterForTest is the adapter of a test, on "utun9", with the routes
// that were made on it forgotten after the test.
func adapterForTest(t *testing.T) *darwinAdapter {
	t.Helper()
	a := &darwinAdapter{dev: &notAUtun{}, name: "utun9", index: 9, ctx: t.Context()}
	t.Cleanup(func() { forgetRoutes(a.dev) })
	return a
}

// TestTheAdapterIsAskedForInTheOrderTheSystemTakesIt: the address, then
// the routes (a route is made through an address), then the MTU, and the
// DNS servers at the end. A route to everything is made without one that
// begins at 0.0.0.0, which macOS takes for the default route.
func TestTheAdapterIsAskedForInTheOrderTheSystemTakesIt(t *testing.T) {
	tools := &fakeTools{}
	tools.use(t)
	a := adapterForTest(t)
	cfg := Config{
		Address: netip.MustParsePrefix("10.10.0.2/32"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24"), netip.MustParsePrefix("0.0.0.0/0")},
		MTU:     1420,
		DNS:     []netip.Addr{netip.MustParseAddr("1.1.1.1")},
	}
	if err := setFamilies(a, cfg); err != nil {
		t.Fatalf("setFamilies: %v", err)
	}
	want := []string{
		"/sbin/ifconfig utun9 inet 10.10.0.2/32 10.10.0.2",
		"/sbin/route -q -n add -inet 10.10.0.0/25 -iface utun9",
		"/sbin/route -q -n add -inet 10.10.0.128/25 -iface utun9",
		"/sbin/route -q -n add -inet 1.0.0.0/8 -iface utun9",
		"/sbin/route -q -n add -inet 2.0.0.0/7 -iface utun9",
		"/sbin/route -q -n add -inet 4.0.0.0/6 -iface utun9",
		"/sbin/route -q -n add -inet 8.0.0.0/5 -iface utun9",
		"/sbin/route -q -n add -inet 16.0.0.0/4 -iface utun9",
		"/sbin/route -q -n add -inet 32.0.0.0/3 -iface utun9",
		"/sbin/route -q -n add -inet 64.0.0.0/2 -iface utun9",
		"/sbin/route -q -n add -inet 128.0.0.0/1 -iface utun9",
		"/sbin/ifconfig utun9 mtu 1420 up",
		"/usr/sbin/scutil (a script)",
	}
	if got := tools.asked(); !slices.Equal(got, want) {
		t.Errorf("the tools were asked:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The routes are set again with the capture off: what was made of the
	// family goes first, in the order it was made, and only what was made.
	tools.calls = nil
	if err := a.SetRoutes(true, []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}); err != nil {
		t.Fatalf("SetRoutes: %v", err)
	}
	want = []string{
		"/sbin/route -q -n delete -inet 10.10.0.0/25 -iface utun9",
		"/sbin/route -q -n delete -inet 10.10.0.128/25 -iface utun9",
		"/sbin/route -q -n delete -inet 1.0.0.0/8 -iface utun9",
		"/sbin/route -q -n delete -inet 2.0.0.0/7 -iface utun9",
		"/sbin/route -q -n delete -inet 4.0.0.0/6 -iface utun9",
		"/sbin/route -q -n delete -inet 8.0.0.0/5 -iface utun9",
		"/sbin/route -q -n delete -inet 16.0.0.0/4 -iface utun9",
		"/sbin/route -q -n delete -inet 32.0.0.0/3 -iface utun9",
		"/sbin/route -q -n delete -inet 64.0.0.0/2 -iface utun9",
		"/sbin/route -q -n delete -inet 128.0.0.0/1 -iface utun9",
		"/sbin/route -q -n add -inet 10.10.0.0/25 -iface utun9",
		"/sbin/route -q -n add -inet 10.10.0.128/25 -iface utun9",
	}
	if got := tools.asked(); !slices.Equal(got, want) {
		t.Errorf("the tools were asked for the routes again:\n%s\nwant:\n%s",
			strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// And the other family is not touched.
	tools.calls = nil
	if err := a.SetRoutes(false, nil); err != nil {
		t.Fatalf("SetRoutes of IPv6: %v", err)
	}
	if got := tools.asked(); len(got) != 0 {
		t.Errorf("taking the routes of a family that has none asked: %v", got)
	}
	// With the capture off nothing of the route to everything is left.
	if left := routesMadeOn(a.dev); len(left) != 2 ||
		left[0].String() != "10.10.0.0/25" || left[1].String() != "10.10.0.128/25" {
		t.Errorf("the routes made on the adapter are %v; want the two halves of 10.10.0.0/24", left)
	}

	// A second address, of IPv6, with the route to everything of IPv6.
	tools.calls = nil
	cfg.SecondAddress = netip.MustParsePrefix("fd00::2/128")
	cfg.Routes = append(cfg.Routes, netip.MustParsePrefix("::/0"))
	if err := setFamilies(a, cfg); err != nil {
		t.Fatalf("setFamilies with two families: %v", err)
	}
	want = []string{
		"/sbin/ifconfig utun9 inet 10.10.0.2/32 10.10.0.2",
		"/sbin/route -q -n delete -inet 10.10.0.0/25 -iface utun9",
		"/sbin/route -q -n delete -inet 10.10.0.128/25 -iface utun9",
		"/sbin/route -q -n add -inet 10.10.0.0/25 -iface utun9",
		"/sbin/route -q -n add -inet 10.10.0.128/25 -iface utun9",
		"/sbin/route -q -n add -inet 1.0.0.0/8 -iface utun9",
		"/sbin/route -q -n add -inet 2.0.0.0/7 -iface utun9",
		"/sbin/route -q -n add -inet 4.0.0.0/6 -iface utun9",
		"/sbin/route -q -n add -inet 8.0.0.0/5 -iface utun9",
		"/sbin/route -q -n add -inet 16.0.0.0/4 -iface utun9",
		"/sbin/route -q -n add -inet 32.0.0.0/3 -iface utun9",
		"/sbin/route -q -n add -inet 64.0.0.0/2 -iface utun9",
		"/sbin/route -q -n add -inet 128.0.0.0/1 -iface utun9",
		"/sbin/ifconfig utun9 mtu 1420 up",
		"/usr/sbin/scutil (a script)",
		"/sbin/ifconfig utun9 inet6 fd00::2/128 fd00::2",
		"/sbin/route -q -n add -inet6 1::/16 -iface utun9",
		"/sbin/route -q -n add -inet6 2::/15 -iface utun9",
		"/sbin/route -q -n add -inet6 4::/14 -iface utun9",
		"/sbin/route -q -n add -inet6 8::/13 -iface utun9",
		"/sbin/route -q -n add -inet6 10::/12 -iface utun9",
		"/sbin/route -q -n add -inet6 20::/11 -iface utun9",
		"/sbin/route -q -n add -inet6 40::/10 -iface utun9",
		"/sbin/route -q -n add -inet6 80::/9 -iface utun9",
		"/sbin/route -q -n add -inet6 100::/8 -iface utun9",
		"/sbin/route -q -n add -inet6 200::/7 -iface utun9",
		"/sbin/route -q -n add -inet6 400::/6 -iface utun9",
		"/sbin/route -q -n add -inet6 800::/5 -iface utun9",
		"/sbin/route -q -n add -inet6 1000::/4 -iface utun9",
		"/sbin/route -q -n add -inet6 2000::/3 -iface utun9",
		"/sbin/route -q -n add -inet6 4000::/2 -iface utun9",
		"/sbin/route -q -n add -inet6 8000::/1 -iface utun9",
		"/sbin/ifconfig utun9 mtu 1420 up",
		"/usr/sbin/scutil (a script)",
	}
	if got := tools.asked(); !slices.Equal(got, want) {
		t.Errorf("the tools were asked with two families:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// A route to one address has no bit to add: it is made as it is.
	tools.calls = nil
	if err := a.SetRoutes(true, []netip.Prefix{netip.MustParsePrefix("10.9.9.9/32")}); err != nil {
		t.Fatalf("SetRoutes of one address: %v", err)
	}
	if got := tools.asked(); len(got) != 11 || got[10] != "/sbin/route -q -n add -inet 10.9.9.9/32 -iface utun9" {
		t.Errorf("a route to one address is asked for as: %v; want the ten of IPv4 taken off, and it added as it is", got)
	}
}

// TestWhatTheToolsRefuseIsSaid: an error of a tool says what was asked and
// what the tool said, and the error of the tool is not dropped (rule C4).
func TestWhatTheToolsRefuseIsSaid(t *testing.T) {
	tools := &fakeTools{answer: func(string, []string) (string, error) {
		return "ifconfig: ioctl (SIOCAIFADDR): File exists\n", syscall.EEXIST
	}}
	tools.use(t)
	err := adapterForTest(t).SetAddress(true, netip.MustParsePrefix("10.10.0.2/32"))
	if err == nil || !strings.Contains(err.Error(), "setting the address 10.10.0.2") ||
		!errors.Is(err, syscall.EEXIST) {
		t.Errorf("the error of ifconfig: %v, want the address and the error of the tool", err)
	}
	// A route that cannot be made says the route of the file, not its half.
	tools.answer = func(string, []string) (string, error) {
		return "route: writing to routing socket: File exists\n", syscall.EEXIST
	}
	err = adapterForTest(t).SetRoutes(true, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})
	if err == nil || !strings.Contains(err.Error(), "setting the route 0.0.0.0/0") ||
		!errors.Is(err, syscall.EEXIST) {
		t.Errorf("the error of route: %v, want the route of the file and the error of the tool", err)
	}

	// route ends with 0 also when the kernel refused, and says it only in
	// what it prints. A route that is not in the table then is not made.
	theTableIs(t)
	for _, said := range []string{"File exists", "Network is unreachable", "route: something new"} {
		tools.answer = func(string, []string) (string, error) {
			return "add net 10.10.0.0: gateway utun9: " + said + "\n", nil
		}
		a := adapterForTest(t)
		err = a.SetRoutes(true, []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")})
		if err == nil || !strings.Contains(err.Error(), "setting the route 10.10.0.0/24") ||
			!strings.Contains(err.Error(), said) {
			t.Errorf("route ended with 0 and said %q: %v; want the route and what route said", said, err)
		}
		if made := routesMadeOn(a.dev); len(made) != 0 {
			t.Errorf("route said %q, and the routes %v are taken for made; want none", said, made)
		}
	}

	// The tools of the system themselves, as they fail for an account that
	// is not root: the error says the tool, what it was asked, what it
	// said, and why.
	_, err = runSystemTool("/bin/ls", "/no/such/file")
	if err == nil || !strings.Contains(err.Error(), "/bin/ls /no/such/file") ||
		!strings.Contains(err.Error(), "No such file or directory") {
		t.Errorf("the error of ls: %v, want the tool, its arguments and what it said", err)
	}
	if out, err := runSystemTool("/usr/bin/true"); err != nil || out != "" {
		t.Errorf("a tool that goes well: %q, %v; want nothing, and no error", out, err)
	}
}

// theTableIs makes the table of the kernel be of these messages alone.
func theTableIs(t *testing.T, routes ...[]byte) {
	t.Helper()
	old := dumpRoutes
	dumpRoutes = func() ([]byte, error) { return slices.Concat(routes...), nil }
	t.Cleanup(func() { dumpRoutes = old })
}

// TestWhatRouteSaysIsHeldAgainstTheTable: a route that is on the interface
// is made, and one that is not there is gone, whatever route printed.
func TestWhatRouteSaysIsHeldAgainstTheTable(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("this machine has no lo0")
	}
	tools := &fakeTools{}
	tools.use(t)
	theTableIs(t, kernelRoute(uint16(lo.Index), unix.RTF_UP, "10.1.0.0", "25"),
		kernelRoute(uint16(lo.Index)+1, unix.RTF_UP, "10.2.0.0", "25"))
	here, elsewhere := netip.MustParsePrefix("10.1.0.0/25"), netip.MustParsePrefix("10.2.0.0/25")
	says := func(what string) {
		tools.answer = func(string, []string) (string, error) { return what + "\n", nil }
	}
	says("add net 10.1.0.0: gateway lo0: File exists")
	if err := addRoute("lo0", here); err != nil {
		t.Errorf("adding a route that is on the interface: %v; want no error", err)
	}
	if err := addRoute("lo0", elsewhere); err == nil {
		t.Error("adding a route that another interface has gave no error")
	}
	says("delete net 10.1.0.0: gateway lo0: not in table")
	if err := deleteRoute("lo0", here); err != nil {
		t.Errorf("taking off a route that route says is gone: %v; want no error", err)
	}
	says("must be root to alter routing table")
	if err := deleteRoute("lo0", here); err == nil || !strings.Contains(err.Error(), "must be root") {
		t.Errorf("taking off a route that stayed: %v; want what route said", err)
	}
	if err := deleteRoute("lo0", elsewhere); err != nil {
		t.Errorf("taking off a route that is not on the interface: %v; want no error", err)
	}
}

// TestARouteIsAskedForOnce: two routes of the file can have a part in
// common, and macOS refuses a route that is there.
func TestARouteIsAskedForOnce(t *testing.T) {
	tools := &fakeTools{}
	tools.use(t)
	a := adapterForTest(t)
	if err := a.SetRoutes(true, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("128.0.0.0/1"), netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("0.0.0.0/0")}); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, call := range tools.asked() {
		if seen[call] {
			t.Errorf("asked twice: %s", call)
		}
		seen[call] = true
	}
	// The eight of the route to everything, and the two halves of
	// 128.0.0.0/1. What 0.0.0.0/1 is made of is there already.
	if len(seen) != 10 || len(routesMadeOn(a.dev)) != 10 {
		t.Errorf("%d routes were asked for and %d are remembered; want 10", len(seen), len(routesMadeOn(a.dev)))
	}
}

// TestTheDNSServersGoWithoutTheAdapter: they are of the machine, so they
// are taken away also when the adapter is not found, and with none at all.
func TestTheDNSServersGoWithoutTheAdapter(t *testing.T) {
	tools := &fakeTools{}
	tools.use(t)
	script := "/usr/sbin/scutil (a script)"
	if err := (Configurer{}).Reset(&notAUtun{}, Config{}); err == nil {
		t.Error("Reset of a device that is no utun gave no error")
	}
	if got := tools.asked(); !slices.Equal(got, []string{script, script, script}) {
		t.Errorf("Reset with no adapter asked %v; want the three keys taken away", got)
	}
	tools.calls = nil
	if err := (Configurer{}).Gone(nil); err != nil {
		t.Error(err)
	}
	if got := tools.asked(); !slices.Equal(got, []string{script, script, script}) {
		t.Errorf("Gone asked %v; want the three keys taken away", got)
	}
}

// TestAContextThatEndedStopsTheRoutes: a "down" or the stop of the server
// that came while the routes were made asks for no more of them.
func TestAContextThatEndedStopsTheRoutes(t *testing.T) {
	tools := &fakeTools{}
	tools.use(t)
	a := adapterForTest(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	a.ctx = ctx
	err := a.SetRoutes(true, []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("SetRoutes with a context that ended: %v, want context.Canceled", err)
	}
	if got := tools.asked(); len(got) != 0 {
		t.Errorf("the tools were asked: %v, want nothing", got)
	}
}

// TestASocketIsBoundToTheInterfaceItIsGiven (as a process that is not
// root): a socket of UDP bound to the loopback has the address of the
// loopback and cannot reach an address that is not on it; one bound to the
// card that carries the default route has the address of the card. A UDP
// socket that connects sends nothing.
func TestASocketIsBoundToTheInterfaceItIsGiven(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skipf("this machine has no lo0: %v", err)
	}
	local, err := boundSocket(uint32(lo.Index), "127.0.0.1:9")
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("the system does not permit a connection here, as a sandbox without the network does: %v", err)
	}
	if err != nil {
		t.Fatalf("a socket bound to lo0 connects to the loopback: %v", err)
	}
	if !strings.HasPrefix(local, "127.") {
		t.Errorf("a socket bound to lo0 has the local address %s, want one of 127.0.0.0/8", local)
	}
	if _, err := boundSocket(uint32(lo.Index), "1.1.1.1:53"); err == nil {
		t.Error("a socket bound to lo0 connected to 1.1.1.1: the option does not bind")
	}

	// The card of the default route.
	card, ok := carried(routes4OfThisMachine(t), 0, netip.MustParseAddr("1.1.1.1"))
	if !ok {
		t.Skip("this machine has no default route of IPv4")
	}
	iface, err := net.InterfaceByIndex(int(card))
	if err != nil {
		t.Fatal(err)
	}
	cardAddr := ""
	for _, a := range addressesOf(t, iface) {
		if a.Is4() && !a.IsLoopback() {
			cardAddr = a.String()
		}
	}
	if cardAddr == "" {
		t.Skipf("%s has no address of IPv4", iface.Name)
	}
	local, err = boundSocket(card, "1.1.1.1:53")
	if err != nil {
		t.Fatalf("a socket bound to %s connects to an address of the internet: %v", iface.Name, err)
	}
	if !strings.HasPrefix(local, cardAddr+":") {
		t.Errorf("a socket bound to %s has the local address %s, want the address of the card, %s",
			iface.Name, local, cardAddr)
	}
	// The index in the byte order of the network, as Windows takes it, is
	// no interface here: a socket bound with it cannot connect.
	if swapped := bits.ReverseBytes32(card); swapped != card {
		if _, err := boundSocket(swapped, "1.1.1.1:53"); err == nil {
			t.Errorf("the index %d in the byte order of the network binds a socket too; want it refused", swapped)
		}
	}
	// A socket of a Bound to the loopback is not bound: it reaches the
	// loopback with the address of the loopback.
	b := NewBound(uint64(card)) // the card stands in for the adapter
	defer b.Close()
	if local, err = boundBy(b.Control(netip.MustParseAddr("127.0.0.1")), "127.0.0.1:9"); err != nil ||
		!strings.HasPrefix(local, "127.") {
		t.Errorf("a socket to the loopback of a Bound: %s, %v; want the loopback, unbound", local, err)
	}
	// One to the internet asks for the interface that carries it without
	// the routes of the card, which stands in for the adapter here: that
	// is never the card. With no other way, the error is errNoWay.
	index, err := b.Interface(netip.MustParseAddr("1.1.1.1"))
	if index == card {
		t.Errorf("the way to 1.1.1.1 is the adapter itself: its routes are not passed over")
	} else if err != nil && !errors.Is(err, errNoWay) {
		t.Errorf("the way to 1.1.1.1 without the card: %v, want a way or errNoWay", err)
	}
	if index != 0 && err != nil {
		t.Errorf("a way (%d) and an error (%v) at once", index, err)
	}
}

// boundSocket dials a socket of UDP to where from one bound to the
// interface index, and returns its local address.
func boundSocket(index uint32, where string) (string, error) {
	return boundBy(func(network, _ string, c syscall.RawConn) error {
		return boundTo(network, index)(c)
	}, where)
}

// boundBy dials a socket of UDP to where from one that bind makes.
func boundBy(bind func(string, string, syscall.RawConn) error, where string) (string, error) {
	var d net.Dialer
	d.Control = bind
	d.Timeout = 10 * time.Second
	conn, err := d.Dial("udp4", where)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return conn.LocalAddr().String(), nil
}

// routes4OfThisMachine reads the routes of IPv4 of this machine.
func routes4OfThisMachine(t *testing.T) []forward {
	t.Helper()
	table, err := routesOf(true)
	if err != nil {
		t.Fatalf("the routes of this machine: %v", err)
	}
	return table
}

// addressesOf returns the addresses of the interface.
func addressesOf(t *testing.T, iface *net.Interface) []netip.Addr {
	t.Helper()
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Addr
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(ipnet.IP); ok {
				out = append(out, addr.Unmap())
			}
		}
	}
	return out
}

// TestTheTableOfThisMachineIsRead: what the kernel writes is read: the
// route to the loopback by lo0, every route masked, and by an interface.
func TestTheTableOfThisMachineIsRead(t *testing.T) {
	table, err := readRoutes()
	if err != nil {
		t.Fatalf("readRoutes: %v", err)
	}
	if len(table) < 4 {
		t.Errorf("the kernel has %d routes: a machine has more, also with no network", len(table))
	}
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skipf("this machine has no lo0: %v", err)
	}
	sawLoopback := false
	for _, r := range table {
		if r.to == netip.MustParsePrefix("127.0.0.0/8") && r.iface == uint32(lo.Index) {
			sawLoopback = true
		}
		if r.to != r.to.Masked() || r.iface == 0 {
			t.Errorf("a route of this machine is %s by the interface %d: want the network as it is masked, and an interface", r.to, r.iface)
		}
	}
	if !sawLoopback {
		t.Errorf("no route of this machine is 127.0.0.0/8 by lo0: %v", table)
	}
	// The routes of IPv6, as package forward asks for them.
	nets, err := routes6()
	if err != nil {
		t.Fatalf("routes6: %v", err)
	}
	if len(nets) == 0 {
		t.Errorf("this machine has routes of IPv6, as lo0 has its address of link-local: %v", table)
	}
}

// TestTheKernelWritesRoutesAsTheyAreRead: a message of the routing socket
// is read as the kernel writes it, and one that it does not write is an
// error and not a route.
func TestTheKernelWritesRoutesAsTheyAreRead(t *testing.T) {
	var data []byte
	for _, m := range [][]byte{
		// The route to everything by en0: the mask has no byte.
		kernelRoute(11, unix.RTF_UP|unix.RTF_GATEWAY, "0.0.0.0", ""),
		// A network through a router, as a card has it: the router is an
		// address between the destination and the mask.
		kernelRoute(11, unix.RTF_UP|unix.RTF_GATEWAY, "10.4.0.0", "16", "192.168.1.1"),
		// A network of 24 bits by en0, with its mask as the kernel cuts
		// it after its last byte that is set, and a route to one address
		// of it (a clone) with no mask at all.
		kernelRoute(11, unix.RTF_UP|unix.RTF_DONE, "192.168.1.0", "24"),
		kernelRoute(11, unix.RTF_UP|unix.RTF_HOST, "192.168.1.1", "none"),
		// The same with the mask in its full length.
		kernelRoute(11, unix.RTF_UP, "10.3.0.0", "24full"),
		// Two of IPv6.
		kernelRoute(11, unix.RTF_UP, "fe80::", "64"),
		kernelRoute(11, unix.RTF_UP, "2001:db8:abcd::", "48"),
		// A route the kernel refuses, and one that is down: neither is a route.
		kernelRoute(11, unix.RTF_UP|unix.RTF_REJECT, "10.9.0.0", "24"),
		kernelRoute(11, unix.RTF_GATEWAY, "10.8.0.0", "24"),
		// One for sockets bound to the interface alone.
		kernelRoute(11, unix.RTF_UP|unix.RTF_IFSCOPE, "10.7.0.0", "24"),
		// The route to everything that macOS keeps on a utun of its own (12),
		// and the one of a card (11), for sockets bound to it alone.
		kernelRoute(12, unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_IFSCOPE, "::", "", "fe80::"),
		kernelRoute(11, unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_IFSCOPE, "::", "", "fe80::1"),
		// A mask of one byte, and one with a byte that is not all ones.
		kernelRoute(11, unix.RTF_UP, "10.6.0.0", "8"),
		kernelRoute(11, unix.RTF_UP, "10.5.0.0", "21"),
		// An address of an interface and the state of one: the dump has
		// those too.
		kernelMessage(unix.RTM_NEWADDR),
		kernelMessage(unix.RTM_IFINFO),
	} {
		data = append(data, m...)
	}
	table, err := parseRoutes(data)
	if err != nil {
		t.Fatalf("parseRoutes: %v", err)
	}
	one := func(route string) netip.Prefix { return netip.MustParsePrefix(route) }
	want := []routeEntry{
		{to: one("0.0.0.0/0"), iface: 11},
		{to: one("10.4.0.0/16"), iface: 11},
		{to: one("192.168.1.0/24"), iface: 11},
		{to: one("192.168.1.1/32"), iface: 11},
		{to: one("10.3.0.0/24"), iface: 11},
		{to: one("fe80::/64"), iface: 11},
		{to: one("2001:db8:abcd::/48"), iface: 11},
		{to: one("10.7.0.0/24"), iface: 11, scoped: true},
		{to: one("::/0"), iface: 12, scoped: true},
		{to: one("::/0"), iface: 11, scoped: true},
		{to: one("10.0.0.0/8"), iface: 11},
		{to: one("10.5.0.0/21"), iface: 11},
	}
	if !slices.Equal(table, want) {
		t.Errorf("the routes are:\n%v\nwant:\n%v", table, want)
	}
	// As the sockets read it: the index is the interface, and a route for
	// sockets bound to one interface alone loses by its metric. The one to
	// everything of a tunnel (12) is no way to the internet: left out.
	forwardsOf := forwards(table, map[uint32]bool{12: true})
	if len(forwardsOf) != len(want)-1 {
		t.Fatalf("forwards has %d routes; want %d", len(forwardsOf), len(want)-1)
	}
	for _, f := range forwardsOf {
		if f.index != 11 || f.iface != 11 {
			t.Errorf("a route is by the interface %d with the index %d; want 11 and 11", f.iface, f.index)
		}
		var wantMetric uint32
		if f.to == one("10.7.0.0/24") || f.to == one("::/0") {
			wantMetric = 1 // the scoped routes
		}
		if f.metric != wantMetric {
			t.Errorf("the route %s has the metric %d; want %d", f.to, f.metric, wantMetric)
		}
	}

	// What the kernel does not write.
	aMaskOf16Bytes := make([]byte, 16)
	aMaskOf16Bytes[0], aMaskOf16Bytes[1] = 16, syscall.AF_INET6
	for i := 4; i < 16; i++ {
		aMaskOf16Bytes[i] = 0xff
	}
	longer := kernelRoute(11, unix.RTF_UP, "10.1.0.0", "24")
	longer = append(longer, 0, 0, 0, 0)
	binary.NativeEndian.PutUint16(longer[:2], uint16(len(longer)))
	for name, bad := range map[string][]byte{
		"a message that ends too soon": kernelRoute(11, unix.RTF_UP, "10.1.0.0", "24")[:rtMsgHeader+10],
		"a length beyond the message":  append([]byte{0xff, 0xff}, kernelRoute(11, unix.RTF_UP, "10.1.0.0", "24")[2:]...),
		"a message of no length":       make([]byte, 3),
		"a length before the header": func() []byte {
			m := kernelMessage(unix.RTM_GET)
			binary.NativeEndian.PutUint16(m[:2], 12)
			return m
		}(),
		"an address longer than the bytes left": func() []byte {
			m := kernelRoute(11, unix.RTF_UP, "10.1.0.0", "24")
			m[rtMsgHeader] = 60 // the length of the destination
			return m
		}(),
		"an address that ends beyond the message": func() []byte {
			// The mask says 8 bytes, and 7 are there.
			m := kernelRoute(11, unix.RTF_UP, "10.1.0.0", "24full")
			m = m[:len(m)-1] // the last byte of the mask is gone
			binary.NativeEndian.PutUint16(m[:2], uint16(len(m)))
			return m
		}(),
		"a mask with more bits than the address has": func() []byte {
			m := kernelMessage(unix.RTM_GET)
			binary.NativeEndian.PutUint32(m[8:12], unix.RTF_UP)
			m = append(m, sockaddrKernel(netip.MustParseAddr("10.1.0.0"))...)
			m = append(m, aMaskOf16Bytes...)
			binary.NativeEndian.PutUint32(m[12:16], 1<<unix.RTAX_DST|1<<unix.RTAX_NETMASK)
			binary.NativeEndian.PutUint16(m[:2], uint16(len(m)))
			return m
		}(),
		"the addresses end before the end of the message": longer,
	} {
		if _, err := parseRoutes(bad); err == nil {
			t.Errorf("%s is read as routes; want the error that says the kernel writes in another way", name)
		}
	}
	// A destination that is not an address of IP is passed over, as the
	// addresses of the interfaces are: it is no route for a socket.
	link := kernelMessage(unix.RTM_GET)
	binary.NativeEndian.PutUint32(link[8:12], unix.RTF_UP)
	link = append(link, 20, syscall.AF_LINK, 0, 0)
	link = append(link, make([]byte, 16)...) // the rest of the address of a link
	binary.NativeEndian.PutUint32(link[12:16], 1<<unix.RTAX_DST)
	binary.NativeEndian.PutUint16(link[:2], uint16(len(link)))
	if got, err := parseRoutes(append(kernelMessage(unix.RTM_IFINFO), link...)); err != nil || len(got) != 0 {
		t.Errorf("a destination that is no address of IP: %v, %v; want no route, and no error", got, err)
	}
	// Nothing at all is no route, and no error.
	if got, err := parseRoutes(nil); err != nil || len(got) != 0 {
		t.Errorf("parseRoutes of nothing: %v, %v; want none, and no error", got, err)
	}
}

// kernelRoute is a message of the kernel: a route (RTM_GET) by the
// interface index, with the flags, to the destination dst, with the mask
// of the given length. A mask is "24" as the kernel cuts it (after its
// last byte that is set), or "24full" in its full length; "none" writes
// no mask, and "" a mask with no byte. A gateway, when there is one,
// comes between the two.
func kernelRoute(index uint16, flags uint32, dst, mask string, gateway ...string) []byte {
	msg := kernelMessage(unix.RTM_GET)
	binary.NativeEndian.PutUint16(msg[4:6], index)
	binary.NativeEndian.PutUint32(msg[8:12], flags)
	d := netip.MustParseAddr(dst)
	addrs := uint32(1 << unix.RTAX_DST)
	list := sockaddrKernel(d)
	for _, g := range gateway {
		addrs |= 1 << unix.RTAX_GATEWAY
		list = append(list, sockaddrKernel(netip.MustParseAddr(g))...)
	}
	switch mask {
	case "none":
	case "":
		addrs |= 1 << unix.RTAX_NETMASK
		list = append(list, 0, 0, 0, 0)
	default:
		addrs |= 1 << unix.RTAX_NETMASK
		full := strings.HasSuffix(mask, "full")
		bits, err := strconv.Atoi(strings.TrimSuffix(mask, "full"))
		if err != nil {
			panic(err)
		}
		list = append(list, maskKernel(bits, d.Is4(), full)...)
	}
	binary.NativeEndian.PutUint32(msg[12:16], addrs)
	// The kernel gives every address a length that is a multiple of four
	// in the message (rtsock.c, rt_msg2), and counts the padding.
	msg = append(msg, list...)
	msg = append(msg, make([]byte, (4-len(list)%4)%4)...)
	binary.NativeEndian.PutUint16(msg[:2], uint16(len(msg)))
	return msg
}

// kernelMessage is a message of the kernel with the type and nothing in
// it but the header.
func kernelMessage(kind uint8) []byte {
	msg := make([]byte, rtMsgHeader)
	msg[2] = unix.RTM_VERSION
	msg[3] = kind
	binary.NativeEndian.PutUint16(msg[:2], uint16(len(msg)))
	return msg
}

// sockaddrKernel is an address as the kernel writes it: of IPv4 in 16
// bytes, of IPv6 in 28.
func sockaddrKernel(a netip.Addr) []byte {
	if a.Is4() {
		b := make([]byte, 16)
		b[0], b[1] = 16, syscall.AF_INET
		v4 := a.As4()
		copy(b[4:8], v4[:])
		return b
	}
	b := make([]byte, 28)
	b[0], b[1] = 28, syscall.AF_INET6
	v6 := a.As16()
	copy(b[8:24], v6[:])
	return b
}

// maskKernel is a mask of bits as the kernel writes it: the start of
// sockaddr_in or sockaddr_in6, with the bytes of the mask up to its last
// byte that is set, or with all of them when full says so.
func maskKernel(bits int, v4 bool, full bool) []byte {
	head, width := 8, 16
	b := make([]byte, head+width)
	b[1] = syscall.AF_INET6
	if v4 {
		head, width = 4, 4
		b = make([]byte, head+width)
		b[1] = syscall.AF_INET
	}
	for i := 0; i < bits; i++ {
		b[head+i/8] |= 1 << (7 - i%8)
	}
	for len(b) > 0 && b[len(b)-1] == 0 && !full {
		b = b[:len(b)-1]
	}
	if len(b) == 0 {
		return []byte{0, 0, 0, 0}
	}
	b[0] = byte(len(b))
	return b
}

// TestARouteIsMadeAsItsHalves: a route that has a bit to add is made as
// two halves, one bit more, so that it wins by its length from what the
// card has: from the network the card is in. A route to everything is
// made of the networks that leave out the one at 0.0.0.0 (or at ::). A route to one address has no bit to add.
func TestARouteIsMadeAsItsHalves(t *testing.T) {
	for _, c := range []struct {
		route string
		want  []string
	}{
		{"0.0.0.0/0", []string{"1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1"}},
		{"::/0", []string{"1::/16", "2::/15", "4::/14", "8::/13", "10::/12", "20::/11", "40::/10", "80::/9", "100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1"}},
		{"192.168.1.0/24", []string{"192.168.1.0/25", "192.168.1.128/25"}},
		{"2001:db8:abcd:1234::/64", []string{"2001:db8:abcd:1234::/65", "2001:db8:abcd:1234:8000::/65"}},
		{"0.0.0.0/8", []string{"0.0.0.0/9", "0.128.0.0/9"}},
		{"fd12:3456:789a:7::/64", []string{"fd12:3456:789a:7::/65", "fd12:3456:789a:7:8000::/65"}},
	} {
		var got []string
		for _, h := range halves(netip.MustParsePrefix(c.route)) {
			got = append(got, h.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("the halves of %s are %v; want %v", c.route, got, c.want)
		}
	}
	// What has no bit to add is not divided.
	for _, one := range []string{"192.168.1.1/32", "192.168.1.0/31", "fd00::1/128", "fd00::/127"} {
		if got := halves(netip.MustParsePrefix(one)); len(got) != 1 || got[0].String() != one {
			t.Errorf("the halves of %s are %v; want it alone", one, got)
		}
	}
}

// TestALocalNetworkIsMadeAsItsHalves: the routeTable of the local
// networks (localnets.go) on macOS.
func TestALocalNetworkIsMadeAsItsHalves(t *testing.T) {
	tools := &fakeTools{}
	tools.use(t)
	// The name of the adapter is asked of the kernel by the index: lo0 is
	// one that is there, as a process that is not root can make no utun.
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("this machine has no lo0")
	}
	routes := darwinRoutes{tunnel: uint32(lo.Index)}
	net := netip.MustParsePrefix("192.168.1.0/24")
	if err := routes.Add(net); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := routes.Delete(net); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	want := []string{
		"/sbin/route -q -n add -inet 192.168.1.0/25 -iface lo0",
		"/sbin/route -q -n add -inet 192.168.1.128/25 -iface lo0",
		"/sbin/route -q -n delete -inet 192.168.1.0/25 -iface lo0",
		"/sbin/route -q -n delete -inet 192.168.1.128/25 -iface lo0",
	}
	if got := tools.asked(); !slices.Equal(got, want) {
		t.Errorf("the tools were asked:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A route that is gone already is no error.
	tools.answer = func(string, []string) (string, error) {
		return "route: writing to routing socket: not in table\n", syscall.ESRCH
	}
	if err := routes.Delete(net); err != nil {
		t.Errorf("Delete of a route that is gone: %v, want no error", err)
	}
	// An index that is no interface: nothing is asked of the tools.
	tools.calls = nil
	if err := (darwinRoutes{tunnel: 65535}).Add(net); err == nil {
		t.Error("Add by an index that is no interface gave no error")
	}
	if got := tools.asked(); len(got) != 0 {
		t.Errorf("the tools were asked: %v, want nothing", got)
	}
	// What the machine is in is read: lo0 at least, which is the loopback.
	rows, err := routes.Rows()
	if err != nil {
		t.Fatalf("Rows: %v", err)
	}
	sawLoopback := false
	for _, row := range rows {
		if row.Loopback && row.Up && row.Iface == uint64(lo.Index) {
			sawLoopback = true
		}
		if row.Network != row.Network.Masked() {
			t.Errorf("the machine is in %s, as it is not masked; want the network", row.Network)
		}
	}
	if !sawLoopback {
		t.Errorf("the addresses of the machine have no address of lo0: %v", rows)
	}

	// Has says whether the route is on the adapter, from the table. The
	// table stands still here: lo0 has a route to one address, and the
	// two halves of 10.1.0.0/24; another interface has 10.2.0.0/24 itself.
	oldDump := dumpRoutes
	dumpRoutes = func() ([]byte, error) {
		return slices.Concat(
			kernelRoute(uint16(lo.Index), unix.RTF_UP, "127.0.0.1", "none"),
			kernelRoute(uint16(lo.Index), unix.RTF_UP, "10.1.0.0", "25"),
			kernelRoute(uint16(lo.Index), unix.RTF_UP, "10.1.0.128", "25"),
			kernelRoute(5, unix.RTF_UP, "10.2.0.0", "24"),
		), nil
	}
	t.Cleanup(func() { dumpRoutes = oldDump })
	for n, want := range map[string]bool{
		"127.0.0.1/32":   true, // one address is asked for as it is
		"192.168.1.1/32": false,
		"10.1.0.0/24":    true,  // both halves are on the adapter
		"10.2.0.0/24":    false, // another interface has the network itself: that is not the adapter
	} {
		if has, err := routes.Has(netip.MustParsePrefix(n)); err != nil || has != want {
			t.Errorf("Has of %s on the adapter: %v, %v; want %v, and no error", n, has, err, want)
		}
	}
	// What cannot be read is an error, and not that the route is gone.
	dumpRoutes = func() ([]byte, error) { return nil, errors.New("no table") }
	if has, err := routes.Has(netip.MustParsePrefix("10.1.0.0/24")); err == nil || has {
		t.Errorf("Has with a table that cannot be read: %v, %v; want an error, and false", has, err)
	}
}

// TestTheDNSIsAskedForWithScutil: one key holds the servers of both
// families; with none the key goes, and "No such key" is no error then.
func TestTheDNSIsAskedForWithScutil(t *testing.T) {
	var scripts []string
	old := runToolScript
	runToolScript = func(tool, script string) (string, error) {
		if tool != scutilTool {
			t.Errorf("scutil is asked by %s; want %s", tool, scutilTool)
		}
		scripts = append(scripts, script)
		if strings.HasPrefix(script, "remove") {
			return "No such key\n", nil
		}
		return "", nil
	}
	t.Cleanup(func() { runToolScript = old })

	a := &darwinAdapter{name: "utun9", address4: netip.MustParseAddr("10.10.0.2")}
	v4 := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	v6 := []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111")}
	if err := a.SetDNS(true, v4); err != nil {
		t.Fatalf("SetDNS of IPv4: %v", err)
	}
	if err := a.SetDNS(false, v6); err != nil {
		t.Fatalf("SetDNS of IPv6: %v", err)
	}
	service := "d.init\n" +
		"d.add PrimaryRank Last\n" +
		"set " + serviceKey + "\n" +
		"d.init\n" +
		"d.add Addresses * 10.10.0.2\n" +
		"d.add InterfaceName utun9\n" +
		"d.add Router 10.10.0.2\n" +
		"set " + ipv4Key + "\n"
	alone := "d.init\n" +
		"d.add ServerAddresses * 1.1.1.1 8.8.8.8\n" +
		"d.add SupplementalMatchDomains * \"\"\n" +
		"d.add SearchOrder # 100000\n" +
		"set " + dnsKey + "\nquit\n"
	want := service + alone
	if len(scripts) != 2 || scripts[0] != want {
		t.Errorf("the first script is %q; want %q", scripts[0], want)
	}
	wantBoth := strings.Replace(want, "* 1.1.1.1 8.8.8.8", "* 1.1.1.1 8.8.8.8 2606:4700:4700::1111", 1)
	if scripts[1] != wantBoth {
		t.Errorf("the second script is %q; want %q: the servers of both families", scripts[1], wantBoth)
	}
	// With no address of IPv4 the servers are set alone.
	if err := setDNS("utun9", netip.Addr{}, v4); err != nil || scripts[2] != alone {
		t.Errorf("with no address of IPv4 the script is %q, %v; want %q", scripts[2], err, alone)
	}
	// With no server everything of the adapter goes, the rank as the last.
	if err := setDNS("", netip.Addr{}, nil); err != nil {
		t.Errorf("setDNS with no server: %v", err)
	}
	gone := []string{"remove " + dnsKey + "\nquit\n", "remove " + ipv4Key + "\nquit\n",
		"remove " + serviceKey + "\nquit\n"}
	if !slices.Equal(scripts[3:], gone) {
		t.Errorf("the scripts that take the keys away are %q; want %q", scripts[3:], gone)
	}
	if !strings.HasPrefix(dnsKey, "State:/Network/Service/") || !strings.HasSuffix(dnsKey, "/DNS") {
		t.Errorf("the key of the DNS servers is %q", dnsKey)
	}
	// What scutil says is an error when it is not that the key is not there.
	runToolScript = func(string, string) (string, error) { return "not permitted\n", nil }
	if err := setDNS("", netip.Addr{}, nil); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Errorf("scutil says what went wrong: %v, want its words in the error", err)
	}
	if err := setDNS("utun9", a.address4, v4); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Errorf("scutil says what went wrong as it sets: %v, want its words in the error", err)
	}
}

// routeSocketForTest stands in for the routing socket of the kernel with
// the reading end of a pipe. What is written to the pipe is what the
// kernel writes. The reading end is not blocking, as the socket of the
// kernel is made (openRouteSocket): Go polls it, and its Close ends a
// Read that waits.
func routeSocketForTest(t *testing.T) (reader *os.File, write func([]byte) error) {
	t.Helper()
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fds[1]) })
	if err := syscall.SetNonblock(fds[0], true); err != nil {
		syscall.Close(fds[0])
		t.Fatal(err)
	}
	reader = os.NewFile(uintptr(fds[0]), "route")
	old := openRouteSocket
	openRouteSocket = func() (*os.File, error) { return reader, nil }
	t.Cleanup(func() { openRouteSocket = old })
	return reader, func(p []byte) error {
		_, err := syscall.Write(fds[1], p)
		return err
	}
}

// TestTheBoundReadsTheRoutingSocketAndEndsAtClose: a message on the
// socket makes the copy of the table old, and the next socket reads the
// table again. The goroutine of the socket ends at Close (rule C3), which
// waits for it.
func TestTheBoundReadsTheRoutingSocketAndEndsAtClose(t *testing.T) {
	reader, write := routeSocketForTest(t)
	reads := 0
	oldDump := dumpRoutes
	dumpRoutes = func() ([]byte, error) {
		reads++
		return oldDump()
	}
	t.Cleanup(func() { dumpRoutes = oldDump })

	b := NewBound(0)
	loopback := netip.MustParseAddr("127.0.0.1")
	if _, err := b.Interface(loopback); err != nil {
		t.Fatalf("Interface: %v", err)
	}
	if reads != 1 || b.stale.Load() {
		t.Errorf("after the first socket the table was read %d times and is old %v; want once, and not old",
			reads, b.stale.Load())
	}
	// The socket is opened at the first socket, and only then.
	b.startMu.Lock()
	socket, done := b.socket, b.done
	b.startMu.Unlock()
	if socket != reader || done == nil {
		t.Fatalf("the socket of the Bound is %v; want the one that was opened", socket)
	}
	if _, err := b.Interface(loopback); err != nil || reads != 1 {
		t.Fatalf("the second socket read the table again (%d times): %v; want the copy", reads, err)
	}

	// The kernel writes, and the goroutine of the socket says that the
	// copy is old.
	if err := write([]byte{unix.RTM_CHANGE, unix.RTM_VERSION}); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if b.stale.Load() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !b.stale.Load() {
		t.Fatal("a message on the routing socket did not make the copy of the table old")
	}
	// The next socket reads the table again, and the copy is no longer old.
	if _, err := b.Interface(loopback); err != nil || reads != 2 || b.stale.Load() {
		t.Errorf("after a message on the socket: read %d times, old %v, %v; want twice, and not old",
			reads, b.stale.Load(), err)
	}

	// Close ends the goroutine: it returns only once it ended, and
	// nothing of the socket is left.
	ended := done
	if err := b.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	select {
	case <-ended:
	default:
		t.Fatal("Close returned before the goroutine of the socket ended")
	}
	b.startMu.Lock()
	socket, done = b.socket, b.done
	b.startMu.Unlock()
	if socket != nil || done != nil {
		t.Errorf("Close left the socket %v and the channel %v; want none", socket, done)
	}
	// Asked again, Close does nothing.
	if err := b.Close(); err != nil {
		t.Errorf("Close again: %v", err)
	}
}

// TestABoundWhoseSocketEndedReadsTheTableEachTime: when the routing socket
// cannot be read any more, nobody says that the network changed: the table
// is read for every socket.
func TestABoundWhoseSocketEndedReadsTheTableEachTime(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOpen, oldDump := openRouteSocket, dumpRoutes
	reads := 0
	openRouteSocket = func() (*os.File, error) { return r, nil }
	dumpRoutes = func() ([]byte, error) { reads++; return oldDump() }
	t.Cleanup(func() { openRouteSocket, dumpRoutes = oldOpen, oldDump })
	b := NewBound(0)
	defer b.Close()
	loopback := netip.MustParseAddr("127.0.0.1")
	if _, err := b.Interface(loopback); err != nil {
		t.Fatal(err)
	}
	b.startMu.Lock()
	done := b.done
	b.startMu.Unlock()
	_ = w.Close() // the reading ends with an error
	<-done
	before := reads
	for range 3 {
		if _, err := b.Interface(loopback); err != nil {
			t.Fatal(err)
		}
	}
	if reads != before+3 {
		t.Errorf("three sockets read the table %d times; want each", reads-before)
	}
}

// TestABoundThatIsClosedOpensNothing: a socket that is asked for after
// Close is refused, and the routing socket is not opened for it.
func TestABoundThatIsClosedOpensNothing(t *testing.T) {
	opened := 0
	old := openRouteSocket
	openRouteSocket = func() (*os.File, error) { opened++; return old() }
	t.Cleanup(func() { openRouteSocket = old })
	b := NewBound(0)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Interface(netip.MustParseAddr("127.0.0.1")); !errors.Is(err, net.ErrClosed) || opened != 0 {
		t.Errorf("a socket after Close: %v, and the routing socket was opened %d times; want net.ErrClosed, and none",
			err, opened)
	}
}

// TestAChangeThatTheKernelRefusedIsNoChange: every listener hears of it,
// and the table is as it was.
func TestAChangeThatTheKernelRefusedIsNoChange(t *testing.T) {
	msg := kernelMessage(unix.RTM_ADD)
	if refused(msg) {
		t.Error("a route that was made is taken for one that was refused")
	}
	binary.NativeEndian.PutUint32(msg[24:28], uint32(syscall.EEXIST))
	if !refused(msg) {
		t.Error("a route that the kernel refused is taken for a change")
	}
	if refused(msg[:20]) || refused(nil) {
		t.Error("a message that is cut is taken for one that was refused")
	}
}

// TestTheLocalNetworksAreFollowedWithoutTheSocket: when the socket cannot
// be read any more, they are looked at again and again, until stop.
func TestTheLocalNetworksAreFollowedWithoutTheSocket(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOpen, oldEvery := openRouteSocket, lookEvery
	openRouteSocket = func() (*os.File, error) { return r, nil }
	lookEvery = 5 * time.Millisecond
	t.Cleanup(func() { openRouteSocket, lookEvery = oldOpen, oldEvery })
	changed := make(chan struct{})
	stop, err := (darwinRoutes{}).Watch(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	for range 2 {
		select {
		case <-changed:
		case <-time.After(5 * time.Second):
			t.Fatal("the networks are not looked at any more")
		}
	}
	if err := stop(); err != nil {
		t.Errorf("stop: %v", err)
	}
}

// FuzzTheTableOfRoutes: whatever the bytes are, they are read or refused,
// and what is read is a route.
func FuzzTheTableOfRoutes(f *testing.F) {
	f.Add(kernelRoute(11, unix.RTF_UP|unix.RTF_GATEWAY, "0.0.0.0", ""))
	f.Add(slices.Concat(kernelRoute(11, unix.RTF_UP, "10.3.0.0", "24full"),
		kernelRoute(11, unix.RTF_UP, "2001:db8:abcd::", "48"), kernelMessage(unix.RTM_IFINFO)))
	f.Fuzz(func(t *testing.T, data []byte) {
		table, err := parseRoutes(data)
		if err != nil {
			return
		}
		for _, r := range table {
			if !r.to.IsValid() || r.to != r.to.Masked() {
				t.Errorf("%v is read as a route", r)
			}
		}
	})
}

// TestABoundThatMadeNoSocketOpenedNothing: the socket is opened at the
// first socket, and a Bound that makes none opens nothing.
func TestABoundThatMadeNoSocketOpenedNothing(t *testing.T) {
	opened := 0
	old := openRouteSocket
	openRouteSocket = func() (*os.File, error) {
		opened++
		return nil, errors.New("not on this machine")
	}
	t.Cleanup(func() { openRouteSocket = old })
	b := NewBound(0)
	if err := b.Close(); err != nil {
		t.Errorf("Close of a Bound that made no socket: %v", err)
	}
	if opened != 0 {
		t.Errorf("the socket was opened %d times before any socket; want none", opened)
	}
	b = NewBound(0)
	if _, err := b.Interface(netip.MustParseAddr("127.0.0.1")); err == nil ||
		!strings.Contains(err.Error(), "opening the routing socket") {
		t.Errorf("Interface with a socket that cannot be opened: %v, want the error that says so", err)
	}
}

// TestALocalRoutesWatchEndsAtStop: the watching of the local networks
// says a message of the kernel, and ends when stop is asked, its goroutine
// with it (rule C3). The socket of the kernel is the real one first: it
// opens for an account that is not root, and its reading ends at stop.
func TestALocalRoutesWatchEndsAtStop(t *testing.T) {
	stop, err := (darwinRoutes{}).Watch(func() {})
	if err != nil {
		t.Fatalf("Watch with the routing socket of the kernel: %v", err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- stop() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stop did not end the reading of the routing socket of the kernel")
	}

	// With a socket that says something.
	_, write := routeSocketForTest(t)
	changed := make(chan struct{}, 8)
	stop, err = (darwinRoutes{}).Watch(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	if err := write([]byte{unix.RTM_ADD}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("a message on the routing socket was not said")
	}
	stopped = make(chan error, 1)
	go func() { stopped <- stop() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stop did not end the reading of a socket that said something")
	}
	// Nothing is said after stop.
	select {
	case <-changed:
		t.Fatal("something was said after stop")
	default:
	}
}

// TestTheToolsAreWhereTheSystemHasThem: no folder of a normal account is
// asked for a tool.
func TestTheToolsAreWhereTheSystemHasThem(t *testing.T) {
	for tool, path := range map[string]string{"ifconfig": ifconfigTool, "route": routeTool, "scutil": scutilTool} {
		if !strings.HasPrefix(path, "/sbin/") && !strings.HasPrefix(path, "/usr/sbin/") {
			t.Errorf("%s is asked by %s; want its full path under /sbin or /usr/sbin", tool, path)
		}
	}
}

// TestTheAdapterOfAnotherKindIsRefused: TunnelID and apply take a utun, and
// no other device.
func TestTheAdapterOfAnotherKindIsRefused(t *testing.T) {
	dev := &notAUtun{}
	if id := TunnelID(dev); id != 0 {
		t.Errorf("TunnelID of another device is %d; want 0", id)
	}
	err := apply(t.Context(), dev, Config{})
	if err == nil || !strings.Contains(err.Error(), "is not a utun adapter") {
		t.Errorf("apply to another device: %v, want the error that says it is no utun", err)
	}
}
