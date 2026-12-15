package netcfg

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The networks that the machine is in by a card (M-Fixing, part 5,
// section 2.4): of the addresses of a card that is up, not the adapter,
// not the loopback, not a link-local one, one network each, of the
// families that capture takes.

// rowsOfTest is the addresses of a machine that is in two networks: one
// of IPv4 and one of IPv6, on a card that is up (iface 7), with the
// addresses that are not taken beside them, and the adapter (iface 99).
func rowsOfTest() []LocalNetRow {
	return []LocalNetRow{
		{Network: netip.MustParsePrefix("192.168.71.0/24"), Addr: netip.MustParseAddr("192.168.71.165"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("192.168.71.0/24"), Addr: netip.MustParseAddr("192.168.71.166"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("fd00::/64"), Addr: netip.MustParseAddr("fd00::141"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("169.254.0.0/16"), Addr: netip.MustParseAddr("169.254.3.4"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("fe80::/64"), Addr: netip.MustParseAddr("fe80::1"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("10.10.0.0/24"), Addr: netip.MustParseAddr("10.10.0.2"), Iface: 99, Up: true},
		{Network: netip.MustParsePrefix("fd00:10::/64"), Addr: netip.MustParseAddr("fd00:10::2"), Iface: 99, Up: true},
		{Network: netip.MustParsePrefix("172.16.5.0/24"), Addr: netip.MustParseAddr("172.16.5.9"), Iface: 8, Up: false},
		{Network: netip.MustParsePrefix("127.0.0.0/8"), Addr: netip.MustParseAddr("127.0.0.1"), Iface: 1, Up: true, Loopback: true},
	}
}

// TestTheLocalNetworksOfATable says which networks are taken of a table:
// what a card holds, and none of what is not a card's.
func TestTheLocalNetworksOfATable(t *testing.T) {
	got := localNetworks(rowsOfTest(), 99, true, true)
	want := []netip.Prefix{
		netip.MustParsePrefix("192.168.71.0/24"),
		netip.MustParsePrefix("fd00::/64"),
	}
	if len(got) != len(want) {
		t.Fatalf("the local networks are %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("the local network %d is %s; want %s", i, got[i], want[i])
		}
	}
}

// TestTheLocalNetworksByFamily: of IPv6 only when ::/0 is in "routes",
// and of IPv4 only when 0.0.0.0/0 is.
func TestTheLocalNetworksByFamily(t *testing.T) {
	if got := localNetworks(rowsOfTest(), 99, true, false); len(got) != 1 ||
		got[0] != netip.MustParsePrefix("192.168.71.0/24") {
		t.Errorf("without ::/0 the local networks are %v; want the one of IPv4", got)
	}
	if got := localNetworks(rowsOfTest(), 99, false, true); len(got) != 1 ||
		got[0] != netip.MustParsePrefix("fd00::/64") {
		t.Errorf("without 0.0.0.0/0 the local networks are %v; want the one of IPv6", got)
	}
	if got := localNetworks(rowsOfTest(), 99, false, false); len(got) != 0 {
		t.Errorf("with no route to everything the local networks are %v; want none", got)
	}
}

// TestTheLocalNetworksOfTheAdapter: the networks of the adapter itself,
// and its second address, are never taken: what a program sends there is
// for the adapter, and not for the card.
func TestTheLocalNetworksOfTheAdapter(t *testing.T) {
	got := localNetworks(rowsOfTest(), 99, true, true)
	for _, n := range got {
		if n == netip.MustParsePrefix("10.10.0.0/24") || n == netip.MustParsePrefix("fd00:10::/64") {
			t.Errorf("the network %s of the adapter is taken; want only the networks of cards", n)
		}
	}
}

// fakeTable is the table of a system in a test (routeTable): the addresses
// of the machine, and the routes that are on the adapter. A test changes
// both from outside, and says which calls fail.
type fakeTable struct {
	mu      sync.Mutex
	rows    []LocalNetRow
	on      map[netip.Prefix]bool
	adds    int
	deletes int
	// What each call gives, while it is not nil.
	rowsErr, hasErr, addErr, deleteErr, watchErr error
	changed                                      func()
	watching                                     bool
}

var errTable = errors.New("the table says no")

func newFakeTable(nets ...string) *fakeTable {
	f := &fakeTable{on: map[netip.Prefix]bool{}}
	f.in(nets...)
	return f
}

// in puts the machine in these networks, by a card, and in no other.
func (f *fakeTable) in(nets ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = nil
	for _, n := range nets {
		p := netip.MustParsePrefix(n)
		f.rows = append(f.rows, LocalNetRow{Network: p, Addr: p.Addr().Next(), Iface: 7, Up: true})
	}
}

func (f *fakeTable) Rows() ([]LocalNetRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.rows), f.rowsErr
}

func (f *fakeTable) Has(n netip.Prefix) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hasErr != nil {
		return false, f.hasErr
	}
	return f.on[n], nil
}

// Add refuses a route that is there, as Windows does.
func (f *fakeTable) Add(n netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.adds++
	if f.addErr != nil {
		return f.addErr
	}
	if f.on[n] {
		return errors.New("the object already exists")
	}
	f.on[n] = true
	return nil
}

func (f *fakeTable) Delete(n netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.on, n)
	return nil
}

func (f *fakeTable) Watch(changed func()) (func() error, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.watchErr != nil {
		return nil, f.watchErr
	}
	f.changed, f.watching = changed, true
	return func() error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.watching = false
		return nil
	}, nil
}

// set changes the table under its mutex.
func (f *fakeTable) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// routes is what is on the adapter, as one line.
func (f *fakeTable) routes() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var nets []netip.Prefix
	for n := range f.on {
		nets = append(nets, n)
	}
	return lineOf(nets)
}

func lineOf(nets []netip.Prefix) string {
	slicesSortPrefixes(nets)
	var out []string
	for _, n := range nets {
		out = append(out, n.String())
	}
	return strings.Join(out, " ")
}

// localRig is what keeps the routes of the local networks over a table of
// the test, and what it said went wrong.
type localRig struct {
	*LocalRoutes
	table *fakeTable
	mu    sync.Mutex
	said  []string
}

func startLocals(t *testing.T, table *fakeTable, left ...netip.Prefix) *localRig {
	t.Helper()
	r := &localRig{LocalRoutes: newLocalRoutes(table, 99), table: table}
	r.settle = time.Millisecond
	if err := r.Start(true, true, left, r.say); err != nil {
		t.Fatalf("starting the routes of the local networks: %v", err)
	}
	return r
}

func (r *localRig) say(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.said = append(r.said, err.Error())
}

func (r *localRig) words() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.said, "\n")
}

// again says that the table changed, and waits until holds is true.
func (r *localRig) again(t *testing.T, what string, holds func() bool) {
	t.Helper()
	r.table.changed()
	deadline := time.Now().Add(5 * time.Second)
	for !holds() {
		if time.Now().After(deadline) {
			t.Fatalf("not so in five seconds: %s. On the adapter: %q. Said: %s",
				what, r.table.routes(), r.words())
		}
		time.Sleep(time.Millisecond)
	}
}

// end closes it, and checks that nothing is left, on the adapter and of what
// watches the table.
func (r *localRig) end(t *testing.T) {
	t.Helper()
	left, err := r.Close()
	if err != nil || len(left) != 0 {
		t.Errorf("Close left %v, with the error %v; want nothing left", left, err)
	}
	if got := r.table.routes(); got != "" {
		t.Errorf("after Close %q is on the adapter; want nothing", got)
	}
	if r.table.watching {
		t.Error("after Close the table is still watched")
	}
}

// TestTheRoutesFollowTheMachine: a network that the machine comes into gets
// its route, and one that it left loses it.
func TestTheRoutesFollowTheMachine(t *testing.T) {
	r := startLocals(t, newFakeTable("192.168.71.0/24", "fd00::/64"))
	if got := r.table.routes(); got != "192.168.71.0/24 fd00::/64" {
		t.Fatalf("on the adapter is %q; want the two local networks", got)
	}
	r.table.in("172.16.5.0/24")
	r.again(t, "the route of the new network alone", func() bool {
		return r.table.routes() == "172.16.5.0/24"
	})
	r.end(t)
	if got := r.words(); got != "" {
		t.Errorf("it said %q; want nothing", got)
	}
}

// TestARouteThatCannotBeMadeIsSaidAndTriedAgain: the one who is told may
// take its own mutex and ask for what it wants: nothing of the watcher is
// held meanwhile (R-Fixing-02, R-Fixing-14).
func TestARouteThatCannotBeMadeIsSaidAndTriedAgain(t *testing.T) {
	table := newFakeTable("192.168.71.0/24")
	table.addErr = errTable
	r := startLocals(t, table)
	if got := r.words(); !strings.Contains(got, "192.168.71.0/24 could not be made") ||
		!strings.Contains(got, errTable.Error()) {
		t.Errorf("it said %q; want the route that could not be made, and why", got)
	}
	table.set(func() { table.addErr = nil })
	r.again(t, "the route is made", func() bool { return table.routes() == "192.168.71.0/24" })
	r.end(t)
}

// TestARouteThatCannotBeTakenOffStaysOurs: it is said, tried again, and
// taken off when it can be (R-Fixing-14).
func TestARouteThatCannotBeTakenOffStaysOurs(t *testing.T) {
	table := newFakeTable("192.168.71.0/24")
	r := startLocals(t, table)
	table.set(func() { table.deleteErr = errTable })
	table.in("172.16.5.0/24")
	r.again(t, "the failed delete is said", func() bool {
		return strings.Contains(r.words(), "192.168.71.0/24 could not be taken off")
	})
	if got := table.routes(); got != "172.16.5.0/24 192.168.71.0/24" {
		t.Errorf("on the adapter is %q; want the old route and the new", got)
	}
	table.set(func() { table.deleteErr = nil })
	r.again(t, "the old route is taken off", func() bool { return table.routes() == "172.16.5.0/24" })
	r.end(t)
}

// TestARouteTakenAwayFromOutsideIsMadeAgain (R-Fixing-14).
func TestARouteTakenAwayFromOutsideIsMadeAgain(t *testing.T) {
	table := newFakeTable("192.168.71.0/24")
	r := startLocals(t, table)
	table.set(func() { clear(table.on) })
	r.again(t, "the route is there again", func() bool { return table.routes() == "192.168.71.0/24" })
	r.end(t)
	if got := r.words(); got != "" {
		t.Errorf("it said %q; want nothing", got)
	}
}

// TestAFailedLookLeavesTheRouteOurs: an error of the look does not say that
// the route is gone. It is not made a second time, and Close takes it off
// (R-Fixing-23).
func TestAFailedLookLeavesTheRouteOurs(t *testing.T) {
	table := newFakeTable("192.168.71.0/24")
	r := startLocals(t, table)
	table.set(func() { table.hasErr = errTable })
	r.again(t, "the failed look is said", func() bool {
		return strings.Contains(r.words(), "is not known: "+errTable.Error())
	})
	if strings.Contains(r.words(), "already exists") {
		t.Errorf("the route was made a second time: %s", r.words())
	}
	r.end(t)
	if table.adds != 1 {
		t.Errorf("the route was made %d times; want once", table.adds)
	}
}

// TestWhatCloseCouldNotTakeOffIsTheNextOnes: Close gives the route back, and
// the next one takes it off, or keeps it as its own when it is wanted
// (R-Fixing-14).
func TestWhatCloseCouldNotTakeOffIsTheNextOnes(t *testing.T) {
	for _, tc := range []struct {
		name, next, want string
	}{
		{"it is not wanted any more", "172.16.5.0/24", "172.16.5.0/24"},
		{"it is wanted still", "192.168.71.0/24", "192.168.71.0/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := newFakeTable("192.168.71.0/24")
			first := startLocals(t, table)
			table.set(func() { table.deleteErr = errTable })
			left, err := first.Close()
			if lineOf(left) != "192.168.71.0/24" || !errors.Is(err, errTable) {
				t.Fatalf("Close left %v, with the error %v; want the route, and why", left, err)
			}
			table.set(func() { table.deleteErr = nil })
			table.in(tc.next)
			second := startLocals(t, table, left...)
			if got := table.routes(); got != tc.want {
				t.Errorf("on the adapter is %q; want %q", got, tc.want)
			}
			second.end(t)
			if got := second.words(); got != "" {
				t.Errorf("the next one said %q; want nothing", got)
			}
		})
	}
}

// TestNoRouteIsMadeThatNobodyWatches: the system does not say when its table
// changes, and nothing is made. What was left is taken off all the same.
func TestNoRouteIsMadeThatNobodyWatches(t *testing.T) {
	old := netip.MustParsePrefix("192.168.71.0/24")
	table := newFakeTable("172.16.5.0/24")
	table.on[old] = true
	table.watchErr = errTable
	l := newLocalRoutes(table, 99)
	if err := l.Start(true, true, []netip.Prefix{old}, nil); !errors.Is(err, errTable) {
		t.Fatalf("Start gave %v; want why the table is not watched", err)
	}
	if table.adds != 0 {
		t.Errorf("%d routes were made; want none", table.adds)
	}
	if left, err := l.Close(); err != nil || len(left) != 0 || table.routes() != "" {
		t.Errorf("Close left %v (%v), and %q is on the adapter; want nothing", left, err, table.routes())
	}
}
