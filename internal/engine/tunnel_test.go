package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/forward"
	"github.com/skycoin/tuntap/internal/lock"
	"github.com/skycoin/tuntap/internal/state"
)

// Full-tunnel mode in the engine (M6, part 2): the hub found before the
// routes, the lock, the kill switch, and the way to the internet of a hub.

// fakeLock is the network lock of a test: it writes down what it is asked.
type fakeLock struct {
	mu        sync.Mutex
	enabled   []lock.Options
	disabled  int
	err       error
	offErr    error
	tellOrder func(string)
}

func (l *fakeLock) Enable(o lock.Options) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.enabled = append(l.enabled, o)
	l.note("lock on")
	return l.err
}

func (l *fakeLock) Disable() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.disabled++
	l.note("lock off")
	return l.offErr
}

func (l *fakeLock) note(what string) {
	if l.tellOrder != nil {
		l.tellOrder(what)
	}
}

func (l *fakeLock) on() []lock.Options {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]lock.Options(nil), l.enabled...)
}

func (l *fakeLock) off() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.disabled
}

// finder is what finds the hub, as a test makes it.
type finder struct {
	mu     sync.Mutex
	asked  []string
	seen   []netip.Prefix // what the routes were when it was asked
	at     netip.AddrPort
	all    []netip.Addr
	err    error
	tell   func(string)
	routes func() []netip.Prefix
}

func (f *finder) find(_ context.Context, endpoint string) (netip.AddrPort, []netip.Addr, error) {
	f.mu.Lock()
	f.asked = append(f.asked, endpoint)
	if f.routes != nil {
		f.seen = append(f.seen, f.routes()...)
	}
	f.mu.Unlock()
	if f.tell != nil {
		f.tell("find")
	}
	return f.at, f.all, f.err
}

const hubName = "hub.example:51820"

var (
	hubFound    = netip.MustParseAddrPort("203.0.113.1:51820")
	hubIPv6     = netip.MustParseAddr("2001:db8::1")
	errNotFound = errors.New("the name of the hub has no address")
	errNoLock   = errors.New("the firewall of Windows said no")
)

// fullTunnel is a client in full-tunnel mode, with the hub named by name.
func fullTunnel(killSwitch bool) state.Config {
	c := clientConfig(false)
	c.Peers[0].Endpoint = hubName
	c.Routes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	c.KillSwitch = killSwitch
	return c
}

// wire gives the engine the lock and the finder of the test.
func wire(te *testEngine, l *fakeLock, f *finder) {
	te.e.opts.Lock = l
	te.e.opts.Find = f.find
	f.routes = func() []netip.Prefix {
		applied, _ := te.net.calls()
		if applied == 0 {
			return nil
		}
		return te.net.applied[applied-1].Routes
	}
}

// newFinder is a finder that knows the hub: two addresses.
func newFinder() *finder {
	return &finder{at: hubFound, all: []netip.Addr{hubFound.Addr(), hubIPv6}}
}

func addresses(addrs []netip.Addr) []string {
	var out []string
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

// TestFullTunnelFindsTheHubBeforeTheRoutes: the name of the hub is looked
// up while the machine still reaches the internet without the tunnel. Every
// address it has is kept outside the tunnel, the DNS servers go on the
// adapter, and the transport gets the address and not the name.
func TestFullTunnelFindsTheHubBeforeTheRoutes(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l, f := &fakeLock{}, newFinder()
	wire(te, l, f)
	var order []string
	note := func(what string) {
		te.e.mu.Lock()
		order = append(order, what)
		te.e.mu.Unlock()
	}
	l.tellOrder, f.tell = note, note
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Before the routes: nothing was on the adapter when the hub was found.
	if len(f.asked) != 1 || f.asked[0] != hubName || len(f.seen) != 0 {
		t.Errorf("the hub was looked for %v with the routes %v on the adapter; want once, by name, with none", f.asked, f.seen)
	}
	applied := te.net.applied[0]
	if got := addresses(applied.Outside); !slices.Equal(got, []string{"203.0.113.1", "2001:db8::1"}) {
		t.Errorf("kept outside the tunnel: %v; want both addresses of the hub", got)
	}
	var dns []string
	for _, server := range applied.DNS {
		dns = append(dns, server.String())
	}
	if !slices.Equal(dns, []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"}) {
		t.Errorf("the DNS servers of the adapter are %v; want the defaults of both families", dns)
	}
	tr := te.lastTransport()
	if len(tr.sets) != 1 || len(tr.sets[0]) != 1 || tr.sets[0][0].Endpoint != hubFound.String() {
		t.Errorf("the transport got the endpoint %q; want the address of the hub, and not its name", endpointOf(tr))
	}
	// What "status" says of it.
	st := te.e.Status()
	if !st.FullTunnel || st.KillSwitch || !st.Lock ||
		!slices.Equal(st.DNS, []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"}) {
		t.Errorf("the status says full tunnel %v, kill switch %v, lock %v, DNS %v; want true, false, true, the servers",
			st.FullTunnel, st.KillSwitch, st.Lock, st.DNS)
	}
	// The lock goes on when the tunnel is up, and never before the routes.
	if i, j := indexOf(order, "find"), indexOf(order, "lock on"); i < 0 || j < 0 || i > j {
		t.Errorf("the order was %v; want the hub found before the lock", order)
	}
	if on := l.on(); len(on) != 1 || on[0].Stay || on[0].Tunnel != 0 {
		t.Errorf("the lock was asked %v; want once, not staying, for the adapter of the test", on)
	}
	_ = applied
}

// indexOf is where what is in order, from 0; -1 when it is not there.
func indexOf(order []string, what string) int {
	for i, w := range order {
		if w == what {
			return i
		}
	}
	return -1
}

func endpointOf(tr *fakeTransport) string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.sets) == 0 || len(tr.sets[0]) == 0 {
		return "(nothing)"
	}
	return tr.sets[0][0].Endpoint
}

// TestOutsideFullTunnelNothingOfThisIsAsked: no hub is looked up, no DNS
// server goes on the adapter, and the lock stays off.
func TestOutsideFullTunnelNothingOfThisIsAsked(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	l, f := &fakeLock{}, newFinder()
	wire(te, l, f)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 0 || len(l.on()) != 0 {
		t.Errorf("the hub was looked for %v and the lock asked %v; want neither", f.asked, l.on())
	}
	if applied := te.net.applied[0]; applied.DNS != nil || applied.Outside != nil {
		t.Errorf("the adapter got the DNS servers %v and %v kept outside; want none", applied.DNS, applied.Outside)
	}
	st := te.e.Status()
	if st.FullTunnel || st.Lock || len(st.DNS) != 0 {
		t.Errorf("the status says full tunnel %v, lock %v, DNS %v; want false, false, none", st.FullTunnel, st.Lock, st.DNS)
	}
}

// TestTheTunnelIsNotMadeWhenTheHubIsNotFound: nothing stays behind.
func TestTheTunnelIsNotMadeWhenTheHubIsNotFound(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	f := newFinder()
	f.err = errNotFound
	wire(te, &fakeLock{}, f)
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "finding where the hub is before the tunnel") ||
		!errors.Is(err, errNotFound) {
		t.Fatalf("up gave %v; want the error that says the hub was not found", err)
	}
	if applied, _ := te.net.calls(); applied != 0 {
		t.Errorf("the address and the routes were put on the adapter %d times; want never", applied)
	}
	if st := te.e.Status(); st.State != api.StateDown {
		t.Errorf("the status is %s; want down", st.State)
	}
	if tr := te.lastTransport(); !tr.isClosed() {
		t.Errorf("the transport is not closed")
	}
	if dev := te.lastDev(); !dev.closed.Load() {
		t.Errorf("the adapter is not gone")
	}
}

// TestTheLockGoesOffAtDown, and with a lock that stays on it is said.
func TestTheLockGoesOffAtDown(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.off() != 1 {
		t.Errorf("the lock was asked off %d times; want once", l.off())
	}
	if st := te.e.Status(); st.Lock || st.LockError != "" {
		t.Errorf("the status says lock %v, %q; want off and nothing", st.Lock, st.LockError)
	}
}

// TestALockThatCannotGoOnIsSaid: the tunnel is up, and "status" says that
// the lock is not on.
func TestALockThatCannotGoOnIsSaid(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{err: errNoLock}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := te.e.Status()
	if st.State != api.StateUp || st.Lock || !strings.Contains(st.LockError, errNoLock.Error()) {
		t.Errorf("the status is %s with lock %v and %q; want up, the lock off, and the reason", st.State, st.Lock, st.LockError)
	}
}

// TestALockThatDoesNotGoOffIsSaid: then the machine is still locked, and
// "down" says so.
func TestALockThatDoesNotGoOffIsSaid(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{offErr: errNoLock}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	err := te.e.Down(context.Background())
	if err == nil || !strings.Contains(err.Error(), "the network lock is not off") {
		t.Fatalf("down gave %v; want the error that says the lock is still on", err)
	}
	if st := te.e.Status(); !st.Lock || !strings.Contains(st.LockError, "the network lock is not off") {
		t.Errorf("the status says lock %v and %q; want on, and the reason", st.Lock, st.LockError)
	}
}

// TestTheKillSwitchKeepsTheLockWhenTheTunnelGoesByItself: nothing leaves
// the machine until the tunnel is up again.
func TestTheKillSwitchKeepsTheLockWhenTheTunnelGoesByItself(t *testing.T) {
	te := newTestEngine(t, fullTunnel(true))
	l := &fakeLock{}
	wire(te, l, newFinder())
	te.e.restartAfter = time.Hour // it does not come back by itself
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if on := l.on(); len(on) != 1 || !on[0].Stay {
		t.Fatalf("the lock was asked %v; want once, staying", on)
	}
	te.lastTransport().stopByItself(errReadFailure)
	waitFor(t, "the adapter down", func() bool { return te.e.Status().State == api.StateDown })
	if l.off() != 0 {
		t.Errorf("the lock was asked off %d times; want never: the kill switch is on", l.off())
	}
	// "down" lets the machine go: the user asked to leave the tunnel.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.off() != 1 {
		t.Errorf("the lock was asked off %d times after \"down\"; want once", l.off())
	}
}

// TestWithoutTheKillSwitchTheLockGoesWhenTheTunnelGoesByItself: the
// machine uses the internet as before the tunnel.
func TestWithoutTheKillSwitchTheLockGoesWhenTheTunnelGoesByItself(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	te.e.restartAfter = time.Hour
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.lastTransport().stopByItself(errReadFailure)
	waitFor(t, "the lock off", func() bool { return l.off() == 1 })
	if st := te.e.Status(); st.Lock {
		t.Errorf("the status says the lock is on; want off")
	}
}

// TestTheServerKeepsTheLockForTheKillSwitch: when the server stops, with
// the kill switch on the rules stay for the next one.
func TestTheServerKeepsTheLockForTheKillSwitch(t *testing.T) {
	te := newTestEngine(t, fullTunnel(true))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.e.stopAdapter()
	if l.off() != 0 {
		t.Errorf("the lock was asked off %d times when the server stopped; want never", l.off())
	}
	te.e.watchers.Wait()
}

// TestSetKillSwitchWhileTheTunnelIsUp: the rules are made anew, staying.
func TestSetKillSwitchWhileTheTunnelIsUp(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if on := l.on(); len(on) != 2 || !on[1].Stay {
		t.Errorf("the lock was asked %v; want twice, the second one staying", on)
	}
	cfg, err := te.store.Load()
	if err != nil || !cfg.KillSwitch {
		t.Errorf("the kill switch is saved as %v (%v); want on", cfg.KillSwitch, err)
	}
	if st := te.e.Status(); !st.KillSwitch || !st.Lock || st.State != api.StateUp {
		t.Errorf("the status says kill switch %v, lock %v, state %s; want on, on, up", st.KillSwitch, st.Lock, st.State)
	}
	if err := te.e.SetKillSwitch(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if on := l.on(); len(on) != 3 || on[2].Stay {
		t.Errorf("the lock was asked %v; want a third time, not staying", on)
	}
}

// TestSetKillSwitchWhileTheTunnelShouldBeUp: the lock goes on, with no
// tunnel to let through, until the tunnel is up.
func TestSetKillSwitchWhileTheTunnelShouldBeUp(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	te.e.restartAfter = time.Hour
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.lastTransport().stopByItself(errReadFailure)
	waitFor(t, "the lock off", func() bool { return l.off() == 1 })
	if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	on := l.on()
	if len(on) != 2 || !on[1].Stay || on[1].Tunnel != 0 {
		t.Errorf("the lock was asked %v; want again, staying, with no tunnel", on)
	}
	if st := te.e.Status(); !st.Lock || st.State != api.StateDown {
		t.Errorf("the status says lock %v, state %s; want on and down", st.Lock, st.State)
	}
	// Off again: the machine goes back to the internet.
	if err := te.e.SetKillSwitch(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if l.off() != 2 {
		t.Errorf("the lock was asked off %d times; want twice", l.off())
	}
}

// TestSetKillSwitchOutsideFullTunnelOnlySaves.
func TestSetKillSwitchOutsideFullTunnelOnlySaves(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(l.on()) != 0 || l.off() != 0 {
		t.Errorf("the lock was asked on %v and off %d times; want neither outside full-tunnel mode", l.on(), l.off())
	}
	if st := te.e.Status(); !st.KillSwitch || st.Lock || st.FullTunnel {
		t.Errorf("the status says kill switch %v, lock %v, full tunnel %v; want on, off, false", st.KillSwitch, st.Lock, st.FullTunnel)
	}
}

// TestSetKillSwitchSaysWhenItCannotBeSaved.
func TestSetKillSwitchSaysWhenItCannotBeSaved(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	te.store.setErr = errors.New("the disk is full")
	if err := te.e.SetKillSwitch(context.Background(), true); err == nil ||
		!strings.Contains(err.Error(), "saving the kill switch") || len(l.on()) != 0 {
		t.Errorf("SetKillSwitch gave %v and the lock was asked %v; want the error, and no lock", err, l.on())
	}
}

// TestTheHubIsNotMovedWhileTheTunnelIsUp: the way to another hub is made
// when the adapter comes up.
func TestTheHubIsNotMovedWhileTheTunnelIsUp(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	wire(te, &fakeLock{}, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := te.e.config()
	other := cfg.Peers[0]
	other.Endpoint = "192.0.2.9:51820"
	err := te.e.changePeers(context.Background(), cfg, []state.Peer{other})
	if !errors.Is(err, errHubMoved) || !strings.Contains(err.Error(), "tuntap down") {
		t.Errorf("changing the hub gave %v; want the error that says to bring the adapter down first", err)
	}
	tr := te.lastTransport()
	if len(tr.sets) != 1 {
		t.Errorf("the transport was given peers %d times; want once", len(tr.sets))
	}
}

// TestTheHubOfANameStaysPinnedWhileTheTunnelIsUp: a change of a peer that
// is not the endpoint keeps the address that was found for the hub.
func TestTheHubOfANameStaysPinnedWhileTheTunnelIsUp(t *testing.T) {
	peers := []state.Peer{{PublicKey: hubKey, Address: netip.MustParseAddr(hubAddress), Endpoint: hubName}}
	pin := pinned{name: hubName, at: hubFound}
	given, moved := asPinned(peers, pin)
	if moved || len(given) != 1 || given[0].Endpoint != hubFound.String() || peers[0].Endpoint != hubName {
		t.Errorf("asPinned gave %v (moved %v); want the address of the hub, and the list unchanged", given, moved)
	}
	if _, moved := asPinned([]state.Peer{{PublicKey: hubKey, Endpoint: "192.0.2.9:51820"}}, pin); !moved {
		t.Errorf("asPinned says that another hub did not move")
	}
	if _, moved := asPinned([]state.Peer{{PublicKey: hubKey}}, pin); moved {
		t.Errorf("asPinned says that a peer without an endpoint moved")
	}
}

// TestAHubGivesItsClientsTheWayToTheInternet: what the transport gets on a
// hub is above the lists.
func TestAHubGivesItsClientsTheWayToTheInternet(t *testing.T) {
	client := state.Peer{PublicKey: aKey(0x33), Address: netip.MustParseAddr("10.10.0.2")}
	te := newTestEngine(t, hubConfig(false, client))
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr := te.lastTransport()
	tr.mu.Lock()
	dev := tr.dev
	tr.mu.Unlock()
	fwd, ok := dev.(*forward.Device)
	if !ok {
		t.Fatalf("the transport got a %T on a hub; want the forwarder, above the lists", dev)
	}
	if name, err := fwd.Name(); err != nil || name != te.lastDev().name {
		t.Errorf("the forwarder is named %q (%v); want the adapter's name", name, err)
	}
	if st := te.e.Status(); st.Lock || st.FullTunnel {
		t.Errorf("the status says lock %v, full tunnel %v; want neither on a hub", st.Lock, st.FullTunnel)
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TestAClientsTransportGetsTheLists: as before.
func TestAClientsTransportGetsTheLists(t *testing.T) {
	te := newTestEngine(t, clientConfig(false))
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr := te.lastTransport()
	tr.mu.Lock()
	dev := tr.dev
	tr.mu.Unlock()
	if _, ok := dev.(*filter.Device); !ok {
		t.Errorf("the transport got a %T on a client; want the filter", dev)
	}
}

// TestAServerInFullTunnelHasNoWayToTheInternet: a hub cannot have a route
// to everything, so state says.
func TestAServerInFullTunnelHasNoWayToTheInternet(t *testing.T) {
	c := hubConfig(false)
	c.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if err := c.Validate(); !errors.Is(err, state.ErrInvalid) {
		t.Errorf("a hub with a route to everything is accepted: %v", err)
	}
}

// TestStatusSaysTheDNS: with a DNS server in the file, the status says it.
func TestStatusSaysTheDNS(t *testing.T) {
	c := clientConfig(false)
	c.DNS = []netip.Addr{netip.MustParseAddr("10.10.0.53")}
	te := newTestEngine(t, c)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); !slices.Equal(st.DNS, []string{"10.10.0.53"}) {
		t.Errorf("the status says DNS %v; want the server of the file", st.DNS)
	}
	if applied := te.net.applied[0]; len(applied.DNS) != 1 || applied.DNS[0].String() != "10.10.0.53" {
		t.Errorf("the adapter got the DNS servers %v; want the server of the file", applied.DNS)
	}
}
