package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/forward"
	"github.com/skycoin/tuntap/internal/lock"
	"github.com/skycoin/tuntap/internal/state"
)

// Full-tunnel mode in the engine (M6, part 2): the hub found before the
// routes, the lock, the kill switch, and the way to the internet of a hub.

// fakeLock is the network lock of a test: it writes down what it is asked,
// and keeps whether its rules are on, as the real lock does. When a change
// is refused (err, always; refusals, a number of times), they stay on as
// they were.
//
// State says what the firewall has (rulesOn), as the real lock reads it,
// and not what the engine did: a test takes the rules off behind the
// engine's back (rulesOn), or makes the firewall unreadable (stateErr).
// reads counts the readings.
type fakeLock struct {
	mu        sync.Mutex
	enabled   []lock.Options
	disabled  int
	err       error
	refusals  int
	offErr    error
	offSays   *bool // what Disable says of the rules when it fails; nil: as they are
	behind    error // made, and a session of the rules of before would not end
	rulesOn   bool
	stateErr  error
	reads     int
	tellOrder func(string)
}

func (l *fakeLock) Enable(o lock.Options) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.enabled = append(l.enabled, o)
	refused := l.err
	if l.refusals > 0 {
		l.refusals--
		refused = errNoLock
	}
	l.note("lock on")
	if refused != nil {
		return l.rulesOn, refused
	}
	l.rulesOn = true
	if l.behind != nil {
		return true, &lock.Behind{Err: l.behind}
	}
	return true, nil
}

func (l *fakeLock) Disable() (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.disabled++
	l.note("lock off")
	if l.offErr == nil {
		l.rulesOn = false
		return false, nil
	}
	if l.offSays != nil {
		l.rulesOn = *l.offSays
	}
	return l.rulesOn, l.offErr
}

func (l *fakeLock) note(what string) {
	if l.tellOrder != nil {
		l.tellOrder(what)
	}
}

func (l *fakeLock) State() (lock.State, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reads++
	if l.stateErr != nil {
		return lock.State{}, l.stateErr
	}
	if !l.rulesOn || len(l.enabled) == 0 {
		return lock.State{}, nil
	}
	last := l.enabled[len(l.enabled)-1]
	return lock.State{On: true, Stays: last.Stay, Hub: last.Hub}, nil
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

// isOn says whether the rules of the lock are on.
func (l *fakeLock) isOn() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rulesOn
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
	errDisk     = errors.New("the disk is full")
	errNoLock   = errors.New("the firewall of Windows said no")
)

// fullTunnel is a client in full-tunnel mode, with the hub named by name.
func fullTunnel(killSwitch bool) state.Config {
	c := clientConfig(false)
	c.Peers[0].Endpoint = hubName
	c.Routes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	// A route of a family needs an address of that family (R6-02): the
	// client has one of IPv6 next to its address of IPv4.
	c.SecondAddress = netip.MustParseAddr("fd00::2")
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
	var routesAtLock []int
	l.tellOrder = func(what string) {
		note(what)
		applied, _ := te.net.calls()
		routesAtLock = append(routesAtLock, applied)
	}
	f.tell = note
	// Whether the rules are on when the adapter is made.
	lockAtOpen := -1
	open := te.e.opts.Open
	te.e.opts.Open = func(name string, mtu int) (tun.Device, error) {
		lockAtOpen = 0
		if l.isOn() {
			lockAtOpen = 1
		}
		return open(name, mtu)
	}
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
	// It goes on twice: before the adapter is made, without the tunnel
	// (Windows answers a new adapter with traffic of its own, R6), and
	// then with it.
	if on := l.on(); len(on) != 2 || on[0].Stay || on[1].Stay ||
		on[0].Hub != hubFound || on[1].Hub != hubFound {
		t.Errorf("the lock was asked %v; want twice, not staying, with the hub as found", on)
	}
	if lockAtOpen != 1 {
		t.Errorf("the rules of the lock were %d when the adapter was made; want on", lockAtOpen)
	}
	// The lock is on before the routes: with the first route to
	// everything, nothing goes around the tunnel.
	for i, n := range routesAtLock {
		if n != 0 {
			t.Errorf("the routes were on the adapter %d times when the lock went on the %d time; want never", n, i+1)
		}
	}
	if len(routesAtLock) != 2 {
		t.Errorf("the lock went on %d times; want twice", len(routesAtLock))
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
	if dev := te.lastDev(); dev != nil {
		t.Errorf("the adapter was made although the hub was not found; want none")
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

// TestALockThatCannotGoOnFailsTheUp: all traffic would go through the
// tunnel by the routes, and nothing would stop what goes around it. So
// the tunnel is not made, and the routes never go on the adapter.
func TestALockThatCannotGoOnFailsTheUp(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		te := newTestEngine(t, fullTunnel(killSwitch))
		l := &fakeLock{err: errNoLock}
		wire(te, l, newFinder())
		err := te.e.Up(context.Background())
		if !errors.Is(err, errLock) || !strings.Contains(err.Error(), errNoLock.Error()) {
			t.Fatalf("kill switch %v: up gave %v; want the error of the lock", killSwitch, err)
		}
		if applied, _ := te.net.calls(); applied != 0 {
			t.Errorf("kill switch %v: the address and the routes were put on the adapter %d times; want never", killSwitch, applied)
		}
		st := te.e.Status()
		if st.State != api.StateDown || st.Lock || st.LockError == "" {
			t.Errorf("kill switch %v: the status is %s with lock %v and %q; want down, the lock off, and the reason",
				killSwitch, st.State, st.Lock, st.LockError)
		}
		if dev := te.lastDev(); dev != nil {
			t.Errorf("kill switch %v: the adapter was made although the lock cannot go on; want none", killSwitch)
		}
		if tr := te.lastTransport(); !tr.isClosed() {
			t.Errorf("kill switch %v: the transport is not closed", killSwitch)
		}
	}
}

// TestTheLockGoesWhenTheAdapterFailsAfterIt: the lock is on before the
// routes, so it goes when the routes, or the transport, cannot be made.
// With the kill switch on it stays.
func TestTheLockGoesWhenTheAdapterFailsAfterIt(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		te := newTestEngine(t, fullTunnel(killSwitch))
		l := &fakeLock{}
		wire(te, l, newFinder())
		te.net.applyErr = errors.New("Windows said no to the routes")
		if err := te.e.Up(context.Background()); err == nil {
			t.Fatalf("kill switch %v: up worked although the routes were refused", killSwitch)
		}
		// With the kill switch on the rules stay: nothing leaves the
		// machine until the tunnel is up.
		if l.isOn() != killSwitch {
			t.Errorf("kill switch %v: the rules of the lock are on: %v; want %v", killSwitch, l.isOn(), killSwitch)
		}
	}
}

// TestAKillSwitchThatCannotBeChangedChangesNothing: the new rules are
// refused, the old ones still are the lock, and nothing is saved.
func TestAKillSwitchThatCannotBeChangedChangesNothing(t *testing.T) {
	for _, c := range []struct{ from, to bool }{{false, true}, {true, false}} {
		te := newTestEngine(t, fullTunnel(c.from))
		l := &fakeLock{}
		wire(te, l, newFinder())
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatalf("%v to %v: %v", c.from, c.to, err)
		}
		l.err = errNoLock
		err := te.e.SetKillSwitch(context.Background(), c.to)
		if !errors.Is(err, errLock) || !strings.Contains(err.Error(), errNoLock.Error()) {
			t.Errorf("%v to %v: SetKillSwitch gave %v; want the error of the lock", c.from, c.to, err)
		}
		cfg, err := te.store.Load()
		if err != nil || cfg.KillSwitch != c.from {
			t.Errorf("%v to %v: the kill switch is saved as %v (%v); want %v, as it was", c.from, c.to, cfg.KillSwitch, err, c.from)
		}
		if st := te.e.Status(); !st.Lock || st.KillSwitch != c.from || st.LockError == "" {
			t.Errorf("%v to %v: the status says kill switch %v, lock %v, %q; want the kill switch as it was, the lock on, and the reason",
				c.from, c.to, st.KillSwitch, st.Lock, st.LockError)
		}
	}
}

// TestTheHubIsNotFoundForTheKillSwitch: then it is not changed and the
// lock does not go on, as nothing could bring the tunnel back.
func TestTheHubIsNotFoundForTheKillSwitch(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	f := newFinder()
	wire(te, l, f)
	te.e.restartAfter = time.Hour
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.lastTransport().stopByItself(errReadFailure)
	waitFor(t, "the lock off", func() bool { return l.off() == 1 })
	f.err = errNotFound
	err := te.e.SetKillSwitch(context.Background(), true)
	if !errors.Is(err, errNotFound) || !strings.Contains(err.Error(), "the kill switch is not changed") {
		t.Errorf("SetKillSwitch gave %v; want the error of the finder, and that nothing changed", err)
	}
	if on := l.on(); len(on) != 2 {
		t.Errorf("the lock was asked %v; want only the two times of the up", on)
	}
	if cfg, err := te.store.Load(); err != nil || cfg.KillSwitch {
		t.Errorf("the kill switch is saved as %v (%v); want off", cfg.KillSwitch, err)
	}
	if st := te.e.Status(); st.Lock || st.KillSwitch {
		t.Errorf("the status says kill switch %v, lock %v; want off and off", st.KillSwitch, st.Lock)
	}
}

// TestTheLockGoesOffWhenTheAdapterCannotBeMade: the lock went on before
// the adapter, and nothing comes after it. With the kill switch off it goes
// again; on, the rules stay as they would after a crash.
func TestTheLockGoesOffWhenTheAdapterCannotBeMade(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		te := newTestEngine(t, fullTunnel(killSwitch))
		l := &fakeLock{}
		wire(te, l, newFinder())
		te.openErr = fmt.Errorf("wintun.dll was not found: %w", errPermanent)
		te.fail = 1 << 30
		err := te.e.Up(context.Background())
		if err == nil || !strings.Contains(err.Error(), "making the adapter") {
			t.Fatalf("kill switch %v: up gave %v; want the error of the adapter", killSwitch, err)
		}
		if applied, _ := te.net.calls(); applied != 0 {
			t.Errorf("kill switch %v: the address and the routes were put on the adapter %d times; want never", killSwitch, applied)
		}
		if on := l.on(); len(on) != 1 || on[0].Tunnel != 0 || on[0].Hub != hubFound {
			t.Errorf("kill switch %v: the lock was asked %v; want once, with no tunnel, with the hub as found", killSwitch, on)
		}
		st := te.e.Status()
		if st.State != api.StateDown {
			t.Errorf("kill switch %v: the status is %s; want down", killSwitch, st.State)
		}
		if killSwitch {
			if !st.Lock || l.off() != 0 {
				t.Errorf("kill switch on: the status says lock %v, and the lock was asked off %d times; want on, never", st.Lock, l.off())
			}
		} else if st.Lock || l.off() != 1 {
			t.Errorf("kill switch off: the status says lock %v, and the lock was asked off %d times; want off, once", st.Lock, l.off())
		}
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
	if on := l.on(); len(on) != 2 || !on[0].Stay || !on[1].Stay {
		t.Fatalf("the lock was asked %v; want twice, staying", on)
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
	if on := l.on(); len(on) != 3 || !on[2].Stay {
		t.Errorf("the lock was asked %v; want three times, the last one staying", on)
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
	if on := l.on(); len(on) != 4 || on[3].Stay {
		t.Errorf("the lock was asked %v; want once more, not staying", on)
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
	if len(on) != 3 || !on[2].Stay || on[2].Tunnel != 0 {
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
	te.store.setErr = errDisk
	if err := te.e.SetKillSwitch(context.Background(), true); err == nil ||
		!strings.Contains(err.Error(), "saving the kill switch") || len(l.on()) != 0 {
		t.Errorf("SetKillSwitch gave %v and the lock was asked %v; want the error, and no lock", err, l.on())
	}
	// Nothing is kept of a change that was not saved.
	if st := te.e.Status(); st.KillSwitch || st.Lock || st.LockError != "" {
		t.Errorf("after a save that failed the status says kill switch %v, lock %v, %q; want off, off, nothing",
			st.KillSwitch, st.Lock, st.LockError)
	}

}

// TestAKillSwitchThatCannotBeSavedIsNotChanged, with the tunnel up
// (R6-R02): config.json is written before the lock follows, so when it
// cannot be written the rules are not asked to change.
func TestAKillSwitchThatCannotBeSavedIsNotChanged(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.store.ksFailAt = 1
	err := te.e.SetKillSwitch(context.Background(), true)
	if !errors.Is(err, errDisk) || !strings.Contains(err.Error(), "the kill switch is not changed") {
		t.Errorf("SetKillSwitch gave %v; want the error of the file, and that nothing changed", err)
	}
	if on := l.on(); len(on) != 2 || on[1].Stay {
		t.Errorf("the lock was asked %v; want only the two times of the up, not staying", on)
	}
	if cfg, err := te.store.Load(); err != nil || cfg.KillSwitch {
		t.Errorf("the kill switch is saved as %v (%v); want off", cfg.KillSwitch, err)
	}
	if st := te.e.Status(); st.KillSwitch || !st.Lock || st.LockError != "" {
		t.Errorf("the status says kill switch %v, lock %v, %q; want off, on, nothing: as before", st.KillSwitch, st.Lock, st.LockError)
	}
	// Written, it is followed.
	if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if on := l.on(); len(on) != 3 || !on[2].Stay {
		t.Errorf("the lock was asked %v; want once more, staying", on)
	}
}

// TestAKillSwitchTheLockDoesNotFollowIsNotChanged, with the tunnel up
// (R6-R02): the lock is asked after config.json was written. When it says
// no, config.json is put back, the rules that were on still are, and the
// file, the status and the rules agree.
func TestAKillSwitchTheLockDoesNotFollowIsNotChanged(t *testing.T) {
	for _, c := range []struct{ from, to bool }{{false, true}, {true, false}} {
		te := newTestEngine(t, fullTunnel(c.from))
		l := &fakeLock{}
		wire(te, l, newFinder())
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatalf("%v to %v: %v", c.from, c.to, err)
		}
		l.refusals = 1
		err := te.e.SetKillSwitch(context.Background(), c.to)
		if !errors.Is(err, errLock) || !strings.Contains(err.Error(), "the kill switch is not changed") {
			t.Errorf("%v to %v: SetKillSwitch gave %v; want the error of the lock, and that nothing changed", c.from, c.to, err)
		}
		asked := te.store.ksAsks
		if asked != 2 {
			t.Errorf("%v to %v: SetKillSwitch was asked %d times; want twice: the change, and putting it back", c.from, c.to, asked)
		}
		if cfg, err := te.store.Load(); err != nil || cfg.KillSwitch != c.from {
			t.Errorf("%v to %v: the kill switch is saved as %v (%v); want %v, as it was", c.from, c.to, cfg.KillSwitch, err, c.from)
		}
		if !l.isOn() {
			t.Errorf("%v to %v: the rules of the lock are off; want on, as they were", c.from, c.to)
		}
		if st := te.e.Status(); !st.Lock || st.KillSwitch != c.from || st.LockError == "" ||
			strings.Contains(st.LockError, "config.json") {
			t.Errorf("%v to %v: the status says kill switch %v, lock %v, %q; want the kill switch as it was, the lock on, and the reason of the lock only",
				c.from, c.to, st.KillSwitch, st.Lock, st.LockError)
		}
		// Asked again, and followed: all three agree.
		if err := te.e.SetKillSwitch(context.Background(), c.to); err != nil {
			t.Fatalf("%v to %v: asked again: %v", c.from, c.to, err)
		}
		if cfg, err := te.store.Load(); err != nil || cfg.KillSwitch != c.to {
			t.Errorf("%v to %v: the kill switch is saved as %v (%v); want %v", c.from, c.to, cfg.KillSwitch, err, c.to)
		}
		if st := te.e.Status(); st.KillSwitch != c.to || !st.Lock || st.LockError != "" {
			t.Errorf("%v to %v: the status says kill switch %v, lock %v, %q; want %v, on, nothing",
				c.from, c.to, st.KillSwitch, st.Lock, st.LockError, c.to)
		}
	}
}

// TestAKillSwitchThatCannotBePutBackIsSaid: the lock does not follow, and
// config.json cannot be put back. Then the file says one thing and the
// rules are another: the status says so, and a change that is made whole
// ends it.
func TestAKillSwitchThatCannotBePutBackIsSaid(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.refusals, te.store.ksFailAt = 1, 2
	err := te.e.SetKillSwitch(context.Background(), true)
	if !errors.Is(err, errLock) || !errors.Is(err, errDisk) || !strings.Contains(err.Error(), "could not be put back") {
		t.Errorf("SetKillSwitch gave %v; want the error of the lock, and that config.json could not be put back", err)
	}
	if cfg, err := te.store.Load(); err != nil || !cfg.KillSwitch {
		t.Errorf("config.json says the kill switch is %v (%v); want on: it could not be put back", cfg.KillSwitch, err)
	}
	st := te.e.Status()
	if st.KillSwitch || !st.Lock || !strings.Contains(st.LockError, "config.json says the kill switch is true") ||
		!strings.Contains(st.LockError, errNoLock.Error()) {
		t.Errorf("the status says kill switch %v, lock %v, %q; want off (the rules are those of off), the lock on, and that config.json says on",
			st.KillSwitch, st.Lock, st.LockError)
	}
	// Set to what the rules are, and followed: all three agree, and the status no longer says that they were apart.
	if err := te.e.SetKillSwitch(context.Background(), false); err != nil {
		t.Fatalf("set again: %v", err)
	}
	if cfg, err := te.store.Load(); err != nil || cfg.KillSwitch {
		t.Errorf("the kill switch is saved as %v (%v); want off", cfg.KillSwitch, err)
	}
	if st := te.e.Status(); st.KillSwitch || !st.Lock || st.LockError != "" {
		t.Errorf("the status says kill switch %v, lock %v, %q; want off, on, nothing", st.KillSwitch, st.Lock, st.LockError)
	}
}

// TestTheStatusSaysWhatTheLockReadsWhenItCannotGoOff (R6-R01d): the
// teardown failed, and the lock read that no whole lock is on. The status
// says that, and not what it said before.
func TestTheStatusSaysWhatTheLockReadsWhenItCannotGoOff(t *testing.T) {
	for _, c := range []struct {
		stillOn bool
		want    string
	}{
		{true, "the network lock is not off"},
		{false, "the network lock is off, but taking its rules off went wrong"},
	} {
		te := newTestEngine(t, fullTunnel(false))
		says := c.stillOn
		l := &fakeLock{offErr: errNoLock, offSays: &says}
		wire(te, l, newFinder())
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatalf("still on %v: %v", c.stillOn, err)
		}
		if err := te.e.Down(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("still on %v: down gave %v; want it to say %q", c.stillOn, err, c.want)
		}
		st := te.e.Status()
		if st.Lock != c.stillOn || !strings.Contains(st.LockError, c.want) || !strings.Contains(st.LockError, errNoLock.Error()) {
			t.Errorf("still on %v: the status says lock %v, %q; want lock %v, and %q with the reason",
				c.stillOn, st.Lock, st.LockError, c.stillOn, c.want)
		}
	}
}

// TestAfterAServerDiedTurningTheKillSwitchOnTheNextOneLocksFirst: the
// setting was saved and the change of the rules was not made, and the
// rules that went with the server went with it (R6-R01c). The next
// server finds config.json saying on and up: the lock goes on first,
// staying, without the tunnel, and then with it.
func TestAfterAServerDiedTurningTheKillSwitchOnTheNextOneLocksFirst(t *testing.T) {
	cfg := fullTunnel(true)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{} // nothing is on: the rules went with the server before
	wire(te, l, newFinder())
	runEngine(t, te)
	waitFor(t, "the tunnel up", func() bool { return te.e.Status().State == api.StateUp })
	if on := l.on(); len(on) != 2 || !on[0].Stay || on[0].Tunnel != 0 || !on[1].Stay {
		t.Errorf("the lock was asked %v; want first staying, with no tunnel, then staying with it", on)
	}
	if st := te.e.Status(); !st.KillSwitch || !st.Lock || st.LockError != "" {
		t.Errorf("the status says kill switch %v, lock %v, %q; want on, on, nothing", st.KillSwitch, st.Lock, st.LockError)
	}
}

// TestAKillSwitchWhoseOldSessionWouldNotEndStands: the change of the
// rules is made, and the session of the rules of before would not end.
// It agrees with config.json, so the change stands; the command says
// what may still be on, and the next change is made whole.
func TestAKillSwitchWhoseOldSessionWouldNotEndStands(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.behind = errNoLock
	err := te.e.SetKillSwitch(context.Background(), true)
	if !errors.Is(err, errLock) || !errors.Is(err, errNoLock) || !strings.Contains(err.Error(), "may still be on") {
		t.Errorf("SetKillSwitch gave %v; want the error that says the rules are on and the old session would not end", err)
	}
	if cfg, err := te.store.Load(); err != nil || !cfg.KillSwitch {
		t.Errorf("the kill switch is saved as %v (%v); want on: the change stands", cfg.KillSwitch, err)
	}
	if st := te.e.Status(); !st.KillSwitch || !st.Lock || !strings.Contains(st.LockError, "may still be on") {
		t.Errorf("the status says kill switch %v, lock %v, %q; want on, on, and what may still be on", st.KillSwitch, st.Lock, st.LockError)
	}
	if l.off() != 0 {
		t.Errorf("the lock was asked off %d times; want never", l.off())
	}
	l.behind = nil
	if err := te.e.SetKillSwitch(context.Background(), false); err != nil {
		t.Errorf("SetKillSwitch after that gave %v; want nothing", err)
	}
	if st := te.e.Status(); st.KillSwitch || !st.Lock || st.LockError != "" {
		t.Errorf("the status says kill switch %v, lock %v, %q; want off, on, nothing", st.KillSwitch, st.Lock, st.LockError)
	}
}

// TestTheServerTakesOffWhatWasLeftWhenTheTunnelStaysDown: a server that
// died in a change may have left rules on. The next one finds them when
// config.json says the adapter stays down: then the lock is off, whatever
// the kill switch says.
func TestTheServerTakesOffWhatWasLeftWhenTheTunnelStaysDown(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		cfg := fullTunnel(killSwitch)
		cfg.Up = false
		te := newTestEngine(t, cfg)
		l := &fakeLock{rulesOn: true} // what the server before left
		wire(te, l, newFinder())
		runEngine(t, te)
		waitFor(t, "the lock off", func() bool { return l.off() == 1 })
		if l.isOn() {
			t.Errorf("kill switch %v: the rules that were left are still on", killSwitch)
		}
		if st := te.e.Status(); st.Lock || st.LockError != "" || st.KillSwitch != killSwitch {
			t.Errorf("kill switch %v: the status says lock %v, %q, kill switch %v; want off, nothing, %v",
				killSwitch, st.Lock, st.LockError, st.KillSwitch, killSwitch)
		}
	}
	// With the tunnel up, the lock goes on anew at the start, and what
	// was left goes with the rules that are made then (the lock does
	// that): the lock is not asked off.
	up := fullTunnel(false)
	up.Up = true
	te := newTestEngine(t, up)
	l := &fakeLock{}
	wire(te, l, newFinder())
	runEngine(t, te)
	waitFor(t, "the tunnel up", func() bool { return te.e.Status().State == api.StateUp })
	if l.off() != 0 {
		t.Errorf("the lock was asked off %d times at the start with the tunnel up; want never", l.off())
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

// TestTheForwarderOfAHubAsksTheRoutesOfTheMachine: the forwarder of a hub
// is given the routes of IPv6 of the machine as the engine has them
// (Options.Routes6), and asks for them when it looks at where a packet of
// a client goes: a hub carries its clients to a network behind a router
// without a way to the IPv6 internet (package forward).
func TestTheForwarderOfAHubAsksTheRoutesOfTheMachine(t *testing.T) {
	client := netip.MustParseAddr("10.10.0.2")
	cfg := hubConfig(false, state.Peer{PublicKey: aKey(0x33), Address: client})
	cfg.Filter.Default = state.DefaultAllow
	te := newTestEngine(t, cfg)
	var asked atomic.Int32
	te.e.opts.Routes6 = func() ([]netip.Prefix, error) {
		asked.Add(1)
		return nil, nil
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr := te.lastTransport()
	tr.mu.Lock()
	fwd, ok := tr.dev.(*forward.Device)
	tr.mu.Unlock()
	if !ok {
		t.Fatal("the transport of a hub did not get the forwarder")
	}
	// The start of a connection of the client to an address of the
	// internet: the forwarder looks at the addresses, the networks and the
	// routes of the machine before it answers. Nothing is dialed for it:
	// the connection is not made.
	if _, err := fwd.Write([][]byte{synOf(client, netip.MustParseAddr("203.0.113.5"))}, 0); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for asked.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if asked.Load() == 0 {
		t.Fatal("the forwarder of the hub did not ask for the routes of the machine")
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// synOf is the first segment of a connection of TCP from src to port 80
// of dst, in IPv4, with its checksums.
func synOf(src, dst netip.Addr) []byte {
	sum := func(parts ...[]byte) uint16 {
		var total uint32
		for _, part := range parts {
			for i := 0; i+1 < len(part); i += 2 {
				total += uint32(part[i])<<8 | uint32(part[i+1])
			}
		}
		for total>>16 != 0 {
			total = total&0xffff + total>>16
		}
		return ^uint16(total)
	}
	from, to := src.As4(), dst.As4()
	b := make([]byte, 40)
	b[0], b[3], b[8], b[9] = 0x45, 40, 64, 6
	copy(b[12:16], from[:])
	copy(b[16:20], to[:])
	check := sum(b[:20])
	b[10], b[11] = byte(check>>8), byte(check)
	segment := b[20:]
	segment[0], segment[1] = 0x9c, 0x40 // from port 40000
	segment[3] = 80
	segment[7] = 1                        // the first number of the client
	segment[12], segment[13] = 5<<4, 0x02 // no options; SYN
	segment[14], segment[15] = 0xff, 0xff // the window
	check = sum(from[:], to[:], []byte{0, 6, 0, 20}, segment)
	segment[16], segment[17] = byte(check>>8), byte(check)
	return b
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
