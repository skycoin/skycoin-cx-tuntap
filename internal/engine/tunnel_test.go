package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Full-tunnel mode in the engine (M6, part 2): the lock goes on before the
// adapter and with it, the kill switch says what stays when the adapter
// goes down, and the watcher of the lock puts it on again.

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
	changed   bool // the rules are on, and not as they were made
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
	l.rulesOn, l.changed = true, false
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
		return lock.State{AsMade: true}, nil // as the lock of a system says it
	}
	last := l.enabled[len(l.enabled)-1]
	return lock.State{On: true, Stays: last.Stay, AsMade: !l.changed}, nil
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

var (
	errDisk   = errors.New("the disk is full")
	errNoLock = errors.New("the firewall of Windows said no")
)

// fullTunnel is a machine that captures, with an address of each family,
// as the file has it under the command "capture".
func fullTunnel(killSwitch bool) state.Config {
	c := downConfig()
	// A route of a family needs an address of that family (R6-02), and
	// under capture the network of the machine in the adapter is named
	// next to the routes to everything.
	c.Routes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.10.0.0/24"),
		netip.MustParsePrefix("::/0"), netip.MustParsePrefix("fd00::/64")}
	c.SecondAddress = netip.MustParseAddr("fd00::2")
	c.KillSwitch = killSwitch
	return c
}

// wire gives the engine the lock of the test.
func wire(te *testEngine, l *fakeLock) {
	te.e.opts.Lock = l
}

// TestFullTunnelLocksBeforeTheAdapterAndItsRoutes: the lock goes on while
// nothing is on the adapter yet (Windows answers a new adapter with
// traffic of its own, R6), and again with the adapter, before the routes.
// With the first route to everything on, nothing can have gone around the
// adapter. The DNS servers go on the adapter, and the status says them.
func TestFullTunnelLocksBeforeTheAdapterAndItsRoutes(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
	// What was on the adapter when the lock went on, each time.
	var routesAtLock []int
	l.tellOrder = func(string) {
		applied, _ := te.net.calls()
		routesAtLock = append(routesAtLock, applied)
	}
	// Whether the rules are on when the adapter is made.
	lockAtOpen := -1
	open := te.e.opts.Open
	te.e.opts.Open = func(name string, mtu int) (tun.Device, error) {
		if l.isOn() {
			lockAtOpen = 1
		} else {
			lockAtOpen = 0
		}
		return open(name, mtu)
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	applied := te.net.applied[0]
	dnsOf := func(servers []netip.Addr) []string {
		var out []string
		for _, server := range servers {
			out = append(out, server.String())
		}
		return out
	}
	wantDNS := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"}
	if got := dnsOf(applied.DNS); !slices.Equal(got, wantDNS) {
		t.Errorf("the DNS servers of the adapter are %v; want the defaults of both families", got)
	}
	// What "status" says of it.
	st := te.e.Status()
	if !st.Capture || st.KillSwitch || !st.Lock || !slices.Equal(st.DNS, wantDNS) {
		t.Errorf("the status says capture %v, kill switch %v, lock %v, DNS %v; want true, false, true, the servers",
			st.Capture, st.KillSwitch, st.Lock, st.DNS)
	}
	// It goes on twice: before the adapter is made, without the adapter,
	// and then with it. (A device of a test has no identifier, so both
	// are asked with 0.)
	if on := l.on(); len(on) != 2 || on[0].Stay || on[1].Stay ||
		on[0].Tunnel != 0 || on[1].Tunnel != 0 {
		t.Errorf("the lock was asked %v; want twice, not staying, with no adapter of its own", on)
	}
	if lockAtOpen != 1 {
		t.Errorf("the rules of the lock were %d when the adapter was made; want on", lockAtOpen)
	}
	// The lock is on before the routes: with the first route to
	// everything, nothing goes around the adapter.
	for i, n := range routesAtLock {
		if n != 0 {
			t.Errorf("the routes were on the adapter %d times when the lock went on the %d time; want never", n, i+1)
		}
	}
	if len(routesAtLock) != 2 {
		t.Errorf("the lock went on %d times; want twice", len(routesAtLock))
	}
}

// TestOutsideFullTunnelNothingOfThisIsAsked: no lock goes on, and no DNS
// server goes on the adapter.
func TestOutsideFullTunnelNothingOfThisIsAsked(t *testing.T) {
	te := newTestEngine(t, downConfig())
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if on := l.on(); len(on) != 0 {
		t.Errorf("the lock was asked %v; want never outside full-tunnel mode", on)
	}
	if applied := te.net.applied[0]; applied.DNS != nil {
		t.Errorf("the adapter got the DNS servers %v; want none", applied.DNS)
	}
	st := te.e.Status()
	if st.Capture || st.Lock || len(st.DNS) != 0 {
		t.Errorf("the status says capture %v, lock %v, DNS %v; want false, false, none", st.Capture, st.Lock, st.DNS)
	}
}

// TestTheLockGoesOffAtDown, and with a lock that stays on it is said.
func TestTheLockGoesOffAtDown(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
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
// adapter by the routes, and nothing would stop what goes around it. So
// the adapter is not made, and the routes never go on it.
func TestALockThatCannotGoOnFailsTheUp(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		te := newTestEngine(t, fullTunnel(killSwitch))
		l := &fakeLock{err: errNoLock}
		wire(te, l)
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
		if stack := te.lastStack(); stack != nil {
			t.Errorf("kill switch %v: something was made to stand behind the adapter", killSwitch)
		}
	}
}

// TestTheLockGoesWhenTheAdapterFailsAfterIt: the lock is on before the
// routes, so it goes when the address and the routes, or what stands
// behind the adapter, cannot be made. With the kill switch on it stays.
func TestTheLockGoesWhenTheAdapterFailsAfterIt(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		te := newTestEngine(t, fullTunnel(killSwitch))
		l := &fakeLock{}
		wire(te, l)
		te.net.applyErr = errors.New("Windows said no to the routes")
		if err := te.e.Up(context.Background()); err == nil {
			t.Fatalf("kill switch %v: up worked although the routes were refused", killSwitch)
		}
		// With the kill switch on the rules stay: nothing leaves the
		// machine until the adapter is up.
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
		wire(te, l)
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

// TestTheLockGoesOffWhenTheAdapterCannotBeMade: the lock went on before
// the adapter, and nothing comes after it. With the kill switch off it
// goes again; on, the rules stay as they would after a crash.
func TestTheLockGoesOffWhenTheAdapterCannotBeMade(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		te := newTestEngine(t, fullTunnel(killSwitch))
		l := &fakeLock{}
		wire(te, l)
		te.openErr = fmt.Errorf("wintun.dll was not found: %w", errPermanent)
		te.fail = 1 << 30
		err := te.e.Up(context.Background())
		if err == nil || !strings.Contains(err.Error(), "making the adapter") {
			t.Fatalf("kill switch %v: up gave %v; want the error of the adapter", killSwitch, err)
		}
		if applied, _ := te.net.calls(); applied != 0 {
			t.Errorf("kill switch %v: the address and the routes were put on the adapter %d times; want never", killSwitch, applied)
		}
		if on := l.on(); len(on) != 1 || on[0].Tunnel != 0 {
			t.Errorf("kill switch %v: the lock was asked %v; want once, with no adapter, before it was made", killSwitch, on)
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
	wire(te, l)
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

// TestTheKillSwitchKeepsTheLockWhenTheAdapterGoesByItself: nothing leaves
// the machine until the adapter is up again.
func TestTheKillSwitchKeepsTheLockWhenTheAdapterGoesByItself(t *testing.T) {
	te := newTestEngine(t, fullTunnel(true))
	l := &fakeLock{}
	wire(te, l)
	te.e.restartAfter = time.Hour // it does not come back by itself
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if on := l.on(); len(on) != 2 || !on[0].Stay || !on[1].Stay {
		t.Fatalf("the lock was asked %v; want twice, staying", on)
	}
	te.lastStack().stopByItself(errReadFailure)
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

// TestWithoutTheKillSwitchTheLockGoesWhenTheAdapterGoesByItself: the
// machine uses the internet as before the adapter was up.
func TestWithoutTheKillSwitchTheLockGoesWhenTheAdapterGoesByItself(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
	te.e.restartAfter = time.Hour
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.lastStack().stopByItself(errReadFailure)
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
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.e.stopAdapter()
	if l.off() != 0 {
		t.Errorf("the lock was asked off %d times when the server stopped; want never", l.off())
	}
	te.e.watchers.Wait()
}

// TestSetKillSwitchWhileTheAdapterIsUp: the rules are made anew, staying.
func TestSetKillSwitchWhileTheAdapterIsUp(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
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

// TestSetKillSwitchWhileTheAdapterShouldBeUp: the lock goes on, with no
// adapter to let through, until the adapter is up.
func TestSetKillSwitchWhileTheAdapterShouldBeUp(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
	te.e.restartAfter = time.Hour
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.lastStack().stopByItself(errReadFailure)
	waitFor(t, "the lock off", func() bool { return l.off() == 1 })
	if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	on := l.on()
	if len(on) != 3 || !on[2].Stay || on[2].Tunnel != 0 {
		t.Errorf("the lock was asked %v; want again, staying, with no adapter", on)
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
	te := newTestEngine(t, downConfig())
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(l.on()) != 0 || l.off() != 0 {
		t.Errorf("the lock was asked on %v and off %d times; want neither outside full-tunnel mode", l.on(), l.off())
	}
	if st := te.e.Status(); !st.KillSwitch || st.Lock || st.Capture {
		t.Errorf("the status says kill switch %v, lock %v, capture %v; want on, off, false", st.KillSwitch, st.Lock, st.Capture)
	}
}

// TestSetKillSwitchSaysWhenItCannotBeSaved.
func TestSetKillSwitchSaysWhenItCannotBeSaved(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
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

// TestAKillSwitchThatCannotBeSavedIsNotChanged, with the adapter up
// (R6-R02): config.json is written before the lock follows, so when it
// cannot be written the rules are not asked to change.
func TestAKillSwitchThatCannotBeSavedIsNotChanged(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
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

// TestAKillSwitchTheLockDoesNotFollowIsNotChanged, with the adapter up
// (R6-R02): the lock is asked after config.json was written. When it says
// no, config.json is put back, the rules that were on still are, and the
// file, the status and the rules agree.
func TestAKillSwitchTheLockDoesNotFollowIsNotChanged(t *testing.T) {
	for _, c := range []struct{ from, to bool }{{false, true}, {true, false}} {
		te := newTestEngine(t, fullTunnel(c.from))
		l := &fakeLock{}
		wire(te, l)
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
	wire(te, l)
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
	// Set to what the rules are, and followed: all three agree, and the
	// status no longer says that they were apart.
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
		wire(te, l)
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
// staying, without the adapter, and then with it.
func TestAfterAServerDiedTurningTheKillSwitchOnTheNextOneLocksFirst(t *testing.T) {
	cfg := fullTunnel(true)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{} // nothing is on: the rules went with the server before
	wire(te, l)
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
	if on := l.on(); len(on) != 2 || !on[0].Stay || on[0].Tunnel != 0 || !on[1].Stay {
		t.Errorf("the lock was asked %v; want first staying, with no adapter, then staying with it", on)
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
	wire(te, l)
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

// TestTheServerTakesOffWhatWasLeftWhenTheAdapterStaysDown: a server that
// died in a change may have left rules on. The next one finds them when
// config.json says the adapter stays down: then the lock is off, whatever
// the kill switch says.
func TestTheServerTakesOffWhatWasLeftWhenTheAdapterStaysDown(t *testing.T) {
	for _, killSwitch := range []bool{false, true} {
		cfg := fullTunnel(killSwitch)
		cfg.Up = false
		te := newTestEngine(t, cfg)
		l := &fakeLock{rulesOn: true} // what the server before left
		wire(te, l)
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
	// With the adapter up, the lock goes on anew at the start, and what
	// was left goes with the rules that are made then (the lock does
	// that): the lock is not asked off.
	up := fullTunnel(false)
	up.Up = true
	te := newTestEngine(t, up)
	l := &fakeLock{}
	wire(te, l)
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
	if l.off() != 0 {
		t.Errorf("the lock was asked off %d times at the start with the adapter up; want never", l.off())
	}
}

// TestTheServerTakesOffWhatADeadOneLeft: the DNS servers go at every start.
// The rules of the lock go too when the file has no route to everything, as
// after a death in "capture off"; with the lock off it is not asked off.
func TestTheServerTakesOffWhatADeadOneLeft(t *testing.T) {
	for _, up := range []bool{false, true} {
		for _, left := range []bool{false, true} {
			cfg := downConfig()
			cfg.Up = up
			te := newTestEngine(t, cfg)
			l := &fakeLock{rulesOn: left}
			if left {
				l.enabled = []lock.Options{{}} // what the one before asked
			}
			wire(te, l)
			runEngine(t, te)
			waitFor(t, "the start", func() bool { return !up || te.e.Status().State == api.StateUp })
			waitFor(t, "the DNS servers gone", func() bool { before, _ := te.net.left(); return before == 1 })
			waitFor(t, "the lock as it should be", func() bool { return !l.isOn() })
			if n := l.off(); (n == 1) != left {
				t.Errorf("up %v, rules left %v: the lock was asked off %d times", up, left, n)
			}
		}
	}
}

// TestWhatDoesNotGoWithTheAdapterIsTakenAway: when an "up" fails after the
// adapter got its DNS servers, and when the stack stopped by itself.
func TestWhatDoesNotGoWithTheAdapterIsTakenAway(t *testing.T) {
	for _, fail := range []func(*testEngine){
		func(te *testEngine) { te.net.applyErr = errors.New("no route") },
		func(te *testEngine) { te.startErr = errors.New("no stack") },
	} {
		te := newTestEngine(t, downConfig())
		fail(te)
		if err := te.e.Up(context.Background()); err == nil {
			t.Fatal("up worked")
		}
		tries, _ := te.net.calls()
		if _, gone := te.net.left(); gone != tries || tries == 0 {
			t.Errorf("an up failed after %d tries, and what the adapter left was taken away %d times; want after each", tries, gone)
		}
	}
	te := newTestEngine(t, downConfig())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.lastStack().stopByItself(errors.New("the adapter is gone"))
	waitFor(t, "what the adapter left taken away", func() bool { _, gone := te.net.left(); return gone == 1 })
}

// TestUpStartsWhatStandsBehindTheAdapterWithTheFilter: it gets the filter
// around the adapter, and never the adapter itself: no packet from the
// adapter to the stack skips the lists (playbook, section 5.1).
func TestUpStartsWhatStandsBehindTheAdapterWithTheFilter(t *testing.T) {
	te := newTestEngine(t, downConfig())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	stack := te.lastStack()
	if stack == nil || stack.dev == nil {
		t.Fatal("nothing was started behind the adapter")
	}
	if _, isAdapter := stack.dev.(*fakeDev); isAdapter {
		t.Fatal("what stands behind the adapter was started with the adapter itself")
	}
	if _, ok := stack.dev.(*filter.Device); !ok {
		t.Errorf("what stands behind the adapter got a %T; want the filter", stack.dev)
	}
}

// TestStatusSaysTheDNS: with a DNS server in the file, the status says it.
func TestStatusSaysTheDNS(t *testing.T) {
	c := downConfig()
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
