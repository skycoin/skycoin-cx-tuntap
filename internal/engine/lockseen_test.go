package engine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/lock"
)

// What the firewall has of the lock (S6-12), and the hub found under a
// lock that stays (S6-13).

// takeTheRulesOff is the firewall ending the session that holds the rules
// of a kill switch that is off, as it does when its engine is restarted:
// nothing asked it to, and the engine is not told.
func takeTheRulesOff(l *fakeLock) {
	l.mu.Lock()
	l.rulesOn = false
	l.mu.Unlock()
}

// TestStatusSaysWhatTheFirewallHasOfTheLock (S6-12): the firewall took
// the rules off behind the engine's back, and the status says that the
// lock is off, and not what the engine did. When the firewall cannot be
// read, the status says that it is not known.
func TestStatusSaysWhatTheFirewallHasOfTheLock(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); !st.Lock || st.LockError != "" {
		t.Fatalf("the status says lock %v, %q; want on, nothing", st.Lock, st.LockError)
	}
	takeTheRulesOff(l)
	if st := te.e.Status(); st.Lock || st.LockError != "" {
		t.Errorf("the firewall has the rules off, and the status says lock %v, %q; want off, nothing",
			st.Lock, st.LockError)
	}
	// The firewall cannot be read: the engine still has the lock on, and
	// the status says that whether it is on is not known.
	l.mu.Lock()
	l.rulesOn, l.stateErr = true, errNoLock
	l.mu.Unlock()
	st := te.e.Status()
	if !st.Lock || !strings.Contains(st.LockError, "is not known") || !strings.Contains(st.LockError, errNoLock.Error()) {
		t.Errorf("the firewall cannot be read, and the status says lock %v, %q; want what the engine has, on, and that it is not known, with the reason",
			st.Lock, st.LockError)
	}
	l.mu.Lock()
	l.stateErr = nil
	l.mu.Unlock()
	// A reading that failed is not kept: the next status asks again.
	if st := te.e.Status(); !st.Lock || st.LockError != "" {
		t.Errorf("the firewall answers again, and the status says lock %v, %q; want on, nothing", st.Lock, st.LockError)
	}
	// With the lock off nothing is asked of the firewall: the status
	// says off.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.stateErr = errNoLock
	l.mu.Unlock()
	if st := te.e.Status(); st.Lock || st.LockError != "" {
		t.Errorf("after \"down\" the status says lock %v, %q; want off, nothing: nothing is asked of the firewall", st.Lock, st.LockError)
	}
}

// TestTheLockIsPutOnAgainWhenTheFirewallTookItOff (S6-12): the tunnel is
// up, and the firewall ends the session that holds the rules. The watcher
// of the server finds it, and the lock is put on again with the tunnel,
// in a few moments.
func TestTheLockIsPutOnAgainWhenTheFirewallTookItOff(t *testing.T) {
	cfg := fullTunnel(false)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l, newFinder())
	te.e.askEvery = 10 * time.Millisecond
	runEngine(t, te)
	waitFor(t, "the tunnel up", func() bool { return te.e.Status().State == api.StateUp })
	if on := l.on(); len(on) != 2 {
		t.Fatalf("the lock was asked %v; want twice", on)
	}
	takeTheRulesOff(l)
	waitFor(t, "the lock on again", func() bool { return len(l.on()) == 3 })
	// (A device of a test has no tunnel identifier, so the lock cannot be
	// asked for it: the hub and the mode are what is checked.)
	if on := l.on(); on[2].Stay || on[2].Hub != hubFound {
		t.Errorf("the lock was put on again with %+v; want not staying, the hub %v", on[2], hubFound)
	}
	if st := te.e.Status(); !st.Lock || st.LockError != "" {
		t.Errorf("the status says lock %v, %q; want on, nothing", st.Lock, st.LockError)
	}
}

// TestTheWatcherAsksOnlyWhileTheLockIsOn (S6-12): with the lock off, as on
// a hub, nothing is asked of the firewall; and when the firewall does not
// answer, the asking is not a storm.
func TestTheWatcherAsksOnlyWhileTheLockIsOn(t *testing.T) {
	cfg := fullTunnel(true)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l, newFinder())
	te.e.askEvery = 5 * time.Millisecond
	runEngine(t, te)
	waitFor(t, "the tunnel up", func() bool { return te.e.Status().State == api.StateUp })
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	before := l.reads
	l.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	l.mu.Lock()
	after := l.reads
	l.mu.Unlock()
	if after != before {
		t.Errorf("the firewall was asked %d times in 100 ms with the lock off; want never", after-before)
	}
}

// TestTheWatcherDoesNotStormWhenTheFirewallIsSilent (S6-12): the firewall
// does not answer. The watcher asks again later each time, and the server
// goes on: "status" says that it is not known, and quickly.
func TestTheWatcherDoesNotStormWhenTheFirewallIsSilent(t *testing.T) {
	cfg := fullTunnel(false)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l, newFinder())
	te.e.askEvery = 5 * time.Millisecond
	runEngine(t, te)
	waitFor(t, "the tunnel up", func() bool { return te.e.Status().State == api.StateUp })
	l.mu.Lock()
	l.stateErr = errNoLock
	before := l.reads
	l.mu.Unlock()
	// The reading of a moment ago said on; the next one, in a few
	// milliseconds, says that it is not known.
	waitFor(t, "the status saying it is not known", func() bool {
		return strings.Contains(te.e.Status().LockError, "is not known")
	})
	began := time.Now()
	st := te.e.Status()
	if took := time.Since(began); took > time.Second ||
		!strings.Contains(st.LockError, "is not known") || !st.Lock {
		t.Errorf("the status took %v and says lock %v, %q; want it at once, on, and that it is not known", took, st.Lock, st.LockError)
	}
	time.Sleep(300 * time.Millisecond)
	l.mu.Lock()
	reads := l.reads - before
	l.mu.Unlock()
	// Asked every 5 ms, it would be sixty in the time; with the waiting
	// growing it is a handful.
	if reads > 10 {
		t.Errorf("the firewall was asked %d times while it does not answer; want a handful: the asking waits longer each time", reads)
	}
}

// TestTheTunnelComesBackByTheHubInTheRules (S6-13): with the kill switch
// on, a lock that stays is on from before, and it stops the name service:
// the name of the hub is not looked up. The hub is where the rules permit
// it, and the tunnel comes up at the start of the server, and after the
// transport stopped by itself.
func TestTheTunnelComesBackByTheHubInTheRules(t *testing.T) {
	// At the start of the server, after a crash or a restart of Windows.
	cfg := fullTunnel(true)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{rulesOn: true, enabled: []lock.Options{{Stay: true, Hub: hubFound}}}
	f := &finder{at: hubFound, err: errNotFound} // the name service is stopped by the lock
	wire(te, l, f)
	runEngine(t, te)
	waitFor(t, "the tunnel up", func() bool { return te.e.Status().State == api.StateUp })
	if len(f.asked) != 0 {
		t.Errorf("the hub was looked for by name %v times under the lock; want never: the rules say where it is", len(f.asked))
	}
	if got := endpointOf(te.lastTransport()); got != hubFound.String() {
		t.Errorf("the transport was given the endpoint %q; want the hub of the rules, %q", got, hubFound)
	}
	// The first entry is what the firewall has from before. Then the
	// lock is asked twice: without the tunnel, and with it. (A device of
	// a test has no tunnel identifier, so both say 0.)
	if on := l.on(); len(on) != 3 || !on[1].Stay || on[1].Hub != hubFound || !on[2].Stay || on[2].Hub != hubFound {
		t.Errorf("the lock was asked %v; want what was there, and then twice more, staying, with the hub of the rules", on)
	}
	applied, _ := te.net.calls()
	if outside := addresses(te.net.applied[applied-1].Outside); len(outside) != 1 || outside[0] != hubFound.Addr().String() {
		t.Errorf("the way to the hub was kept outside the tunnel for %v; want the hub of the rules", outside)
	}
	if st := te.e.Status(); !st.Lock || st.LockError != "" {
		t.Errorf("the status says lock %v, %q; want on, nothing", st.Lock, st.LockError)
	}

	// After the transport stopped by itself: the lock stays, and so does
	// the lock's hub. The name is not looked up again either.
	cfg = fullTunnel(true)
	cfg.Up = true
	te = newTestEngine(t, cfg)
	l, f = &fakeLock{}, newFinder()
	wire(te, l, f)
	te.e.restartAfter = 0
	runEngine(t, te)
	waitFor(t, "the tunnel up", func() bool { return te.e.Status().State == api.StateUp })
	te.lastTransport().stopByItself(errReadFailure)
	waitFor(t, "the tunnel up again", func() bool {
		return te.e.Status().State == api.StateUp && len(l.on()) == 4
	})
	if len(f.asked) != 1 {
		t.Errorf("the hub was looked for by name %d times; want once, before the lock was on", len(f.asked))
	}
	if on := l.on(); on[2].Hub != hubFound || on[3].Hub != hubFound || !on[3].Stay {
		t.Errorf("the lock was put on again with %v; want the hub of the rules, staying", on[2:])
	}
	if got := endpointOf(te.lastTransport()); got != hubFound.String() {
		t.Errorf("the transport was given the endpoint %q; want the hub of the rules, %q", got, hubFound)
	}
}

// TestTheHubInTheRulesIsNotUsedWhenTheLockIsNotStaying: without the kill
// switch, or with no lock on, the hub is looked for as always, whatever
// the firewall would say of rules that are not there.
func TestTheHubInTheRulesIsNotUsedWhenTheLockIsNotStaying(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{rulesOn: true, enabled: []lock.Options{{Stay: true, Hub: netip.MustParseAddrPort("198.51.100.9:51820")}}}
	f := newFinder()
	wire(te, l, f)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 1 {
		t.Errorf("with the kill switch off the hub was looked for %d times; want once, by name", len(f.asked))
	}
	// With the kill switch on and nothing on in the firewall: by name.
	te = newTestEngine(t, fullTunnel(true))
	l, f = &fakeLock{}, newFinder()
	wire(te, l, f)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := endpointOf(te.lastTransport())
	if len(f.asked) != 1 || got != hubFound.String() {
		t.Errorf("with nothing on in the firewall the hub was looked for %d times and the transport given %q; want once, and the hub found",
			len(f.asked), got)
	}
	// The rules cannot be read: by name, and that fails closed when the
	// name cannot be looked up either (the "up" tries the name again, as
	// it does for any name that is not found, until its time is over).
	te = newTestEngine(t, fullTunnel(true))
	l, f = &fakeLock{stateErr: errNoLock}, &finder{err: errNotFound}
	wire(te, l, f)
	err := te.e.Up(context.Background())
	if !errors.Is(err, errNotFound) || len(f.asked) == 0 {
		t.Errorf("with the rules unreadable and the name not found, up gave %v and the name was looked for %d times; want the error of the name, after looking for it",
			err, len(f.asked))
	}
}

// TestTheKillSwitchIsAskedAgainUnderALockThatStays (S6-13): "kill-switch
// on" again while the tunnel is down and the lock stays. The hub is the
// one the engine kept, or, when it kept none, the one of the rules: the
// name cannot be looked up under the lock.
func TestTheKillSwitchIsAskedAgainUnderALockThatStays(t *testing.T) {
	for _, kept := range []bool{true, false} {
		te := newTestEngine(t, fullTunnel(true))
		l, f := &fakeLock{}, newFinder()
		wire(te, l, f)
		te.e.restartAfter = time.Hour
		if err := te.e.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		te.lastTransport().stopByItself(errReadFailure)
		waitFor(t, "the adapter taken down", func() bool { return te.e.transport() == nil })
		if !kept {
			// The engine kept no hub: as after an "up" that made the
			// lock stay and then failed before the tunnel.
			te.e.mu.Lock()
			te.e.pin = pinned{}
			te.e.mu.Unlock()
		}
		f.mu.Lock()
		f.err = errNotFound // the name service is stopped by the lock
		f.mu.Unlock()
		if err := te.e.SetKillSwitch(context.Background(), true); err != nil {
			t.Fatalf("kept %v: kill-switch on under a lock that stays: %v", kept, err)
		}
		if len(f.asked) != 1 {
			t.Errorf("kept %v: the hub was looked for by name %d times; want once, before the lock was on", kept, len(f.asked))
		}
		if on := l.on(); len(on) != 3 || !on[2].Stay || on[2].Hub != hubFound {
			t.Errorf("kept %v: the lock was asked %v; want once more, staying, with the hub of the rules", kept, on)
		}
	}
}

// TestAnUpWithNoHubToBeMadeToIsNotTriedAgain (found on a machine): a
// client in full tunnel with no peer has no hub to be made to. "up" says so
// at once, and nothing is looked up: trying again cannot change it, and it
// held the one lock of operations for five minutes, so that "peer add" got
// no answer. After the peer is added, "up" makes the tunnel.
func TestAnUpWithNoHubToBeMadeToIsNotTriedAgain(t *testing.T) {
	cfg := fullTunnel(false)
	cfg.Peers = nil
	te := newTestEngine(t, cfg)
	f := newFinder()
	wire(te, &fakeLock{}, f)
	began := time.Now()
	err := te.e.Up(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no hub to be made to: a client has one peer with an endpoint") {
		t.Fatalf("up gives %v; want that there is no hub to be made to", err)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("up took %v to say that there is no hub; want it at once: it is not tried again", took)
	}
	if len(f.asked) != 0 {
		t.Errorf("with no hub in the config the name was looked for %d times; want never", len(f.asked))
	}
	// The engine is free: "down" answers at once, and with a peer "up"
	// makes the tunnel.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatalf("down after an up that said there is no hub: %v", err)
	}
	cfg = fullTunnel(false)
	te = newTestEngine(t, cfg)
	f = newFinder()
	wire(te, &fakeLock{}, f)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatalf("up with a hub: %v", err)
	}
	if len(f.asked) != 1 || endpointOf(te.lastTransport()) != hubFound.String() {
		t.Errorf("with a hub the name was looked for %d times and the transport given %q; want once and %q",
			len(f.asked), endpointOf(te.lastTransport()), hubFound)
	}
}
