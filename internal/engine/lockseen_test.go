package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
)

// What the firewall has of the lock (S6-12): it is read from it, and the
// watcher puts the lock on again when the firewall took it off.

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
	wire(te, l)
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

// TestTheLockIsPutOnAgainWhenTheFirewallTookItOff (S6-12): the adapter is
// up, and the firewall ends the session that holds the rules. The watcher
// of the server finds it, and the lock is put on again with the adapter,
// in a few moments.
func TestTheLockIsPutOnAgainWhenTheFirewallTookItOff(t *testing.T) {
	cfg := fullTunnel(false)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l)
	te.e.askEvery = 10 * time.Millisecond
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
	// While the rules are on as they were made, the watcher leaves them.
	time.Sleep(100 * time.Millisecond)
	if on := l.on(); len(on) != 2 {
		t.Fatalf("the lock was asked %v; want twice", on)
	}
	takeTheRulesOff(l)
	waitFor(t, "the lock on again", func() bool { return len(l.on()) == 3 })
	// (A device of a test has no adapter identifier, so the lock cannot
	// be asked for it: what it is asked with is what was checked.)
	if on := l.on(); on[2].Stay || on[2].Tunnel != 0 {
		t.Errorf("the lock was put on again with %+v; want not staying, with no adapter of its own", on[2])
	}
	if st := te.e.Status(); !st.Lock || st.LockError != "" {
		t.Errorf("the status says lock %v, %q; want on, nothing", st.Lock, st.LockError)
	}
}

// TestTheLockIsPutOnAgainWhenItIsNotAsMade: the rules are on, and not as the
// engine made them, as when macOS loaded them anew from their file. They are
// put on again, once.
func TestTheLockIsPutOnAgainWhenItIsNotAsMade(t *testing.T) {
	cfg := fullTunnel(false)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l)
	te.e.askEvery = 10 * time.Millisecond
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
	l.mu.Lock()
	l.changed = true
	l.mu.Unlock()
	waitFor(t, "the lock on again", func() bool { return len(l.on()) == 3 })
	time.Sleep(100 * time.Millisecond)
	if on := l.on(); len(on) != 3 {
		t.Errorf("the lock was asked %v; want three times", on)
	}
}

// TestTheWatcherAsksOnlyWhileTheLockIsOn (S6-12): with the lock off,
// nothing is asked of the firewall.
func TestTheWatcherAsksOnlyWhileTheLockIsOn(t *testing.T) {
	cfg := fullTunnel(true)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l)
	te.e.askEvery = 5 * time.Millisecond
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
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
	wire(te, l)
	te.e.askEvery = 5 * time.Millisecond
	runEngine(t, te)
	waitFor(t, "the adapter up", func() bool { return te.e.Status().State == api.StateUp })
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
