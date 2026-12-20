package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Full-tunnel mode in the engine (playbook, M6, part 2): all traffic of the
// machine comes into the adapter, the lock goes on with the adapter, and
// the kill switch says what stays when the adapter goes down.

// LockController is what the engine needs of the network lock (package
// lock).
type LockController interface {
	// Enable says whether the rules are on when it returns. Disable says
	// whether a whole lock is still on: nothing, when all went well, and
	// what the firewall has when something went wrong.
	Enable(lock.Options) (bool, error)
	Disable() (bool, error)
	// State is what the firewall has of the lock, read from it. It fails
	// when the firewall cannot be read.
	State() (lock.State, error)
}

// SetKillSwitch turns the kill switch on or off and saves it.
//
// What config.json says is written first: a restart goes by it. Then the
// lock follows it:
//
//	on   the adapter is up: the rules are made anew, and stay now.
//	     the adapter should be up and is not: the lock goes on, so that
//	     nothing leaves the machine until the adapter is up again.
//	off  the rules go now, and do not stay: the machine uses the internet
//	     as before the adapter was up.
//
// When the lock cannot follow, config.json is put back to what it said,
// and nothing is changed: a change of the rules that failed is not in the
// system, and the rules that were on still are, whole. The error says
// it. When config.json cannot be put back either, the two are apart, and
// "status" says so until a change is made whole again (R6-R02).
//
// Outside full-tunnel mode it is only saved.
func (e *Engine) SetKillSwitch(ctx context.Context, on bool) error {
	e.log.Printf("kill-switch %v: asked through the API", on)
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.setBusy(true)
	defer e.setBusy(false)
	e.mu.Lock()
	cfg, dev := e.cfg, e.dev
	e.mu.Unlock()
	before := cfg.KillSwitch
	cfg.KillSwitch = on
	if !cfg.FullTunnel() {
		// Only saved: there is no lock outside full-tunnel mode. What the
		// engine keeps follows the file, and only after it was written.
		if err := e.saveKillSwitch(on); err != nil {
			return fmt.Errorf("the kill switch is not changed: %w", err)
		}
		e.keepKillSwitch(cfg)
		return nil
	}
	// Whether the adapter should be up is what config.json says (the
	// config the adapter was made with says what it said then).
	shouldUp := false
	if saved, err := e.opts.Store.Load(); err == nil {
		shouldUp = saved.Up
	}
	// What config.json says comes first: it is what a restart goes by.
	if err := e.saveKillSwitch(on); err != nil {
		return fmt.Errorf("the kill switch is not changed: %w", err)
	}
	var (
		err    error
		behind *lock.Behind
	)
	switch {
	case dev != nil:
		err = e.lockOn(cfg, dev)
	case on && shouldUp:
		err = e.lockOn(cfg, nil)
	default:
		err = e.release()
	}
	if err == nil || errors.As(err, &behind) {
		// Made and whole ends here. Made, with the session of the rules
		// of before unwilling to end, it agrees with config.json too:
		// it stands, and the error says what may still be on.
		e.keepKillSwitch(cfg)
		return err
	}
	// The lock did not follow. config.json is put back to what the rules
	// are, and nothing is changed.
	back := e.saveKillSwitch(before)
	if back == nil {
		e.mu.Lock()
		e.apart = ""
		e.mu.Unlock()
		return fmt.Errorf("the kill switch is not changed: %w", err)
	}
	// Apart: config.json says one thing, and the rules are another. It is
	// said in the log and in "status", until a change is made whole.
	e.mu.Lock()
	said := e.lockErr
	e.apart = fmt.Sprintf("config.json says the kill switch is %v, but the rules did not follow (%s), "+
		"and config.json could not be put back (%v): set the kill switch again", on, said, back)
	e.mu.Unlock()
	e.log.Print(e.apart)
	return errors.Join(fmt.Errorf("the kill switch is not changed: %w", err),
		fmt.Errorf("config.json says the kill switch is %v, and could not be put back to %v: %w",
			on, before, back))
}

// saveKillSwitch saves the kill switch, and keepKillSwitch makes cfg, with
// the kill switch as asked, what the engine keeps. A change that is kept
// whole ends what was apart.
//
// The caller has opMu.
func (e *Engine) saveKillSwitch(on bool) error {
	if err := e.opts.Store.SetKillSwitch(on); err != nil {
		return fmt.Errorf("saving the kill switch: %w", err)
	}
	return nil
}

func (e *Engine) keepKillSwitch(cfg state.Config) {
	e.mu.Lock()
	e.cfg.KillSwitch, e.apart = cfg.KillSwitch, ""
	e.mu.Unlock()
}

// errLock is in every error of the network lock.
var errLock = errors.New("the network lock")

// lockOn puts the network lock on: all traffic goes through the adapter,
// and nothing goes around it. With the kill switch on, the rules stay in
// the system when the server dies.
//
// It returns what went wrong when the lock is not on, or is not as asked.
// The caller fails what it was doing: an adapter with a route to
// everything and no lock lets traffic go around it. When a change of the
// rules failed and the rules that were on still are, the lock says so,
// and "status" too.
//
// The caller has opMu.
func (e *Engine) lockOn(cfg state.Config, dev tun.Device) error {
	var id uint64
	if dev != nil {
		id = netcfg.TunnelID(dev)
	}
	// There is no tunnel between machines, and so no hub whose connection
	// the lock let through: the lock lets the program through to
	// everything, from sockets bound to the network card (M-Fixing,
	// section 2.5).
	on, err := e.opts.Lock.Enable(lock.Options{Tunnel: id, Stay: cfg.KillSwitch})
	said := ""
	if err != nil {
		said = "the network lock is not on: " + err.Error()
		if on {
			said = "the network lock is on, but not as asked: " + err.Error()
		}
	}
	e.mu.Lock()
	e.locked, e.lockErr, e.seen = on, said, lockSeen{}
	e.mu.Unlock()
	switch {
	case err != nil:
		e.log.Print(said)
	case cfg.KillSwitch:
		e.log.Printf("the network lock is on, and stays when the adapter goes down")
	default:
		e.log.Printf("the network lock is on")
	}
	if err != nil {
		// What the lock said stays in the error: a lock.Behind says
		// that the rules asked for are on.
		return fmt.Errorf("%w: %s", errors.Join(errLock, err), said)
	}
	return nil
}

// lockOff takes the network lock off, with every rule of tuntap that stayed
// from before. What went wrong is said in the log and in "status", with
// what the firewall has: a whole lock that is still on, or none that is,
// while rules may be left (R6-R01d).
//
// The caller has opMu.
func (e *Engine) lockOff() {
	on, err := e.opts.Lock.Disable()
	e.mu.Lock()
	e.locked, e.lockErr, e.seen = on, "", lockSeen{}
	switch {
	case err == nil:
	case on:
		e.lockErr = "the network lock is not off: " + err.Error()
	default:
		e.lockErr = "the network lock is off, but taking its rules off went wrong: " + err.Error()
	}
	e.mu.Unlock()
	switch {
	case err != nil:
		e.log.Print(e.lockErr)
	case on:
		e.log.Printf("the network lock is still on")
	default:
		e.log.Printf("the network lock is off")
	}
}

// askAtMost is the longest the watcher waits before it asks the firewall
// again, after the firewall did not answer or the lock could not be put
// on again.
const askAtMost = time.Minute

// errAsking says that the firewall is being asked and has not answered.
var errAsking = errors.New("the firewall of the system is being asked, and has not answered yet")

// lockSeen is one reading of the firewall: what it has of the lock, or why
// it could not say, and when.
type lockSeen struct {
	state lock.State
	err   error
	at    time.Time
}

// readLock is what the firewall has of the lock, for "status" (S6-12). The
// caller has mu.
//
// The reading of the watcher is taken while it is fresh: it is asked again
// every askEvery. Else the firewall is asked, and "status" waits for that,
// but never long: the firewall of Windows may be stopped or hung, and the
// status is asked often. Only one asking is made at a time; the goroutine
// of one that did not answer in time ends by itself.
func (e *Engine) readLock() (lock.State, error) {
	if e.watching && time.Since(e.seen.at) < readingStaleFor {
		return e.seen.state, e.seen.err
	}
	if e.asking {
		return lock.State{}, errAsking
	}
	e.asking = true
	e.mu.Unlock()
	state, err := inTime(e.opts.Lock.State, answeringWithin)
	e.mu.Lock()
	e.asking = false
	e.seen = lockSeen{state: state, err: err, at: time.Now()}
	return state, err
}

// inTime is what ask gave, when it answered within howLong.
func inTime(ask func() (lock.State, error), howLong time.Duration) (lock.State, error) {
	type answer struct {
		state lock.State
		err   error
	}
	got := make(chan answer, 1)
	go func() {
		state, err := ask()
		got <- answer{state, err}
	}()
	select {
	case a := <-got:
		return a.state, a.err
	case <-time.After(howLong):
		return lock.State{}, errors.New("the firewall of the system did not answer in time")
	}
}

// lockedOn says whether the engine has the lock on.
func (e *Engine) lockedOn() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.locked
}

// watchLock asks the firewall from time to time whether the lock is still
// on, as long as the engine has it on (S6-12). The firewall can take its
// rules off without the engine: when its engine (the Base Filtering
// Engine) is restarted it ends the sessions, and the rules of a kill
// switch that are off go with the session. On macOS the rules can be
// loaded anew from their file, and then name no adapter (State.AsMade).
// Found off, or not as made, the lock is put on again. The rules are gone for as long as that takes, and "status" says
// what the firewall has meanwhile (readLock).
//
// Nothing is asked while the engine has the lock off. When the firewall
// does not answer, or the lock cannot be put on again, the next asking
// is later, and later again, up to askAtMost.
//
// The goroutine ends when the server stops, and Run waits for it (rule C3).
func (e *Engine) watchLock(ctx context.Context) {
	defer e.watchers.Done()
	defer func() {
		e.mu.Lock()
		e.watching = false
		e.mu.Unlock()
	}()
	e.mu.Lock()
	e.watching = true
	e.mu.Unlock()
	wait := e.askEvery
	for {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if !e.lockedOn() {
			wait = e.askEvery
			continue
		}
		state, err := e.opts.Lock.State()
		e.mu.Lock()
		known := e.seen.err == nil
		e.seen = lockSeen{state: state, err: err, at: time.Now()}
		e.mu.Unlock()
		switch {
		case err != nil:
			// Said once when it begins to be not known; "status" says
			// it all the while.
			if known {
				e.log.Printf("whether the network lock is on is not known: %v", err)
			}
		case state.On && state.AsMade:
			wait = e.askEvery
			continue
		case e.lockAgain():
			wait = e.askEvery
			continue
		}
		// The firewall does not answer, or the lock could not be put on:
		// asked again later each time, up to a minute.
		wait = min(2*wait, askAtMost)
	}
}

// lockAgain puts the lock on when the firewall has it off while the engine
// has it on. It says whether the lock is on again. Like any change of the
// rules it has opMu, and it does not wait for one: a change that runs
// puts the rules on itself, or off on purpose. What the lock is given
// again is what it had: the config and the adapter.
func (e *Engine) lockAgain() bool {
	if !e.opMu.TryLock() {
		return false
	}
	defer e.opMu.Unlock()
	e.mu.Lock()
	cfg, dev, on := e.cfg, e.dev, e.locked
	e.mu.Unlock()
	if !on {
		return true // a change that ran put it off on purpose
	}
	e.log.Printf("the firewall has the network lock off while it should be on: " +
		"putting it on again")
	return e.lockOn(cfg, dev) == nil
}
