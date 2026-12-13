package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/lock"
	"github.com/skycoin/tuntap/internal/netcfg"
	"github.com/skycoin/tuntap/internal/state"
)

// Full-tunnel mode in the engine (playbook, M6, part 2): the hub is kept
// outside the tunnel, the lock goes on with the tunnel, and the kill switch
// says what stays when the tunnel goes down.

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

// Finder finds where an endpoint is: the address and port the transport
// is given, and every address of the host. It is wg.FindEndpoint.
type Finder func(ctx context.Context, endpoint string) (
	netip.AddrPort, []netip.Addr, error)

// pinned is the endpoint of the hub as it was found before the routes of a
// full tunnel were set. From then on the transport gets the address, and
// never the name: the name would be looked up through the tunnel.
type pinned struct {
	// name is the endpoint as config.json has it. "" when none is pinned.
	name string
	// at is where the hub was found.
	at netip.AddrPort
}

// valid says whether an endpoint is pinned.
func (p pinned) valid() bool { return p.name != "" }

// hubEndpoint is the endpoint of the hub: the one a client has (see
// state.ValidatePeers). "" when there is none, which a full tunnel cannot
// do without.
func hubEndpoint(cfg state.Config) string {
	for _, peer := range cfg.Peers {
		if peer.Endpoint != "" {
			return peer.Endpoint
		}
	}
	return ""
}

// wayTo finds where the hub is, before the routes of a full tunnel are
// set. It gives every address of the hub: each is kept outside the tunnel.
//
// With staying, the lock of before may be on: with the kill switch on it
// stays from a crash or a restart of Windows until the tunnel is up again,
// and it stops the name service. The name of the hub cannot be looked up
// then, and nothing is asked of it: the address is taken from the rules,
// which permit the program's connection to the hub (S6-13). It fails
// closed until then, as before.
func (e *Engine) wayTo(ctx context.Context, cfg state.Config, staying bool) (
	pinned, []netip.Addr, error) {
	endpoint := hubEndpoint(cfg)
	if endpoint == "" {
		return pinned{}, nil, fmt.Errorf("%w: a client has one peer with an endpoint",
			errNoHub)
	}
	if staying {
		if at, err := e.hubInTheRules(); err != nil {
			e.log.Printf("the rules of the lock cannot be read, so the hub is "+
				"looked for by its name: %v", err)
		} else if at.IsValid() {
			return pinned{name: endpoint, at: at}, []netip.Addr{at.Addr().Unmap()}, nil
		}
	}
	at, all, err := e.opts.Find(ctx, endpoint)
	if err != nil {
		return pinned{}, nil, fmt.Errorf("finding where the hub is before the "+
			"tunnel has a route to everything: %w", err)
	}
	return pinned{name: endpoint, at: at}, all, nil
}

// errNoHub marks the error of a full tunnel with no hub to be made to.
// Trying again cannot change it: a peer is added through the API, and "up"
// is asked again after. Retrying held the one lock of operations for the
// whole time of the retries, and "peer add" got no answer (seen on a
// machine, 2026-12-12).
var errNoHub = errors.New("the tunnel has no hub to be made to")

// hubInTheRules is the hub as a lock that stays permits it, and is not
// valid when none is on. The address is only as good as the rules: it is
// changed by "down" and "up", which look the name up again.
func (e *Engine) hubInTheRules() (netip.AddrPort, error) {
	state, err := e.opts.Lock.State()
	if err != nil {
		return netip.AddrPort{}, err
	}
	if !state.On || !state.Stays {
		return netip.AddrPort{}, nil
	}
	return state.Hub, nil
}

// asPinned gives the peers with the endpoint of the hub as it was found.
// moved says whether a peer has another endpoint than the one that was
// pinned: the way to it is not kept outside the tunnel.
func asPinned(peers []state.Peer, pin pinned) (given []state.Peer, moved bool) {
	given = make([]state.Peer, 0, len(peers))
	for _, peer := range peers {
		switch {
		case peer.Endpoint == "":
		case peer.Endpoint == pin.name:
			peer.Endpoint = pin.at.String()
		default:
			moved = true
		}
		given = append(given, peer)
	}
	return given, moved
}

// errHubMoved is what a change of the hub's endpoint gets while the adapter
// is up in full-tunnel mode.
var errHubMoved = api.Conflict("the adapter is up in full-tunnel mode, and " +
	"the way to another hub is made when the adapter comes up: " +
	"\"tuntap down\", change the peer, and \"tuntap up\"")

// SetKillSwitch turns the kill switch on or off and saves it.
//
// What config.json says is written first: a restart goes by it. Then the
// lock follows it:
//
//	on   the tunnel is up: the rules are made anew, and stay now.
//	     the tunnel should be up and is not: the lock goes on, so that
//	     nothing leaves the machine until the tunnel is up again.
//	off  the rules go now, and do not stay: the machine uses the internet
//	     as before the tunnel.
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
	cfg, dev, pin := e.cfg, e.dev, e.pin
	e.mu.Unlock()
	before := cfg.KillSwitch
	cfg.KillSwitch = on
	if !cfg.FullTunnel() {
		// Only saved: there is no lock outside full-tunnel mode. What the
		// engine keeps follows the file, and only after it was written.
		if err := e.saveKillSwitch(on); err != nil {
			return fmt.Errorf("the kill switch is not changed: %w", err)
		}
		e.keepKillSwitch(cfg, pin)
		return nil
	}
	// Whether the tunnel should be up is what config.json says (the
	// config the adapter was made with says what it said then).
	shouldUp := false
	if saved, err := e.opts.Store.Load(); err == nil {
		shouldUp = saved.Up
	}
	// The lock lets the program through for its connection to the hub,
	// so the hub is found first, while the machine still looks names up
	// as it always did: nothing is changed while it is looked for. With
	// no transport there is no hub to find.
	if dev == nil && on && shouldUp && !pin.valid() && !cfg.NoTransport() {
		var err error
		if pin, _, err = e.wayTo(ctx, cfg, on); err != nil {
			return fmt.Errorf("%w: the kill switch is not changed", err)
		}
	}
	// What config.json says comes first: it is what a restart goes by.
	if err := e.saveKillSwitch(on); err != nil {
		return fmt.Errorf("the kill switch is not changed: %w", err)
	}
	var err error
	switch {
	case dev != nil:
		err = e.lockOn(cfg, dev, pin.at)
	case on && shouldUp:
		err = e.lockOn(cfg, nil, pin.at)
	default:
		err = e.release()
		pin = pinned{}
	}
	var behind *lock.Behind
	if err == nil || errors.As(err, &behind) {
		// Made and whole ends here. Made, with the session of the rules
		// of before unwilling to end, it agrees with config.json too:
		// it stands, and the error says what may still be on.
		e.keepKillSwitch(cfg, pin)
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
// the kill switch as asked and the hub as it was found, what the engine
// keeps. A change that is kept whole ends what was apart.
//
// The caller has opMu.
func (e *Engine) saveKillSwitch(on bool) error {
	if err := e.opts.Store.SetKillSwitch(on); err != nil {
		return fmt.Errorf("saving the kill switch: %w", err)
	}
	return nil
}

func (e *Engine) keepKillSwitch(cfg state.Config, pin pinned) {
	e.mu.Lock()
	e.cfg.KillSwitch, e.pin, e.apart = cfg.KillSwitch, pin, ""
	e.mu.Unlock()
}

// errLock is in every error of the network lock.
var errLock = errors.New("the network lock")

// lockOn puts the network lock on: all traffic goes through the tunnel,
// and nothing goes around it. With the kill switch on, the rules stay in
// the system when the server dies.
//
// hub is where the transport reaches the hub: the program is let through
// for its connection to it, and for nothing else.
//
// It returns what went wrong when the lock is not on, or is not as asked.
// The caller fails what it was doing: a tunnel with a route to everything
// and no lock lets traffic go around it. When a change of the rules failed
// and the rules that were on still are, the lock says so, and "status"
// too.
//
// The caller has opMu.
func (e *Engine) lockOn(cfg state.Config, dev tun.Device, hub netip.AddrPort) error {
	var id uint64
	if dev != nil {
		id = netcfg.TunnelID(dev)
	}
	// With the transport on SSH the program reaches the hub over TCP,
	// and that is what the lock lets through. With no transport there is
	// no hub: the lock lets the program through to everything, and its
	// permit has no address (M-Fixing, section 2.5).
	on, err := e.opts.Lock.Enable(lock.Options{Tunnel: id, Stay: cfg.KillSwitch, Hub: hub,
		TCP: cfg.OverSSH(), NoHub: cfg.NoTransport()})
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
		e.log.Printf("the network lock is on, and stays when the tunnel goes down")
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
var errAsking = errors.New("the firewall of Windows is being asked, and has not answered yet")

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
		return lock.State{}, errors.New("the firewall of Windows did not answer in time")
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
// switch that is off go with the session. Found off, the lock is put on
// again. The rules are gone for as long as that takes, and "status" says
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
		case state.On:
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
// again is what it had: the config, the adapter and the hub.
func (e *Engine) lockAgain() bool {
	if !e.opMu.TryLock() {
		return false
	}
	defer e.opMu.Unlock()
	e.mu.Lock()
	cfg, dev, pin, on := e.cfg, e.dev, e.pin, e.locked
	e.mu.Unlock()
	if !on {
		return true // a change that ran put it off on purpose
	}
	if !pin.at.IsValid() && !cfg.NoTransport() {
		e.log.Printf("the firewall has the network lock off while it should be " +
			"on, and the hub is not known to put it on again: \"tuntap down\" and " +
			"\"tuntap up\" do")
		return false
	}
	e.log.Printf("the firewall has the network lock off while it should be on: " +
		"putting it on again")
	return e.lockOn(cfg, dev, pin.at) == nil
}
