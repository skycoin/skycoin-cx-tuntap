package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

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
func (e *Engine) wayTo(ctx context.Context, cfg state.Config) (pinned,
	[]netip.Addr, error) {
	endpoint := hubEndpoint(cfg)
	if endpoint == "" {
		return pinned{}, nil, fmt.Errorf("the tunnel has no hub to be made to: " +
			"a client has one peer with an endpoint")
	}
	at, all, err := e.opts.Find(ctx, endpoint)
	if err != nil {
		return pinned{}, nil, fmt.Errorf("finding where the hub is before the "+
			"tunnel has a route to everything: %w", err)
	}
	return pinned{name: endpoint, at: at}, all, nil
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
	// as it always did: nothing is changed while it is looked for.
	if dev == nil && on && shouldUp && !pin.valid() {
		var err error
		if pin, _, err = e.wayTo(ctx, cfg); err != nil {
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
	on, err := e.opts.Lock.Enable(lock.Options{Tunnel: id, Stay: cfg.KillSwitch, Hub: hub})
	said := ""
	if err != nil {
		said = "the network lock is not on: " + err.Error()
		if on {
			said = "the network lock is on, but not as asked: " + err.Error()
		}
	}
	e.mu.Lock()
	e.locked, e.lockErr = on, said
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
	e.locked, e.lockErr = on, ""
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
