package engine

import (
	"context"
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
	Enable(lock.Options) error
	Disable() error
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

// SetKillSwitch turns the kill switch on or off and saves it. What it
// means for the lock of this moment follows at once:
//
//	on   the tunnel is up: the rules are made anew, and stay now.
//	     the tunnel should be up and is not: the lock goes on, so that
//	     nothing leaves the machine until the tunnel is up again.
//	off  the rules go now, and do not stay: the machine uses the internet
//	     as before the tunnel.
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
	if err := e.opts.Store.SetKillSwitch(on); err != nil {
		return fmt.Errorf("saving the kill switch: %w", err)
	}
	e.mu.Lock()
	e.cfg.KillSwitch = on
	cfg, dev := e.cfg, e.dev
	e.mu.Unlock()
	if !cfg.FullTunnel() {
		return nil
	}
	// Whether the tunnel should be up is what config.json says (the
	// config the adapter was made with says what it said then).
	shouldUp := false
	if saved, err := e.opts.Store.Load(); err == nil {
		shouldUp = saved.Up
	}
	switch {
	case dev != nil:
		e.lockOn(cfg, dev)
	case on && shouldUp:
		e.lockOn(cfg, nil)
	default:
		e.lockOff()
	}
	return nil
}

// lockOn puts the network lock on: all traffic goes through the tunnel, and
// nothing goes around it. With the kill switch on, the rules stay in the
// system when the server dies. A lock that cannot be put on is said in the
// log and in "status": the tunnel is up, and all traffic goes through it
// by the routes.
//
// The caller has opMu.
func (e *Engine) lockOn(cfg state.Config, dev tun.Device) {
	var id uint64
	if dev != nil {
		id = netcfg.TunnelID(dev)
	}
	err := e.opts.Lock.Enable(lock.Options{Tunnel: id, Stay: cfg.KillSwitch})
	e.mu.Lock()
	e.locked, e.lockErr = err == nil, ""
	if err != nil {
		e.lockErr = "the network lock is not on: " + err.Error()
	}
	e.mu.Unlock()
	if err != nil {
		e.log.Print(e.lockErr)
	} else if cfg.KillSwitch {
		e.log.Printf("the network lock is on, and stays when the tunnel goes down")
	} else {
		e.log.Printf("the network lock is on")
	}
}

// lockOff takes the network lock off, with every rule of tuntap that stayed
// from before. What cannot be taken off is said in the log and in "status".
//
// The caller has opMu.
func (e *Engine) lockOff() {
	err := e.opts.Lock.Disable()
	e.mu.Lock()
	e.lockErr = ""
	if err != nil {
		// The lock is still as it was, and the status says so.
		e.lockErr = "the network lock is not off: " + err.Error()
	} else {
		e.locked = false
	}
	e.mu.Unlock()
	if err != nil {
		e.log.Print(e.lockErr)
	} else {
		e.log.Printf("the network lock is off")
	}
}
