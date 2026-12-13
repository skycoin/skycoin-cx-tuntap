package engine

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/transport"
)

// keepalive is how often a client sends a packet when it has nothing else
// to send, so that a translation (NAT) between it and the hub does not
// forget the way back. It is WireGuard's persistent keepalive; 25 seconds
// is what the WireGuard documentation recommends.
const keepalive = 25 * time.Second

// AddPeer gives a peer to the transport while the adapter is up, and saves
// it in config.json. When the save fails, the transport gets the peers
// back that it had.
//
// The error is api.Invalid for what cannot be used, and api.Conflict for
// what is there already: a peer with the public key or the address of one
// that this machine has, or a second peer of a client.
func (e *Engine) AddPeer(ctx context.Context, peer api.PeerConfig) error {
	e.log.Printf("peer add: asked %s", asker(ctx))
	p, err := makePeer(peer)
	if err != nil {
		e.log.Printf("peer add: %v", err)
		return err
	}

	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.setBusy(true)
	defer e.setBusy(false)

	cfg, err := e.opts.Store.Load()
	if err != nil {
		return err
	}
	if err := noTunnel(cfg); err != nil {
		e.log.Printf("peer add: %v", err)
		return err
	}
	peers := append(slices.Clone(cfg.Peers), p)
	if err := e.checkNewPeer(cfg, cfg.Peers, peers); err != nil {
		e.log.Printf("peer add: %v", err)
		return err
	}
	if err := e.changePeers(ctx, cfg, peers); err != nil {
		e.log.Printf("peer add: %v", err)
		return err
	}
	e.log.Printf("peer add: the peer %s at %s is given to the transport and saved", p.PublicKey, strings.Join(saidOf(p), ", "))
	return nil
}

// RemovePeer takes the peer with the public key away from the transport
// and from config.json. When the adapter is down, only config.json
// changes. The error is api.Invalid for a key that is none, and
// api.NotFound when this machine has no such peer.
func (e *Engine) RemovePeer(ctx context.Context, publicKey string) error {
	e.log.Printf("peer remove: asked %s", asker(ctx))
	k, err := key.ParseAny(publicKey)
	if err != nil {
		err = api.Invalid("the public key is no public key: %w", err)
		e.log.Printf("peer remove: %v", err)
		return err
	}

	e.opMu.Lock()
	defer e.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e.setBusy(true)
	defer e.setBusy(false)

	cfg, err := e.opts.Store.Load()
	if err != nil {
		return err
	}
	if err := noTunnel(cfg); err != nil {
		e.log.Printf("peer remove: %v", err)
		return err
	}
	var peers []state.Peer
	found := false
	for _, p := range cfg.Peers {
		if p.PublicKey == k.String() {
			found = true
			continue
		}
		peers = append(peers, p)
	}
	if !found {
		err = api.NotFound("there is no peer with the public key %s", k)
		e.log.Printf("peer remove: %v", err)
		return err
	}
	if err := e.changePeers(ctx, cfg, peers); err != nil {
		e.log.Printf("peer remove: %v", err)
		return err
	}
	e.log.Printf("peer remove: the peer %s is taken from the transport and from config.json", k)
	return nil
}

// makePeer is the peer of a request as config.json keeps it. The key comes
// in hex or in base64, and is kept in hex.
func makePeer(peer api.PeerConfig) (state.Peer, error) {
	address, err := netip.ParseAddr(peer.Address)
	if err != nil {
		return state.Peer{}, api.Invalid(
			`"address" %q is not an IP address`, peer.Address)
	}
	second, under, err := secondOfRequest(peer)
	if err != nil {
		return state.Peer{}, err
	}
	if second.IsValid() && second.Is4() != (under == "address4") {
		return state.Peer{}, api.Invalid(
			`"%s" is %s, which is of the other family`, under, second)
	}
	p := state.Peer{PublicKey: peer.PublicKey, Address: address,
		SecondAddress: second, Endpoint: peer.Endpoint}
	if k, err := key.ParseAny(peer.PublicKey); err == nil {
		p.PublicKey = k.String()
	}
	return p, nil
}

// saidOf is the addresses of a peer as a line says them: one, or two
// with a comma.
func saidOf(p state.Peer) []string {
	var out []string
	for _, a := range p.Addresses() {
		out = append(out, a.String())
	}
	return out
}

// secondOfRequest is the second address that "peer add" gives, and the
// key of the file it gives it under: none when it gives none.
func secondOfRequest(peer api.PeerConfig) (second netip.Addr, under string, err error) {
	var text string
	switch {
	case peer.Address4 != "" && peer.Address6 != "":
		return netip.Addr{}, "", api.Invalid(
			`"address4" and "address6" are both given. A peer has one ` +
				`address, and at most one more`)
	case peer.Address4 != "":
		under, text = "address4", peer.Address4
	case peer.Address6 != "":
		under, text = "address6", peer.Address6
	default:
		return netip.Addr{}, "", nil
	}
	second, err = netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, under, api.Invalid(
			`"%s" %q is not an IP address`, under, text)
	}
	return second, under, nil
}

// checkNewPeer says what is wrong with the last of peers as a new peer of
// this machine. old are the peers it has in config.json. The peer goes to
// the file and, while the adapter is up, to the transport: both are
// checked.
func (e *Engine) checkNewPeer(cfg state.Config, old, peers []state.Peer) error {
	p := peers[len(peers)-1]
	if e.public.String() == p.PublicKey && !e.public.IsZero() {
		return api.Invalid("that is the public key of this machine. A peer " +
			"is another machine, with a key of its own")
	}
	for _, other := range old {
		switch {
		case other.PublicKey == p.PublicKey:
			return api.Conflict("there is a peer with the public key %s "+
				"already, at %s", p.PublicKey, other.Address)
		case other.Address == p.Address:
			return api.Conflict("there is a peer at the address %s already, "+
				"with the public key %s", p.Address, other.PublicKey)
		}
	}
	if cfg.Role == state.RoleClient && len(old) > 0 {
		return api.Conflict("a client has one peer, the hub, and this one "+
			"has one at %s. Remove it first", old[0].Address)
	}
	checks := []state.Config{cfg}
	if e.device() != nil {
		checks = append(checks, e.config())
	}
	for _, c := range checks {
		if err := c.ValidatePeers(peers); err != nil {
			return api.Invalid("%v", err)
		}
	}
	return nil
}

// changePeers gives peers to the transport while the adapter is up, and
// saves them in config.json. cfg is the config as it was read: when the
// save fails, the transport gets the peers of the file back, which are
// still the ones it should have. The caller has opMu.
func (e *Engine) changePeers(ctx context.Context, cfg state.Config,
	peers []state.Peer) error {
	_, _, applied, tr := e.parts()
	live := tr != nil && !stopped(tr)
	given := peers
	if live {
		// In a full tunnel the transport has the address that was found
		// for the hub, and not its name (M6).
		if pin := e.pinned(); pin.valid() {
			var moved bool
			if given, moved = asPinned(peers, pin); moved {
				return errHubMoved
			}
		}
		if err := tr.SetPeers(ctx, transportPeers(applied, given)); err != nil {
			return fmt.Errorf("giving the peers to the transport: %w", err)
		}
	}
	if err := e.opts.Store.SetPeers(peers); err != nil {
		err = fmt.Errorf("saving the peers: %w", err)
		if live {
			back := cfg.Peers
			if pin := e.pinned(); pin.valid() {
				back, _ = asPinned(cfg.Peers, pin)
			}
			if rerr := tr.SetPeers(ctx,
				transportPeers(applied, back)); rerr != nil {
				err = errors.Join(err, fmt.Errorf("and the transport could "+
					"not get its old peers back: %w", rerr))
			}
		}
		return err
	}
	e.mu.Lock()
	e.cfg.Peers = peers
	e.mu.Unlock()
	return nil
}

// pinned is the endpoint of the hub as it was found for the adapter that
// is up (M6).
func (e *Engine) pinned() pinned {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pin
}

// peerStatuses says of each peer of the config what the transport knows
// of it. A peer that the transport said nothing of is sent with nothing:
// for example one that is just being given to it. What the transport has
// and the config does not is said too, and not passed over.
//
// now is the time by which a peer is online. On a hub each peer is a
// client, and what the lists of the hub make of it is said with it
// (useOf).
func peerStatuses(cfg state.Config, live []transport.PeerStatus, now time.Time) []api.PeerStatus {
	known := make(map[string]transport.PeerStatus, len(live))
	for _, p := range live {
		known[p.PublicKey] = p
	}
	out := make([]api.PeerStatus, 0, len(live))
	one := func(p state.Peer, live transport.PeerStatus) {
		st := peerStatus(p, live, now)
		if cfg.Role == state.RoleHub {
			st.Use = useOf(cfg.Filter.Rules(), p)
		}
		out = append(out, st)
	}
	for _, p := range cfg.Peers {
		one(p, known[p.PublicKey])
		delete(known, p.PublicKey)
	}
	for _, k := range slices.Sorted(maps.Keys(known)) {
		one(state.Peer{PublicKey: k}, known[k])
	}
	return out
}

// useOf is what the lists of a hub say of a client, for each address of
// the client in the tunnel (S6-05): whether the hub forwards for it, which
// only a rule of the deny list stops, and whether it reaches the hub
// itself, which the lists say of it as of every peer. It is said as the
// filter decides (filter.Device.Forwarded, and the lists for a packet of
// the hub itself).
func useOf(rules filter.Rules, p state.Peer) []api.PeerUse {
	var out []api.PeerUse
	for _, addr := range []netip.Addr{p.Address, p.SecondAddress} {
		if !addr.IsValid() {
			continue
		}
		use := api.PeerUse{Address: addr.String(), Forwarded: true}
		// By the address alone: only a rule without a protocol says
		// something of it (filter.Rules.Why).
		if rule, denied := rules.DeniedBy(addr); denied {
			use.Forwarded, use.DeniedBy = false, rule.String()
		}
		verdict, by, rule, named := rules.Why(addr)
		use.Hub, use.By = verdict == filter.Allow, by
		if named {
			use.Rule = rule.String()
		}
		out = append(out, use)
	}
	return out
}

// peerStatus is one peer for "status". now is the time by which it is
// online.
func peerStatus(p state.Peer, live transport.PeerStatus, now time.Time) api.PeerStatus {
	st := api.PeerStatus{
		PublicKey: p.PublicKey,
		Endpoint:  live.Endpoint,
		TxBytes:   live.TxBytes,
		RxBytes:   live.RxBytes,
	}
	if p.Address.IsValid() {
		st.Address = p.Address.String()
	}
	if p.SecondAddress.IsValid() {
		if p.SecondAddress.Is4() {
			st.Address4 = p.SecondAddress.String()
		} else {
			st.Address6 = p.SecondAddress.String()
		}
	}
	if !live.LastHandshake.IsZero() {
		st.LastHandshake = live.LastHandshake.UTC().Format(time.RFC3339)
		// A handshake that the clock puts after now is of a clock that was
		// set back: it says nothing of now.
		// And a peer whose connection has ended is not online, however
		// short ago its last handshake was (SSH-10).
		since := now.Sub(live.LastHandshake)
		st.Online = !live.Ended && since >= 0 && since < api.OnlineFor
	}
	return st
}

// portOf is the port the transport of this machine listens on (a UDP
// port for WireGuard, a TCP port for SSH): the one of a hub in
// config.json, and none for a client.
func portOf(cfg state.Config) uint16 {
	if cfg.Role == state.RoleHub {
		return uint16(cfg.Port)
	}
	return 0
}

// transportPeers is how the transport gets the peers of a config. Every
// peer is reached by its key, and may only be the addresses it has. A client
// reaches everything it routes through the hub, its one peer. A peer with
// an endpoint keeps the connection alive: it may be behind a translation.
func transportPeers(cfg state.Config, peers []state.Peer) []transport.Peer {
	out := make([]transport.Peer, 0, len(peers))
	for _, p := range peers {
		// The addresses of the peer, each as a network of one address.
		var own []netip.Prefix
		for _, a := range p.Addresses() {
			own = append(own, netip.PrefixFrom(a, a.BitLen()))
		}
		allowed := own
		if cfg.Role == state.RoleClient {
			allowed = append(slices.Clone(cfg.Routes), own...)
		}
		tp := transport.Peer{PublicKey: p.PublicKey, Address: p.Address,
			Endpoint: p.Endpoint, AllowedIPs: allowed}
		if p.Endpoint != "" {
			tp.Keepalive = keepalive
		}
		out = append(out, tp)
	}
	return out
}

// ownKeyError reports a peer that has the public key of this machine. Such
// a peer is no other machine: a packet to it would go to ourselves.
func ownKeyError(cfg state.Config, public key.Key) error {
	for _, p := range cfg.Peers {
		if p.PublicKey == public.String() {
			return fmt.Errorf("%w: peer %s has the public key of this machine. "+
				"A peer is another machine, with a key of its own",
				state.ErrInvalid, p.Address)
		}
	}
	return nil
}
