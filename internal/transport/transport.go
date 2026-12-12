// Package transport defines the Transport interface: the replaceable part
// that moves packets between the adapter and the peers.
//
// The first implementation is the WireGuard one in package wg. An SSH
// transport would be a second implementation of the same interface.
package transport

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Transport moves packets between the adapter and the peers (playbook,
// section 5.2).
//
// A transport is used once: Start, then SetPeers as often as needed, and
// Close at the end. The engine owns it and makes a new one for every "up".
type Transport interface {
	// Start begins moving packets between dev and the peers. dev is the
	// adapter, or the filter around it (M3): the transport never sees
	// the adapter itself, so no packet can skip the filter.
	//
	// Start hands dev over. From then on the transport is the one that
	// closes dev: however Start ends, and however the transport stops
	// later. So the owner closes dev itself only when it does not come
	// to call Start, and never after it.
	Start(dev tun.Device) error

	// SetPeers makes peers the peers of the transport: a peer that is
	// not in the list goes, one that is new or changed is given to the
	// transport, and the others are left alone. It must be called after
	// Start. It can take time: an endpoint that names a host is looked
	// up. It ends with an error when ctx ends.
	SetPeers(ctx context.Context, peers []Peer) error

	// Status says what the transport knows: of each peer when it last
	// shook hands and how much went over it.
	Status() Status

	// Done returns a channel that is closed once the transport stopped.
	// That is by Close, and also by itself: WireGuard closes when it
	// cannot read the adapter any more. The owner must learn of that,
	// because the adapter is gone then too.
	Done() <-chan struct{}

	// Close stops the transport and returns when every goroutine of it
	// has ended (rule C3). The adapter is closed with it (see Start).
	//
	// The goroutine of WireGuard that reads the events of the adapter is
	// the exception: WireGuard does not wait for it. It ends by itself
	// once the adapter is closed, and can log one line until then.
	//
	// Close of a transport that was not started, or is closed already,
	// does nothing to an adapter: a transport that was not started has
	// none. It clears the private key all the same, so the owner calls
	// it also when Start failed.
	Close() error
}

// PortError is the error of a transport that could not listen on the port
// it was given. As a rule another program has the port, and trying again a
// second later cannot change that: the engine stops trying and says why.
type PortError struct {
	// Port is the port that could not be listened on.
	Port uint16
	// TCP says that it is a TCP port, as the transport on SSH has. The
	// port of WireGuard is a UDP port.
	TCP bool
	// Err is why: what was asked and what it said.
	Err error
}

func (e *PortError) Error() string {
	// The errors of Windows end with a full stop. The sentence goes on
	// after it, with one.
	why := strings.TrimSuffix(fmt.Sprint(e.Err), ".")
	kind := "UDP"
	if e.TCP {
		kind = "TCP"
	}
	return fmt.Sprintf("cannot listen on the %s port %d: %s. Another program "+
		"may have the port; give the hub another port in config.json",
		kind, e.Port, why)
}

// Unwrap is why the port could not be listened on.
func (e *PortError) Unwrap() error { return e.Err }

// Peer is one peer of the transport: another machine, by its public key.
type Peer struct {
	// PublicKey is the public key of the peer, as 64 hex characters.
	PublicKey string
	// Address is the address of the peer in the tunnel: one address, and
	// not a network.
	Address netip.Addr
	// Endpoint is where the peer is reached on the network, as
	// "address:port" or "name:port". "" when that is not known: a hub
	// learns where a client is when its first packet comes.
	Endpoint string
	// AllowedIPs are the networks whose packets go to this peer, and the
	// only ones it may say a packet comes from. So a peer is reached by
	// its key and by nothing else: a packet with another source is
	// dropped.
	AllowedIPs []netip.Prefix
	// Keepalive is how often the transport sends a packet when nothing
	// else is sent, so that a translation on the way (NAT) does not
	// forget the peer. 0 sends nothing.
	Keepalive time.Duration
}

// Status is what a transport knows of its peers.
type Status struct {
	// Peers are the peers the transport has, by their public keys.
	Peers []PeerStatus
	// Port is the UDP port the transport listens on. 0 when it is not
	// started.
	Port uint16
	// Err is the last error the transport reported, when there was one.
	// After it stopped by itself it is the nearest to a reason there is,
	// but it can be older than the stop and not be the reason.
	Err error
}

// PeerStatus is what a transport knows of one peer.
type PeerStatus struct {
	// PublicKey is the public key of the peer, as 64 hex characters.
	PublicKey string
	// Endpoint is where the peer is reached now: the one in the config,
	// or the one the transport learned from the packets of the peer. ""
	// when none is known.
	Endpoint string
	// LastHandshake is when the last handshake with the peer ended. The
	// zero time when there was none since the transport started.
	LastHandshake time.Time
	// Ended says that the transport knows that the peer is not connected
	// now, although its last handshake was a moment ago: a transport on a
	// connection knows when the connection has ended. A transport without
	// connections, as the one on WireGuard, never says it: there the last
	// handshake is all that is known.
	Ended bool
	// TxBytes went to the peer, and RxBytes came from it: whole packets
	// of the transport, as the transport counts them.
	TxBytes uint64
	RxBytes uint64
}
