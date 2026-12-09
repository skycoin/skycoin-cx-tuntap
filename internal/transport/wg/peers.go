package wg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
)

// peer is a peer with its endpoint as an address and a port, which is how
// WireGuard takes an endpoint.
type peer struct {
	transport.Peer

	// endpoint is where the peer is reached. known says whether there is
	// one.
	endpoint netip.AddrPort
	known    bool
}

// resolvePeers checks the peers and brings them into one form, and gives
// each endpoint as an address and a port: WireGuard takes no name. The
// peers come back by their public keys. lookup gives the addresses of a
// host by its name.
func resolvePeers(ctx context.Context, peers []transport.Peer,
	lookup func(context.Context, string) ([]netip.Addr, error),
) (map[key.Key]peer, error) {
	out := make(map[key.Key]peer, len(peers))
	for _, p := range peers {
		k, err := key.Parse(p.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("the public key of a peer: %w", err)
		}
		if _, twice := out[k]; twice {
			return nil, fmt.Errorf("two peers have the public key %s", k)
		}
		resolved := peer{Peer: p}
		resolved.PublicKey = k.String() // in lower case, one form
		resolved.AllowedIPs, err = networks(p.AllowedIPs)
		if err != nil {
			return nil, fmt.Errorf("the allowed IPs of the peer %s: %w", k,
				err)
		}
		if p.Keepalive < 0 || p.Keepalive > maxKeepalive {
			return nil, fmt.Errorf("the keepalive of the peer %s is %v; it "+
				"is 0 or between a second and %v", k, p.Keepalive,
				maxKeepalive)
		}
		if p.Endpoint != "" {
			resolved.endpoint, err = resolveEndpoint(ctx, p.Endpoint,
				lookup)
			if err != nil {
				return nil, fmt.Errorf("the endpoint of the peer %s: %w", k,
					err)
			}
			resolved.known = true
		}
		out[k] = resolved
	}
	return out, nil
}

// maxKeepalive is the longest keepalive WireGuard takes: its count is in
// seconds, in 16 bits.
const maxKeepalive = time.Duration(65535) * time.Second

// networks brings the networks into one form: masked, sorted and without
// doubles. So two lists of the same networks compare as equal.
func networks(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	if len(prefixes) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			return nil, fmt.Errorf("%v is not a network", prefix)
		}
		prefix = prefix.Masked()
		if !slices.Contains(out, prefix) {
			out = append(out, prefix)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out, nil
}

// resolveEndpoint gives an endpoint as WireGuard takes it: an address and
// a port. An endpoint that names a host gets the first address of that
// host.
func resolveEndpoint(ctx context.Context, endpoint string,
	lookup func(context.Context, string) ([]netip.Addr, error),
) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%q is not a host and a port "+
			"(%v)", endpoint, err)
	}
	if addr, aerr := netip.ParseAddr(host); aerr == nil {
		return addrPort(addr, port)
	}
	if host == "" {
		return netip.AddrPort{}, errors.New("it has no host")
	}
	found, err := lookup(ctx, host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("looking up %s, the host of "+
			"%q: %w", host, endpoint, err)
	}
	if len(found) == 0 {
		return netip.AddrPort{}, fmt.Errorf("%s, the host of %q, has no "+
			"address", host, endpoint)
	}
	return addrPort(found[0], port)
}

// FindEndpoint gives an endpoint as WireGuard takes it (the first address
// of the host, and the port), and every address that the host has. The
// engine asks before a full tunnel has its routes (M6): each address is
// kept outside the tunnel then, and the transport gets the first.
func FindEndpoint(ctx context.Context, endpoint string) (
	netip.AddrPort, []netip.Addr, error) {
	return findEndpoint(ctx, endpoint, lookupHost)
}

// findEndpoint is FindEndpoint with the lookup given.
func findEndpoint(ctx context.Context, endpoint string,
	lookup func(context.Context, string) ([]netip.Addr, error),
) (netip.AddrPort, []netip.Addr, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, nil, fmt.Errorf("%q is not a host and a port "+
			"(%v)", endpoint, err)
	}
	if addr, aerr := netip.ParseAddr(host); aerr == nil {
		addr = addr.Unmap()
		at, err := addrPort(addr, port)
		return at, []netip.Addr{addr}, err
	}
	found, err := resolveEndpoint(ctx, endpoint, lookup)
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	all, err := lookup(ctx, host)
	if err != nil || len(all) == 0 {
		return found, []netip.Addr{found.Addr()}, nil // one address is known: it is enough
	}
	return found, all, nil
}

// addrPort joins an address and a port as WireGuard writes an endpoint.
func addrPort(addr netip.Addr, port string) (netip.AddrPort, error) {
	number, err := netip.ParseAddrPort(net.JoinHostPort(addr.String(), port))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%s is not a port", port)
	}
	if number.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("the port is 0, and not one " +
			"between 1 and 65535")
	}
	return number, nil
}

// change is one peer to give WireGuard: one to remove, or one to set.
type change struct {
	p      peer
	remove bool
}

// changes is what takes the peers of the device from one list to another.
type changes []change

// text is the change in the form of the configuration protocol of
// WireGuard: one block per peer.
//
// Every value in the text is checked or made here, so nothing can end a
// line of it: the key is parsed hex, a network is a netip.Prefix, and an
// endpoint is an address and a port.
func (c changes) text() string {
	var b strings.Builder
	for _, ch := range c {
		ch.write(&b)
	}
	return b.String()
}

func (c change) write(b *strings.Builder) {
	fmt.Fprintf(b, "public_key=%s\n", c.p.PublicKey)
	if c.remove {
		b.WriteString("remove=true\n")
		return
	}
	b.WriteString("replace_allowed_ips=true\n")
	for _, prefix := range c.p.AllowedIPs {
		fmt.Fprintf(b, "allowed_ip=%s\n", prefix)
	}
	if c.p.known {
		fmt.Fprintf(b, "endpoint=%s\n", c.p.endpoint)
	}
	// Also when it is 0: WireGuard keeps a keepalive that is not named.
	fmt.Fprintf(b, "persistent_keepalive_interval=%d\n",
		int(c.p.Keepalive/time.Second))
}

// peerConfig is every peer in the form of the configuration protocol.
// replace says whether WireGuard drops the peers it has first.
func peerConfig(peers []peer, replace bool) string {
	var b strings.Builder
	if replace {
		b.WriteString("replace_peers=true\n")
	}
	for _, p := range peers {
		change{p: p}.write(&b)
	}
	return b.String()
}

// plan says what takes the peers of the device from the list "from" to
// the list "to". A peer of "from" that is not in "to" is removed, one of
// "to" that is new or changed is set, and the others are not touched.
//
// A peer cannot lose its endpoint in WireGuard: it can only get another.
// So one that loses it is removed and made again, and shakes hands again.
//
// The plan to go back from "to" to "from" undoes what this plan did,
// also when WireGuard took only part of it: what it set is set to what it
// was, and what it may have removed is made again.
func plan(from, to map[key.Key]peer) changes {
	var c changes
	for _, k := range sortedKeys(from) {
		if _, stays := to[k]; !stays {
			c = append(c, change{p: from[k], remove: true})
		}
	}
	for _, k := range sortedKeys(to) {
		next := to[k]
		if old, had := from[k]; had {
			if samePeer(old, next) {
				continue
			}
			if old.known && !next.known {
				c = append(c, change{p: old, remove: true})
			}
		}
		c = append(c, change{p: next})
	}
	return c
}

// samePeer says whether two forms of a peer give WireGuard the same.
func samePeer(a, b peer) bool {
	return a.known == b.known && (!a.known || a.endpoint == b.endpoint) &&
		slices.Equal(a.AllowedIPs, b.AllowedIPs) && a.Keepalive == b.Keepalive
}

// allPeers returns the peers by their public keys, in order.
func allPeers(m map[key.Key]peer) []peer {
	keys := sortedKeys(m)
	out := make([]peer, len(keys))
	for i, k := range keys {
		out[i] = m[k]
	}
	return out
}

func sortedKeys(m map[key.Key]peer) []key.Key {
	keys := make([]key.Key, 0, len(m))
	for k := range m {
		keys = append(keys, key.Key(k))
	}
	slices.SortFunc(keys, func(a, b key.Key) int {
		return bytes.Compare(a[:], b[:])
	})
	return keys
}

// deviceConfig is the part of the configuration protocol that is about
// the device and not about a peer: the private key, and the port.
func (t *Transport) deviceConfig() string {
	var b strings.Builder
	b.WriteString("private_key=")
	b.WriteString(t.opts.PrivateKey.Bytes().String())
	b.WriteByte('\n')
	if t.opts.Port != 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", t.opts.Port)
	}
	return b.String()
}
