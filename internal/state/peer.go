package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/skycoin/tuntap/internal/key"
)

// The UDP port of a hub, and of an endpoint, in the numbers that a port
// can have.
const (
	minPort = 1
	maxPort = 65535
)

// Peer is one peer of this machine in config.json (playbook, M2): another
// machine, by its public key.
type Peer struct {
	// PublicKey is the public key of the peer, as 64 hex characters.
	PublicKey string `json:"public_key"`
	// Address is the address of the peer in the tunnel: one address, and
	// not a network. Only packets to it go to the peer, and only packets
	// from it are taken from the peer.
	Address netip.Addr `json:"address"`
	// SecondAddress is the second address of the peer in the tunnel,
	// when it has two: of the other family than Address. It is not valid
	// when the peer has one address. In the file it is "address6" or
	// "address4", by its family (R6-02).
	SecondAddress netip.Addr `json:"-"`
	// Endpoint is where the peer is reached, as "address:port" or
	// "name:port". "" when the peer is not reached but sends first: so a
	// hub reaches each of its clients.
	Endpoint string `json:"endpoint,omitempty"`
}

// Addresses is the addresses of the peer in the tunnel: one, or two
// when it has a second, one of each family.
func (p Peer) Addresses() []netip.Addr {
	return withSecond(p.Address, p.SecondAddress)
}

// MarshalJSON writes the peer with its second address, when it has one:
// after its "address", under the key of its family (secondKey).
func (p Peer) MarshalJSON() ([]byte, error) {
	type peer Peer
	one, err := json.Marshal(peer(p))
	if err != nil {
		return nil, err
	}
	return afterAddress(one, p.SecondAddress)
}

// UnmarshalJSON reads a peer, with its second address where it is
// written. A field that is not known is an error.
func (p *Peer) UnmarshalJSON(data []byte) error {
	type peer Peer
	var in struct {
		peer
		Address6 netip.Addr `json:"address6"`
		Address4 netip.Addr `json:"address4"`
	}
	if err := decodeStrict(data, &in); err != nil {
		return err
	}
	second, err := oneSecond(in.Address4, in.Address6)
	if err != nil {
		return err
	}
	*p = Peer(in.peer)
	p.SecondAddress = second
	return nil
}

// ValidatePeer reports what cannot be used in a peer, whoever gives it:
// config.json or the API.
//
// The errors do not repeat a key that is not a public key. It may be a
// private key that somebody gave by mistake.
func ValidatePeer(p Peer) error {
	if _, err := key.Parse(p.PublicKey); err != nil {
		return fmt.Errorf(`"public_key" is no public key: %w`, err)
	}
	if err := checkAddress(p.Address); err != nil {
		// The error says "address ..."; here it is the address of a peer.
		return fmt.Errorf(`"address" of the peer %w`,
			errors.New(strings.TrimPrefix(err.Error(), "address ")))
	}
	if err := checkSecond(p.Address, p.SecondAddress); err != nil {
		// It says "the second address ...": here the key it was given
		// under, which is of its family (oneSecond saw to that).
		return fmt.Errorf(`%q of the peer %w`, secondKey(p.SecondAddress),
			errors.New(strings.TrimPrefix(err.Error(), "the second address ")))
	}
	if p.Endpoint == "" {
		return nil
	}
	if err := ValidateEndpoint(p.Endpoint); err != nil {
		return fmt.Errorf(`"endpoint" %q: %w`, p.Endpoint, err)
	}
	return nil
}

// ValidateEndpoint reports whether endpoint is where a peer can be
// reached: an address or a name, and a port, as "10.10.0.1:51820",
// "[fd00::1]:51820" or "hub.example.com:51820". The port is between 1 and
// 65535.
func ValidateEndpoint(endpoint string) error {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return errors.New(`it is not a host and a port, like "10.10.0.1:51820"` +
			` or "hub.example.com:51820"`)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return fmt.Errorf("its port %q is not between 1 and 65535", port)
	}
	if addr, aerr := netip.ParseAddr(host); aerr == nil {
		switch {
		case addr.Zone() != "":
			return fmt.Errorf("its address %s has a zone", addr)
		case addr.IsUnspecified(), addr.IsMulticast():
			return fmt.Errorf("its address %s is not one a peer can be at",
				addr)
		}
		return nil
	}
	if !usableName(host) {
		return fmt.Errorf("%q is neither an address nor a name", host)
	}
	return nil
}

// usableName says whether host is a name that can be looked up: labels of
// letters, digits and hyphens, in the length a name can have (RFC 1035,
// with a label that may begin with a digit, RFC 1123). An underscore is
// taken inside a label, as some names have one.
func usableName(host string) bool {
	host = strings.TrimSuffix(host, ".") // the dot of an absolute name
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			case c == '-':
				if i == 0 || i == len(label)-1 {
					return false
				}
			case c == '_':
				if i == 0 {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

// ValidatePeers reports what cannot be used in peers as the peers of a
// machine with this config, besides what ValidatePeer says of one peer:
//
//   - a peer that has an address of this machine, or of another peer:
//     no two machines of the tunnel share an address, whichever family;
//   - a second address that is not of the other family than the first;
//   - two peers with one public key;
//   - a client with more than one peer: it has one, the hub;
//   - a peer of a client without an endpoint: a client reaches its hub
//     there;
//   - a peer with an address that no route of this machine reaches: nothing
//     could be sent to the peer there (found on a machine at R6: a hub
//     with a route of IPv4 only, and a client with an address of IPv6).
//
// So a peer is one machine, by its key and by its addresses, and no peer
// can say a packet comes from an address of this machine or of another one.
func (c Config) ValidatePeers(peers []Peer) error {
	keys := map[key.Key]bool{}
	// Who has each address of the tunnel so far: "" is this machine, and
	// "1", "2", ... is a peer.
	owner := map[netip.Addr]string{}
	for _, a := range c.Addresses() {
		owner[a] = ""
	}
	for i, p := range peers {
		if err := ValidatePeer(p); err != nil {
			return fmt.Errorf("peer %d: %w", i+1, err)
		}
		k, _ := key.Parse(p.PublicKey)
		if keys[k] {
			return fmt.Errorf("peer %d has the public key of an earlier "+
				"peer (%s)", i+1, k)
		}
		keys[k] = true
		for _, a := range p.Addresses() {
			whose, taken := owner[a]
			if taken {
				if whose == "" {
					return fmt.Errorf("peer %d has the address of this "+
						"machine (%s)", i+1, a)
				}
				return fmt.Errorf("peer %d has the address of peer %s (%s)",
					i+1, whose, a)
			}
			owner[a] = strconv.Itoa(i + 1)
			if !c.Reached(a) {
				// For the error: the network such an address usually
				// has.
				bits := 64
				if a.Is4() {
					bits = 24
				}
				return fmt.Errorf("peer %d has the address %s, and no route "+
					"of this machine reaches it. Add one to \"routes\", for "+
					"example %q: nothing can be sent to the peer without it",
					i+1, a, netip.PrefixFrom(a, bits).Masked())
			}
		}
	}
	if c.Role == RoleClient {
		switch {
		case len(peers) > 1:
			return fmt.Errorf("a client has one peer, the hub, and these are %d",
				len(peers))
		case len(peers) == 1 && peers[0].Endpoint == "":
			return fmt.Errorf("a client reaches its hub at an endpoint, and "+
				"peer 1 (%s) has none", peers[0].Address)
		}
	}
	return nil
}
