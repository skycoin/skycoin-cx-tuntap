package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/skycoin/tuntap/internal/key"
)

// ConfigVersion is the version of config.json that this program reads and
// writes. A change of the format changes it here, together with a step that
// brings a file of the old version to the new one (playbook, section 5.5).
const ConfigVersion = 1

// The values of a new installation. The address plan of the tunnel is not in
// the proposal or the playbook, so these are a starting point: every machine
// needs a different address.
const (
	DefaultAddress = "10.10.0.2"
	DefaultRoute   = "10.10.0.0/24"
	DefaultMTU     = 1420
)

// minMTU is the smallest MTU of the adapter that config.json may name. 576
// is the smallest MTU of IPv4. The largest depends on the system: it is
// MaxMTU, in dir_*.go.
const minMTU = 576

// Role is the role of this machine in the tunnel (playbook, M2). Both are
// the same program.
type Role string

const (
	// RoleClient is a machine with one peer, the hub, which it reaches
	// at an endpoint. A new installation is a client: it opens no port
	// until an administrator makes it a hub.
	RoleClient Role = "client"
	// RoleHub listens on a UDP port and has the other machines as its
	// peers. A hub reaches a client at the endpoint it learns from the
	// packets of the client, so the endpoint of its peers is not needed.
	RoleHub Role = "hub"
)

// DefaultPort is the UDP port a hub listens on when config.json names
// none. It is the port that WireGuard uses by convention.
const DefaultPort = 51820

// ErrInvalid marks an error that says what is wrong with config.json.
var ErrInvalid = errors.New("invalid config")

// Config is the content of config.json: what the server must know across
// restarts. It holds the tunnel network, the role of this machine and its
// peers. The lists and the CX instances come with M3 and M4.
type Config struct {
	Version int            `json:"version"`
	Address netip.Addr     `json:"address"`
	Routes  []netip.Prefix `json:"routes"`
	MTU     int            `json:"mtu"`
	Up      bool           `json:"up"`
	// Role is the role of this machine: "client" or "hub".
	Role Role `json:"role"`
	// Port is the UDP port a hub listens on. A client does not use it.
	Port int `json:"port"`
	// Peers are the other machines of the tunnel, by their public keys.
	// The CLI changes them. An edit by hand is used at the next "up",
	// or at the next change of a peer (docs/BUILD.md).
	Peers []Peer `json:"peers"`
}

// DefaultConfig is the config of a new installation.
func DefaultConfig() Config {
	return Config{
		Version: ConfigVersion,
		Address: netip.MustParseAddr(DefaultAddress),
		Routes:  []netip.Prefix{netip.MustParsePrefix(DefaultRoute)},
		MTU:     DefaultMTU,
		Up:      true,
		Role:    RoleClient,
		Port:    DefaultPort,
	}
}

// invalid returns an error with the reason, for ErrInvalid.
func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// invalidErr returns ErrInvalid with the reason that err gives.
func invalidErr(err error) error {
	return fmt.Errorf("%w: %w", ErrInvalid, err)
}

// Validate reports what cannot be used in c. It does not change c.
func (c Config) Validate() error {
	if err := checkAddress(c.Address); err != nil {
		return invalidErr(err)
	}
	for i, route := range c.Routes {
		if !route.IsValid() {
			return invalid("route %d is missing or is not a network", i+1)
		}
		route = route.Masked()
		switch {
		case route.Bits() == 0:
			return invalid("route %s is a default route. All traffic goes "+
				"through the tunnel only in full-tunnel mode, which is "+
				"milestone M6", route)
		case route.Addr().IsLoopback():
			return invalid("route %s is a loopback network", route)
		case route.Addr().IsMulticast():
			return invalid("route %s is a multicast network", route)
		}
	}
	if c.MTU < minMTU || c.MTU > MaxMTU {
		return invalid("mtu %d is outside %d to %d", c.MTU, minMTU, MaxMTU)
	}
	if c.Role != RoleClient && c.Role != RoleHub {
		return invalid("role %q is not known: it is %q or %q", c.Role,
			RoleClient, RoleHub)
	}
	if c.Port < minPort || c.Port > maxPort {
		return invalid("port %d is outside %d to %d", c.Port, minPort, maxPort)
	}
	if err := c.ValidatePeers(c.Peers); err != nil {
		return invalidErr(err)
	}
	return nil
}

// checkAddress reports whether a is an address that a machine can have in
// the tunnel: one address, of a kind that can be spoken to.
func checkAddress(a netip.Addr) error {
	switch {
	case !a.IsValid():
		return errors.New("address is missing or is not an IP address")
	case a.Is4In6():
		return fmt.Errorf(
			"address %s is an IPv6 form of an IPv4 address; write it as %s",
			a, a.Unmap())
	case a.Zone() != "":
		return fmt.Errorf("address %s has a zone, which an address of the "+
			"tunnel cannot have", a)
	case a.IsUnspecified():
		return fmt.Errorf("address %s is the unspecified address", a)
	case a.IsLoopback():
		return fmt.Errorf("address %s is a loopback address", a)
	case a.IsMulticast():
		return fmt.Errorf("address %s is a multicast address", a)
	case a.IsLinkLocalUnicast():
		return fmt.Errorf("address %s is a link-local address", a)
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return fmt.Errorf("address %s is the broadcast address", a)
	}
	return nil
}

// ParseConfig reads config.json from data. A field that is missing gets the
// value of DefaultConfig. A field that is not known is an error, so that a
// misspelled field is seen and not passed over.
//
// A byte order mark of UTF-8 in front of the file is passed over, since an
// administrator saves the file with Windows PowerShell or with an editor. A
// file in UTF-16 or in UTF-32 is refused in so many words.
func ParseConfig(data []byte) (Config, error) {
	data, err := withoutBOM(data)
	if err != nil {
		return Config{}, invalid("%v", err)
	}
	// The version is read alone. A file of another version is refused
	// before any field of it means anything to this program, so the
	// fields of that version are not looked at here.
	var head struct {
		Version *int `json:"version"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return Config{}, invalid("%v", err)
	}
	if head.Version == nil {
		return Config{}, invalid(`"version" is missing`)
	}
	if *head.Version != ConfigVersion {
		return Config{}, invalid(
			"it has version %d, and this program reads version %d",
			*head.Version, ConfigVersion)
	}
	c := DefaultConfig()
	if err := decodeStrict(data, &c); err != nil {
		return Config{}, invalid("%v", err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	c.normalize()
	return c, nil
}

// decodeStrict reads the JSON value of data into v. A field of the value
// that v does not have is an error.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// normalize brings the file into one form: the routes without the bits
// after the network, sorted and no route twice; the peers by their
// addresses, with their keys in lower case. The file and "status" then
// always show the same form.
func (c *Config) normalize() {
	var routes []netip.Prefix
	for _, route := range c.Routes {
		route = route.Masked()
		if !slices.Contains(routes, route) {
			routes = append(routes, route)
		}
	}
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	c.Routes = routes

	peers := make([]Peer, 0, len(c.Peers))
	for _, peer := range c.Peers {
		if k, err := key.Parse(peer.PublicKey); err == nil {
			peer.PublicKey = k.String()
		}
		peers = append(peers, peer)
	}
	slices.SortFunc(peers, func(a, b Peer) int {
		return a.Address.Compare(b.Address)
	})
	c.Peers = peers
}

// MarshalJSON writes the routes and the peers as a list, also when there
// is none.
func (c Config) MarshalJSON() ([]byte, error) {
	type config Config
	out := config(c)
	if len(out.Routes) == 0 {
		out.Routes = []netip.Prefix{}
	}
	if len(out.Peers) == 0 {
		out.Peers = []Peer{}
	}
	return json.Marshal(out)
}
