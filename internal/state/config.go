package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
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

// minMTU and maxMTU are the smallest and largest MTU of the adapter that
// config.json may name. 576 is the smallest MTU of IPv4.
const (
	minMTU = 576
	maxMTU = 65535
)

// ErrInvalid marks an error that says what is wrong with config.json.
var ErrInvalid = errors.New("invalid config")

// Config is the content of config.json: what the server must know across
// restarts. In M1 it holds the tunnel network; peers, the lists and the CX
// instances come with M2 to M4.
type Config struct {
	Version int            `json:"version"`
	Address netip.Addr     `json:"address"`
	Routes  []netip.Prefix `json:"routes"`
	MTU     int            `json:"mtu"`
	Up      bool           `json:"up"`
}

// DefaultConfig is the config of a new installation.
func DefaultConfig() Config {
	return Config{
		Version: ConfigVersion,
		Address: netip.MustParseAddr(DefaultAddress),
		Routes:  []netip.Prefix{netip.MustParsePrefix(DefaultRoute)},
		MTU:     DefaultMTU,
		Up:      true,
	}
}

// invalid returns an error with the reason, for ErrInvalid.
func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Validate reports what cannot be used in c. It does not change c.
func (c Config) Validate() error {
	a := c.Address
	switch {
	case !a.IsValid():
		return invalid("address is missing or is not an IP address")
	case a.Is4In6():
		return invalid(
			"address %s is an IPv6 form of an IPv4 address; write it as %s",
			a, a.Unmap())
	case a.IsUnspecified():
		return invalid("address %s is the unspecified address", a)
	case a.IsLoopback():
		return invalid("address %s is a loopback address", a)
	case a.IsMulticast():
		return invalid("address %s is a multicast address", a)
	case a.IsLinkLocalUnicast():
		return invalid("address %s is a link-local address", a)
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return invalid("address %s is the broadcast address", a)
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
	if c.MTU < minMTU || c.MTU > maxMTU {
		return invalid("mtu %d is outside %d to %d", c.MTU, minMTU, maxMTU)
	}
	return nil
}

// ParseConfig reads config.json from data. A field that is missing gets the
// value of DefaultConfig. A field that is not known is an error, so that a
// misspelled field is seen and not passed over.
func ParseConfig(data []byte) (Config, error) {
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

// normalize brings the routes into one form: without the bits after the
// network, sorted, and no route twice. The file and "status" then always
// show the same form.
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
}

// MarshalJSON writes the routes as a list, also when there is none.
func (c Config) MarshalJSON() ([]byte, error) {
	type config Config
	out := config(c)
	if len(out.Routes) == 0 {
		out.Routes = []netip.Prefix{}
	}
	return json.Marshal(out)
}
