package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/key"
)

// ConfigVersion is the version of config.json that this program writes.
// A change of the format changes it here, together with a step that
// brings a file of the old version to the new one (playbook, section 5.5).
// That step is in ParseConfig: it reads every version from
// firstConfigVersion on.
const ConfigVersion = 4

// firstConfigVersion is the oldest version of config.json that this
// program reads. Version 1 is that of M1 and M2: it has no lists, so a
// file of that version is read with empty lists and the default "deny".
// Version 2 (M3) adds "filter". Version 3 (M4) adds "cx", which a file
// of an older version cannot have: it is read with no instance. Version 4
// (M6) adds "dns" and "kill_switch": a file of an older version is read
// with no DNS server and with the kill switch off.
const firstConfigVersion = 1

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

// Default is what the filter does with an address that is in neither list
// (playbook, M3).
type Default string

const (
	// DefaultDeny drops the packet. A new installation starts with this,
	// and empty lists: nothing passes through the tunnel until an
	// administrator allows something.
	DefaultDeny Default = "deny"
	// DefaultAllow passes the packet, unless the deny list has its
	// address.
	DefaultAllow Default = "allow"
)

// Rule is one rule of a list, as config.json keeps it: a network.
//
// In the file it is written as an address alone, "10.10.0.1", which is a
// rule for that one machine, or as a network, "10.10.0.0/24". The server
// always writes it as the network it is, "10.10.0.1/32", so that the file
// and "status" show one form.
type Rule netip.Prefix

// Prefix is the rule as the packet filter takes it (package filter).
func (r Rule) Prefix() netip.Prefix { return netip.Prefix(r) }

// String is the rule as the server writes it.
func (r Rule) String() string { return netip.Prefix(r).String() }

// MarshalText writes the rule as a network.
func (r Rule) MarshalText() ([]byte, error) {
	if !r.Prefix().IsValid() {
		return nil, errors.New("it is not a network")
	}
	return []byte(r.String()), nil
}

// UnmarshalText reads a rule as an administrator writes it: what ParseRule
// of package filter takes.
func (r *Rule) UnmarshalText(text []byte) error {
	prefix, err := filter.ParseRule(string(text))
	if err != nil {
		return fmt.Errorf("%q: %w", text, err)
	}
	*r = Rule(prefix)
	return nil
}

// Filter is the allow and deny lists as config.json keeps them (playbook,
// M3; docs/design/M3-allow-deny-lists.md).
type Filter struct {
	// Default is the verdict for an address that is in neither list:
	// "deny" or "allow".
	Default Default `json:"default"`
	Allow   []Rule  `json:"allow"`
	Deny    []Rule  `json:"deny"`
}

// DefaultFilter is the filter of a new installation.
func DefaultFilter() Filter {
	return Filter{Default: DefaultDeny, Allow: []Rule{}, Deny: []Rule{}}
}

// Rules is the filter as the packet filter takes it (package filter).
func (f Filter) Rules() filter.Rules {
	def := filter.Deny // and for a value that is neither
	if f.Default == DefaultAllow {
		def = filter.Allow
	}
	rules := filter.Rules{Default: def,
		Allow: make([]netip.Prefix, 0, len(f.Allow)),
		Deny:  make([]netip.Prefix, 0, len(f.Deny))}
	for _, r := range f.Allow {
		rules.Allow = append(rules.Allow, r.Prefix())
	}
	for _, r := range f.Deny {
		rules.Deny = append(rules.Deny, r.Prefix())
	}
	return rules
}

// Config is the content of config.json: what the server must know across
// restarts. It holds the tunnel network, the role of this machine, its
// peers, the lists and the CX instances.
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
	// Filter is the allow and deny lists, and the default. The CLI
	// changes the lists; the default is changed by hand in the file, and
	// applies at the next "up", like the address.
	Filter Filter `json:"filter"`
	// CX is what the CX manager keeps: the instances. The CLI adds and
	// removes them. An edit by hand is read at the next start of the
	// server (docs/BUILD.md).
	CX CX `json:"cx"`
	// DNS are the DNS servers that the adapter of the tunnel uses while
	// the tunnel is up (M6). Each must be reached through the tunnel: a
	// route has it. In full-tunnel mode, with none, the defaults are
	// used (DefaultDNS). Changed by hand in the file, like the routes.
	DNS []netip.Addr `json:"dns,omitempty"`
	// KillSwitch is what the machine does in full-tunnel mode when the
	// tunnel goes down by itself, or the service dies (M6): off, it uses
	// the internet as before the tunnel; on, nothing leaves the machine
	// until the tunnel is up again. The CLI changes it.
	KillSwitch bool `json:"kill_switch,omitempty"`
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
		Filter:  DefaultFilter(),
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
		case route.Bits() == 0 && c.Role == RoleHub:
			return invalid("route %s is a default route, which makes every "+
				"other machine send all its traffic through the tunnel. A "+
				"hub is where that traffic ends: it would send its own "+
				"into the tunnel, where no machine waits for it", route)
		case route.Addr().IsLoopback():
			return invalid("route %s is a loopback network", route)
		case route.Addr().IsMulticast():
			return invalid("route %s is a multicast network", route)
		}
	}
	if err := c.validateDNS(); err != nil {
		return err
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
	switch c.Filter.Default {
	case DefaultDeny, DefaultAllow:
	default:
		return invalid(`"filter": "default" is %q, and it is %q or %q`,
			c.Filter.Default, DefaultDeny, DefaultAllow)
	}
	if err := c.Filter.Rules().Check(); err != nil {
		return invalidErr(err)
	}
	if len(c.CX.Instances) > MaxCXInstances {
		return invalid(`"cx" has %d instances, and at most %d are allowed`,
			len(c.CX.Instances), MaxCXInstances)
	}
	seen := make(map[string]bool, len(c.CX.Instances))
	for _, instance := range c.CX.Instances {
		if err := instance.Validate(); err != nil {
			return invalid(`"cx": %v`, err)
		}
		if seen[instance.Name] {
			return invalid(`"cx" has the instance %q twice`, instance.Name)
		}
		seen[instance.Name] = true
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
	if *head.Version < firstConfigVersion || *head.Version > ConfigVersion {
		return Config{}, invalid("it has version %d, and this program reads "+
			"versions %d to %d", *head.Version, firstConfigVersion,
			ConfigVersion)
	}
	c := DefaultConfig()
	if err := decodeStrict(data, &c); err != nil {
		return Config{}, invalid("%v", err)
	}
	// The step from an older version to this one: what the file of that
	// version cannot have keeps the value of a new installation. The file
	// is written as this version at the next save. An instance has fields
	// that may be left out: they get their value now, as the validation
	// takes every instance as it is written.
	c.Version = ConfigVersion
	for i := range c.CX.Instances {
		c.CX.Instances[i] = c.CX.Instances[i].Filled()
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
// addresses, with their keys in lower case; the rules of each list in the
// order of the filter; every CX instance with every field as it is
// written. The file and "status" then always show the same form.
//
// The instances keep their order: it is the order in which those with
// autostart are started.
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

	slices.SortFunc(c.Filter.Allow, compareRules)
	slices.SortFunc(c.Filter.Deny, compareRules)

	dns := make([]netip.Addr, 0, len(c.DNS))
	for _, server := range c.DNS {
		server = server.WithZone("")
		if !slices.Contains(dns, server) {
			dns = append(dns, server)
		}
	}
	slices.SortFunc(dns, func(a, b netip.Addr) int { return a.Compare(b) })
	c.DNS = dns

	instances := make([]CXInstance, 0, len(c.CX.Instances))
	for _, instance := range c.CX.Instances {
		instances = append(instances, instance.Filled())
	}
	c.CX.Instances = instances
}

// compareRules is the order of the filter for two rules.
func compareRules(a, b Rule) int {
	return filter.Compare(a.Prefix(), b.Prefix())
}

// MarshalJSON writes the routes, the peers, the rules and the CX
// instances as a list, also when there is none.
func (c Config) MarshalJSON() ([]byte, error) {
	type config Config
	out := config(c)
	if len(out.Routes) == 0 {
		out.Routes = []netip.Prefix{}
	}
	if len(out.Peers) == 0 {
		out.Peers = []Peer{}
	}
	if len(out.Filter.Allow) == 0 {
		out.Filter.Allow = []Rule{}
	}
	if len(out.Filter.Deny) == 0 {
		out.Filter.Deny = []Rule{}
	}
	instances := make([]CXInstance, 0, len(out.CX.Instances))
	for _, instance := range out.CX.Instances {
		instances = append(instances, instance.Filled())
	}
	out.CX.Instances = instances
	return json.Marshal(out)
}
