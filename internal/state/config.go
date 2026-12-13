package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/skycoin/tuntap/internal/filter"
	"github.com/skycoin/tuntap/internal/key"
)

// ConfigVersion is the version of config.json that this program writes.
// A change of the format changes it here, together with a step that
// brings a file of the old version to the new one (playbook, section 5.5).
// That step is in ParseConfig: it reads every version from
// firstConfigVersion on.
const ConfigVersion = 11

// firstConfigVersion is the oldest version of config.json that this
// program reads. Version 1 is that of M1 and M2: it has no lists, so a
// file of that version is read with empty lists and the default "deny".
// Version 2 (M3) adds "filter". Version 3 (M4) adds "cx", which a file
// of an older version cannot have: it is read with no instance. Version 4
// (M6) adds "dns" and "kill_switch": a file of an older version is read
// with no DNS server and with the kill switch off. Version 5 (R6) adds
// the second address of a machine, "address6" or "address4" next to
// "address": a file of an older version is read with one address.
// Version 6 adds "events" to a CX instance, the kinds of events that its
// program is told of (docs/design/CX-and-the-tunnel.md): an instance of
// an older version is read with none. Version 7 adds "control" to a CX
// instance, what its program may ask of the server: an instance of an
// older version is read with none, so it may ask nothing. Version 8 adds
// "remote" to a CX instance, the peers that may start and stop it from
// their machine, and "remote_port" to "cx", the port they ask at: an
// instance of an older version is open to nobody. Version 9 adds
// "transport", how the packets go between the machines: a file of an
// older version is read as "wireguard", which is all that such a version
// had. Version 10 (M-Fixing, part 1) adds the third value of "transport",
// "none": nothing is behind the adapter but the program, which a new
// installation has. So a file of version 9 or older that names no
// transport is read as "wireguard" and not with the value of a new
// installation (the step is in ParseConfig). Version 11 (M-Fixing, part 2)
// lets a rule of the lists say a protocol and a port, "10.0.0.0/8 tcp 443":
// a rule is its text, so a file of version 10 or older is read as it is,
// and has no step.
const firstConfigVersion = 1

// firstNoneVersion is the first version whose file may say that there is
// no transport. A file that is older and names none has WireGuard.
const firstNoneVersion = 10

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

// DefaultPort is the port a hub listens on when config.json names none:
// a UDP port with WireGuard, a TCP port with SSH. It is the port that
// WireGuard uses by convention.
const DefaultPort = 51820

// Transport is how the packets of the tunnel go between this machine and
// its peers (package transport). The machines of a tunnel all have the
// same one: a hub hears its clients on one port, in one way.
type Transport string

const (
	// TransportWireGuard is WireGuard, over UDP. A new installation has
	// it, and so has a file that names none.
	TransportWireGuard Transport = "wireguard"
	// TransportSSH is SSH, over TCP: for a network that lets no UDP
	// pass. It is slower (docs/design/SSH-transport.md).
	TransportSSH Transport = "ssh"
	// TransportNone is no transport: nothing is behind the adapter but
	// the program, which takes each connection that the machine makes
	// and sends it on itself (M-Fixing, part 1; docs/design/M-Fixing.md,
	// section 2.1). There is no tunnel between machines, no peer and no
	// key. A new installation has it.
	TransportNone Transport = "none"
)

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

// Rule is one rule of a list, as config.json keeps it: its text.
//
// In the file it is written as an address alone, "10.10.0.1", which is a
// rule for that one machine, or as a network, "10.10.0.0/24"; and from
// version 11 with a protocol and a port after it, "10.0.0.0/8 tcp 443"
// (docs/design/M-Fixing.md, section 3). The server always writes it as
// the network it is, "10.10.0.1/32", so that the file and "status" show
// one form.
type Rule filter.Rule

// Prefix is the network of the rule.
func (r Rule) Prefix() netip.Prefix { return filter.Rule(r).Net }

// String is the rule as the server writes it.
func (r Rule) String() string { return filter.Rule(r).String() }

// MarshalText writes the rule as its text.
func (r Rule) MarshalText() ([]byte, error) {
	if !r.Prefix().IsValid() {
		return nil, errors.New("it is not a network")
	}
	return []byte(r.String()), nil
}

// UnmarshalText reads a rule as an administrator writes it: what ParseRule
// of package filter takes.
func (r *Rule) UnmarshalText(text []byte) error {
	rule, err := filter.ParseRule(string(text))
	if err != nil {
		return fmt.Errorf("%q: %w", text, err)
	}
	*r = Rule(rule)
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
		Allow: make([]filter.Rule, 0, len(f.Allow)),
		Deny:  make([]filter.Rule, 0, len(f.Deny))}
	for _, r := range f.Allow {
		rules.Allow = append(rules.Allow, filter.Rule(r))
	}
	for _, r := range f.Deny {
		rules.Deny = append(rules.Deny, filter.Rule(r))
	}
	return rules
}

// Config is the content of config.json: what the server must know across
// restarts. It holds the tunnel network, the role of this machine, its
// peers, the lists and the CX instances.
type Config struct {
	Version int        `json:"version"`
	Address netip.Addr `json:"address"`
	// SecondAddress is the second address of this machine in the
	// tunnel, when it has two: of IPv6 when Address is of IPv4, and the
	// other way round. It is not valid when the machine has one address.
	// In the file it is "address6" or "address4", by its family (R6-02).
	// A route of a family needs an address of that family, so a full
	// tunnel of IPv4 and of IPv6 needs both. Changed by hand in the file,
	// like the address.
	SecondAddress netip.Addr     `json:"-"`
	Routes        []netip.Prefix `json:"routes"`
	MTU           int            `json:"mtu"`
	Up            bool           `json:"up"`
	// Role is the role of this machine: "client" or "hub".
	Role Role `json:"role"`
	// Port is the port a hub listens on: a UDP port with WireGuard, a
	// TCP port with SSH. A client does not use it.
	Port int `json:"port"`
	// Transport is how the packets go between the machines: "wireguard"
	// or "ssh"; or "none", when the adapter ends in this program and
	// there is no tunnel. Changed by hand in the file; it applies at the
	// next "up", like the address.
	Transport Transport `json:"transport"`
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

// Addresses is this machine's addresses in the tunnel: one, or two when
// it has a second, one of each family.
func (c Config) Addresses() []netip.Addr {
	return withSecond(c.Address, c.SecondAddress)
}

// DefaultConfig is the config of a new installation.
func DefaultConfig() Config {
	return Config{
		Version:   ConfigVersion,
		Address:   netip.MustParseAddr(DefaultAddress),
		Routes:    []netip.Prefix{netip.MustParsePrefix(DefaultRoute)},
		MTU:       DefaultMTU,
		Up:        true,
		Role:      RoleClient,
		Port:      DefaultPort,
		Transport: TransportNone,
		Filter:    DefaultFilter(),
	}
}

// OverSSH says whether the transport of the tunnel is the one on SSH. A
// config that names none has WireGuard.
func (c Config) OverSSH() bool { return c.Transport == TransportSSH }

// NoTransport says whether nothing is behind the adapter but the program
// ("transport": "none"): there is no tunnel between machines, and the
// role, the port and the peers of the file are not used. A config that
// could not be read names none of the three, and has a tunnel.
func (c Config) NoTransport() bool { return c.Transport == TransportNone }

// AdapterNetworks are the networks that are not sent on to when the
// adapter ends in the program: the network of the adapter, as the routes
// of the file have it next to the route to everything. With a transport
// between machines they are not asked for (a hub has them as its routes,
// and sends a client nowhere in them: package forward, Options.Tunnel).
//
// They are asked of Validate with NoTransport: one has the address of the
// machine, and one its second address.
func (c Config) AdapterNetworks() []netip.Prefix {
	var nets []netip.Prefix
	for _, route := range c.Routes {
		if route.IsValid() && route.Bits() != 0 {
			nets = append(nets, route.Masked())
		}
	}
	return nets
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
	if err := checkSecond(c.Address, c.SecondAddress); err != nil {
		return invalidErr(err)
	}
	for i, route := range c.Routes {
		if !route.IsValid() {
			return invalid("route %d is missing or is not a network", i+1)
		}
		route = route.Masked()
		switch {
		case route.Bits() == 0 && c.Role == RoleHub && !c.NoTransport():
			// The role is not asked with "none": the route to
			// everything is how the machine is captured.
			return invalid("route %s is a default route, which makes every "+
				"other machine send all its traffic through the tunnel. A "+
				"hub is where that traffic ends: it would send its own "+
				"into the tunnel, where no machine waits for it", route)
		case route.Addr().IsLoopback():
			return invalid("route %s is a loopback network", route)
		case route.Addr().IsMulticast():
			return invalid("route %s is a multicast network", route)
		case !c.HasFamily(route.Addr()):
			return invalid("route %s is of %s, and this machine has no "+
				"address of that family in the tunnel. Give it one as %q "+
				"in config.json", route, family(route.Addr()),
				secondKey(route.Addr()))
		}
	}
	if err := c.validateDNS(); err != nil {
		return err
	}
	if err := c.validateAdapterNetworks(); err != nil {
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
	switch c.Transport {
	case "", TransportWireGuard, TransportSSH, TransportNone:
	default:
		return invalid("transport %q is not known: it is %q, %q or %q", c.Transport,
			TransportWireGuard, TransportSSH, TransportNone)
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
	if c.CX.RemotePort < 0 || c.CX.RemotePort > 65535 {
		return invalid(`"cx" has the remote_port %d: a port is a number from 1 to 65535, `+
			`and without one it is %d`, c.CX.RemotePort, DefaultCXRemotePort)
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

// HasFamily says whether this machine has an address in the tunnel of
// the family of a: of IPv4 or of IPv6. A route of a family sends packets
// from an address of that family, so it needs one.
func (c Config) HasFamily(a netip.Addr) bool {
	return c.Address.Is4() == a.Is4() ||
		c.SecondAddress.IsValid() && c.SecondAddress.Is4() == a.Is4()
}

// withSecond is the addresses of a machine that has first, and second
// when it is valid.
func withSecond(first, second netip.Addr) []netip.Addr {
	if !second.IsValid() {
		return []netip.Addr{first}
	}
	return []netip.Addr{first, second}
}

// family is the family of an address, as an error names it.
func family(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// secondKey is the key of the second address in config.json: the family
// it has. Next to an "address" of IPv4 the second is "address6", and next
// to one of IPv6 it is "address4".
func secondKey(second netip.Addr) string {
	if second.Is4() {
		return "address4"
	}
	return "address6"
}

// checkSecond reports what cannot be the second address of a machine
// whose address is first: nothing, when there is none.
func checkSecond(first, second netip.Addr) error {
	if !second.IsValid() {
		return nil
	}
	if err := checkAddress(second); err != nil {
		return fmt.Errorf("the second address %w",
			errors.New(strings.TrimPrefix(err.Error(), "address ")))
	}
	if second.Is4() == first.Is4() {
		return fmt.Errorf("the second address %s is of the family of %s. A "+
			"machine has one address, and at most one more, of the other "+
			"family", second, first)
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
	if *head.Version < firstNoneVersion {
		// The step from an older version: a file that names no transport
		// has WireGuard, and not the value of a new installation.
		c.Transport = TransportWireGuard
	}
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
	if c.Transport == "" {
		c.Transport = TransportWireGuard // the file always says which
	}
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
	return filter.Compare(filter.Rule(a), filter.Rule(b))
}

// UnmarshalJSON reads config.json: with the second address of the machine
// where it is written. A field that is not known is an error.
func (c *Config) UnmarshalJSON(data []byte) error {
	type config Config
	in := struct {
		config
		Address6 netip.Addr `json:"address6"`
		Address4 netip.Addr `json:"address4"`
	}{config: config(*c)}
	if err := decodeStrict(data, &in); err != nil {
		return err
	}
	second, err := oneSecond(in.Address4, in.Address6)
	if err != nil {
		return err
	}
	*c = Config(in.config)
	c.SecondAddress = second
	return nil
}

// oneSecond is the second address that a file gives, as "address4" and as
// "address6". There is at most one.
func oneSecond(address4, address6 netip.Addr) (netip.Addr, error) {
	switch {
	case address4.IsValid() && address6.IsValid():
		return netip.Addr{}, errors.New(
			`"address4" and "address6" are both given. A machine has one ` +
				`address, and at most one more`)
	case address4.IsValid() && !address4.Is4():
		return netip.Addr{}, fmt.Errorf(
			`"address4" is %s, which is of IPv6`, address4)
	case address6.IsValid() && address6.Is4():
		return netip.Addr{}, fmt.Errorf(
			`"address6" is %s, which is of IPv4`, address6)
	}
	if address4.IsValid() {
		return address4, nil
	}
	return address6, nil
}

// MarshalJSON writes the routes, the peers, the rules and the CX
// instances as a list, also when there is none. The second address of the
// machine is written under the key of its family (secondKey).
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
	one, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return afterAddress(one, c.SecondAddress)
}

// afterAddress writes the second address of a machine into what an encoder
// made of it (a JSON object, compact): after its "address", under the key
// of its family (secondKey). The first "address" in it is the machine's
// own, as it comes before everything else of the machine: its peers too.
func afterAddress(one []byte, second netip.Addr) ([]byte, error) {
	if !second.IsValid() {
		return one, nil
	}
	text, err := second.MarshalText()
	if err != nil {
		return nil, err
	}
	const at = `"address":"`
	i := bytes.Index(one, []byte(at))
	if i < 0 {
		return nil, errors.New(`no "address" to write the second address after`)
	}
	i += len(at)
	end := bytes.IndexByte(one[i:], '"')
	if end < 0 {
		return nil, errors.New(`no "address" to write the second address after`)
	}
	i += end + 1 // after the closing quote of the address
	out := make([]byte, 0, len(one)+len(text)+len(at)+2)
	out = append(out, one[:i]...)
	out = append(out, `,"`...)
	out = append(out, secondKey(second)...)
	out = append(out, `":"`...)
	out = append(out, text...)
	out = append(out, '"')
	return append(out, one[i:]...), nil
}
