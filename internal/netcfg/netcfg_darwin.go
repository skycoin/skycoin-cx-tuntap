//go:build darwin

package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Addresses, routes and DNS servers of the adapter on macOS (playbook,
// M7), set with the tools of the system: ifconfig, route and scutil, as
// Tailscale does on a Mac (wgengine/router/osrouter/
// router_userspace_bsd.go and net/dns/manager_darwin.go). There is no
// library for it that needs no cgo.
//
// The adapter is a utun. It has one address of a family, as on a
// point-to-point link with itself as the other end:
//
//	ifconfig utunN inet 10.10.0.2/32 10.10.0.2
//	ifconfig utunN inet6 fd00::2/128 fd00::2
//
// The routes are interface routes:
//
//	route -q -n add -inet 10.10.0.0/24 -iface utunN
//
// Every route that has a bit to add is made as its two halves, one bit
// more, and a route to everything as the networks that make it up without
// one that begins at 0.0.0.0 or at :: (halves says why). The table of macOS has room for one route
// to a network, and the card has the default route and the network it is
// in. And a socket that names no interface goes by the route of the
// machine's primary interface, unless a longer route is there (bsd/net/
// route.c, rt_lookup). The halves are longer: they win by their length,
// from whatever the card has, and when it changes its network. The routes
// of the local networks are made in halves for the same reason
// (localnets_darwin.go).
//
// What is made is remembered, and exactly that is taken off when the
// routes are replaced, and at Reset. What macOS makes on the adapter by
// itself is not touched: the routes of the link-local address of IPv6
// that a utun has from the first moment. With the adapter goes
// everything on it: a utun ends with the process that opened it.
//
// The DNS servers are the default resolver of the machine, set in the
// dynamic store of SystemConfiguration with scutil (net/dns/
// manager_darwin.go in Tailscale does the same): the key below holds
// them, and resolver #1 of "scutil --dns" is made from it. They are
// reached by the routes of the adapter. The key is taken away at Reset
// and when the adapter has no servers; the service takes away what a
// server that died left, and so does "tuntap uninstall" (gone). With them the adapter is a service
// of the network with an address of IPv4 (setSystemDNS says why). These
// keys are the one thing that outlives the adapter.

const (
	ifconfigTool = "/sbin/ifconfig"
	routeTool    = "/sbin/route"
	scutilTool   = "/usr/sbin/scutil"
)

// routesFirst says that the address comes before the routes on macOS, as
// Windows has the routes first: a route on an interface is made through
// an address of the interface (route.c, rt_getifa).
const routesFirst = false

// toolTimeout is how long a tool of the system may take. Each answers at
// once, and an "up" that waits for one must not hang.
const toolTimeout = 30 * time.Second

// runTool runs one of the tools of the system with args, and returns what
// it printed. A test stands in for it, and answers as the tools do.
var runTool = runSystemTool

// runSystemTool is runTool: the tool by its full path, so that no folder
// of a normal account can give another program its name, and with an
// environment of the system's own.
func runSystemTool(tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", tool, strings.Join(args, " "),
			err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// apply sets the address, the routes, the DNS servers and the MTU of cfg on
// the adapter (netcfg.go, setFamilies).
func apply(ctx context.Context, dev tun.Device, cfg Config) error {
	adapter, err := adapterOf(dev)
	if err != nil {
		return err
	}
	adapter.ctx = ctx
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := setFamilies(&adapter, cfg); err != nil {
		return fmt.Errorf("setting the address and the routes of the adapter: %w", err)
	}
	return nil
}

// reset takes the routes and the DNS servers off the adapter. The address
// and the MTU go with it right after. What matters is that nothing is
// left, and not that every single entry answered when it was taken off.
func reset(dev tun.Device, _ Config) error {
	var errs []error
	if adapter, err := adapterOf(dev); err != nil {
		errs = append(errs, err)
	} else {
		for _, route := range routesMadeOn(dev) {
			if err := deleteRoute(adapter.name, route); err != nil {
				errs = append(errs, err)
			}
		}
	}
	// Whether the adapter was found or not: the DNS servers do not go with
	// it.
	return errors.Join(append(errs, gone(dev))...)
}

// gone takes away what does not go with the adapter dev: the keys of its
// DNS servers in the dynamic store. Left there, macOS would go on asking
// those servers for every name until a restart. dev may be nil: then they
// are of an adapter of a server before this one.
func gone(dev tun.Device) error {
	if dev != nil {
		forgetRoutes(dev)
	}
	if err := setDNS("", netip.Addr{}, nil); err != nil {
		return fmt.Errorf("taking the DNS servers off: %w", err)
	}
	return nil
}

// TunnelID is the interface index of the adapter of dev: what macOS names
// an interface by, as IP_BOUND_IF takes it. 0 when dev is no utun.
func TunnelID(dev tun.Device) uint64 {
	adapter, err := adapterOf(dev)
	if err != nil {
		return 0
	}
	return uint64(adapter.index)
}

// routes6 is the routes of IPv6 of the machine, as the kernel has them,
// each with whether its interface is up.
func routes6() ([]route6, error) {
	table, err := readRoutes()
	if err != nil {
		return nil, fmt.Errorf("reading the routes of the machine: %w", err)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("reading the interfaces of the machine: %w", err)
	}
	states := make(map[uint32]net.Flags, len(ifaces))
	for _, iface := range ifaces {
		states[uint32(iface.Index)] = iface.Flags
	}
	var out []route6
	for _, r := range table {
		if !r.to.Addr().Is6() || r.to.Addr().Is4In6() {
			continue
		}
		flags := states[r.iface]
		out = append(out, route6{to: r.to,
			loopback: flags&net.FlagLoopback != 0, up: flags&net.FlagUp != 0})
	}
	return out, nil
}

// adapterOf returns the adapter of dev: its name and its interface index.
func adapterOf(dev tun.Device) (darwinAdapter, error) {
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		return darwinAdapter{}, fmt.Errorf("%T is not a utun adapter", dev)
	}
	name, err := native.Name()
	if err != nil {
		return darwinAdapter{}, fmt.Errorf("the name of the adapter: %w", err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return darwinAdapter{}, fmt.Errorf("finding the interface %s: %w", name, err)
	}
	return darwinAdapter{dev: dev, name: name, index: uint32(iface.Index)}, nil
}

// darwinAdapter is the adapter with its name on macOS (onAdapter).
type darwinAdapter struct {
	// dev is the adapter itself: the routes made on it are kept by it.
	dev   tun.Device
	name  string
	index uint32
	// ctx says when the "up" or the "down" that asked for this ended.
	ctx context.Context
	// dns holds the servers of each family as they were asked for: one
	// key of the dynamic store holds them all.
	dns [2][]netip.Addr
	// address4 is the address of IPv4 the adapter was given, if any.
	address4 netip.Addr
}

// SetInterface sets the MTU and brings the adapter up. preferred, which on
// Windows makes the adapter the first of the machine, does nothing here:
// the routes to everything win by their length.
func (a darwinAdapter) SetInterface(ipv4 bool, mtu uint32, preferred bool) error {
	if _, err := runTool(ifconfigTool, a.name, "mtu", fmt.Sprint(mtu), "up"); err != nil {
		return fmt.Errorf("setting the MTU and bringing %s up: %w", a.name, err)
	}
	return nil
}

// SetAddress gives the adapter its address, as on a point-to-point link
// whose other end is itself.
func (a *darwinAdapter) SetAddress(ipv4 bool, address netip.Prefix) error {
	kind := "inet6"
	if ipv4 {
		kind = "inet"
	}
	if _, err := runTool(ifconfigTool, a.name, kind, address.String(),
		address.Addr().String()); err != nil {
		return fmt.Errorf("setting the address %s: %w", address.Addr(), err)
	}
	if ipv4 {
		a.address4 = address.Addr()
	}
	return nil
}

// SetRoutes makes routes the routes of the family on the adapter: what
// was made of the family goes first, then the new ones are made and
// remembered. Every route is made as its halves (pieces).
func (a darwinAdapter) SetRoutes(ipv4 bool, routes []netip.Prefix) error {
	for _, made := range routesMadeOn(a.dev) {
		if made.Addr().Is4() != ipv4 {
			continue
		}
		if err := deleteRoute(a.name, made); err != nil {
			return fmt.Errorf("taking the routes off: %w", err)
		}
		forgetRoute(a.dev, made)
	}
	for _, piece := range pieces(routes) {
		if err := a.ready(); err != nil {
			return err
		}
		if err := addRoute(a.name, piece.made); err != nil {
			return fmt.Errorf("setting the route %s: %w", piece.of, err)
		}
		rememberRoute(a.dev, piece.made)
	}
	return nil
}

// piece is one route as it is made on the adapter, and the route of the
// file that it is a part of.
type piece struct{ made, of netip.Prefix }

// pieces are the routes that are made on the adapter for routes, each once.
// Two routes can have a part in common: 0.0.0.0/0 and 0.0.0.0/1 both have
// 64.0.0.0/2 (halves), and macOS refuses a route that is there.
func pieces(routes []netip.Prefix) []piece {
	var out []piece
	seen := map[netip.Prefix]bool{}
	for _, route := range routes {
		for _, half := range halves(route) {
			if !seen[half] {
				seen[half] = true
				out = append(out, piece{made: half, of: route})
			}
		}
	}
	return out
}

// SetDNS gives the adapter its DNS servers of the family: with none, the
// adapter has none, whatever it had before. One key holds the servers of
// both families, so it is set with what both said, each time one does.
func (a *darwinAdapter) SetDNS(ipv4 bool, servers []netip.Addr) error {
	family := 1
	if ipv4 {
		family = 0
	}
	a.dns[family] = servers
	if err := setDNS(a.name, a.address4, slices.Concat(a.dns[0], a.dns[1])); err != nil {
		return fmt.Errorf("setting the DNS servers of the adapter: %w", err)
	}
	return nil
}

// ready ends with the error of ctx when the "up" or the "down" that asked
// for this ended: nothing more is made then.
func (a darwinAdapter) ready() error {
	return a.ctx.Err()
}

// addRoute makes the interface route to prefix on the interface name.
// The local networks use it too (localnets_darwin.go).
//
// The exit code of route does not say whether the kernel took the route:
// route prints what the kernel said ("File exists") and ends with 0. With
// -q it prints nothing when all went well. So anything it says is looked
// at: the table of the kernel has the last word, and a route that is on the
// interface is made, whoever made it.
func addRoute(name string, prefix netip.Prefix) error {
	err := askRoute("add", name, prefix)
	if err == nil {
		return nil
	}
	if there, terr := routeIsOn(name, prefix); terr == nil && there {
		return nil
	}
	return fmt.Errorf("the route %s on %s: %w", prefix, name, err)
}

// deleteRoute takes the interface route to prefix off the interface name.
// One that is gone already is no error: nothing is left then.
func deleteRoute(name string, prefix netip.Prefix) error {
	err := askRoute("delete", name, prefix)
	if err == nil || strings.Contains(err.Error(), "not in table") {
		return nil
	}
	if there, terr := routeIsOn(name, prefix); terr == nil && !there {
		return nil
	}
	return fmt.Errorf("taking the route %s off %s: %w", prefix, name, err)
}

// askRoute runs route with verb ("add" or "delete"). What it prints is an
// error, whatever its exit code is (addRoute).
func askRoute(verb, name string, prefix netip.Prefix) error {
	out, err := runTool(routeTool, "-q", "-n", verb, familyFlag(prefix.Addr()),
		prefix.String(), "-iface", name)
	said := strings.TrimSpace(out)
	switch {
	case err != nil && !strings.Contains(err.Error(), said):
		return fmt.Errorf("%w: %s", err, said)
	case err != nil:
		return err
	case said != "":
		return fmt.Errorf("%s said: %s", routeTool, said)
	}
	return nil
}

// routeIsOn says whether the kernel has the route to prefix on the
// interface name.
func routeIsOn(name string, prefix netip.Prefix) (bool, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return false, err
	}
	table, err := readRoutes()
	if err != nil {
		return false, err
	}
	return hasRoute(table, uint32(iface.Index), prefix), nil
}

// hasRoute says whether table has the route to prefix by the interface
// index.
func hasRoute(table []routeEntry, index uint32, prefix netip.Prefix) bool {
	return slices.ContainsFunc(table, func(r routeEntry) bool {
		return r.to == prefix && r.iface == index
	})
}

// familyFlag is how the route tool names the family of addr.
func familyFlag(addr netip.Addr) string {
	if addr.Is4() {
		return "-inet"
	}
	return "-inet6"
}

// halves are the routes that are made on the adapter for route: its two
// halves of one bit more, or route itself when it has no bit to add, as a
// route to one address. They win by their length from what the card has
// (see the top of this file). The local networks use them too
// (localnets_darwin.go).
//
// A route to everything is made as 1.0.0.0/8, 2.0.0.0/7, 4.0.0.0/6 and so
// on to 128.0.0.0/1, and not as 0.0.0.0/1 and 128.0.0.0/1. macOS takes a
// route whose network begins at 0.0.0.0 for the default route, whatever
// its length is: the adapter became the primary interface of the machine,
// and a socket of tuntap that is bound to the card found no route any more
// ("network is unreachable", seen on 22 December 2026). What is left out,
// 0.0.0.0/8 and ::/16, has no address of the internet in it.
func halves(route netip.Prefix) []netip.Prefix {
	if last := firstNetwork(route.Addr()); route.Addr().IsUnspecified() && route.Bits() < last {
		var out []netip.Prefix
		for rest := route; rest.Bits() < last; {
			first, second, _ := split(rest)
			out = append(out, second)
			rest = first
		}
		slices.Reverse(out) // the lowest address first
		return out
	}
	first, second, ok := split(route)
	if !ok {
		return []netip.Prefix{route}
	}
	return []netip.Prefix{first, second}
}

// firstNetwork is the length of the network at the address of all zeroes
// that a route to everything leaves out (halves).
func firstNetwork(addr netip.Addr) int {
	if addr.Is4() {
		return 8
	}
	return 16
}

// split divides prefix into its two halves of one bit more. ok is false
// when the prefix has no bit to add: it is for one address, or one bit
// more is.
func split(prefix netip.Prefix) (first, second netip.Prefix, ok bool) {
	bits := prefix.Bits()
	addr := prefix.Addr()
	if bits+1 >= addr.BitLen() {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	// The first bit that the halves differ in, counted from the left: it
	// is the bit number bits, in the byte bits/8.
	at := bits / 8
	bit := byte(1 << (7 - bits%8))
	if addr.Is4() {
		b := addr.As4()
		other := b
		other[at] |= bit
		return netip.PrefixFrom(netip.AddrFrom4(b), bits+1).Masked(),
			netip.PrefixFrom(netip.AddrFrom4(other), bits+1).Masked(), true
	}
	b := addr.As16()
	other := b
	other[at] |= bit
	return netip.PrefixFrom(netip.AddrFrom16(b), bits+1).Masked(),
		netip.PrefixFrom(netip.AddrFrom16(other), bits+1).Masked(), true
}

// made keeps, per adapter, the routes that were made on it (SetRoutes):
// what Reset takes off. Keyed by the adapter itself: a new adapter, even
// one with the name of an old one, starts with none. What a utun has on
// it goes with it, so nothing is left behind by a server that died.
var made = struct {
	sync.Mutex
	routes map[tun.Device][]netip.Prefix
}{routes: map[tun.Device][]netip.Prefix{}}

// routesMadeOn returns the routes that were made on dev.
func routesMadeOn(dev tun.Device) []netip.Prefix {
	made.Lock()
	defer made.Unlock()
	return slices.Clone(made.routes[dev])
}

// rememberRoute keeps route as made on dev.
func rememberRoute(dev tun.Device, route netip.Prefix) {
	made.Lock()
	defer made.Unlock()
	made.routes[dev] = append(made.routes[dev], route)
}

// forgetRoute says that route is no longer made on dev.
func forgetRoute(dev tun.Device, route netip.Prefix) {
	made.Lock()
	defer made.Unlock()
	made.routes[dev] = slices.DeleteFunc(made.routes[dev], func(r netip.Prefix) bool { return r == route })
}

// forgetRoutes says that no route is made on dev any more.
func forgetRoutes(dev tun.Device) {
	made.Lock()
	defer made.Unlock()
	delete(made.routes, dev)
}

// dnsService is the service of the dynamic store whose DNS servers are the
// default resolver of the machine while the adapter has any. Its ID names
// no real network service: it is one place that is ours, made once with
// uuidgen.
const dnsService = "B3F0F906-F74D-40F2-B4A0-58E48A17D229"

// serviceKey is that service in the dynamic store. Under it are its DNS
// servers (dnsKey) and its address of IPv4 (ipv4Key); the key itself says
// its rank.
const serviceKey = "State:/Network/Service/" + dnsService

const (
	dnsKey  = serviceKey + "/DNS"
	ipv4Key = serviceKey + "/IPv4"
)

// setDNS makes servers the default resolver of the machine, by the adapter
// name with address, or takes what is of the adapter away with none.
var setDNS = setSystemDNS

// setSystemDNS is setDNS, with scutil.
//
// The servers alone are not enough. macOS looks a name up only when a
// service with a way out may be the first of the machine (configd,
// dns-configuration.c, add_dns_resolver_flags). On an open Wi-Fi it has not
// seen lately it first looks for a page to sign in at, and until that ends
// the card may not be the first: its rank is "Never". The network lock
// stops that look, which is not of tuntap, so it never ends, and the
// machine had no names (a restart with the kill switch on, 23 December
// 2026). So the adapter is a service with a way out too:
//
//   - its router is its own address, with no mask: a default route on the
//     interface itself. Without a router macOS does not count it;
//   - its rank is "Last": a card that may be the first is before it, and
//     nothing changes. When none may, the adapter is the first, and the
//     default route of the card stays, for sockets bound to the card: by
//     it tuntap sends on (bound_darwin.go).
//
// An adapter with no address of IPv4 has the servers alone. On an open
// Wi-Fi that macOS has not checked lately, a machine whose adapter has IPv6
// alone still has no names under the lock until the check ends.
func setSystemDNS(name string, address netip.Addr, servers []netip.Addr) error {
	if len(servers) == 0 {
		return removeKeys(dnsKey, ipv4Key, serviceKey)
	}
	var script strings.Builder
	if address.Is4() {
		// The rank comes first: the address is never there without it.
		script.WriteString("d.init\n")
		script.WriteString("d.add PrimaryRank Last\n")
		script.WriteString("set " + serviceKey + "\n")
		script.WriteString("d.init\n")
		script.WriteString("d.add Addresses * " + address.String() + "\n")
		script.WriteString("d.add InterfaceName " + name + "\n")
		script.WriteString("d.add Router " + address.String() + "\n")
		script.WriteString("set " + ipv4Key + "\n")
	}
	script.WriteString("d.init\n")
	// The order says how soon the resolver is asked: the lowest is the
	// first. An empty entry in the list of the domains makes it a
	// resolver for every name.
	script.WriteString("d.add ServerAddresses *")
	for _, server := range servers {
		script.WriteString(" " + server.String())
	}
	script.WriteString("\n")
	script.WriteString("d.add SupplementalMatchDomains * \"\"\n")
	script.WriteString("d.add SearchOrder # 100000\n")
	script.WriteString("set " + dnsKey + "\nquit\n")
	if out, err := runToolScript(scutilTool, script.String()); err != nil {
		return err
	} else if text := strings.TrimSpace(out); text != "" {
		return fmt.Errorf("%s said: %s", scutilTool, text)
	}
	return nil
}

// removeKeys takes keys out of the dynamic store. One that is not there is
// no error, and one that cannot be taken away does not keep the others.
func removeKeys(keys ...string) error {
	var errs []error
	for _, key := range keys {
		out, err := runToolScript(scutilTool, "remove "+key+"\nquit\n")
		if err != nil {
			errs = append(errs, err)
		} else if text := strings.TrimSpace(out); text != "" && text != "No such key" {
			errs = append(errs, fmt.Errorf("%s said: %s", scutilTool, text))
		}
	}
	return errors.Join(errs...)
}

// runToolScript runs scutil in its interactive mode, with script as its
// input. A test stands in for it.
var runToolScript = runSystemToolScript

// runSystemToolScript is runToolScript.
func runSystemToolScript(tool, script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
