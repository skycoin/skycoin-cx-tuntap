//go:build windows

package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// After a boot, Windows needs a few seconds before a new adapter takes its
// address and routes: until then it answers "not found". Apply tries this
// often, one second apart, as WireGuard for Windows does. Without it, the
// adapter would not be back after a reboot.
const (
	bootTries = 15
	bootWait  = time.Second
)

func apply(ctx context.Context, dev tun.Device, cfg Config) error {
	luid, err := luidOf(dev)
	if err != nil {
		return err
	}
	err = bootRetry(ctx, bootTries, bootWait, windows.ERROR_NOT_FOUND,
		func() error { return configure(luid, cfg) })
	if err != nil {
		return fmt.Errorf(
			"setting the address and the routes of the adapter: %w", err)
	}
	return nil
}

// preferredMetric is the metric of the adapter when a route to everything
// is on it (M6): smaller than that of any other network of the machine, so
// that Windows sends everything through the tunnel and asks its DNS servers
// first.
const preferredMetric = 1

// configure sets the routes, the address, the MTU and the DNS servers of
// each address family that cfg has something for. The routes come first,
// as WireGuard for Windows does it. What keeps the hub outside the tunnel
// comes before them: after the tunnel has a route to everything, the way
// to the hub would be the tunnel.
//
// The family of each address is set: a machine with two addresses, one of
// IPv4 and one of IPv6, gets both (R6-02).
func configure(luid winipcfg.LUID, cfg Config) error {
	address4, address6 := cfg.ByFamily()
	all4, all6 := routesAll(cfg.Routes)
	kept, err := waysOutside(luid, cfg.Outside, all4, all6)
	if err != nil {
		return err
	}
	for _, host := range kept {
		// One that is there already is right: it is the way it was
		// without the tunnel, and it is taken off at "down".
		if err := host.iface.AddRoutes([]*winipcfg.RouteData{&host.route}); err != nil &&
			!errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return fmt.Errorf("keeping %s outside the tunnel: %w", host.route.Destination.Addr(), err)
		}
	}
	rememberKept(kept)
	var routes4, routes6 []*winipcfg.RouteData
	for _, route := range cfg.Routes {
		entry := &winipcfg.RouteData{Destination: route.Masked(), Metric: 0}
		if route.Addr().Is4() {
			entry.NextHop = netip.IPv4Unspecified()
			routes4 = append(routes4, entry)
		} else {
			entry.NextHop = netip.IPv6Unspecified()
			routes6 = append(routes6, entry)
		}
	}

	if address4.IsValid() || len(routes4) > 0 {
		if err := setRoutes(luid, windows.AF_INET, routes4); err != nil {
			return err
		}
		if address4.IsValid() {
			if err := setAddresses(luid, windows.AF_INET, address4); err != nil {
				return err
			}
		}
		if err := setInterface(luid, windows.AF_INET, cfg.MTU, all4); err != nil {
			return err
		}
		if err := setDNS(luid, windows.AF_INET, ofFamily(cfg.DNS, true)); err != nil {
			return err
		}
	}
	if address6.IsValid() || len(routes6) > 0 {
		if err := setRoutes(luid, windows.AF_INET6, routes6); err != nil {
			return err
		}
		if address6.IsValid() {
			if err := setAddresses(luid, windows.AF_INET6, address6); err != nil {
				return err
			}
		}
		if err := setInterface(luid, windows.AF_INET6, cfg.MTU, all6); err != nil {
			return err
		}
		if err := setDNS(luid, windows.AF_INET6, ofFamily(cfg.DNS, false)); err != nil {
			return err
		}
	}
	return nil
}

// hostRoute is the route of one address that keeps an address outside the
// tunnel, on the interface that carried it without the tunnel.
type hostRoute struct {
	iface winipcfg.LUID
	route winipcfg.RouteData
}

// keptOutside is what configure made, or found there and right, to keep
// the hub outside the tunnel. It is remembered, and reset takes exactly
// these off: asked again when the tunnel goes down, the table of routes
// gives one of these as the way (a route of one address is the longest
// network), and nothing would be taken off.
var keptOutside struct {
	sync.Mutex
	routes []hostRoute
}

// waysOutside is, for each address of outside that a route to everything
// of its family would send into the tunnel, the route of one address that
// keeps it where it was (see hostToKeep). Without a route to everything
// of the family there is nothing to keep.
func waysOutside(luid winipcfg.LUID, outside []netip.Addr, all4, all6 bool) ([]hostRoute, error) {
	var kept []hostRoute
	for _, ipv4 := range []bool{true, false} {
		if !(all4 && ipv4 || all6 && !ipv4) {
			continue
		}
		var family winipcfg.AddressFamily = windows.AF_INET6
		if ipv4 {
			family = windows.AF_INET
		}
		table, err := winipcfg.GetIPForwardTable2(family)
		if err != nil {
			return nil, fmt.Errorf("reading the routes of the machine: %w", err)
		}
		forwardings := make([]forward, 0, len(table))
		for i := range table {
			forwardings = append(forwardings, forward{
				to: table[i].DestinationPrefix.Prefix(), next: table[i].NextHop.Addr(),
				iface: uint64(table[i].InterfaceLUID), metric: table[i].Metric})
		}
		for _, addr := range ofFamily(outside, ipv4) {
			host, needed, err := hostToKeep(forwardings, uint64(luid), addr)
			if err != nil {
				return nil, fmt.Errorf("keeping %s outside the tunnel: %w", addr, err)
			}
			if !needed {
				continue
			}
			kept = append(kept, hostRoute{
				iface: winipcfg.LUID(host.iface),
				route: winipcfg.RouteData{Destination: host.to, NextHop: host.next},
			})
		}
	}
	return kept, nil
}

// rememberKept makes routes what the next reset takes off. It is called
// once they are made, and only then: what was not made is not there.
func rememberKept(routes []hostRoute) {
	keptOutside.Lock()
	keptOutside.routes = routes
	keptOutside.Unlock()
}

// takeKept takes off what was made to keep the hub outside the tunnel, and
// forgets it. One that is gone already is no failure.
func takeKept() error {
	keptOutside.Lock()
	kept := keptOutside.routes
	keptOutside.routes = nil
	keptOutside.Unlock()
	var errs []error
	for _, host := range kept {
		err := host.iface.DeleteRoute(host.route.Destination, host.route.NextHop)
		if err != nil && !isGone(err) && !errors.Is(err, windows.ERROR_NOT_FOUND) {
			errs = append(errs, fmt.Errorf("taking the route to %s off %d: %w",
				host.route.Destination.Addr(), host.iface, err))
		}
	}
	return errors.Join(errs...)
}

// setRoutes makes routes the routes of the interface for one family: what
// was there is replaced.
func setRoutes(luid winipcfg.LUID, family winipcfg.AddressFamily,
	routes []*winipcfg.RouteData) error {
	if len(routes) == 0 {
		return nil
	}
	if err := luid.SetRoutesForFamily(family, routes); err != nil {
		return fmt.Errorf("setting the routes: %w", err)
	}
	return nil
}

// setAddresses gives the interface its address without changing any other adapter.
func setAddresses(luid winipcfg.LUID, family winipcfg.AddressFamily,
	address netip.Prefix) error {
	err := luid.SetIPAddressesForFamily(family, []netip.Prefix{address})
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return fmt.Errorf("the address %s is already in use; "+
			"give tuntap another address in config.json: %w", address.Addr(), err)
	}
	if err != nil {
		return fmt.Errorf("setting the address %s: %w", address.Addr(), err)
	}
	return nil
}

// setInterface sets the MTU, and turns off what Windows does on a network
// by itself and a tunnel does not need: router discovery, duplicate
// address detection and the configuration by DHCP. With a route to
// everything on the adapter (preferred), the metric of the adapter is the
// smallest (M6).
func setInterface(luid winipcfg.LUID, family winipcfg.AddressFamily,
	mtu uint32, preferred bool) error {
	ipif, err := luid.IPInterface(family)
	if err != nil {
		return err
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	ipif.NLMTU = mtu
	ipif.UseAutomaticMetric = !preferred
	if preferred {
		ipif.Metric = preferredMetric
	}
	if err := ipif.Set(); err != nil {
		return fmt.Errorf("setting the MTU and the metric: %w", err)
	}
	return nil
}

// setDNS gives the adapter its DNS servers (M6). With none, it has none:
// what an earlier tunnel left is not kept.
func setDNS(luid winipcfg.LUID, family winipcfg.AddressFamily, servers []netip.Addr) error {
	if len(servers) == 0 {
		// The adapter keeps its DNS servers while it is away, as Windows
		// keeps them by adapter. One that is there already is no failure.
		if err := luid.FlushDNS(family); err != nil && !isGone(err) {
			return fmt.Errorf("taking the DNS servers of the adapter off: %w", err)
		}
		return nil
	}
	if err := luid.SetDNS(family, servers, nil); err != nil {
		return fmt.Errorf("setting the DNS servers of the adapter: %w", err)
	}
	return nil
}

// reset takes the address, the routes and the DNS servers of the adapter
// off, and the routes that kept the hub outside the tunnel. The adapter
// goes away right after. What matters is that nothing is left, and not
// that every single entry answered when it was taken off.
func reset(dev tun.Device, cfg Config) error {
	luid, err := luidOf(dev)
	if err != nil {
		return err
	}
	named := func(what string, err error) error {
		if err == nil {
			return nil
		}
		return fmt.Errorf("%s: %w", what, err)
	}
	return errors.Join(
		named("taking the IPv4 routes off",
			flushRoutes(luid, windows.AF_INET)),
		named("taking the IPv6 routes off",
			flushRoutes(luid, windows.AF_INET6)),
		named("taking the addresses off",
			luid.FlushIPAddresses(windows.AF_UNSPEC)),
		named("taking the DNS servers of IPv4 off",
			flushDNS(luid, windows.AF_INET)),
		named("taking the DNS servers of IPv6 off",
			flushDNS(luid, windows.AF_INET6)),
		named("taking the routes off that kept the hub outside the tunnel",
			takeKept()),
	)
}

// flushDNS takes the DNS servers of a family off the adapter. An adapter
// that never had any has nothing to take off, and Windows says "not
// found": that is no failure, as in setDNS. (Found on the test pair on
// 2026-12-13: the first "down" of an adapter without DNS servers answered
// that error.)
func flushDNS(luid winipcfg.LUID, family winipcfg.AddressFamily) error {
	err := luid.FlushDNS(family)
	if isGone(err) {
		return nil
	}
	return err
}

// flushRoutes takes every route of the interface off.
//
// Windows makes routes of its own next to ours: for the address, and for
// the broadcast of our route. When a route goes, Windows takes the routes
// that depend on it with it. So "not found" for one of them is no
// failure. It is one only when something is left: then the second try
// says so too.
func flushRoutes(luid winipcfg.LUID, family winipcfg.AddressFamily) error {
	err := luid.FlushRoutes(family)
	if err == nil || !isGone(err) {
		return err
	}
	return luid.FlushRoutes(family)
}

// isGone says whether err means that something was not there any more.
func isGone(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

// TunnelID is the Windows ID of the adapter of dev: what the network lock
// knows the tunnel by. 0 when dev is no Wintun adapter.
func TunnelID(dev tun.Device) uint64 {
	luid, err := luidOf(dev)
	if err != nil {
		return 0
	}
	return uint64(luid)
}

// luidOf returns the Windows ID of the adapter of dev.
func luidOf(dev tun.Device) (winipcfg.LUID, error) {
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		return 0, fmt.Errorf("%T is not a Wintun adapter", dev)
	}
	return winipcfg.LUID(native.LUID()), nil
}

// routes6 is the routes of IPv6 of the machine, as Windows has them, each
// with whether its interface is up.
func routes6() ([]route6, error) {
	table, err := winipcfg.GetIPForwardTable2(windows.AF_INET6)
	if err != nil {
		return nil, fmt.Errorf("reading the routes of the machine: %w", err)
	}
	up := map[winipcfg.LUID]bool{}
	routes := make([]route6, 0, len(table))
	for i := range table {
		luid := table[i].InterfaceLUID
		isUp, asked := up[luid]
		if !asked {
			iface, err := luid.Interface()
			isUp = err == nil && iface.OperStatus == winipcfg.IfOperStatusUp
			up[luid] = isUp
		}
		routes = append(routes, route6{to: table[i].DestinationPrefix.Prefix(),
			loopback: table[i].Loopback, up: isUp})
	}
	return routes, nil
}
