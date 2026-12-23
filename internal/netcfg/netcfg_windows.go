//go:build windows

package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg/winipcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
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

// routesFirst: on Windows the routes are set before the address of their
// family, as WireGuard for Windows does it (netcfg.go).
const routesFirst = true

// preferredMetric is the metric of the adapter when a route to everything
// is on it (M6): smaller than that of any other network of the machine, so
// that Windows sends everything through the tunnel and asks its DNS servers
// first.
const preferredMetric = 1

// configure sets the routes, the address, the MTU and the DNS servers of
// each address family that cfg has something for (setFamilies).
func configure(luid winipcfg.LUID, cfg Config) error {
	return setFamilies(windowsAdapter{luid}, cfg)
}

// windowsAdapter is the adapter with the LUID in Windows (onAdapter).
type windowsAdapter struct{ luid winipcfg.LUID }

// familyOf is the family as Windows names it.
func familyOf(ipv4 bool) winipcfg.AddressFamily {
	if ipv4 {
		return windows.AF_INET
	}
	return windows.AF_INET6
}

// SetRoutes makes routes the routes of the interface for one family: what
// was there is replaced, and with none every route of the family goes.
func (w windowsAdapter) SetRoutes(ipv4 bool, routes []netip.Prefix) error {
	if len(routes) == 0 {
		if err := flushRoutes(w.luid, familyOf(ipv4)); err != nil {
			return fmt.Errorf("taking the routes off: %w", err)
		}
		return nil
	}
	entries := make([]*winipcfg.RouteData, 0, len(routes))
	for _, route := range routes {
		entries = append(entries, &winipcfg.RouteData{
			Destination: route, NextHop: nowhere(route), Metric: 0})
	}
	if err := w.luid.SetRoutesForFamily(familyOf(ipv4), entries); err != nil {
		return fmt.Errorf("setting the routes: %w", err)
	}
	return nil
}

// SetAddress gives the interface its address.
func (w windowsAdapter) SetAddress(ipv4 bool, address netip.Prefix) error {
	return setAddresses(w.luid, familyOf(ipv4), address)
}

// SetInterface sets the MTU and the metric.
func (w windowsAdapter) SetInterface(ipv4 bool, mtu uint32, preferred bool) error {
	return setInterface(w.luid, familyOf(ipv4), mtu, preferred)
}

// SetDNS gives the adapter its DNS servers.
func (w windowsAdapter) SetDNS(ipv4 bool, servers []netip.Addr) error {
	return setDNS(w.luid, familyOf(ipv4), servers)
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
// off. The adapter goes away right after. What matters is that nothing is left, and not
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

// gone has nothing to do: on Windows the DNS servers are of the adapter, and
// go with it.
func gone(tun.Device) error { return nil }
