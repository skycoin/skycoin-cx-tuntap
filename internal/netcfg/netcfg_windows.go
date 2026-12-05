//go:build windows

package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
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

func apply(dev tun.Device, cfg Config) error {
	luid, err := luidOf(dev)
	if err != nil {
		return err
	}
	var last error
	for try := 1; ; try++ {
		last = configure(luid, cfg)
		if last == nil {
			return nil
		}
		if !errors.Is(last, windows.ERROR_NOT_FOUND) || try == bootTries {
			break
		}
		time.Sleep(bootWait)
	}
	return fmt.Errorf(
		"setting the address and the routes of the adapter: %w", last)
}

// configure sets the routes, the address and the MTU of each address
// family that cfg has something for. The routes come first, as WireGuard
// for Windows does it.
func configure(luid winipcfg.LUID, cfg Config) error {
	ipv4 := cfg.Address.Addr().Is4()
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

	if ipv4 || len(routes4) > 0 {
		if err := setRoutes(luid, windows.AF_INET, routes4); err != nil {
			return err
		}
		if ipv4 {
			if err := setAddresses(luid, windows.AF_INET, cfg.Address); err != nil {
				return err
			}
		}
		if err := setInterface(luid, windows.AF_INET, cfg.MTU); err != nil {
			return err
		}
	}
	if !ipv4 || len(routes6) > 0 {
		if err := setRoutes(luid, windows.AF_INET6, routes6); err != nil {
			return err
		}
		if !ipv4 {
			if err := setAddresses(luid, windows.AF_INET6, cfg.Address); err != nil {
				return err
			}
		}
		if err := setInterface(luid, windows.AF_INET6, cfg.MTU); err != nil {
			return err
		}
	}
	return nil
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
// address detection and the configuration by DHCP.
func setInterface(luid winipcfg.LUID, family winipcfg.AddressFamily,
	mtu uint32) error {
	ipif, err := luid.IPInterface(family)
	if err != nil {
		return err
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	ipif.NLMTU = mtu
	if err := ipif.Set(); err != nil {
		return fmt.Errorf("setting the MTU: %w", err)
	}
	return nil
}

func reset(dev tun.Device, _ Config) error {
	luid, err := luidOf(dev)
	if err != nil {
		return err
	}
	return errors.Join(
		luid.FlushRoutes(windows.AF_INET),
		luid.FlushRoutes(windows.AF_INET6),
		luid.FlushIPAddresses(windows.AF_UNSPEC),
	)
}

// luidOf returns the Windows ID of the adapter of dev.
func luidOf(dev tun.Device) (winipcfg.LUID, error) {
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		return 0, fmt.Errorf("%T is not a Wintun adapter", dev)
	}
	return winipcfg.LUID(native.LUID()), nil
}
