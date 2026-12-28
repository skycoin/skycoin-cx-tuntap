package netcfg

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Config is what goes on the adapter.
type Config struct {
	// Address is the address of this machine on the adapter. Its length
	// is 32 for IPv4 and 128 for IPv6: it is one address and not a
	// network.
	Address netip.Prefix
	// SecondAddress is the second address of this machine on the adapter,
	// when it has two: one address of the other family than Address
	// (R6-02). It is not valid when the machine has one address.
	SecondAddress netip.Prefix
	// Routes are the networks whose traffic goes into the adapter.
	Routes []netip.Prefix
	// MTU is the largest packet of the adapter.
	MTU uint32
	// DNS are the DNS servers that the adapter uses (M6). Each is
	// reached through the adapter: a route has it. With none, the
	// adapter has none, whatever it had before.
	DNS []netip.Addr
}

// ByFamily is the addresses of cfg by their family: the one of IPv4 and
// the one of IPv6. Each is not valid when cfg has none of that family.
func (cfg Config) ByFamily() (address4, address6 netip.Prefix) {
	for _, address := range []netip.Prefix{cfg.Address, cfg.SecondAddress} {
		switch {
		case !address.IsValid():
		case address.Addr().Is4():
			address4 = address
		default:
			address6 = address
		}
	}
	return address4, address6
}

// onAdapter is what the configuration of the adapter asks of the system, for
// one family of addresses at a time: IPv4, or IPv6.
type onAdapter interface {
	// SetRoutes makes routes the routes of the family: what was there is
	// replaced, and with none the family has none.
	SetRoutes(ipv4 bool, routes []netip.Prefix) error
	// SetAddress gives the adapter its address of the family.
	SetAddress(ipv4 bool, address netip.Prefix) error
	// SetInterface sets the MTU. preferred says that the adapter comes
	// before every other network of the machine.
	SetInterface(ipv4 bool, mtu uint32, preferred bool) error
	// SetDNS gives the adapter its DNS servers: with none it has none.
	SetDNS(ipv4 bool, servers []netip.Addr) error
}

// setFamilies sets the routes, the address, the MTU and the DNS servers of
// each family that cfg has an address or a route of. On Windows the routes
// come first, as WireGuard for Windows does it (routesFirst); on macOS the
// address comes first, for a route is made through an address.
//
// The family of each address is set: a machine with two addresses, one of
// IPv4 and one of IPv6, gets both (R6-02). A family with an address and no
// route has no route after it: a route to everything that was there goes,
// also when cfg is the way back to what the adapter had before it
// (R-Fixing-08).
func setFamilies(on onAdapter, cfg Config) error {
	address4, address6 := cfg.ByFamily()
	all4, all6 := routesAll(cfg.Routes)
	for _, family := range []struct {
		ipv4    bool
		address netip.Prefix
		all     bool
	}{{true, address4, all4}, {false, address6, all6}} {
		var routes []netip.Prefix
		for _, route := range cfg.Routes {
			if route.Addr().Is4() == family.ipv4 {
				routes = append(routes, route.Masked())
			}
		}
		if !family.address.IsValid() && len(routes) == 0 {
			continue
		}
		var err error
		if routesFirst {
			err = on.SetRoutes(family.ipv4, routes)
			if err == nil && family.address.IsValid() {
				err = on.SetAddress(family.ipv4, family.address)
			}
		} else {
			if family.address.IsValid() {
				err = on.SetAddress(family.ipv4, family.address)
			}
			if err == nil {
				err = on.SetRoutes(family.ipv4, routes)
			}
		}
		if err != nil {
			return err
		}
		if err := on.SetInterface(family.ipv4, cfg.MTU, family.all); err != nil {
			return err
		}
		if err := on.SetDNS(family.ipv4, ofFamily(cfg.DNS, family.ipv4)); err != nil {
			return err
		}
	}
	return nil
}

// routesFirst (netcfg_*.go) says whether the routes are set before the
// address of their family, or after it: before, on Windows, as WireGuard
// for Windows does it; after, on macOS and Linux, where a route takes an
// address of the interface.

// ErrUnsupported says that this program sets no addresses and routes on this
// system: on Android the app does (package mobile).
var ErrUnsupported = errors.New(
	"addresses and routes are not set by this program on this system")

// Configurer applies and resets the network configuration of the adapter
// (playbook, section 5.3). The zero value is ready.
type Configurer struct{}

// Apply sets the address, the routes, the DNS servers and the MTU of cfg on
// the adapter dev.
// Right after a boot, Windows needs a few seconds before the new adapter
// takes them: Apply tries again until then (see bootRetry), and ends at
// once when ctx ends.
func (Configurer) Apply(ctx context.Context, dev tun.Device,
	cfg Config) error {
	return apply(ctx, dev, cfg)
}

// bootRetry runs op again while it fails with notReady, as a new adapter
// does for some seconds after a boot: until then Windows answers "not
// found". It tries tries times in all, wait apart.
//
// When ctx ends, it ends at once: a "down" or the stop of the server
// must not wait for it. The error then says both what op gave and that
// ctx ended.
func bootRetry(ctx context.Context, tries int, wait time.Duration,
	notReady error, op func() error) error {
	var last error
	for try := 1; ; try++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		last = op()
		if last == nil || !errors.Is(last, notReady) || try == tries {
			return last
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(last, ctx.Err())
		case <-timer.C:
		}
	}
}

// Reset takes the address, the routes and the DNS servers of cfg off the
// adapter dev.
func (Configurer) Reset(dev tun.Device, cfg Config) error {
	return reset(dev, cfg)
}

// Gone takes away what an adapter leaves in the system when it goes, or
// went, without Reset: on macOS the DNS servers, which are of the machine
// and not of the adapter, and on Linux the rule of its routes too. dev is the adapter that is gone, or nil for one
// of a server before this one. On Windows everything goes with the adapter.
func (Configurer) Gone(dev tun.Device) error { return gone(dev) }
