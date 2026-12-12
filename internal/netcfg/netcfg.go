package netcfg

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Config is what goes on the adapter.
type Config struct {
	// Address is the address of this machine in the tunnel. Its length
	// is 32 for IPv4 and 128 for IPv6: it is one address and not a
	// network.
	Address netip.Prefix
	// SecondAddress is the second address of this machine in the tunnel,
	// when it has two: one address of the other family than Address
	// (R6-02). It is not valid when the machine has one address.
	SecondAddress netip.Prefix
	// Routes are the networks whose traffic goes into the tunnel.
	Routes []netip.Prefix
	// MTU is the largest packet of the adapter.
	MTU uint32
	// DNS are the DNS servers that the adapter uses (M6). Each is
	// reached through the tunnel: a route has it. With none, the adapter
	// has none, whatever it had before.
	DNS []netip.Addr
	// Outside are addresses that stay outside the tunnel although a
	// route to everything in Routes would send them into it (M6): the
	// hub, which the tunnel itself is made to. Each gets a route of one
	// address, on the way it had without the tunnel, when that way was
	// the default route.
	Outside []netip.Addr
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

// ErrUnsupported says that this system sets no addresses and routes yet:
// it comes with M7 for macOS and M9 for Linux.
var ErrUnsupported = errors.New(
	"addresses and routes are not supported on this system yet")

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
// adapter dev, and the routes that kept the addresses of Outside where they
// were.
func (Configurer) Reset(dev tun.Device, cfg Config) error {
	return reset(dev, cfg)
}
