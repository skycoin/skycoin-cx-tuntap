package netcfg

import (
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

// Config is what goes on the adapter.
type Config struct {
	// Address is the address of this machine in the tunnel. Its length
	// is 32 for IPv4 and 128 for IPv6: it is one address and not a
	// network.
	Address netip.Prefix
	// Routes are the networks whose traffic goes into the tunnel.
	Routes []netip.Prefix
	// MTU is the largest packet of the adapter.
	MTU uint32
}

// ErrUnsupported says that this system sets no addresses and routes yet:
// it comes with M7 for macOS and M9 for Linux.
var ErrUnsupported = errors.New(
	"addresses and routes are not supported on this system yet")

// Configurer applies and resets the network configuration of the adapter
// (playbook, section 5.3). The zero value is ready.
type Configurer struct{}

// Apply sets the address, the routes and the MTU of cfg on the adapter dev.
// Right after a boot, Windows needs a few seconds before the new adapter
// takes them: Apply tries again until then.
func (Configurer) Apply(dev tun.Device, cfg Config) error {
	return apply(dev, cfg)
}

// Reset takes the address and the routes of cfg off the adapter dev.
func (Configurer) Reset(dev tun.Device, cfg Config) error {
	return reset(dev, cfg)
}
