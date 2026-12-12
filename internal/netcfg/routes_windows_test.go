//go:build windows

package netcfg

import (
	"net"
	"net/netip"
	"slices"
	"testing"
)

// TestTheNetworksThisMachineIsInAreAmongItsRoutes: Windows has a route for
// each network of IPv6 that an interface of the machine is in, so what is
// read from its table has them: for each address of IPv6 of an interface
// that is up, other than of one link alone, its network. A machine
// without such an address shows nothing here.
func TestTheNetworksThisMachineIsInAreAmongItsRoutes(t *testing.T) {
	nets, err := Routes6()
	if err != nil {
		t.Fatalf("the routes of IPv6 of this machine: %v", err)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	looked := 0
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			network, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			a, ok := netip.AddrFromSlice(network.IP)
			ones, bits := network.Mask.Size()
			if !ok || !a.Is6() || a.Is4In6() || bits != 128 || ones == 0 || ones == 128 ||
				a.IsLinkLocalUnicast() || !a.IsGlobalUnicast() {
				continue
			}
			looked++
			if want := netip.PrefixFrom(a, ones).Masked(); !slices.Contains(nets, want) {
				t.Errorf("%s has the address %s in %v, and that network is not among the routes read: %v",
					iface.Name, a, want, nets)
			}
		}
	}
	t.Logf("RESULT: %d networks of IPv6 of the interfaces looked for among %d that the routes reach: %v",
		looked, len(nets), nets)
}
