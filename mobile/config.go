package mobile

import (
	"net/netip"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// firstConfig is the config of a new installation on Android. All traffic
// is captured from the first start, in both families, so that none of IPv6
// goes around the adapter; the names are asked at NamesAddresses; and
// decide.cx decides (firstInstances).
func firstConfig() state.Config {
	c := state.DefaultConfig()
	c.SecondAddress = netip.MustParseAddr("fd74:756e:7461:70::2")
	c.Routes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix(state.DefaultRoute),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("fd74:756e:7461:70::/64"),
	}
	c.DNS = NamesAddresses
	c.CX.Instances = firstInstances()
	c.Up = false
	return c
}

// settings is what the app makes the adapter with.
type settings struct {
	Addresses []netip.Prefix `json:"addresses"`
	Routes    []netip.Prefix `json:"routes"`
	Names     []netip.Addr   `json:"names"`
	MTU       int            `json:"mtu"`
}

func settingsOf(c state.Config) settings {
	s := settings{Routes: c.Routes, Names: c.Servers(), MTU: c.MTU}
	for _, a := range c.Addresses() {
		s.Addresses = append(s.Addresses, netip.PrefixFrom(a, a.BitLen()))
	}
	return s
}

// sameRoutes says whether the adapter that the app made has what cfg asks
// for. Android changes no route of an adapter that is there.
func (s settings) sameRoutes(cfg netcfg.Config) bool {
	has := make(map[netip.Prefix]bool, len(s.Routes))
	for _, r := range s.Routes {
		has[r.Masked()] = true
	}
	for _, r := range cfg.Routes {
		if !has[r.Masked()] {
			return false
		}
	}
	return len(cfg.Routes) == len(s.Routes)
}
