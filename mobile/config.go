package mobile

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"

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

// configStore is what prepare needs of the state folder (state.Store).
type configStore interface {
	Dir() string
	Load() (state.Config, error)
	Save(state.Config) error
	SetUp(up bool) error
	SetKillSwitch(on bool) error
}

// prepare writes the first config.json when there is none, and says in it
// that the adapter is down and the kill switch off. On Android the app says
// what they are (link.go): the adapter is the app's, and the kill switch is
// a setting of Android, which may have changed since.
//
// A config.json that cannot be read is left as it is, and does not end the
// program: the engine says in its log and in its status what is wrong with
// the file, and the page says what to do. The adapter is made as that of a
// new installation then. No "up" gets through with such a file, so what the
// phone sends goes nowhere.
func prepare(store configStore) (state.Config, error) {
	_, err := os.Stat(filepath.Join(store.Dir(), state.ConfigFile))
	if errors.Is(err, fs.ErrNotExist) {
		if err := store.Save(firstConfig()); err != nil {
			return state.Config{}, err
		}
	}
	if _, err := store.Load(); err != nil {
		return firstConfig(), nil
	}
	if err := errors.Join(store.SetUp(false), store.SetKillSwitch(false)); err != nil {
		return state.Config{}, err
	}
	return store.Load()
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
