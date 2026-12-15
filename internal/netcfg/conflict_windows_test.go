//go:build windows

package netcfg

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg/winipcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
	"github.com/skycoin/skycoin-cx-tuntap/internal/wintuntest"
)

// TestAddressOfAnotherAdapter makes two Wintun adapters. The first gets
// the address, the route and the MTU; then the second asks for the same
// address. Windows refuses it, as it does for every adapter that asks for
// an address another one has (seen on Windows Server 2025). The test
// checks what R1-03 asks: the first adapter is as it was, and the error
// says why.
//
// The first adapter is connected in one case. In the other it has no
// session, so it is not connected, as an adapter is whose process crashed
// or did not start yet; the address is on it all the same. That is the
// case in which the first version of the code took the address off the
// first adapter: Windows answered "already exists", and the code took the
// address off every adapter that was not connected, whoever it belonged
// to. The test says first that the adapter is not connected, from the
// table of Windows that the old code decided by.
//
// The test changes the machine, so it runs only with administrator
// rights and with TUNTAP_SERVICE_TEST in the environment:
//
//	set TUNTAP_SERVICE_TEST=1
//	go test -run TestAddressOfAnotherAdapter -v ./internal/netcfg
//
// No other adapter may have the address then: take the adapter of tuntap
// down.
func TestAddressOfAnotherAdapter(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: " +
			"it makes two adapters")
	}
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights")
	}
	wintuntest.BringDLL(t)

	cfg := Config{
		Address: netip.MustParsePrefix("10.10.0.2/32"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")},
		MTU:     1420,
	}
	for _, tt := range []struct {
		name string
		// connected: the first adapter has a session. Otherwise it has
		// none, and so is not connected.
		connected bool
	}{
		{name: "the first adapter is connected", connected: true},
		{name: "the first adapter is not connected, and has the address"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const first, second = "tuntap-conflict-first", "tuntap-conflict-second"
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			var network Configurer

			var one winipcfg.LUID
			if tt.connected {
				dev := newTestAdapter(t, first, cfg.MTU)
				one = luidOfAdapter(t, dev)
				if err := network.Apply(ctx, dev, cfg); err != nil {
					t.Fatalf("setting the address on the first adapter: %v", err)
				}
				waitUntilPreferred(t, one, cfg.Address.Addr())
			} else {
				one = newAdapterWithoutSession(t, first)
				if st := operStatusOf(t, one); st == winipcfg.IfOperStatusUp {
					t.Fatalf("the adapter without a session is connected "+
						"(OperStatus %d); the case needs one that is not", st)
				}
				// What Apply does. Apply takes the device of a session,
				// and this adapter has none, so configure gets the LUID.
				err := bootRetry(ctx, bootTries, bootWait, windows.ERROR_NOT_FOUND,
					func() error { return configure(one, cfg) })
				if err != nil {
					t.Fatalf("setting the address on the first adapter: %v", err)
				}
				waitUntilOnAdapter(t, one, cfg.Address)
			}
			before := configOf(t, one)
			t.Logf("the first adapter, before: %v (OperStatus %d)",
				before, operStatusOf(t, one))
			if before.mtu != cfg.MTU {
				t.Errorf("the first adapter has MTU %d after Apply set %d",
					before.mtu, cfg.MTU)
			}

			two := newTestAdapter(t, second, cfg.MTU)
			err := network.Apply(ctx, two, cfg)
			after := configOf(t, one)
			t.Logf("the first adapter, after the second asked: %v (OperStatus %d)",
				after, operStatusOf(t, one))
			if !slices.Equal(before.addresses, after.addresses) ||
				!slices.Equal(before.routes, after.routes) ||
				before.mtu != after.mtu {
				t.Errorf("the first adapter changed when the second asked for "+
					"its address.\nBefore: %v\nAfter:  %v", before, after)
			}
			if !slices.Contains(after.addresses, cfg.Address.String()) {
				t.Errorf("the first adapter lost the address %s when the second "+
					"asked for it", cfg.Address)
			}

			// What the second adapter got: an error that says what to do, and
			// not the address.
			twoAfter := configOf(t, luidOfAdapter(t, two))
			t.Logf("the second adapter, after it asked: %v", twoAfter)
			twoHas := slices.Contains(twoAfter.addresses, cfg.Address.String())
			switch {
			case err == nil && twoHas:
				t.Errorf("the second adapter got the address %s too, and nothing "+
					"refused it", cfg.Address)
			case err == nil:
				t.Errorf("the second adapter did not get the address, and Apply " +
					"gave no error")
			case twoHas:
				t.Errorf("the second adapter has the address %s, although Apply "+
					"gave an error: %v", cfg.Address, err)
			case !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) ||
				!strings.Contains(err.Error(), "already in use"):
				t.Errorf("the second adapter did not get the address, but the "+
					"error is not the one for an address in use: %v", err)
			default:
				t.Logf("RESULT: the second adapter did not get the address: %v", err)
			}
		})
	}
}

// newTestAdapter makes a Wintun adapter with a session, and takes it away
// when the test is over. device.Open is not used: it gives every adapter
// the same GUID, and these are two. They get the type that the adapter of
// the server has, so that they are found the same way.
func newTestAdapter(t *testing.T, name string, mtu uint32) tun.Device {
	t.Helper()
	tun.WintunTunnelType = "Tuntap"
	dev, err := tun.CreateTUN(name, int(mtu))
	if err != nil {
		t.Fatalf("making the adapter %q: %v", name, err)
	}
	t.Cleanup(func() {
		if err := dev.Close(); err != nil {
			t.Errorf("closing the adapter %q, which takes it away: %v",
				name, err)
		}
	})
	return dev
}

// newAdapterWithoutSession makes a Wintun adapter and starts no session
// on it. So it is not connected, as an adapter is whose process crashed or
// did not start yet, while an address stays on it. It is taken away when
// the test is over. It returns the LUID of the adapter.
func newAdapterWithoutSession(t *testing.T, name string) winipcfg.LUID {
	t.Helper()
	adapter, err := wintun.CreateAdapter(name, "Tuntap", nil)
	if err != nil {
		t.Fatalf("making the adapter %q: %v", name, err)
	}
	t.Cleanup(func() {
		if err := adapter.Close(); err != nil {
			t.Errorf("closing the adapter %q, which takes it away: %v",
				name, err)
		}
	})
	return winipcfg.LUID(adapter.LUID())
}

// luidOfAdapter returns the LUID of the adapter.
func luidOfAdapter(t *testing.T, dev tun.Device) winipcfg.LUID {
	t.Helper()
	luid, err := luidOf(dev)
	if err != nil {
		t.Fatal(err)
	}
	return luid
}

// config is what an adapter has: its addresses, its routes and the MTU of
// its IP interface, which is the one that Apply sets. (The MTU of the
// link is 65535 for every Wintun adapter, and says nothing.)
type config struct {
	addresses []string
	routes    []string
	mtu       uint32
}

// configOf reads what the adapter with the LUID has now. The addresses
// come from the table of unicast addresses of Windows: it has them also
// when the adapter is not connected. The routes that Windows makes next
// to ours are in it too, like the ones for the address.
func configOf(t *testing.T, luid winipcfg.LUID) config {
	t.Helper()
	var c config
	for _, family := range []winipcfg.AddressFamily{
		windows.AF_INET, windows.AF_INET6} {
		rows, err := winipcfg.GetUnicastIPAddressTable(family)
		if err != nil {
			t.Fatalf("reading the addresses: %v", err)
		}
		for _, row := range rows {
			if row.InterfaceLUID == luid {
				c.addresses = append(c.addresses, netip.PrefixFrom(
					row.Address.Addr(), int(row.OnLinkPrefixLength)).String())
			}
		}
	}
	slices.Sort(c.addresses)
	// Zero when the adapter has no IP interface for IPv4 now.
	if ipif, err := luid.IPInterface(windows.AF_INET); err == nil {
		c.mtu = ipif.NLMTU
	}
	for _, family := range []winipcfg.AddressFamily{
		windows.AF_INET, windows.AF_INET6} {
		table, err := winipcfg.GetIPForwardTable2(family)
		if err != nil {
			t.Fatalf("reading the routes: %v", err)
		}
		for _, row := range table {
			if row.InterfaceLUID == luid {
				c.routes = append(c.routes,
					row.DestinationPrefix.Prefix().String())
			}
		}
	}
	slices.Sort(c.routes)
	return c
}

// operStatusOf returns what Windows says of the connection of the adapter
// with the LUID. It comes from the table of adapters that the first
// version of the code decided by which adapters to take an address off.
func operStatusOf(t *testing.T, luid winipcfg.LUID) winipcfg.IfOperStatus {
	t.Helper()
	interfaces, err := winipcfg.GetAdaptersAddresses(windows.AF_INET,
		winipcfg.GAAFlagDefault)
	if err != nil {
		t.Fatalf("reading the table of adapters: %v", err)
	}
	for _, iface := range interfaces {
		if iface.LUID == luid {
			return iface.OperStatus
		}
	}
	t.Fatalf("the adapter with the LUID %d is not in the table of adapters",
		uint64(luid))
	return 0
}

// stateOf returns what Windows says about the address on the adapter:
// preferred, tentative, duplicate, deprecated or invalid (DadState of
// winipcfg).
func stateOf(t *testing.T, luid winipcfg.LUID, addr netip.Addr) winipcfg.DadState {
	t.Helper()
	row, err := luid.IPAddress(addr)
	if err != nil {
		t.Fatalf("reading the state of the address %s: %v", addr, err)
	}
	return row.DadState
}

// waitUntilPreferred waits until Windows has made sure that the address
// of the adapter is nobody else's. The adapter has the address for real
// then, as another adapter has it when the server meets it.
func waitUntilPreferred(t *testing.T, luid winipcfg.LUID, addr netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		state := stateOf(t, luid, addr)
		if state == winipcfg.DadStatePreferred {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the address %s is not preferred after ten seconds, "+
				"but %d", addr, state)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitUntilOnAdapter waits until the address is in the table of unicast
// addresses of Windows, as one of the adapter with the LUID.
func waitUntilOnAdapter(t *testing.T, luid winipcfg.LUID, address netip.Prefix) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if slices.Contains(configOf(t, luid).addresses, address.String()) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the address %s is not on the adapter after ten seconds", address)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
