//go:build windows

package netcfg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/wintuntest"
)

// TestAddressOfAnotherAdapter makes two Wintun adapters. The first gets
// the address, the route and the MTU; then the second asks for the same
// address. Windows refuses it, as it does for every adapter that asks for
// an address another one has (seen on Windows Server 2025). The test
// checks what R1-03 asks: the first adapter is as it was, and the error
// says why.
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

	const first, second = "tuntap-conflict-first", "tuntap-conflict-second"
	cfg := Config{
		Address: netip.MustParsePrefix("10.10.0.2/32"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")},
		MTU:     1420,
	}
	one := newTestAdapter(t, first, cfg.MTU)
	two := newTestAdapter(t, second, cfg.MTU)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var network Configurer

	if err := network.Apply(ctx, one, cfg); err != nil {
		t.Fatalf("setting the address on the first adapter: %v", err)
	}
	waitUntilPreferred(t, one, cfg.Address.Addr())
	before := configOf(t, first, one)
	t.Logf("the first adapter, before: %v", before)
	if before.mtu != cfg.MTU {
		t.Errorf("the first adapter has MTU %d after Apply set %d",
			before.mtu, cfg.MTU)
	}

	err := network.Apply(ctx, two, cfg)
	after := configOf(t, first, one)
	t.Logf("the first adapter, after the second asked: %v", after)
	if !slices.Equal(before.addresses, after.addresses) ||
		!slices.Equal(before.routes, after.routes) ||
		before.mtu != after.mtu {
		t.Errorf("the first adapter changed when the second asked for "+
			"its address.\nBefore: %v\nAfter:  %v", before, after)
	}

	// What the second adapter got: an error that says what to do, and
	// not the address.
	twoAfter := configOf(t, second, two)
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
}

// newTestAdapter makes a Wintun adapter, and takes it away when the test
// is over. device.Open is not used: it gives every adapter the same GUID,
// and these are two. They get the type that the adapter of the server
// has, so that they are found the same way.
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

// config is what an adapter has: its addresses, its routes and the MTU of
// its IP interface, which is the one that Apply sets. (The MTU of the
// link is 65535 for every Wintun adapter, and says nothing.)
type config struct {
	addresses []string
	routes    []string
	mtu       uint32
}

// configOf reads what the adapter name has now. The routes that Windows
// makes next to ours are in it too, like the ones for the address.
func configOf(t *testing.T, name string, dev tun.Device) config {
	t.Helper()
	luid, err := luidOf(dev)
	if err != nil {
		t.Fatal(err)
	}
	var c config
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("the adapter %q is not there: %v", name, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatalf("reading the addresses of the adapter %q: %v", name, err)
	}
	for _, addr := range addrs {
		c.addresses = append(c.addresses, addr.String())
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

// stateOf returns what Windows says about the address on the adapter:
// preferred, tentative, duplicate, deprecated or invalid (DadState of
// winipcfg).
func stateOf(t *testing.T, dev tun.Device, addr netip.Addr) winipcfg.DadState {
	t.Helper()
	luid, err := luidOf(dev)
	if err != nil {
		t.Fatal(err)
	}
	row, err := luid.IPAddress(addr)
	if err != nil {
		t.Fatalf("reading the state of the address %s: %v", addr, err)
	}
	return row.DadState
}

// waitUntilPreferred waits until Windows has made sure that the address
// of the adapter is nobody else's. The adapter has the address for real
// then, as another adapter has it when the server meets it.
func waitUntilPreferred(t *testing.T, dev tun.Device, addr netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		state := stateOf(t, dev, addr)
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
