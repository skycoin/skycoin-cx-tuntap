//go:build windows

package netcfg

import (
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg/winipcfg"
)

// NewLocalRoutes makes what keeps the routes of the local networks for the
// adapter tunnel, as TunnelID gives it. The routes have the metric 0, and
// under capture the adapter itself has the metric 1 (M6, the preferred
// metric), so that the way of the adapter is smaller than the way of the
// card.
func NewLocalRoutes(tunnel uint64) LocalRouter {
	return newLocalRoutes(windowsRoutes{winipcfg.LUID(tunnel)}, tunnel)
}

// windowsRoutes is the table of Windows, and the routes of the adapter with
// the LUID in it (routeTable).
type windowsRoutes struct{ luid winipcfg.LUID }

// Rows reads the addresses of the machine.
func (w windowsRoutes) Rows() ([]LocalNetRow, error) { return unicastRows() }

// Has says whether the route to n is on the adapter. "Not found" is the one
// answer that says it is not; every other error says nothing of the route.
func (w windowsRoutes) Has(n netip.Prefix) (bool, error) {
	_, err := w.luid.Route(n, nowhere(n))
	switch {
	case err == nil:
		return true, nil
	case isGone(err):
		return false, nil
	}
	return false, err
}

// Add makes the route to n on the adapter.
func (w windowsRoutes) Add(n netip.Prefix) error {
	return w.luid.AddRoute(n, nowhere(n), 0)
}

// Delete takes the route to n off the adapter.
func (w windowsRoutes) Delete(n netip.Prefix) error {
	if err := w.luid.DeleteRoute(n, nowhere(n)); err != nil && !isGone(err) {
		return err
	}
	return nil
}

// nowhere is the next hop of a route whose network is on the adapter itself:
// none.
func nowhere(n netip.Prefix) netip.Addr {
	if n.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// Watch asks Windows to say when a route, an address or an interface
// changes. When it would not say one of them, it is asked for none.
func (w windowsRoutes) Watch(changed func()) (func() error, error) {
	var stops []func() error
	stop := func() error {
		var errs []error
		for _, one := range stops {
			errs = append(errs, one())
		}
		return errors.Join(errs...)
	}
	watched := func(what string, callback interface{ Unregister() error }, err error) error {
		if err != nil {
			return errors.Join(fmt.Errorf("asking Windows to say when %s changes: %w", what, err), stop())
		}
		stops = append(stops, func() error {
			if err := callback.Unregister(); err != nil {
				return fmt.Errorf("telling Windows not to say when %s changes: %w", what, err)
			}
			return nil
		})
		return nil
	}
	routes, err := winipcfg.RegisterRouteChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { changed() })
	if err := watched("a route", routes, err); err != nil {
		return nil, err
	}
	addresses, err := winipcfg.RegisterUnicastAddressChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) { changed() })
	if err := watched("an address", addresses, err); err != nil {
		return nil, err
	}
	ifaces, err := winipcfg.RegisterInterfaceChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { changed() })
	if err := watched("an interface", ifaces, err); err != nil {
		return nil, err
	}
	return stop, nil
}

// unicastRows reads the addresses of the machine, as LocalNetRow has
// them: the network of each address, the interface that holds it, whether
// that interface is up, and whether it is the loopback.
func unicastRows() ([]LocalNetRow, error) {
	var rows []LocalNetRow
	type asked struct{ up, loopback bool }
	ifaces := map[winipcfg.LUID]asked{}
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		table, err := winipcfg.GetUnicastIPAddressTable(family)
		if err != nil {
			return nil, err
		}
		for i := range table {
			row := &table[i]
			luid := row.InterfaceLUID
			state, known := ifaces[luid]
			if !known {
				iface, err := luid.Interface()
				state = asked{
					up:       err == nil && iface.OperStatus == winipcfg.IfOperStatusUp,
					loopback: err == nil && iface.Type == winipcfg.IfTypeSoftwareLoopback,
				}
				ifaces[luid] = state
			}
			addr := row.Address.Addr()
			rows = append(rows, LocalNetRow{
				Network:  netip.PrefixFrom(addr, int(row.OnLinkPrefixLength)).Masked(),
				Addr:     addr,
				Iface:    uint64(luid),
				Up:       state.up,
				Loopback: state.loopback,
			})
		}
	}
	return rows, nil
}
