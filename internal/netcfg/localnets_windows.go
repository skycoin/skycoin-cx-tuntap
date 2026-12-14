//go:build windows

package netcfg

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// LocalRoutes keeps the routes of the local networks on the adapter while
// the traffic of the machine is captured (M-Fixing, part 5, section 2.4):
// one for each network that the machine is in by a card that is up, of
// the families that capture takes, with the metric 0 — and under capture
// the adapter itself has the metric 1 (M6, the preferred metric), so that
// the way of the adapter is smaller than the way of the card. They are
// made again when Windows says that an address, a route or an interface
// changed: a machine that goes to another network is followed, and a
// network that is gone is taken off. Exactly those that were made are
// taken off at Close ("capture off", "down", the stop of the server).
//
// What cannot be made is said to whenError, and the capture stays as it
// is: the network lock stops the local network then.
type LocalRoutes struct {
	tunnel uint64

	mu   sync.Mutex
	made map[netip.Prefix]bool
	all4 bool
	all6 bool
	err  func(error)

	stale     atomic.Bool
	once      sync.Once
	onceErr   error
	routeCb   *winipcfg.RouteChangeCallback
	addressCb *winipcfg.UnicastAddressChangeCallback
	ifaceCb   *winipcfg.InterfaceChangeCallback
	signals   chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

// NewLocalRoutes makes what keeps the routes of the local networks for the
// adapter tunnel, as TunnelID gives it.
func NewLocalRoutes(tunnel uint64) LocalRouter {
	return &LocalRoutes{tunnel: tunnel, signals: make(chan struct{}, 1)}
}

// Start makes the routes of the local networks now, and makes them anew
// when Windows says that the table changed, until Close. LocalRouter is
// what the engine takes.
func (l *LocalRoutes) Start(all4, all6 bool, whenError func(error)) error {
	l.mu.Lock()
	l.made, l.all4, l.all6, l.err = map[netip.Prefix]bool{}, all4, all6, whenError
	l.mu.Unlock()
	l.refresh()
	l.ctx, l.cancel = context.WithCancel(context.Background())
	l.done = make(chan struct{})
	go l.watch()
	return nil
}

// watch makes the routes anew when Windows says that the table changed.
// Windows says so in bursts; the table is read once it has settled. The
// goroutine ends at Close (rule C3).
func (l *LocalRoutes) watch() {
	defer close(l.done)
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-l.signals:
		}
		select {
		case <-l.ctx.Done():
			return
		case <-time.After(localSettle):
		}
		l.refresh()
	}
}

// localSettle is how long the changes of the table are waited for before
// the routes are made again: Windows says that the table changed several
// times for one change of a network.
const localSettle = time.Second

// changed says that the table is not what the routes were made of.
func (l *LocalRoutes) changed() {
	l.stale.Store(true)
	select {
	case l.signals <- struct{}{}:
	default:
	}
}

// watchOnce asks Windows, once, to say when the table changed. It is
// asked at Start: a LocalRoutes that makes nothing says nothing.
func (l *LocalRoutes) watchWindows() error {
	l.once.Do(func() {
		changed := func() { l.changed() }
		routes, err := winipcfg.RegisterRouteChangeCallback(
			func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { changed() })
		if err != nil {
			l.onceErr = fmt.Errorf("asking Windows to say when a route changes: %w", err)
			return
		}
		l.routeCb = routes
		addresses, err := winipcfg.RegisterUnicastAddressChangeCallback(
			func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) { changed() })
		if err != nil {
			l.onceErr = fmt.Errorf("asking Windows to say when an address changes: %w", err)
			return
		}
		l.addressCb = addresses
		ifaces, err := winipcfg.RegisterInterfaceChangeCallback(
			func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { changed() })
		if err != nil {
			l.onceErr = fmt.Errorf("asking Windows to say when an interface changes: %w", err)
			return
		}
		l.ifaceCb = ifaces
	})
	return l.onceErr
}

// refresh makes what is wanted of the routes: what is wanted and is not
// on the adapter is made, what was made and is wanted no more is taken
// off, and what was made is remembered, so that exactly those are taken
// off at Close. What cannot be made is said to whenError, and the rest is
// as it is.
func (l *LocalRoutes) refresh() {
	if err := l.watchWindows(); err != nil {
		l.fail(err)
	}
	rows, err := unicastRows()
	if err != nil {
		l.fail(fmt.Errorf("reading the addresses of the machine: %w", err))
		return
	}
	l.mu.Lock()
	all4, all6 := l.all4, l.all6
	wanted := localNetworks(rows, l.tunnel, all4, all6)
	luid := winipcfg.LUID(l.tunnel)
	said := false
	// What is wanted and is not there is made.
	for _, n := range wanted {
		if l.made[n] {
			continue
		}
		hop := netip.IPv6Unspecified()
		if n.Addr().Is4() {
			hop = netip.IPv4Unspecified()
		}
		if err := luid.AddRoute(n, hop, 0); err != nil {
			if !said {
				l.fail(fmt.Errorf("the route of the local network %s could not be made: %w. "+
					"The capture stays on, and the network lock stops the local network", n, err))
				said = true
			}
			continue
		}
		l.made[n] = true
	}
	// What was made and is wanted no more goes.
	for n := range l.made {
		if localNetworksContains(wanted, n) {
			continue
		}
		hop := netip.IPv6Unspecified()
		if n.Addr().Is4() {
			hop = netip.IPv4Unspecified()
		}
		if err := luid.DeleteRoute(n, hop); err != nil && !isGone(err) {
			if !said {
				l.fail(fmt.Errorf("the route of the local network %s could not be taken off: %w", n, err))
				said = true
			}
			continue
		}
		delete(l.made, n)
	}
	l.mu.Unlock()
}

// fail says what went wrong to whenError, once for each refresh that went
// wrong, and in the log of the server by it.
func (l *LocalRoutes) fail(err error) {
	l.mu.Lock()
	said := l.err
	l.mu.Unlock()
	if said != nil {
		said(err)
	}
}

// Close takes the routes that were made off, and ends the making anew.
func (l *LocalRoutes) Close() {
	if l.cancel != nil {
		l.cancel()
		if l.done != nil {
			<-l.done
		}
	}
	l.mu.Lock()
	luid := winipcfg.LUID(l.tunnel)
	for n := range l.made {
		hop := netip.IPv6Unspecified()
		if n.Addr().Is4() {
			hop = netip.IPv4Unspecified()
		}
		// What does not go here is not said anywhere: the capture is
		// over, and the routes of the adapter go with it at "down" in any
		// case. What is on it still goes with the flush of the routes.
		_ = luid.DeleteRoute(n, hop)
		delete(l.made, n)
	}
	l.mu.Unlock()
	if l.routeCb != nil {
		_ = l.routeCb.Unregister()
	}
	if l.addressCb != nil {
		_ = l.addressCb.Unregister()
	}
	if l.ifaceCb != nil {
		_ = l.ifaceCb.Unregister()
	}
	l.routeCb, l.addressCb, l.ifaceCb = nil, nil, nil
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

// localNetworksContains says whether nets has p.
func localNetworksContains(nets []netip.Prefix, p netip.Prefix) bool {
	for _, one := range nets {
		if one == p {
			return true
		}
	}
	return false
}
