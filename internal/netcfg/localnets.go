package netcfg

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// The routes of the local networks under capture (M-Fixing, part 5,
// section 2.4): what a program of the machine sends to a network that it
// is in itself goes into the adapter, so that the lists and the program
// that decides decide of it, and the stack sends it on by the card. The
// choice of the networks and the keeping of the routes are here, without
// Windows, so that a test can follow them; what Windows is asked is in
// localnets_windows.go (routeTable, rule C1).

// LocalNetRow is one address of the machine, as a table of them has it:
// the network of the address, the interface that holds it, whether that
// interface is up, and whether it is the loopback.
type LocalNetRow struct {
	Network  netip.Prefix
	Addr     netip.Addr
	Iface    uint64
	Up       bool
	Loopback bool
}

// localNetworks keeps the networks that the machine is in by a card, for
// the families that capture takes (all4 for 0.0.0.0/0, all6 for ::/0 in
// "routes"): of the addresses of a card that is up, not the adapter
// (iface tunnel), not the loopback, not a link-local one, one network
// each. The network is the one of the address, as the card has it.
func localNetworks(rows []LocalNetRow, tunnel uint64, all4, all6 bool) []netip.Prefix {
	var nets []netip.Prefix
	for _, row := range rows {
		n := row.Network
		if !n.IsValid() || row.Iface == tunnel || !row.Up || row.Loopback {
			continue
		}
		a := row.Addr
		if a.IsValid() && a.IsLinkLocalUnicast() {
			continue
		}
		if a.Is4() != n.Addr().Is4() {
			continue
		}
		if a.Is4() && !all4 || a.Is6() && !all6 {
			continue
		}
		n = n.Masked()
		if !slices.Contains(nets, n) {
			nets = append(nets, n)
		}
	}
	slicesSortPrefixes(nets)
	return nets
}

// slicesSortPrefixes sorts the networks: of IPv4 before those of IPv6,
// by address and then by length, as the routes of the file are.
func slicesSortPrefixes(nets []netip.Prefix) {
	for i := 1; i < len(nets); i++ {
		for j := i; j > 0; j-- {
			a, b := nets[j-1], nets[j]
			if a.Addr().Is4() != b.Addr().Is4() {
				if a.Addr().Is4() {
					break
				}
				nets[j-1], nets[j] = b, a
				continue
			}
			if c := a.Addr().Compare(b.Addr()); c < 0 || (c == 0 && a.Bits() <= b.Bits()) {
				break
			}
			nets[j-1], nets[j] = b, a
		}
	}
}

// LocalRouter keeps the routes of the local networks on the adapter while
// the traffic of the machine is captured. The engine makes one for every
// adapter that comes up under capture, and closes it when the adapter
// goes.
type LocalRouter interface {
	// Start makes the routes now, and makes them anew while the machine
	// changes network, until Close. all4 and all6 say which families
	// capture takes. left is what the one before could not take off, as its
	// Close gave it: those routes are this one's from here on, and it takes
	// off what is not wanted of them. What cannot be made is said to
	// whenError, and the capture stays as it is: the network lock stops the
	// local network then. Close is asked also after a Start that failed.
	Start(all4, all6 bool, left []netip.Prefix, whenError func(error)) error
	// Close ends the making anew, and takes the routes that were made off.
	// It gives those that it could not take off, and what went wrong.
	Close() (left []netip.Prefix, err error)
}

// routeTable is what keeping the routes of the local networks asks of the
// system: the addresses of the machine, and the routes of one adapter.
type routeTable interface {
	// Rows reads the addresses of the machine.
	Rows() ([]LocalNetRow, error)
	// Has says whether the route to n is on the adapter. An error says that
	// it is not known, and not that the route is gone.
	Has(n netip.Prefix) (bool, error)
	// Add makes the route to n on the adapter.
	Add(n netip.Prefix) error
	// Delete takes the route to n off the adapter. One that is gone already
	// is no error.
	Delete(n netip.Prefix) error
	// Watch asks the system to call changed when an address, a route or an
	// interface changed, until stop. changed never waits.
	Watch(changed func()) (stop func() error, err error)
}

// localSettle is how long the changes of the table are waited for before
// the routes are made again: Windows says that the table changed several
// times for one change of a network.
const localSettle = time.Second

// LocalRoutes keeps the routes of the local networks on the adapter while
// the traffic of the machine is captured (M-Fixing, part 5, section 2.4):
// one for each network that the machine is in by a card that is up, of
// the families that capture takes. They are made again when the system
// says that an address, a route or an interface changed: a machine that
// goes to another network is followed, and a network that is gone is taken
// off. Exactly those that were made are taken off at Close ("capture off",
// "down", the stop of the server).
//
// It has no mutex: Start uses it before its goroutine begins, the goroutine
// until Close, and Close after the goroutine ended. The owner asks for one
// of them at a time.
type LocalRoutes struct {
	table  routeTable
	tunnel uint64
	settle time.Duration

	all4, all6 bool
	whenError  func(error)
	// made is the routes that are ours: those that were made and not taken
	// off, and those that were left by the one before (Start).
	made map[netip.Prefix]bool

	signals chan struct{}
	unwatch func() error
	cancel  context.CancelFunc
	done    chan struct{}
}

// newLocalRoutes makes what keeps the routes of the local networks in table,
// for the adapter tunnel.
func newLocalRoutes(table routeTable, tunnel uint64) *LocalRoutes {
	return &LocalRoutes{table: table, tunnel: tunnel, settle: localSettle,
		made: map[netip.Prefix]bool{}, signals: make(chan struct{}, 1)}
}

// Start makes the routes of the local networks now, and makes them anew when
// the system says that its table changed, until Close. It makes none, and
// says so, when the system would not say it: a route that stays when the
// machine has left its network is worse than none.
func (l *LocalRoutes) Start(all4, all6 bool, left []netip.Prefix, whenError func(error)) error {
	l.all4, l.all6, l.whenError = all4, all6, whenError
	for _, n := range left {
		l.made[n] = true
	}
	unwatch, err := l.table.Watch(l.changed)
	if err != nil {
		return err
	}
	l.unwatch = unwatch
	l.refresh()
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel, l.done = cancel, make(chan struct{})
	go l.watch(ctx)
	return nil
}

// watch makes the routes anew when the system says that the table changed.
// It says so in bursts; the table is read once it has settled. The goroutine
// ends at Close (rule C3).
func (l *LocalRoutes) watch(ctx context.Context) {
	defer close(l.done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.signals:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(l.settle):
		}
		l.refresh()
	}
}

// changed says that the table is not what the routes were made of.
func (l *LocalRoutes) changed() {
	select {
	case l.signals <- struct{}{}:
	default:
	}
}

// refresh makes what is wanted of the routes: what is wanted and is not
// on the adapter is made, what was made and is wanted no more is taken
// off, and what was made is remembered, so that exactly those are taken
// off at Close. What went wrong is said to whenError, and the rest is as it
// is.
func (l *LocalRoutes) refresh() {
	rows, err := l.table.Rows()
	if err != nil {
		l.say([]error{fmt.Errorf("reading the addresses of the machine: %w", err)})
		return
	}
	wanted := localNetworks(rows, l.tunnel, l.all4, l.all6)
	var wrong []error
	for _, n := range wanted {
		if l.made[n] {
			// A route that is believed made is asked of the adapter first:
			// one that was taken away from outside is made again
			// (R-Fixing-14). When the look itself fails, the route is ours
			// still, and Close takes it off (R-Fixing-23).
			there, err := l.table.Has(n)
			if err != nil {
				wrong = append(wrong, fmt.Errorf("whether the route of the local "+
					"network %s is still on the adapter is not known: %w", n, err))
				continue
			}
			if there {
				continue
			}
			delete(l.made, n)
		}
		if err := l.table.Add(n); err != nil {
			wrong = append(wrong, fmt.Errorf("the route of the local network %s could "+
				"not be made: %w. The capture stays on, and the network lock stops "+
				"the local network", n, err))
			continue
		}
		l.made[n] = true
	}
	// What was made and is wanted no more goes. One that cannot be taken off
	// stays ours: the next time tries it again, and Close last of all.
	wrong = append(wrong, l.takeOff(func(n netip.Prefix) bool {
		return !slices.Contains(wanted, n)
	})...)
	l.say(wrong)
}

// takeOff takes off what was made and which says goes, and gives what went
// wrong.
func (l *LocalRoutes) takeOff(which func(netip.Prefix) bool) []error {
	var wrong []error
	for _, n := range l.ours() {
		if !which(n) {
			continue
		}
		if err := l.table.Delete(n); err != nil {
			wrong = append(wrong, fmt.Errorf("the route of the local network %s "+
				"could not be taken off: %w", n, err))
			continue
		}
		delete(l.made, n)
	}
	return wrong
}

// ours is the routes that are ours, in one order.
func (l *LocalRoutes) ours() []netip.Prefix {
	nets := slices.Collect(maps.Keys(l.made))
	slicesSortPrefixes(nets)
	return nets
}

// say says what went wrong to whenError, in one line.
func (l *LocalRoutes) say(wrong []error) {
	if err := oneLine(wrong); err != nil && l.whenError != nil {
		l.whenError(err)
	}
}

// oneLine is the errors as one, which says them in one line: it is a warning
// of "status" and a line of the log.
func oneLine(errs []error) error {
	var all error
	for _, err := range errs {
		if all == nil {
			all = err
			continue
		}
		all = fmt.Errorf("%w; %w", all, err)
	}
	return all
}

// Close ends the making anew, and takes the routes that were made off. One
// that cannot be taken off is given back, for the next one to take it
// (LocalRouter).
func (l *LocalRoutes) Close() (left []netip.Prefix, err error) {
	if l.cancel != nil {
		l.cancel()
		<-l.done
		l.cancel = nil
	}
	var unwatching error
	if l.unwatch != nil {
		unwatching = l.unwatch()
		l.unwatch = nil
	}
	wrong := l.takeOff(func(netip.Prefix) bool { return true })
	return l.ours(), errors.Join(oneLine(wrong), unwatching)
}
