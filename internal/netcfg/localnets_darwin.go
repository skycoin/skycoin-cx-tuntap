//go:build darwin

package netcfg

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"time"
)

// The routes of the local networks under capture on macOS (M-Fixing, part
// 5, section 2.4). The card has a route for its own network, and macOS
// routes a socket by the primary interface: a second route to the same
// network, on the adapter, does not win from it. So each local network is
// made on the adapter as its two halves, one bit more than the card's
// route, and they win by their length (netcfg_darwin.go, at the top).

// NewLocalRoutes makes what keeps the routes of the local networks for the
// adapter tunnel, as TunnelID gives it: the index of the interface.
func NewLocalRoutes(tunnel uint64) LocalRouter {
	return newLocalRoutes(darwinRoutes{tunnel: uint32(tunnel)}, tunnel)
}

// darwinRoutes is the table of macOS, and the index of the adapter
// (routeTable).
type darwinRoutes struct{ tunnel uint32 }

// Rows reads the addresses of the machine, as LocalNetRow has them: the
// network of each address, the interface that holds it, whether that
// interface is up, and whether it is the loopback.
//
// A network of one address, or of two, is left out: it has no halves, so
// the only route to it is the one the card (or another VPN) has, and no
// second one can be made.
func (d darwinRoutes) Rows() ([]LocalNetRow, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("reading the interfaces of the machine: %w", err)
	}
	var rows []LocalNetRow
	for i := range ifaces {
		iface := &ifaces[i]
		addrs, err := iface.Addrs()
		if err != nil {
			// An interface that went away as it was read is no fault of
			// the reading.
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("reading the addresses of %s: %w", iface.Name, err)
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			prefix, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			bits, _ := ipnet.Mask.Size()
			network := netip.PrefixFrom(prefix.Unmap(), bits).Masked()
			if _, _, ok := split(network); !ok {
				continue
			}
			rows = append(rows, LocalNetRow{
				Network:  network,
				Addr:     prefix.Unmap(),
				Iface:    uint64(iface.Index),
				Up:       iface.Flags&net.FlagUp != 0,
				Loopback: iface.Flags&net.FlagLoopback != 0,
			})
		}
	}
	return rows, nil
}

// Has says whether the route to n is on the adapter: every route that
// stands in for n is (halves). An error says that it is not known, and
// not that the route is gone.
func (d darwinRoutes) Has(n netip.Prefix) (bool, error) {
	table, err := readRoutes()
	if err != nil {
		return false, fmt.Errorf("reading the routes of the machine: %w", err)
	}
	for _, half := range halves(n) {
		if !hasRoute(table, d.tunnel, half) {
			return false, nil
		}
	}
	return true, nil
}

// Add makes the route to n on the adapter, as its halves.
func (d darwinRoutes) Add(n netip.Prefix) error {
	name, err := d.adapterName()
	if err != nil {
		return err
	}
	for _, half := range halves(n) {
		if err := addRoute(name, half); err != nil {
			return err
		}
	}
	return nil
}

// Delete takes the route to n off the adapter, both halves. One that is
// gone already is no error.
func (d darwinRoutes) Delete(n netip.Prefix) error {
	name, err := d.adapterName()
	if err != nil {
		return err
	}
	var errs []error
	for _, half := range halves(n) {
		if err := deleteRoute(name, half); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// adapterName is the name of the adapter, by its index. The index is asked
// for every time: once the adapter is gone, the kernel can give its index
// to another interface, and nothing is to be made on that one.
func (d darwinRoutes) adapterName() (string, error) {
	iface, err := net.InterfaceByIndex(int(d.tunnel))
	if err != nil {
		return "", fmt.Errorf("finding the interface with the index %d: %w", d.tunnel, err)
	}
	return iface.Name, nil
}

// lookEvery is how often the local networks are looked at when the kernel
// cannot say that they changed. A test makes it short.
var lookEvery = 10 * time.Second

// Watch asks the kernel to say, on its routing socket, when a route, an
// address or an interface changed: changed is called for each message,
// and never waits. stop closes the socket and waits until the reading
// ended (rule C3). When the socket cannot be read any more, changed is
// called every lookEvery instead, so that the network is still followed.
func (d darwinRoutes) Watch(changed func()) (func() error, error) {
	socket, err := openRouteSocket()
	if err != nil {
		return nil, fmt.Errorf("opening the routing socket of the kernel: %w", err)
	}
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		if readChanges(socket, changed) == nil {
			return // closed
		}
		for {
			select {
			case <-stopped:
				return
			case <-time.After(lookEvery):
				changed()
			}
		}
	}()
	return func() error {
		close(stopped)
		err := socket.Close()
		<-done
		return err
	}, nil
}
