//go:build !android

package netcfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// What keeps the capture on Linux while the adapter is up. The local
// networks need no route here: the table of tuntap is asked before those of
// the machine, and its route to everything has them too (netcfg_linux.go).
//
// What needs keeping is the rule. It is of the machine and not of the
// adapter, and systemd-networkd takes every rule away that it did not make,
// when it starts or is started again (ManageForeignRoutingPolicyRules in
// networkd.conf). Without it the traffic goes by the card again, and the
// network lock stops all of it. So the kernel says when a rule or a route
// went, and what of ours is gone is made again.

// NewLocalRoutes makes it for the adapter tunnel, as TunnelID gives it.
func NewLocalRoutes(tunnel uint64) LocalRouter { return &keeper{index: uint32(tunnel)} }

// keeper keeps the rule and the route to everything of the families that
// capture takes (LocalRouter).
type keeper struct {
	index      uint32
	all4, all6 bool
	whenError  func(error)

	socket *os.File
	done   chan struct{}
}

var (
	// keepSettle is how long the changes are waited for before what is ours
	// is looked at: they come in bursts.
	keepSettle = 200 * time.Millisecond
	// keepAgain is when it is looked at again after it could not be made.
	keepAgain = 10 * time.Second
)

// openChanges opens the socket on which the kernel says that a rule or a
// route changed.
func openChanges() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	var groups uint32
	for _, group := range []int{unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE,
		unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE} {
		groups |= 1 << (group - 1)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	// Go polls the socket, so its Close ends the Read that waits.
	return os.NewFile(uintptr(fd), "netlink"), nil
}

// Start begins the keeping. No route of a local network was ever made here,
// so none is left of one before.
func (k *keeper) Start(all4, all6 bool, _ []netip.Prefix, whenError func(error)) error {
	k.all4, k.all6, k.whenError = all4, all6, whenError
	socket, err := openChanges()
	if err != nil {
		return fmt.Errorf("asking the kernel to say when a route changes: %w", err)
	}
	k.socket, k.done = socket, make(chan struct{})
	go k.watch()
	return nil
}

// watch looks at what is ours when the kernel says that something changed.
// The goroutine ends at Close, which closes the socket (rule C3).
func (k *keeper) watch() {
	defer close(k.done)
	buf := make([]byte, 1<<16)
	again := false
	for {
		deadline := time.Time{}
		if again {
			deadline = time.Now().Add(keepAgain)
		}
		// The errors of the deadline and of the read are one: a socket that
		// is closed says so at the read.
		_ = k.socket.SetReadDeadline(deadline)
		_, err := k.socket.Read(buf)
		if errors.Is(err, os.ErrClosed) {
			return
		}
		// What comes in the same burst is of the same change.
		_ = k.socket.SetReadDeadline(time.Now().Add(keepSettle))
		for err == nil || errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.EINTR) {
			_, err = k.socket.Read(buf)
		}
		switch {
		case errors.Is(err, os.ErrClosed):
			return
		case errors.Is(err, os.ErrDeadlineExceeded):
			err = k.keep()
		}
		again = err != nil
		if err != nil && k.whenError != nil {
			k.whenError(fmt.Errorf("keeping the routes of the capture: %w. The capture stays on, and "+
				"the network lock stops what would go around the adapter", err))
		}
	}
}

// keep makes what is gone of the rule and of the route to everything. An
// adapter that is gone needs neither.
func (k *keeper) keep() error {
	if _, err := net.InterfaceByIndex(int(k.index)); err != nil {
		return nil
	}
	var errs []error
	for _, family := range []struct {
		all, ipv4 bool
		to        netip.Prefix
	}{{k.all4, true, netip.PrefixFrom(netip.IPv4Unspecified(), 0)},
		{k.all6, false, netip.PrefixFrom(netip.IPv6Unspecified(), 0)}} {
		if !family.all {
			continue
		}
		ours, err := routesOfOurs(k.index, family.ipv4)
		if err == nil && !slices.Contains(ours, family.to) {
			err = addKernelRoute(k.index, family.to)
		}
		errs = append(errs, err, addRule(family.ipv4))
	}
	return errors.Join(errs...)
}

// Close ends the keeping. The route and the rule are those of the adapter,
// and stay for Apply and Reset to change.
func (k *keeper) Close() ([]netip.Prefix, error) {
	if k.socket == nil {
		return nil, nil
	}
	err := k.socket.Close()
	<-k.done
	k.socket = nil
	return nil, err
}
