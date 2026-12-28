//go:build !android

package device

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// The adapter of Linux: a TUN of the kernel, made on /dev/net/tun with
// internal/tun (playbook, M9). It has the name the server asks for.
//
// It is there only while a process has it open: it goes away when the server
// ends, in whatever way, with its address and its routes. Nothing can be
// left behind.

func open(name string, mtu int) (tun.Device, error) {
	dev, err := tun.CreateTUN(name, mtu)
	switch {
	case err == nil:
		return dev, nil
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return nil, fmt.Errorf("creating the adapter %q: only root can make one: %w", name, err)
	case errors.Is(err, unix.EBUSY):
		return nil, fmt.Errorf("creating the adapter %q: another program has an adapter "+
			"of that name: %w", name, err)
	}
	return nil, fmt.Errorf("creating the adapter %q: %w", name, err)
}

// remove takes the adapter name away when there is one. A TUN goes away with
// the process that opened it, so there is none that a crash left: nothing is
// done.
func remove(string) error { return nil }

// permanent reports whether trying Open again cannot change err: this
// process is not root, or the kernel refuses the MTU (EINVAL). Everything
// else is tried again, as on the other systems: err is also what went wrong
// with the address, the routes and the DNS servers of the adapter, and a
// part of the system that was not ready in the first moments of a boot can
// be a second later.
func permanent(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) ||
		errors.Is(err, unix.EINVAL)
}
