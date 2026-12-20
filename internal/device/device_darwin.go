//go:build darwin

package device

import (
	"errors"
	"fmt"
	"log"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// The adapter of macOS: a utun, made with internal/tun (playbook, M7).
//
// macOS names its adapters itself: they are utun0, utun1 and so on, and
// no other name is taken. The adapter is asked for as "utun", and macOS
// gives it the lowest number that is free. The name that the server asks
// for (device.Name) is what "status" says, as on Windows; the name macOS
// gave is in the log. There is no fixed one, as the GUID of Wintun is: a
// utun is a new interface at every start, and macOS makes it a network
// service of its own each time.
//
// A utun exists only while a process has it open: it goes away when the
// server ends, in whatever way, with its address and its routes. Nothing
// can be left behind.

// utunName is what macOS is asked for: a utun with a number of its choice.
const utunName = "utun"

func open(name string, mtu int) (tun.Device, error) {
	dev, err := tun.CreateTUN(utunName, mtu)
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("creating the adapter %q: only root can open a "+
				"utun: %w", name, err)
		}
		return nil, fmt.Errorf("creating the adapter %q: %w", name, err)
	}
	if got, err := dev.Name(); err != nil {
		log.Printf("the adapter %q is up, and its name cannot be read: %v", name, err)
	} else if got != name {
		log.Printf("the adapter %q is %s on macOS", name, got)
	}
	return dev, nil
}

// remove takes the adapter name away when there is one. A utun goes away
// with the process that opened it, so there is none that a crash left:
// nothing is done.
func remove(string) error { return nil }

// again are the errors that say the system has no room, or is busy, for
// the moment. Trying again can change them.
var again = []syscall.Errno{unix.EAGAIN, unix.EBUSY, unix.EINTR, unix.ENFILE,
	unix.ENOBUFS, unix.ENOMEM, unix.ETIMEDOUT}

// permanent reports whether trying Open again cannot change err. On macOS
// every error is permanent but those that say the system has no room or
// is busy for the moment: that the process is not root (EPERM), or that
// utun refuses the MTU (EINVAL), does not change by trying again.
func permanent(err error) bool {
	for _, errno := range again {
		if errors.Is(err, errno) {
			return false
		}
	}
	return err != nil
}
