package mobile

import (
	"context"
	"errors"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// adapter keeps the adapter that the app made, and gives the engine a copy
// of its descriptor at every "up". The engine closes the copy at "down";
// the adapter itself goes when the app gives it up.
type adapter struct {
	made settings

	mu sync.Mutex
	fd int // or none
}

// errOff is that tuntap is off: the app has made no adapter.
var errOff = errors.New("tuntap is off: turn it on in the app")

// set takes fd as the adapter, in the place of the one before.
func (a *adapter) set(fd int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	before := a.fd
	a.fd = fd
	if before == none {
		return nil
	}
	return unix.Close(before)
}

// open is the Open of the engine.
func (a *adapter) open(string, int) (tun.Device, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fd == none {
		return nil, errOff
	}
	fd, err := unix.FcntlInt(uintptr(a.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	return dev, nil
}

// errCapture is that the routes of the adapter were asked to change.
var errCapture = errors.New("on Android the adapter is made with its routes: " +
	"turn CX TUNTAP off to end the capture")

// Apply is what the engine asks of the network of the adapter. The app made
// the adapter with its addresses, routes and servers of names, so there is
// nothing to set; other routes than those are refused.
func (a *adapter) Apply(_ context.Context, _ tun.Device, cfg netcfg.Config) error {
	if !a.made.sameRoutes(cfg) {
		return errCapture
	}
	return nil
}

func (a *adapter) Reset(tun.Device, netcfg.Config) error { return nil }
func (a *adapter) Gone(tun.Device) error                 { return nil }
