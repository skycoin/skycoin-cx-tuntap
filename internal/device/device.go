package device

import (
	"errors"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Name is the name of the adapter: "tuntap" (playbook, M1). The server
// always uses this one name, so that there is never a second adapter.
const Name = "tuntap"

// ErrUnsupported says that this system has no adapter that a program makes:
// on Android the system makes it, and gives it to the app.
var ErrUnsupported = errors.New(
	"the adapter is not supported on this system")

// Open makes the adapter name with mtu, or uses it again when it exists.
// The adapter goes away when the device is closed.
func Open(name string, mtu int) (tun.Device, error) { return open(name, mtu) }

// Remove removes the adapter name, when there is one. "uninstall" calls
// it for an adapter that a crash left behind.
func Remove(name string) error { return remove(name) }

// Permanent reports whether trying Open again cannot change err. The
// server stops trying when it is, and says why.
func Permanent(err error) bool { return permanent(err) }
