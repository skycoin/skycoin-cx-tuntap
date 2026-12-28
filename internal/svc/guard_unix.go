//go:build darwin || (linux && !android)

package svc

import (
	"errors"
	"fmt"

	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What is taken away after a server that died, on macOS and on Linux: the
// adapter goes with the process, and the rules of the network lock, the DNS
// servers and the CX processes stay. guard_darwin.go and guard_linux.go say
// who does it, and when.

// restLock, takeDNSAway and endCXLeft are parts of cleanAfterServer, and of
// uninstall. Tests stand in for them.
var (
	restLock    = func() error { return lock.Locker{}.Rest() }
	takeDNSAway = func() error { return netcfg.Configurer{}.Gone(nil) }
	endCXLeft   = endLeftCX
)

// cleanAfterServer takes away what a server that is gone left. Each part
// goes although another cannot.
func cleanAfterServer() error {
	var errs []error
	if !lockStays() {
		if _, err := disableLock(); err != nil {
			errs = append(errs, fmt.Errorf("taking the network lock off: %w", err))
		}
	} else if err := restLock(); err != nil {
		errs = append(errs, fmt.Errorf("leaving the network lock with the rules that need no server: %w", err))
	}
	return errors.Join(append(errs, takeDNSAway(), endCXLeft())...)
}

// lockStays says whether the rules of the lock are to stay without a
// server: the kill switch is on in config.json, or the rules that are on
// are its rules. When neither can be read they stay, for nobody can say
// that they were to go.
func lockStays() bool {
	what, lockErr := readLock()
	if lockErr == nil && what.Stays {
		return true
	}
	store, err := openState(state.DefaultDir())
	if err == nil {
		var cfg state.Config
		if cfg, err = store.Load(); err == nil {
			return cfg.KillSwitch
		}
	}
	return lockErr != nil
}

// readLock is what the system has of the lock. A test stands in for it.
var readLock = func() (lock.State, error) { return lock.Locker{}.State() }
