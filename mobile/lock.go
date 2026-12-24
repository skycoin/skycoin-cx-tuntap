package mobile

import (
	"errors"
	"sync/atomic"

	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
)

// Lock says what Android has on of the network lock. Nothing is made here:
// an app can neither put it on nor take it off.
//
//   - While the app holds the adapter, no other app gets around it: the
//     adapter has the route to everything, and the app allows no app to
//     bypass it. That is the lock.
//   - "Block connections without VPN" keeps it when the adapter is gone.
//     That is the kill switch, and only the user turns it on, in the
//     settings of Android.
type Lock struct {
	// held says whether the app holds the adapter, and blocks whether the
	// setting is on.
	held, blocks atomic.Bool
}

// errSetting says who turns the kill switch on.
var errSetting = errors.New(`on Android the user turns this on: in the settings of the ` +
	`VPN, "Always-on VPN" and "Block connections without VPN"`)

// Enable is asked before the adapter is made: it is on when there is
// something to have it.
func (l *Lock) Enable(o lock.Options) (bool, error) {
	if o.Stay && !l.blocks.Load() {
		return l.on(), errSetting
	}
	return l.on(), nil
}

// Disable takes nothing off, and says what is still on: the lock goes when
// the app gives the adapter up.
func (l *Lock) Disable() (bool, error) { return l.blocks.Load(), nil }

// State is what Android has on now.
func (l *Lock) State() (lock.State, error) {
	return lock.State{On: l.on(), Stays: l.blocks.Load(), AsMade: true}, nil
}

func (l *Lock) on() bool { return l.held.Load() || l.blocks.Load() }
