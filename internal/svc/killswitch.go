package svc

import (
	"errors"
	"fmt"

	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// TurnKillSwitchOff turns the kill switch off without the service (M6). It
// is what "tuntap kill-switch off" does when the service does not run:
// the rules of the lock that stay would keep the machine without a network
// until it runs again. It takes every rule of the lock off, and saves the
// setting.
func TurnKillSwitchOff() error {
	// The rules go first: they are what keeps the machine.
	_, err := (lock.Locker{}).Disable()
	store, serr := state.Open(state.DefaultDir())
	if serr != nil {
		return errors.Join(err, fmt.Errorf("opening the state folder to save "+
			"the kill switch: %w", serr))
	}
	if serr := store.SetKillSwitch(false); serr != nil {
		err = errors.Join(err, fmt.Errorf("saving the kill switch: %w", serr))
	}
	return err
}
