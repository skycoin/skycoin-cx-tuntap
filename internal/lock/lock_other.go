//go:build !windows && !darwin && !linux

package lock

// Enable and Disable on a system that is none of the three.
func (Locker) Enable(Options) (bool, error) { return false, ErrUnsupported }
func (Locker) Disable() (bool, error)       { return false, nil }
func (Locker) State() (State, error)        { return State{}, ErrUnsupported }
