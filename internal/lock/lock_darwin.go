//go:build darwin

package lock

// Enable and Disable on this system: the lock comes with M7 for macOS and
// M9 for Linux.
func (Locker) Enable(Options) (bool, error) { return false, ErrUnsupported }
func (Locker) Disable() (bool, error)       { return false, nil }
func (Locker) State() (State, error)        { return State{}, ErrUnsupported }
