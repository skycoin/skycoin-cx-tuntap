//go:build linux

package lock

// Enable and Disable on this system: the lock comes with M9 for Linux.
// macOS has it (lock_darwin.go).
func (Locker) Enable(Options) (bool, error) { return false, ErrUnsupported }
func (Locker) Disable() (bool, error)       { return false, nil }
func (Locker) State() (State, error)        { return State{}, ErrUnsupported }
