//go:build darwin

package lock

// Enable and Disable on this system: the lock comes with M7 for macOS and
// M9 for Linux.
func (Locker) Enable(Options) error { return ErrUnsupported }
func (Locker) Disable() error       { return nil }
