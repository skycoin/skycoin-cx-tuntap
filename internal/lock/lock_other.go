//go:build !windows && !darwin && !linux

package lock

// Enable and Disable on a system that is none of the three.
func (Locker) Enable(Options) error { return ErrUnsupported }
func (Locker) Disable() error       { return nil }
