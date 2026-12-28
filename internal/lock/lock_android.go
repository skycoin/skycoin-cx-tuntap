package lock

// On Android the system has the lock, and the app reads it (package mobile).

func (Locker) Enable(Options) (bool, error) { return false, ErrUnsupported }
func (Locker) Disable() (bool, error)       { return false, nil }
func (Locker) State() (State, error)        { return State{}, ErrUnsupported }
