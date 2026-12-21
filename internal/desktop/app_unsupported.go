//go:build !windows || (windows && 386)

package desktop

// The GUI of version 1 is for 64-bit Windows only (app_windows.go): Wails
// v3 does not support 32-bit Windows, and macOS and Linux need a decision
// on cgo before the GUI comes there (playbook, section 10). Until then the
// program says so and ends.
func start(Options) error { return ErrUnsupported }
