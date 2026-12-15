// Package device opens the TUN adapter and returns a tun.Device of
// internal/tun. Closing the device removes the adapter.
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1).
// In M1 only Windows has an implementation.
package device
