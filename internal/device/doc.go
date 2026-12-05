// Package device opens the TUN adapter and returns a wireguard-go
// tun.Device.
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1).
package device
