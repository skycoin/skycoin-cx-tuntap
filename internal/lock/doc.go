// Package lock enables and disables the network lock: the firewall rules
// of the operating system that stop traffic from going around the tunnel.
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1).
package lock
