// Package netcfg applies and resets the addresses, routes and DNS servers
// of the tunnel.
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1).
// In M1 only Windows has an implementation. DNS comes with M6.
package netcfg
