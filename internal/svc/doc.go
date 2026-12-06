// Package svc runs the server as a service, and installs and uninstalls
// it.
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1).
// In M1 only Windows has an implementation.
package svc
