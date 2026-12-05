// Package ipc listens and dials on the local socket: a named pipe on
// Windows and a Unix socket on other systems.
//
// Only administrators or root can open it. The code is different on each
// operating system and is only in files named *_windows.go, *_darwin.go,
// *_linux.go and *_android.go (rule C1).
package ipc
