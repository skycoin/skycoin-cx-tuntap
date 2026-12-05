// Package ipc is the local socket between the server and the CLI or GUI: a
// named pipe on Windows and a Unix socket on other systems.
//
// Only administrators or root can open it (playbook, section 5.4). The
// server has no other listener: the API cannot be reached over the network.
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1).
// In M1 only Windows has an implementation.
package ipc
