// Package svc runs the server as a service, installs and uninstalls it,
// and keeps what belongs to the service on a system: the firewall rules,
// and the way the processes of the CX manager are started and ended
// (CXProcesses).
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1),
// and in *_other.go for the part that every system but Windows has alike.
// Windows has an implementation of the service since M1 and macOS since
// M7 (launchd); Linux comes with M9.
package svc
