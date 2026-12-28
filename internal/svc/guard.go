package svc

import "io"

// GuardCommand is the argument that makes the program the guard of the
// service: it takes away what a server that died left in the system. The
// service starts it on macOS (guard_darwin.go), and systemd on Linux
// (guard_linux.go). Nobody else has a use for it.
const GuardCommand = "guard"

// RunGuard is the guard of the service. On macOS it waits until the server that
// started it is gone: in ends then, and out is told when the guard is in
// charge. On Linux the server is gone when it is started.
func RunGuard(in io.Reader, out io.Writer) error { return runGuard(in, out) }
