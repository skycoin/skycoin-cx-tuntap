package svc

import "io"

// GuardCommand is the argument that makes the program the guard of the
// service (guard_darwin.go). The service starts it, and nobody else has a
// use for it.
const GuardCommand = "guard"

// RunGuard is the guard of the service: it waits until the server that
// started it is gone, and takes away what the server left in the system. in
// ends when the server ends; out is told when the guard is in charge. Only
// macOS needs one.
func RunGuard(in io.Reader, out io.Writer) error { return runGuard(in, out) }
