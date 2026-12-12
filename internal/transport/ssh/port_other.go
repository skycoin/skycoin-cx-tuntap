//go:build !windows

package ssh

import "syscall"

// ownPort makes the port of a listener this program's alone (see the one
// of Windows). Elsewhere a port that one program listens on is not given
// to a second one: nothing is set.
func ownPort(_, _ string, _ syscall.RawConn) error { return nil }
