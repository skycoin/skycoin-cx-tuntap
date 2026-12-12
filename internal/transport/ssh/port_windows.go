package ssh

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// exclusiveAddrUse is SO_EXCLUSIVEADDRUSE, which winsock2.h writes as
// ((int)(~SO_REUSEADDR)), and which the package of Windows does not name.
const exclusiveAddrUse = ^windows.SO_REUSEADDR

// ownPort makes the port of a listener this program's alone, before the
// port is taken (net.ListenConfig.Control).
//
// Windows lets a second program take a port that a first one listens on,
// when the second sets SO_REUSEADDR and the first set nothing: by the
// table of Microsoft ("Using SO_REUSEADDR and SO_EXCLUSIVEADDRUSE") only
// a program of another account is refused then. With
// SO_EXCLUSIVEADDRUSE nobody takes it, whatever the account: who is first
// keeps the port. And when another program has it already, this one is
// told so at its start, and does not listen next to it (SSH-07 of the
// security review of 2026-12-13).
func ownPort(_, _ string, c syscall.RawConn) error {
	var failed error
	err := c.Control(func(fd uintptr) {
		failed = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET,
			exclusiveAddrUse, 1)
	})
	if err != nil {
		return err
	}
	return failed
}
