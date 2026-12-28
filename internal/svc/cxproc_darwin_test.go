package svc

import "golang.org/x/sys/unix"

// isZombie says whether the process ended and was not collected yet.
func isZombie(pid int) bool {
	const zombie = 5 // SZOMB of sys/proc.h
	process, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err == nil && process.Proc.P_stat == zombie
}
