//go:build !windows

package engine

import "syscall"

// What a process is on macOS and Linux, for the test with real ones.
func processAlive(pid int) bool { return syscall.Kill(pid, 0) == nil }
func processGone(pid int) bool  { return syscall.Kill(pid, 0) != nil }
