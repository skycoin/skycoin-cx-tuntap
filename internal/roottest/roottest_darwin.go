//go:build darwin

package roottest

import "testing"

const (
	// serviceFile is where install puts the service (package svc).
	serviceFile = "/Library/LaunchDaemons/com.skycoin.tuntap.plist"

	// machineLock is the file by which the tests that need root keep the
	// machine to one program of them at a time. It is of root alone: no other
	// account makes it first. It is empty, and goes when the machine is
	// started again.
	machineLock = "/var/run/tuntap-as-root.lock"

	// nobody is the account "nobody" of the system, which may do nothing of
	// tuntap: its number is -2, as the system has it.
	nobody = 4294967294

	// openFolder is where a folder that every account may read is made.
	openFolder = "/private/tmp"
)

// Apart is for a test that needs root and runs beside nothing else of the
// machine: true when it is to go on. On macOS it holds the machine (Asked).
func Apart(t *testing.T) bool {
	t.Helper()
	Asked(t)
	return true
}
