//go:build linux && !android

package state

import (
	"errors"
	"os"
)

// DefaultDir returns the state folder of Linux (playbook, section 5.5).
func DefaultDir() string { return "/var/lib/tuntap" }

// The state folder of Linux comes with M9. Until then, Open fails with
// ErrUnsupported.

// MaxMTU is the largest MTU of the adapter that config.json may name
// here: 65503 bytes. It was the limit of the transport of the tunnel
// between machines, which went with M-Fixing, part 6; it stays, so that a
// config.json that was right before is right still.
// The adapter of Linux comes with M9, and may carry less: that is said
// there.
const MaxMTU = 65503

// ErrNotAdmin says that this process does not have administrator rights.
var ErrNotAdmin = errors.New(
	`this needs the rights of an administrator, which is root on Linux: ` +
		`run the command with "sudo"`)

func ensurePrivateDir(string) error { return ErrUnsupported }

func createPrivateFile(string) (*os.File, error) {
	return nil, ErrUnsupported
}

func appendPrivateFile(string) (*os.File, int64, error) {
	return nil, 0, ErrUnsupported
}

func SecureTree(dir, dirSDDL, fileSDDL string) error { return ErrUnsupported }

func MakePrivateDir(string) error { return ErrUnsupported }

func IsAdmin() bool { return false }
