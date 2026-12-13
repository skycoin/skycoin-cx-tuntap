//go:build darwin

package state

import "os"

// DefaultDir returns the state folder of macOS (playbook, section 5.5).
func DefaultDir() string { return "/Library/Application Support/tuntap" }

// The state folder of macOS comes with M7. Until then, Open fails with
// ErrUnsupported.

// MaxMTU is the largest MTU of the adapter that config.json may name
// here: 65503 bytes on macOS and on Linux. It was the limit of the
// transport of the tunnel between machines, which went with M-Fixing,
// part 6; it stays, so that a config.json that was right before is right
// still.
// The adapter of macOS comes with M7, and may carry less: that is said
// there.
const MaxMTU = 65503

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
