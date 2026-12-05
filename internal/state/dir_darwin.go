//go:build darwin

package state

import "os"

// DefaultDir returns the state folder of macOS (playbook, section 5.5).
func DefaultDir() string { return "/Library/Application Support/tuntap" }

// The state folder of macOS comes with M7. Until then, Open fails with
// ErrUnsupported.

func ensurePrivateDir(string) error { return ErrUnsupported }

func createPrivateFile(string) (*os.File, error) {
	return nil, ErrUnsupported
}

func appendPrivateFile(string) (*os.File, int64, error) {
	return nil, 0, ErrUnsupported
}

func SecureTree(dir, dirSDDL, fileSDDL string) error { return ErrUnsupported }

func IsAdmin() bool { return false }
