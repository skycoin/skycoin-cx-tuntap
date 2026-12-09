//go:build darwin

package state

import "os"

// DefaultDir returns the state folder of macOS (playbook, section 5.5).
func DefaultDir() string { return "/Library/Application Support/tuntap" }

// The state folder of macOS comes with M7. Until then, Open fails with
// ErrUnsupported.

// MaxMTU is the largest MTU of the adapter that config.json may name
// here. The transport (wireguard-go) carries IP packets of at most 65503
// bytes on macOS and on Linux: a longer one does not fit its buffers. A
// test in internal/transport/wg compares this with what wireguard-go says.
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
