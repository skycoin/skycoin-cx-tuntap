//go:build !android

package state

import "errors"

// The state folder of Linux (playbook, section 5.5). Its protection is that
// of macOS too (dir_unix.go). Android has a folder of its own
// (dir_android.go).

// DefaultDir returns the state folder of Linux.
func DefaultDir() string { return "/var/lib/tuntap" }

// MaxMTU is the largest MTU of the adapter that config.json may name here,
// as on the other systems (dir_darwin.go says where the number is from). An
// adapter of Linux takes up to 65535.
const MaxMTU = 65503

// ErrNotAdmin says that this process does not have administrator rights.
var ErrNotAdmin = errors.New(
	`this needs the rights of an administrator, which is root on Linux: ` +
		`run the command with "sudo"`)
