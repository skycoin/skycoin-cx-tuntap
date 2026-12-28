//go:build darwin

package state

import "errors"

// The state folder of macOS (playbook, section 5.5). Its protection is that
// of Linux too (dir_unix.go).

// DefaultDir returns the state folder of macOS.
func DefaultDir() string { return "/Library/Application Support/tuntap" }

// MaxMTU is the largest MTU of the adapter that config.json may name
// here: 65503 bytes, as it was the limit of the transport of the tunnel
// between machines, which went with M-Fixing, part 6. It stays, so that a
// config.json that was right before is right still. The adapter of macOS
// takes up to 65535 (utun sets what it is given, under IF_MAXMTU), so
// nothing of the file is refused for the sake of the adapter.
const MaxMTU = 65503

// ErrNotAdmin says that this process does not have administrator rights.
var ErrNotAdmin = errors.New(
	`this needs the rights of an administrator, which is root on macOS: ` +
		`run the command with "sudo"`)
