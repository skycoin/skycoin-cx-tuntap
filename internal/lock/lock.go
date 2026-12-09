package lock

import "errors"

// Options is what the lock needs to know.
type Options struct {
	// Tunnel is the interface of the tunnel: on Windows its LUID. What
	// goes out there is the tunnel itself, and is not stopped. 0 when
	// there is no tunnel: then nothing goes through, as the lock is on
	// because it should be (the kill switch) while the tunnel is not up.
	Tunnel uint64
	// Stay is the kill switch on (M6): the rules stay in the system when
	// the server that made them dies, until they are taken off by name,
	// at "down", at "kill-switch off" and at uninstall. Off, they go
	// when the server that made them ends.
	Stay bool
}

// ErrUnsupported says that this system has no network lock yet: it comes
// with M7 for macOS and M9 for Linux.
var ErrUnsupported = errors.New("the network lock is not supported on this system yet")

// Locker enables and disables the network lock (playbook, M6, part 2).
// The zero value is ready.
//
// Enable puts the rules on: nothing leaves the machine but loopback
// traffic, what goes out on the tunnel, what the server itself sends, and
// what a network needs to work (DHCP, and the neighbour discovery of
// IPv6). It is asked for when the tunnel is up and all traffic goes
// through it. Enable again takes what was on off first: the rules are
// never on twice.
//
// Disable takes every rule of tuntap off, also those that a server that
// died left when the kill switch was on. It is asked for at "down", at
// "kill-switch off" and at uninstall. With the kill switch off it is not
// asked for when the tunnel goes down by itself or the server ends: the
// rules of a server that ended go by themselves.
type Locker struct{}
