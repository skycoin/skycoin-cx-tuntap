package lock

import (
	"errors"
	"net/netip"
)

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
	// Hub is where the transport of this machine reaches the hub: the
	// address and the port it was given, as numbers. The program itself
	// is let through for that one connection, as UDP, and for nothing
	// else. So it must be an address and never a name: a name would be
	// looked up by the DNS service of the system, which the lock stops.
	//
	// A lock always has a hub. Only a client is locked, and the
	// connection to the hub is what brings the tunnel back when the lock
	// is on without one.
	Hub netip.AddrPort
}

// ErrUnsupported says that this system has no network lock yet: it comes
// with M7 for macOS and M9 for Linux.
var ErrUnsupported = errors.New("the network lock is not supported on this system yet")

// Locker enables and disables the network lock (playbook, M6, part 2).
// The zero value is ready.
//
// Enable puts the rules on: nothing leaves the machine but loopback
// traffic, what goes out on the tunnel, the program's own UDP to the hub,
// and what a network needs to work (DHCP, and the neighbour discovery of
// IPv6). It is asked for when the tunnel is up and all traffic goes
// through it.
//
// Enable says whether the rules are on when it returns. Enable again
// changes them where they are. Every change of the rules is one change of
// the firewall: when it fails, nothing of it is in the system and the
// rules that were on before still are, whole; when a server dies in it,
// the rules are as they were before it. What a server before this one
// left is replaced by the next change. They are never on twice.
//
// A set has a block for every family and way. What is on is said to be on
// only when the firewall has those four blocks, read when a change failed:
// part of a lock is no lock.
//
// Disable takes every rule of tuntap off, also those that a server that
// died left when the kill switch was on. It is asked for at "down", at
// "kill-switch off" and at uninstall. With the kill switch off it is not
// asked for when the tunnel goes down by itself or the server ends: the
// rules of a server that ended go by themselves. It says whether a whole
// lock is still on, read from the firewall when something went wrong.
type Locker struct{}

// Behind is the error of Enable when the rules asked for are on, and a
// session of the rules they replace would not end: those rules may still
// be on too. The change stands, and the next call or the teardown ends
// the session.
type Behind struct {
	Err error
}

func (b *Behind) Error() string {
	return "the rules of before may still be on: " + b.Err.Error()
}

func (b *Behind) Unwrap() error { return b.Err }
