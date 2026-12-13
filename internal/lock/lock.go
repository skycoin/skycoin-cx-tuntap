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
	// is let through for that one connection, as UDP (or as TCP, see
	// TCP), and for nothing else. So it must be an address and never a
	// name: a name would be looked up by the DNS service of the system,
	// which the lock stops.
	//
	// A lock has a hub, or NoHub: only a client is locked, and the
	// connection to the hub is what brings the tunnel back when the lock
	// is on without one.
	Hub netip.AddrPort
	// TCP says that the transport reaches the hub over TCP, as the one
	// on SSH does: then the program is let through to the hub as TCP,
	// and not as UDP. It is one or the other, never both.
	TCP bool
	// NoHub says that there is no tunnel between machines (M-Fixing,
	// part 1: config.json says "transport": "none"). Then Hub is not
	// needed and not asked. The program itself sends on for the machine
	// by the network card, from sockets that are bound to it: it is let
	// through for TCP and UDP, and for the ping of IPv4, to every
	// address, on every interface but the tunnel (package netcfg, Bound).
	//
	// The permit names no address, so it has no twin for the start of
	// Windows: where the packets go by, a rule names no program, and a
	// twin would let any program through until the filtering engine
	// started (S6-14).
	NoHub bool
}

// State is what the firewall has of the lock, read from it (S6-12).
type State struct {
	// On says whether a whole lock is on: a block for every family, way
	// and place. What the server did is not what is on: the firewall can
	// end the session that holds the rules of a kill switch that is off
	// (a restart of the Base Filtering Engine).
	On bool
	// Stays says whether the lock that is on is one that stays when the
	// server ends (the kill switch). False when none is on.
	Stays bool
	// Hub is the way to the hub that the lock permits: the address and
	// the port of the hub, as the rules have them. Zero when no lock is
	// on. A server that starts finds it there, and reaches the hub by it
	// when the name of the hub cannot be looked up under the lock
	// (S6-13).
	Hub netip.AddrPort
}

// ErrUnsupported says that this system has no network lock yet: it comes
// with M7 for macOS and M9 for Linux.
var ErrUnsupported = errors.New("the network lock is not supported on this system yet")

// Locker enables and disables the network lock (playbook, M6, part 2).
// The zero value is ready.
//
// Enable puts the rules on: nothing leaves the machine but loopback
// traffic, what goes out on the tunnel, the program's own UDP to the hub
// (its TCP, with the transport on SSH),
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
// A set has a block for every family and way, where a connection is
// made, where its packets go by, and where Windows forwards a packet. What
// is on is said to be on only when the firewall has those ten blocks, read
// when a change failed: part of a lock is no lock. A connection that was
// made while the lock was off is cut when the lock goes on (S6-17).
//
// With the kill switch on, the rules that need no tunnel are also there
// at the start of Windows, in force from the first packet until the
// filtering engine has started (S6-14).
//
// State reads what the firewall has. It is what "status" says of the
// lock, and the server asks it from time to time while the tunnel is up,
// and puts the lock on again when it finds it gone (S6-12). It fails when
// the firewall cannot be read: then what is on is not known.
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
