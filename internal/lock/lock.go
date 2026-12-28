package lock

import "errors"

// Options is what the lock needs to know.
type Options struct {
	// Tunnel is the interface of the tunnel: its LUID on Windows, and its
	// index on macOS and Linux. What goes out there is the tunnel itself, and is not stopped. 0 when
	// there is no tunnel: then nothing goes through, as the lock is on
	// because it should be (the kill switch) while the tunnel is not up.
	Tunnel uint64
	// Stay is the kill switch on (M6): the rules stay in the system when
	// the server that made them dies, until they are taken off by name,
	// at "down", at "kill-switch off" and at uninstall. Off, they go
	// when the server that made them ends: on Windows by themselves, on
	// macOS a second process of the service takes them off, and on Linux
	// systemd asks for it (package svc).
	Stay bool
	// With no tunnel between machines (M-Fixing: the adapter ends in the
	// program, and nothing goes to another machine) the program itself
	// sends on for the machine by the network card, from sockets that are
	// bound to it: it is let through for TCP and UDP, and for the ping of
	// IPv4, to every address, on every interface but the tunnel (package
	// netcfg, Bound).
	//
	// The permit names no address, so it has no twin for the start of
	// Windows: where the packets go by, a rule names no program, and a
	// twin would let any program through until the filtering engine
	// started (S6-14).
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
	// AsMade says whether what is on is as the server made it. On macOS
	// the system can load the rules from their file (at a boot, or by
	// "pfctl -f"): then they name no adapter, and what would go out on
	// the adapter is stopped, although a whole lock is on. The server
	// puts the lock on again (S6-12). On Linux it is no longer as made when
	// anything of its table changed. On Windows a lock that is on is always
	// as made.
	AsMade bool
}

// ErrUnsupported says that this program has no network lock on this system.
var ErrUnsupported = errors.New("this program has no network lock on this system")

// Locker enables and disables the network lock (playbook, M6, part 2).
// The zero value is ready.
//
// Enable puts the rules on: nothing leaves the machine but loopback
// traffic, what goes out on the tunnel, what the program itself sends on
// for the machine by the network card, and what a network needs to work
// (DHCP, and the neighbour discovery of IPv6). It is asked for when the
// tunnel is up and all traffic goes through it.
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
// filtering engine has started (S6-14). On macOS they are in force only
// once the service has started: the system loads them at a boot, and does
// not turn its firewall on. On Linux a unit of systemd puts them on before
// the network comes up.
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
// rules of a server that ended go by themselves on Windows, and on macOS
// and Linux the service asks for Disable then (package svc). It says
// whether a whole lock is still on, read from the firewall when something went wrong.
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
