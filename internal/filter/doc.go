// Package filter holds the allow and deny lists, the packet parser and
// the connection table (playbook, M3; docs/design/M3-allow-deny-lists.md).
//
// Device wraps the TUN adapter and is a tun.Device itself. Read and Write
// both pass the lists, so that the stack behind the adapter never sees the
// real device (playbook, section 5.1).
//
// The filter passes nothing that is not allowed: a packet that is not IP
// or cannot be parsed is dropped, an address in the deny list is dropped,
// and an address in neither list gets the default, which is deny. It
// imports nothing of the state folder or of the engine: it takes its rules
// as they are, and says whether they can be used.
package filter
