// Package filter holds the allow and deny lists, the packet parser and
// the connection table.
//
// It wraps the TUN device and is a tun.Device itself. Read and Write both
// pass the lists, so that the transport never sees the real device
// (playbook, section 5.1).
package filter
