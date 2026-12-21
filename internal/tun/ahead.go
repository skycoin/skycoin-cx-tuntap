package tun

// Ahead says how many bytes the adapter dev keeps before each packet, as
// its Read and its Write need the offset to be: utun of macOS keeps the
// family of the packet there, and the other adapters keep nothing.
//
// A Device is asked with at least that as the offset. The read of utun
// with less looks before the buffer and ends in a panic: read with none,
// the first packet under capture ended the server (the root test of 21
// December 2026). The Device interface is the one taken over from
// wireguard-go and is as it was written, so an adapter that keeps
// something before the packet says it with the method Ahead of its own.
func Ahead(dev Device) int {
	type withAhead interface{ Ahead() int }
	if a, ok := dev.(withAhead); ok && a.Ahead() > 0 {
		return a.Ahead()
	}
	return 0
}
