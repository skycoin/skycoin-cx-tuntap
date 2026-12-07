//go:build !windows

package wg

// portIsFree says whether a hub can listen on the UDP port. On these
// systems the bind of WireGuard fails by itself when another program has
// the port, so there is nothing to ask before it.
func portIsFree(uint16) error { return nil }
