//go:build windows || darwin

package netcfg

// index4 is asked by boundTo (bound_windows.go, bound_darwin.go), as the
// two bind a socket by its family. The mark of Linux has none
// (bound_linux.go).

// index4 says whether a socket of Go is of IPv4, by its network.
func index4(network string) bool {
	switch network {
	case "tcp", "udp", "ip", "ip4", "tcp4", "udp4":
		return true
	}
	return len(network) > 0 && network[len(network)-1] == '4'
}
