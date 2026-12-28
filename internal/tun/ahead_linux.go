//go:build linux

package tun

// Ahead says how many bytes the adapter needs before each packet (Ahead).
// An adapter that this program made (CreateTUN) takes several packets at
// once, and Write puts the header that says so before each of them
// (IFF_VNET_HDR). One that Android made has none.
func (tun *NativeTun) Ahead() int {
	if tun.vnetHdr {
		return virtioNetHdrLen
	}
	return 0
}
