//go:build darwin

package tun

// utunAhead is the room utun needs before each packet: there it says of
// which family the packet is, in 4 bytes.
const utunAhead = 4

// Ahead says how many bytes utun keeps before the packet (Ahead).
func (tun *NativeTun) Ahead() int { return utunAhead }
