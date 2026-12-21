//go:build linux

package tun

// Ahead says that the adapter keeps nothing before the packet (Ahead): it
// is made without the packet information of Linux (IFF_NO_PI).
func (tun *NativeTun) Ahead() int { return 0 }
