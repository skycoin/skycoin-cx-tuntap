//go:build windows

package tun

// Ahead says that wintun keeps nothing before the packet (Ahead).
func (tun *NativeTun) Ahead() int { return 0 }
