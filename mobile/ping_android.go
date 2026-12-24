package mobile

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// listenEcho is the ListenEcho of the stack.
func listenEcho(string, string) (net.PacketConn, error) { return newPings(openPing), nil }

// openPing opens a ping socket that is bound to id.
func openPing(id uint16) (net.PacketConn, error) {
	fd, err := unix.Socket(unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	f := os.NewFile(uintptr(fd), "ping")
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: int(id)}); err != nil {
		return nil, errors.Join(os.NewSyscallError("bind", err), f.Close())
	}
	// It takes a copy of the descriptor.
	c, err := net.FilePacketConn(f)
	return c, errors.Join(err, f.Close())
}
