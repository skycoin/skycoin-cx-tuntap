//go:build darwin

package svc

import (
	"encoding/binary"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The sockets of the processes, as the kernel gives them through
// proc_info, and whose port it is.

func TestTheSocketsOfAProcessAreReadAsTheTablesOfWindows(t *testing.T) {
	var p portsOf
	p.tcp = listen(t)
	t.Cleanup(p.close)
	var err error
	if p.udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	if p.wild, err = net.Listen("tcp4", "0.0.0.0:0"); err != nil {
		t.Fatal(err)
	}
	if p.v6, err = net.Listen("tcp6", "[::1]:0"); err != nil {
		t.Fatal(err)
	}
	// A connection made to the listener.
	done := make(chan net.Conn, 1)
	go func() {
		c, err := p.tcp.Accept()
		if err != nil {
			return
		}
		done <- c
	}()
	p.conn, err = net.Dial("tcp4", p.tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var server net.Conn
	select {
	case server = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not accepted")
	}
	defer server.Close()
	clientPort := uint16(p.conn.LocalAddr().(*net.TCPAddr).Port)

	pid := uint32(os.Getpid())
	tcp, udp := socketsOf(pid)
	if len(tcp) == 0 || len(udp) == 0 {
		t.Fatalf("the process has %d sockets of TCP and %d of UDP in the table; it has some", len(tcp), len(udp))
	}
	tcpPort, udpPort := p.ports()
	me := []uint32{pid}
	if !ownsLoopbackTCPListener(tcp, tcpPort, me) {
		t.Errorf("the listener on 127.0.0.1:%d is not found among %d sockets of TCP", tcpPort, len(tcp))
	}
	if !ownsLoopbackUDPSocket(udp, udpPort, me) {
		t.Errorf("the socket of UDP on 127.0.0.1:%d is not found among %d", udpPort, len(udp))
	}
	if !ownsLoopbackTCPPeer(tcp, tcpPort, clientPort, me) {
		t.Errorf("the connection on 127.0.0.1:%d from the port %d is not found", tcpPort, clientPort)
	}
	// The addresses are read each at its place, from what the kernel wrote
	// of the listener: its address is 127.0.0.1, and a listener has no
	// foreign address (0.0.0.0).
	raw := socketBufferOf(t, pid, tcpPort)
	if a := ([4]byte)(raw[iniLaddr4 : iniLaddr4+4]); a != loopbackV4 {
		t.Errorf("the local address of the listener is read as %v at its place; want %v", a, loopbackV4)
	}
	if a := ([4]byte)(raw[iniFaddr4 : iniFaddr4+4]); a != [4]byte{} {
		t.Errorf("the foreign address of the listener is read as %v at its place; want none", a)
	}
	if p := binary.BigEndian.Uint16(raw[iniLport:]); p != tcpPort {
		t.Errorf("the local port of the listener is read as %d; want %d", p, tcpPort)
	}

	// Another account's process: the same sockets, and another process.
	other := []uint32{pid + 400000}
	if ownsLoopbackTCPListener(tcp, tcpPort, other) || ownsLoopbackUDPSocket(udp, udpPort, other) ||
		ownsLoopbackTCPPeer(tcp, tcpPort, clientPort, other) {
		t.Error("the sockets are said to be of a process that has none")
	}
	// The listener on every address is in the table, and is no listener on
	// the loopback; the one of IPv6 is not in the table at all.
	wildPort := uint16(p.wild.Addr().(*net.TCPAddr).Port)
	v6Port := uint16(p.v6.Addr().(*net.TCPAddr).Port)
	var wildFound, v6Found bool
	for _, r := range tcp {
		switch {
		case r.localPort == wildPort && r.state == tcpListen:
			wildFound = true
			if r.localAddr != [4]byte{} {
				t.Errorf("the listener on every address is read as %v", r.localAddr)
			}
			if ownsLoopbackTCPListener(tcp, wildPort, me) {
				t.Error("the listener on every address is said to be one on the loopback")
			}
		case r.localPort == v6Port && r.state == tcpListen:
			v6Found = true
		}
	}
	if !wildFound {
		t.Error("the listener on every address is not in the table")
	}
	if v6Found {
		t.Error("a socket of IPv6 is in the table")
	}

	// The whole system has them too.
	all, allUDP, err := socketTable(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !ownsLoopbackTCPListener(all, tcpPort, me) || !ownsLoopbackUDPSocket(allUDP, udpPort, me) {
		t.Errorf("in the table of the system (%d of TCP, %d of UDP) the sockets of this process "+
			"are not found", len(all), len(allUDP))
	}
	if pids, err := groupPIDs(syscall.Getpgrp()); err != nil || !containsPID(pids, pid) {
		t.Errorf("the group of this process is %v, %v; this process is in it", pids, err)
	}
}

// socketBufferOf is what the kernel wrote of the socket of the process pid
// that has the local port port, or makes the test fail.
func socketBufferOf(t testing.TB, pid uint32, port uint16) []byte {
	t.Helper()
	fds, ok := descriptorsOf(pid)
	if !ok {
		t.Fatalf("the descriptors of the process %d are not read", pid)
	}
	var info [socketInfoSize]byte
	for _, fd := range fds {
		n, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO,
			procInfoCallPIDFDInfo, uintptr(pid), procPIDFDSocketInfo, fd,
			uintptr(unsafe.Pointer(&info)), uintptr(len(info)))
		if errno != 0 || n < uintptr(len(info)) {
			continue
		}
		if info[iniVflag] == 1 && binary.BigEndian.Uint16(info[iniLport:]) == port {
			return info[:]
		}
	}
	t.Fatalf("no socket of the process %d has the port %d", pid, port)
	return nil
}

// lookInto asks for what only the account of the process pid may know: how much
// memory it has.
func lookInto(pid int) error {
	_, err := residentOf(pid)
	return err
}

// portsOf is what a program has: a listener of TCP on the
// loopback, a socket of UDP on the loopback, a listener on every address,
// a listener of IPv6, and a connection made to the listener of the
// loopback.
type portsOf struct {
	tcp  net.Listener
	conn net.Conn
	udp  net.PacketConn
	wild net.Listener
	v6   net.Listener
}

func (p *portsOf) close() {
	for _, c := range []interface{ Close() error }{p.conn, p.tcp, p.udp, p.wild, p.v6} {
		if c != nil {
			_ = c.Close()
		}
	}
}

func (p *portsOf) ports() (tcp, udp uint16) {
	return uint16(p.tcp.Addr().(*net.TCPAddr).Port), uint16(p.udp.LocalAddr().(*net.UDPAddr).Port)
}

// containsPID says whether pids has pid.
func containsPID(pids []uint32, pid uint32) bool {
	for _, p := range pids {
		if p == pid {
			return true
		}
	}
	return false
}
