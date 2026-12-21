package svc

import (
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// A process of an instance that has ports, for the tests of whose port it
// is (cxport_windows_test.go, cxport_darwin_test.go). It is the test
// binary, started as a CX program is. Given "late" after its flag, it
// takes a moment before it accepts a connection, after it said its ports,
// as a program does that is busy (cxport_darwin_test.go).

// lateAccept is how long the helper waits before it accepts, when it is
// asked to accept late: within peerWait, and long enough to be seen.
const lateAccept = 100 * time.Millisecond

func runPortHelper(late bool) int {
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer tcpLn.Close()
	wildLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer wildLn.Close()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer udpConn.Close()

	go func() {
		if late {
			time.Sleep(lateAccept) // its ports are said meanwhile
		}
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()

	fmt.Printf("PORTS %d %d %d\n",
		tcpLn.Addr().(*net.TCPAddr).Port,
		udpConn.LocalAddr().(*net.UDPAddr).Port,
		wildLn.Addr().(*net.TCPAddr).Port)
	_, _ = io.ReadAll(os.Stdin)
	return 0
}

// TestPortHelperChild is invoked as a child process by the tests of the
// port ownership of a system (cxport_windows_test.go,
// cxport_darwin_test.go); it does nothing when run normally.
func TestPortHelperChild(t *testing.T) {
	const flag = "-test.run=^TestPortHelperChild$"
	if len(os.Args) < 2 || os.Args[1] != flag {
		return
	}
	if len(os.Args) > 3 || (len(os.Args) == 3 && os.Args[2] != "late") {
		return
	}
	os.Exit(runPortHelper(len(os.Args) == 3))
}
