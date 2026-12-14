//go:build windows

package svc

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/cxmgr"
)

func runPortHelper() int {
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

// TestWindowsOwnPortVerification tests the real Windows job-object and
// GetExtendedTcpTable / GetExtendedUdpTable port ownership checks (section 5.1).
func TestWindowsOwnPortVerification(t *testing.T) {
	testWindowsOwnPortWithChild(t)
}

// TestWindowsPortHelperChild is invoked as a child process by
// TestWindowsOwnPortVerification; it does nothing when run normally.
func TestWindowsPortHelperChild(t *testing.T) {
	if len(os.Args) != 2 || os.Args[1] != "-test.run=^TestWindowsPortHelperChild$" {
		return
	}
	os.Exit(runPortHelper())
}

func testWindowsOwnPortWithChild(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer inW.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		t.Fatal(err)
	}
	defer outR.Close()

	dir := t.TempDir()
	tree, err := (CXProcesses{}).Start(cxmgr.Run{
		Name:    "portcheck-test",
		Program: exe,
		Args:    []string{"-test.run=^TestWindowsPortHelperChild$"},
		Dir:     dir,
		Stdin:   inR,
		Stdout:  outW,
		Stderr:  outW,
		Memory:  cxmgr.DefaultMemory,
	})
	_ = inR.Close()
	if err != nil {
		_ = outW.Close()
		t.Fatalf("starting helper child in CX job: %v", err)
	}
	waited := false
	stopChild := func() {
		if waited {
			return
		}
		waited = true
		_ = inW.Close()
		_ = tree.Kill()
		_ = tree.Wait()
		_ = outW.Close()
	}
	defer stopChild()

	owner, ok := tree.(cxmgr.PortOwner)
	if !ok {
		t.Fatal("Windows cxTree does not implement cxmgr.PortOwner")
	}

	lineCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(outR)
		sent := false
		for sc.Scan() {
			text := sc.Text()
			if !sent && strings.HasPrefix(text, "PORTS ") {
				lineCh <- text
				sent = true
			}
		}
	}()
	var portsLine string
	select {
	case portsLine = <-lineCh:
	case <-time.After(15 * time.Second):
		t.Fatal("helper child did not report its listening ports")
	}
	fields := strings.Fields(portsLine)
	if len(fields) != 4 {
		t.Fatalf("unexpected helper output: %q", portsLine)
	}
	tcpPort, _ := strconv.Atoi(fields[1])
	udpPort, _ := strconv.Atoi(fields[2])
	wildPort, _ := strconv.Atoi(fields[3])

	// 1. Own loopback TCP and UDP ports are accepted.
	if owned, err := owner.OwnsListener("tcp", uint16(tcpPort)); err != nil || !owned {
		t.Errorf("own loopback TCP port %d: got (%v, %v); want (true, nil)", tcpPort, owned, err)
	}
	if owned, err := owner.OwnsListener("udp", uint16(udpPort)); err != nil || !owned {
		t.Errorf("own loopback UDP port %d: got (%v, %v); want (true, nil)", udpPort, owned, err)
	}

	// 2. Wildcard 0.0.0.0 listener owned by the child is REFUSED.
	if owned, err := owner.OwnsListener("tcp", uint16(wildPort)); err != nil || owned {
		t.Errorf("wildcard 0.0.0.0 TCP port %d: got (%v, %v); want (false, nil)", wildPort, owned, err)
	}

	// 3. Established TCP connection to child's port passes OwnsTCPPeer.
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", tcpPort), 5*time.Second)
	if err != nil {
		t.Fatalf("dialing child TCP port %d: %v", tcpPort, err)
	}
	localPort := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
	if owned, err := owner.OwnsTCPPeer(uint16(tcpPort), localPort); err != nil || !owned {
		t.Errorf("OwnsTCPPeer(%d, %d) for child: got (%v, %v); want (true, nil)", tcpPort, localPort, owned, err)
	}
	_ = conn.Close()

	// 4. Listener and UDP socket of ANOTHER process (this test process, outside
	// the child's job) are REFUSED both before and after connect.
	otherTCP, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer otherTCP.Close()
	otherTCPPort := uint16(otherTCP.Addr().(*net.TCPAddr).Port)
	go func() {
		if c, err := otherTCP.Accept(); err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	otherUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer otherUDP.Close()
	otherUDPPort := uint16(otherUDP.LocalAddr().(*net.UDPAddr).Port)

	if owned, err := owner.OwnsListener("tcp", otherTCPPort); err != nil || owned {
		t.Errorf("other process TCP port %d: got (%v, %v); want (false, nil)", otherTCPPort, owned, err)
	}
	if owned, err := owner.OwnsListener("udp", otherUDPPort); err != nil || owned {
		t.Errorf("other process UDP port %d: got (%v, %v); want (false, nil)", otherUDPPort, owned, err)
	}
	otherConn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", otherTCPPort), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	otherLocal := uint16(otherConn.LocalAddr().(*net.TCPAddr).Port)
	if owned, err := owner.OwnsTCPPeer(otherTCPPort, otherLocal); err != nil || owned {
		t.Errorf("OwnsTCPPeer(%d, %d) for other process: got (%v, %v); want (false, nil)", otherTCPPort, otherLocal, owned, err)
	}
	_ = otherConn.Close()

	// 5. After the child exits and its job closes, checks return false cleanly.
	stopChild()
	if owned, err := owner.OwnsListener("tcp", uint16(tcpPort)); err != nil || owned {
		t.Errorf("after exit OwnsListener: got (%v, %v); want (false, nil)", owned, err)
	}
}
