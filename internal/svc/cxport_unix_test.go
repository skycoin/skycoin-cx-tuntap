//go:build darwin || (linux && !android)

package svc

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// Whose port it is, on macOS and Linux, with real processes and sockets.

// listen makes a listener of TCP on the loopback, which does not share
// its port.
func listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// portChild is the helper with ports (cxport_helper_test.go), started as
// the manager starts a CX program.
type portChild struct {
	owner          cxmgr.PortOwner
	tcp, udp, wild uint16
}

// startPortChild starts it, with extra after its flag ("late": it takes a
// moment before it accepts a connection). The test ends it.
func startPortChild(t testing.TB, extra ...string) *portChild {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		t.Fatal(err)
	}
	tree, err := (CXProcesses{}).Start(cxmgr.Run{
		Name:    "portcheck-test",
		Program: exe,
		Args:    append([]string{"-test.run=^TestPortHelperChild$"}, extra...),
		Dir:     t.TempDir(),
		Stdin:   inR,
		Stdout:  outW,
		Stderr:  outW,
		Memory:  cxmgr.DefaultMemory,
	})
	_ = inR.Close()
	if err != nil {
		_ = inW.Close()
		_ = outW.Close()
		_ = outR.Close()
		t.Fatalf("starting the helper with ports: %v", err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = inW.Close()
			_ = tree.Kill()
			_ = tree.Wait()
			_ = outW.Close()
			_ = outR.Close()
		})
	}
	t.Cleanup(stop)

	line := make(chan string, 1)
	go func() {
		lines := bufio.NewScanner(outR)
		for lines.Scan() {
			if strings.HasPrefix(lines.Text(), "PORTS ") {
				line <- lines.Text()
				return
			}
		}
		line <- ""
	}()
	child := &portChild{owner: tree.(cxmgr.PortOwner)}
	select {
	case text := <-line:
		if _, err := fmt.Sscanf(text, "PORTS %d %d %d", &child.tcp, &child.udp, &child.wild); err != nil {
			t.Fatalf("the helper says %q: %v", text, err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the helper did not say its ports")
	}
	return child
}

// TestOwnPortVerification: whose port it is, with a real process.
func TestOwnPortVerification(t *testing.T) {
	child := startPortChild(t)
	owner, tcpPort, udpPort, wildPort := child.owner, child.tcp, child.udp, child.wild

	// 1. Own loopback TCP and UDP ports are accepted.
	if owned, err := owner.OwnsListener("tcp", tcpPort); err != nil || !owned {
		t.Errorf("own loopback TCP port %d: got (%v, %v); want (true, nil)", tcpPort, owned, err)
	}
	if owned, err := owner.OwnsListener("udp", udpPort); err != nil || !owned {
		t.Errorf("own loopback UDP port %d: got (%v, %v); want (true, nil)", udpPort, owned, err)
	}

	// 2. Wildcard 0.0.0.0 listener owned by the child is REFUSED.
	if owned, err := owner.OwnsListener("tcp", wildPort); err != nil || owned {
		t.Errorf("the listener on every address, port %d: got (%v, %v); want (false, nil)", wildPort, owned, err)
	}
	if owned, err := owner.OwnsListener("tcp", 0); err != nil || owned {
		t.Errorf("port 0: got (%v, %v); want (false, nil)", owned, err)
	}
	if _, err := owner.OwnsListener("sctp", 80); err == nil {
		t.Error("a protocol that is not known is no error")
	}

	// 3. Established TCP connection to child's port passes OwnsTCPPeer.
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", tcpPort), 5*time.Second)
	if err != nil {
		t.Fatalf("dialing child TCP port %d: %v", tcpPort, err)
	}
	localPort := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
	if owned, err := owner.OwnsTCPPeer(tcpPort, localPort); err != nil || !owned {
		t.Errorf("OwnsTCPPeer(%d, %d) for child: got (%v, %v); want (true, nil)", tcpPort, localPort, owned, err)
	}
	_ = conn.Close()

	// 4. Listener and UDP socket of ANOTHER process (this test process, outside
	// the child's group) are REFUSED.
	otherTCP := listen(t)
	defer otherTCP.Close()
	go func() {
		if c, err := otherTCP.Accept(); err == nil {
			defer c.Close()
		}
	}()
	otherTCPPort := uint16(otherTCP.Addr().(*net.TCPAddr).Port)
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

	// 5. After the child exits, checks return false cleanly.
	//
	// The helper is not stopped here: t.Cleanup stops it. A tree whose
	// process ended says "no" (nothing of the group is left).
	tree := treeOf(999999) // no process
	if owned, err := tree.OwnsListener("tcp", tcpPort); err != nil || owned {
		t.Errorf("a tree of no process: got (%v, %v); want (false, nil)", owned, err)
	}
	if owned, err := tree.OwnsTCPPeer(tcpPort, localPort); err != nil || owned {
		t.Errorf("a tree of no process, the connection: got (%v, %v); want (false, nil)", owned, err)
	}
}

// TestTheEndOfAConnectionIsWaitedForUntilTheProgramAcceptsIt: the table
// is read from the descriptors of the processes, and the end of a program
// in a connection that came to its listener is one of them only once it
// accepted the connection. The stack asks whose end it is as soon as its
// own dial is answered. So the question is asked again for a while
// (peerWait). Without that it failed on the runner of the CI on macOS, on
// 21 December 2026: the helper had not accepted yet, and the connection
// was said to be nobody's. A program that is not of the tree is not
// found after the wait either (the fourth step of the test above).
func TestTheEndOfAConnectionIsWaitedForUntilTheProgramAcceptsIt(t *testing.T) {
	child := startPortChild(t, "late")
	owner, tcpPort := child.owner, child.tcp
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", tcpPort), 5*time.Second)
	if err != nil {
		t.Fatalf("dialing the child's TCP port %d: %v", tcpPort, err)
	}
	defer conn.Close()
	localPort := uint16(conn.LocalAddr().(*net.TCPAddr).Port)

	// The handshake is done, and the program has not accepted: its end of
	// the connection is no descriptor of the tree yet.
	proc, ok := owner.(*cxProcess)
	if !ok {
		t.Fatalf("the owner of the ports is a %T, want *cxProcess", owner)
	}
	pids, err := groupPIDs(proc.PID())
	if err != nil || len(pids) == 0 {
		t.Fatalf("the group of the helper: %v, %v", pids, err)
	}
	rows, err := connectionsOf(pids)
	if err != nil {
		t.Fatal(err)
	}
	if ownsLoopbackTCPPeer(rows, tcpPort, localPort, pids) {
		t.Fatal("the end of the helper is among the descriptors of its group before it accepted")
	}

	began := time.Now()
	owned, err := owner.OwnsTCPPeer(tcpPort, localPort)
	waited := time.Since(began)
	if err != nil || !owned {
		t.Errorf("OwnsTCPPeer(%d, %d) for a helper that accepts late: got (%v, %v) after %v; want (true, nil)",
			tcpPort, localPort, owned, err, waited)
	}
	if waited < lateAccept/2 {
		t.Errorf("it took %v; want that the helper is waited for, about %v", waited, lateAccept)
	}
}

// treeOf is a tree as the manager makes it, for the group of the leader
// pgid: enough for the questions of whose port it is. The group of this
// process is that of the test binary (Getpgrp), and not its process alone.
func treeOf(pgid int) *cxProcess {
	return &cxProcess{cxTree: cxTree{cmd: &exec.Cmd{Process: &os.Process{Pid: pgid}}}}
}

// TestAPortThatCanBeSharedIsNotTheTreesOwn: a socket can come to a port
// only when the one that has it asked to share. Then a connection may
// reach a program that is not the tree's, and the port is refused: as the
// table has the other socket, so when it has it not.
func TestAPortThatCanBeSharedIsNotTheTreesOwn(t *testing.T) {
	tree := treeOf(syscall.Getpgrp())
	// Of TCP: a listener that does not share is the tree's own.
	plain := listen(t)
	defer plain.Close()
	port := uint16(plain.Addr().(*net.TCPAddr).Port)
	if owned, err := tree.OwnsListener("tcp", port); err != nil || !owned {
		t.Fatalf("the listener on %d: got (%v, %v); want (true, nil)", port, owned, err)
	}
	if shared("tcp", port) {
		t.Error("a socket could be bound next to a listener that does not share")
	}
	plain.Close()

	// One that asks to share is not the tree's own, alone or not: another
	// socket can come to the port. The table has it, with its process in
	// the group; it is the sharing that refuses it.
	first, err := sharing.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	port = uint16(first.Addr().(*net.TCPAddr).Port)
	if !shared("tcp", port) {
		t.Error("a socket could not be bound next to a listener that shares")
	}
	pids, err := groupPIDs(syscall.Getpgrp())
	if err != nil {
		t.Fatal(err)
	}
	tcp, _, err := socketTable(pids)
	if err != nil {
		t.Fatal(err)
	}
	if !ownsLoopbackTCPListener(tcp, port, pids) {
		t.Error("the listener that shares is not in the table, with its process in the group")
	}
	second, err := sharing.Listen(context.Background(), "tcp4", first.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	for _, when := range []string{"with another socket on it", "alone"} {
		if owned, err := tree.OwnsListener("tcp", port); err != nil || owned {
			t.Errorf("the listener that shares, %s: got (%v, %v); want (false, nil)", when, owned, err)
		}
		second.Close()
	}
	first.Close()

	// Of UDP: one that does not share is the tree's own.
	plainUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer plainUDP.Close()
	port = uint16(plainUDP.LocalAddr().(*net.UDPAddr).Port)
	if owned, err := tree.OwnsListener("udp", port); err != nil || !owned {
		t.Errorf("the socket of UDP on %d: got (%v, %v); want (true, nil)", port, owned, err)
	}
	if shared("udp", port) {
		t.Error("a socket could be bound next to one of UDP that does not share")
	}
	plainUDP.Close()

	// One that asks to share is not: a datagram may come to the other.
	firstUDP, err := sharing.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer firstUDP.Close()
	port = uint16(firstUDP.LocalAddr().(*net.UDPAddr).Port)
	if owned, err := tree.OwnsListener("udp", port); err != nil || owned {
		t.Errorf("the socket of UDP that shares on %d: got (%v, %v); want (false, nil)", port, owned, err)
	}
	other, err := sharing.ListenPacket(context.Background(), "udp4", firstUDP.LocalAddr().String())
	if err != nil {
		t.Fatalf("binding next to a socket that shares: %v", err)
	}
	other.Close()
}

// sharing is how a socket is made that asks to share its port.
var sharing = net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
	return c.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	})
}}

// BenchmarkSocketTable is what one read of the sockets of the system
// costs: the stack asks whose port it is for every connection.
func BenchmarkSocketTable(b *testing.B) {
	for b.Loop() {
		if _, _, err := socketTable(nil); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkOwnsListener is what one look at the owner of a port costs.
func BenchmarkOwnsListener(b *testing.B) {
	child := startPortChild(b)
	for b.Loop() {
		if owned, err := child.owner.OwnsListener("udp", child.udp); err != nil || !owned {
			b.Fatalf("the port of the child is not its own: %v, %v", owned, err)
		}
	}
}
