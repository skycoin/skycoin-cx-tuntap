package ssh

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/skycoin/tuntap/internal/transport"
)

// reusing listens on a port of this machine as a program does that wants
// a port another program has: with SO_REUSEADDR.
func reusing(port int) (net.Listener, error) {
	config := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var failed error
		err := c.Control(func(fd uintptr) {
			failed = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
		})
		if err != nil {
			return err
		}
		return failed
	}}
	return config.Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

func portOf(t *testing.T, ln net.Listener) int {
	t.Helper()
	at, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("the listener is at %v", ln.Addr())
	}
	return at.Port
}

// TestThePortOfTheListenerIsItsOwn (SSH-07 of the security review of
// 2026-12-12): while the transport listens on a port, no second program
// takes that port, whatever it sets. And when another program has the
// port first, the transport says so at its start, and does not listen
// next to it.
func TestThePortOfTheListenerIsItsOwn(t *testing.T) {
	// What Windows does with a listener that sets nothing, as Go's does: a
	// second program of the same account takes the port with SO_REUSEADDR.
	// This is said, and not held to: it is of Windows, not of us.
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if second, err := reusing(portOf(t, plain)); err != nil {
		t.Logf("without the option, this Windows refuses a second program by itself: %v", err)
	} else {
		t.Log("without the option, a second program of this account took the port of a listener")
		second.Close()
	}
	plain.Close()

	// The listener of the transport (TestMain keeps it to the loopback).
	own, err := listenTCP(anyPort)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if second, err := reusing(portOf(t, own)); err == nil {
		second.Close()
		t.Error("a second program took the port that the transport listens on")
	} else {
		t.Logf("a second program is refused: %v", err)
	}

	// The converse: another program is first.
	first, err := reusing(0)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	port := portOf(t, first)
	tr, err := New(Options{PrivateKey: newKey(t), Port: uint16(port), Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	err = tr.Start(tuntest.NewChannelTUN().TUN())
	var taken *transport.PortError
	if !errors.As(err, &taken) || !taken.TCP || int(taken.Port) != port {
		t.Fatalf("with the port %d taken by another program, Start gave %v; want that the TCP port is not free",
			port, err)
	}
	t.Logf("the transport says: %v", err)
}
