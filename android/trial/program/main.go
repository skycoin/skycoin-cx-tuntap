//go:build android

// Command program is the Go side of the small app of M8
// (docs/design/M8-android.md, section 6). The app starts it as a process of
// its own, from the folder of its installed libraries, and hands it the
// adapter over a Unix socket. Behind the adapter are the lists and the
// stack of tuntap as they are on the desktop, with the default "allow".
//
// It writes what it does to the standard output, which the app keeps. No
// address and no name is written: the phone may be one that is in use.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// message is one line of the app. The first one has Adapter, and the file
// descriptor of the adapter comes with it.
type message struct {
	Adapter *adapter `json:"adapter"`
	Network *network `json:"network"`
}

type adapter struct {
	MTU       uint32       `json:"mtu"`
	Addresses []netip.Addr `json:"addresses"`
	// Names is the address in the adapter that the phone asks for names.
	// The program asks the server of the network of the moment instead, so
	// a change of the network needs no new adapter.
	Names netip.Addr `json:"names"`
}

// network is the network that the phone uses now. With no address, there
// is none.
type network struct {
	Kind      string         `json:"kind"`
	Addresses []netip.Prefix `json:"addresses"`
	Names     []netip.Addr   `json:"names"`
	Way6      bool           `json:"way6"`
}

var (
	now   atomic.Pointer[network]
	names netip.Addr

	tcpMade, tcpFailed, udpMade, udpFailed atomic.Int64
)

func say(format string, args ...any) { fmt.Printf(format+"\n", args...) }

func main() {
	if err := run(); err != nil {
		say("ended: %v", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("the path of the socket is missing")
	}
	path := os.Args[1]
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	say("ready")
	conn, err := ln.AcceptUnix()
	if err != nil {
		return err
	}
	if err := fromTheApp(conn); err != nil {
		return err
	}

	first := make([]byte, 64<<10)
	fd, n, err := receive(conn, first)
	if err != nil {
		return err
	}
	lines := bufio.NewScanner(io.MultiReader(bytes.NewReader(first[:n]), conn))
	if !lines.Scan() {
		return errors.New("the app sent no first message")
	}
	var m message
	if err := json.Unmarshal(lines.Bytes(), &m); err != nil {
		return err
	}
	if m.Adapter == nil {
		return errors.New("the first message has no adapter")
	}
	names = m.Adapter.Names
	now.Store(&network{})

	dev, name, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return fmt.Errorf("the adapter from the app: %w", err)
	}
	lists, err := filter.New(dev, filter.Rules{Default: filter.Allow})
	if err != nil {
		return err
	}
	local, err := forward.New(lists, options(m.Adapter))
	if err != nil {
		return err
	}
	lists.Carry(local)
	if err := local.Start(); err != nil {
		return err
	}
	say("adapter %s is open, pid %d, uid %d", name, os.Getpid(), os.Getuid())

	// The app went away when its end of the socket is closed.
	gone := make(chan error, 1)
	go func() {
		for lines.Scan() {
			var m message
			if err := json.Unmarshal(lines.Bytes(), &m); err != nil {
				gone <- err
				return
			}
			if m.Network != nil {
				now.Store(m.Network)
				say("network: %q, %d addresses, %d servers of names, IPv6 %v",
					m.Network.Kind, len(m.Network.Addresses), len(m.Network.Names), m.Network.Way6)
			}
		}
		gone <- errors.Join(errors.New("the app closed the socket"), lines.Err())
	}()

	began, last := time.Now(), time.Now()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case err := <-gone:
			return errors.Join(err, local.Close())
		case <-local.Done():
			return errors.Join(errors.New("the adapter is gone"), local.Err(), local.Close())
		case <-tick.C:
			// Round takes the monotonic clock out, which stops while the
			// phone sleeps: a long step is a sleep.
			t := time.Now().Round(0)
			say("alive %s, step %s: TCP %d made %d failed, UDP %d made %d failed",
				t.Sub(began.Round(0)).Round(time.Second), t.Sub(last.Round(0)).Round(time.Second),
				tcpMade.Load(), tcpFailed.Load(), udpMade.Load(), udpFailed.Load())
			last = t
		}
	}
}

// fromTheApp reports whether the other end has the account of the app.
func fromTheApp(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var asked error
	if err := raw.Control(func(fd uintptr) {
		cred, asked = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if asked != nil {
		return asked
	}
	if int(cred.Uid) != os.Getuid() {
		return fmt.Errorf("uid %d is not the app", cred.Uid)
	}
	return nil
}

// receive reads the first bytes of the app, and the file descriptor that
// comes with them.
func receive(conn *net.UnixConn, b []byte) (fd, n int, err error) {
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(b, oob)
	if err != nil {
		return 0, 0, err
	}
	controls, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return 0, 0, err
	}
	if len(controls) != 1 {
		return 0, 0, errors.New("no file descriptor came with the first message")
	}
	fds, err := unix.ParseUnixRights(&controls[0])
	if err != nil {
		return 0, 0, err
	}
	return fds[0], n, nil
}

// options is what the stack is given: on Android it cannot ask the system
// for the network cards, so all of it comes from what the app said.
func options(a *adapter) forward.Options {
	return forward.Options{
		Local: a.Addresses,
		MTU:   a.MTU,
		Dial: func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
			to, err := server(addr)
			if err != nil {
				return nil, err
			}
			d := net.Dialer{Timeout: 20 * time.Second}
			c, err := d.DialContext(ctx, network, to.String())
			// The port names nobody, and says what kind of call it was.
			what := fmt.Sprintf("TCP to port %d", addr.Port())
			if addr.Addr() == names {
				what += " of the server of names"
			}
			count(&tcpMade, &tcpFailed, what, err)
			return c, err
		},
		ListenPacket: func(network string, addr *net.UDPAddr, dst netip.Addr) (net.PacketConn, error) {
			c, err := net.ListenUDP(network, addr)
			count(&udpMade, &udpFailed, "UDP", err)
			if err != nil || dst != names {
				return c, err
			}
			return &namesConn{UDPConn: c}, nil
		},
		// The pings are not part of this trial.
		ListenEcho: func(string, string) (net.PacketConn, error) {
			return nil, errors.New("no pings in the trial")
		},
		Own: func() (own []netip.Addr, err error) {
			for _, p := range now.Load().Addresses {
				own = append(own, p.Addr())
			}
			return own, nil
		},
		Broadcasts: func() ([]netip.Addr, error) { return nil, nil },
		Way6: func() error {
			if now.Load().Way6 {
				return nil
			}
			return errors.New("the network has no IPv6")
		},
		Networks: func() (in []netip.Prefix, err error) {
			for _, p := range now.Load().Addresses {
				in = append(in, p.Masked())
			}
			return in, nil
		},
		// The format alone: the rest may name an address.
		Logf: func(format string, _ ...any) { say("stack: %s", format) },
	}
}

// count counts what was made. Of an error only its number is written, for
// its text has the address.
func count(made, failed *atomic.Int64, what string, err error) {
	if err == nil {
		made.Add(1)
		return
	}
	failed.Add(1)
	var no syscall.Errno
	if errors.As(err, &no) {
		say("%s failed: %v", what, no)
	}
}

// server puts the server of names of the network in the place of the
// address of the adapter.
func server(addr netip.AddrPort) (netip.AddrPort, error) {
	if addr.Addr() != names {
		return addr, nil
	}
	for _, name := range now.Load().Names {
		// The socket has the family of the address of the adapter.
		if name.Is4() == names.Is4() {
			return netip.AddrPortFrom(name, addr.Port()), nil
		}
	}
	return addr, errors.New("the network has no server of names")
}

// namesConn is the socket of a flow to the address for names. What goes
// out goes to the server of the network, and what comes back has the
// address of the adapter again, for the stack takes answers from there.
type namesConn struct{ *net.UDPConn }

func (c *namesConn) WriteTo(b []byte, to net.Addr) (int, error) {
	udp, ok := to.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("not an address of UDP")
	}
	real, err := server(udp.AddrPort())
	if err != nil {
		return 0, err
	}
	return c.UDPConn.WriteToUDPAddrPort(b, real)
}

func (c *namesConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := c.UDPConn.ReadFromUDPAddrPort(b)
	if err != nil {
		return n, nil, err
	}
	return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(names, from.Port())), nil
}
