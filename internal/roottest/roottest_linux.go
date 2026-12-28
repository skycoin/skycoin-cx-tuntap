//go:build !android

package roottest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// serviceFile is where install puts the service (package svc).
	serviceFile = "/etc/systemd/system/tuntap.service"

	// machineLock is the file by which the tests that need root keep the
	// machine to one program of them at a time. It is of root alone, and goes
	// when the machine is started again.
	machineLock = "/run/tuntap-as-root.lock"

	// nobody is the account "nobody" of the system.
	nobody = 65534

	// openFolder is where a folder that every account may read is made.
	openFolder = "/tmp"
)

// insideName is the variable that says to a program of a test that it is in
// a network of its own, and for which test.
const insideName = "TUNTAP_TEST_INSIDE"

// InOwnNetwork runs the test in a network of its own: true says that the
// test is in it, and goes on; false that it ran, and there is nothing left
// to do. It needs root, and is skipped like the others (Asked).
//
// The test runs in a second process of its program, with a network and a
// view of the files that are its own (namespaces(7)). It has no card but
// what the test makes. The folders that tuntap writes in are empty or are
// copies: /run, so that no service of the machine is reached, /var/lib, and
// /etc. All of it goes with the process. So the test cannot cut the machine
// off, and does not wait for others.
func InOwnNetwork(t *testing.T) bool {
	t.Helper()
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set, as the others that need root")
	}
	if os.Geteuid() != 0 {
		t.Skip("it needs root: run the tests with sudo")
	}
	if os.Getenv(insideName) == t.Name() {
		moveIn(t)
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=30s")
	cmd.Env = append(os.Environ(), insideName+"="+t.Name())
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET | unix.CLONE_NEWNS}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("in a network of its own: %v\n%s", err, out)
	} else if testing.Verbose() {
		t.Logf("in a network of its own:\n%s", out)
	}
	return false
}

// moveIn makes the view of the files that the test has. It runs once, in the
// process of the test.
func moveIn(t *testing.T) {
	t.Helper()
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	// Nothing that is mounted here is seen outside.
	must("keeping the mounts to this process", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	for _, folder := range []string{"/run", "/var/lib"} {
		must("an empty "+folder, unix.Mount("tuntap-test", folder, "tmpfs", 0, "mode=0755"))
	}
	must("the folders of /etc", os.MkdirAll("/run/etc/upper", 0o755))
	must("the folders of /etc", os.MkdirAll("/run/etc/work", 0o755))
	must("a copy of /etc", unix.Mount("tuntap-test", "/etc", "overlay", 0,
		"lowerdir=/etc,upperdir=/run/etc/upper,workdir=/run/etc/work"))
	Tool("/usr/sbin/ip", "link", "set", "lo", "up").Ran(t, "the loopback")
}

// The addresses of the internet of a test.
var (
	// CardAddress is the address of the machine on its card, and Gateway the
	// one of its router.
	CardAddress = netip.MustParseAddr("192.0.2.2")
	Gateway     = netip.MustParseAddr("192.0.2.1")
	// CardAddress6 is its address of IPv6.
	CardAddress6 = netip.MustParseAddr("2001:db8::2")
	// Far and Far6 are two machines of the internet, and FarDNS one that
	// answers names.
	Far    = netip.MustParseAddr("203.0.113.5")
	Far6   = netip.MustParseAddr("2001:db8:1::5")
	FarDNS = netip.MustParseAddr("1.1.1.1")
	// CardAddress2 is the address of the machine after it moved to another
	// network (Move).
	CardAddress2 = netip.MustParseAddr("198.51.100.2")
)

// The ports that every machine of the internet answers on: TCPPort says
// from where it was asked, and sends back what it gets; UDPPort sends back.
const (
	Card    = "card"
	TCPPort = 80
	UDPPort = 7
)

// Internet is a small internet behind a cable of the test: a second network,
// with a router, machines that answer, and an ear on the cable.
type Internet struct {
	// do is what is to be done in the internet (Do).
	do chan func()

	mu   sync.Mutex
	seen []string
}

// NewInternet makes the internet, and gives this machine a card in it with
// an address and a way out. The test is in a network of its own
// (InOwnNetwork).
func NewInternet(t *testing.T) *Internet {
	t.Helper()
	in := &Internet{do: make(chan func())}
	made := make(chan error, 1)
	ready := make(chan int, 1)
	wired := make(chan struct{})
	var live func()
	live = func() {
		// The thread is in the network of the internet, and never leaves it:
		// it ends with the goroutine. What it opens stays there, whoever
		// reads it.
		runtime.LockOSThread()
		if unix.Gettid() == os.Getpid() {
			// Not the first thread of the process: /proc/net is the network of
			// that one, and is to stay the one of the machine. It is held here
			// until another has the internet.
			defer runtime.UnlockOSThread()
			taken := make(chan struct{})
			go func() { runtime.LockOSThread(); close(taken); live() }()
			<-taken
			return
		}
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			made <- err
			return
		}
		ready <- unix.Gettid()
		<-wired
		made <- in.open()
		for do := range in.do {
			do()
		}
	}
	go live()
	t.Cleanup(func() { close(in.do) })
	ip := func(args string) {
		t.Helper()
		Tool("/usr/sbin/ip", strings.Fields(args)...).Ran(t, "ip "+args)
	}
	select {
	case err := <-made:
		t.Fatalf("a second network: %v", err)
	case thread := <-ready:
		ip(fmt.Sprintf("link add %s type veth peer name wan netns %d", Card, thread))
	}
	ip("addr add 192.0.2.2/24 dev " + Card)
	ip("addr add 2001:db8::2/64 dev " + Card + " nodad")
	ip("link set " + Card + " up")
	close(wired)
	if err := <-made; err != nil {
		t.Fatalf("the internet of the test: %v", err)
	}
	ip("route add default via 192.0.2.1")
	ip("-6 route add default via 2001:db8::1")
	// The cable is there for both ends a moment later.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", netip.AddrPortFrom(Far, TCPPort).String(), time.Second)
		if err == nil {
			_ = c.Close() // nothing was sent
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the internet of the test does not answer: %v", err)
		}
	}
	in.Forget()
	return in
}

// open makes the internet, on the thread that is in it.
func (in *Internet) open() error {
	for _, args := range []string{
		"link set lo up",
		"addr add 192.0.2.1/24 dev wan", "addr add 198.51.100.1/24 dev wan",
		"addr add 2001:db8::1/64 dev wan nodad", "link set wan up",
		"addr add 203.0.113.5/32 dev lo", "addr add 1.1.1.1/32 dev lo",
		"addr add 2001:db8:1::5/128 dev lo nodad",
	} {
		if said := Tool("/usr/sbin/ip", strings.Fields(args)...); said.Err != nil {
			return fmt.Errorf("ip %s: %w: %s", args, said.Err, said.Out)
		}
	}
	for _, a := range []netip.Addr{Far, Far6, FarDNS, Gateway} {
		ln, err := net.Listen("tcp", netip.AddrPortFrom(a, TCPPort).String())
		if err != nil {
			return err
		}
		go answerTCP(ln)
		for _, port := range []uint16{UDPPort, 53} {
			pc, err := net.ListenPacket("udp", netip.AddrPortFrom(a, port).String())
			if err != nil {
				return err
			}
			go answerUDP(pc)
		}
	}
	return in.listen()
}

// answerTCP says to each that connects from where it did, and sends back
// what it gets. It ends with the process of the test.
func answerTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			if _, err := fmt.Fprintf(c, "%s\n", c.RemoteAddr()); err == nil {
				_, _ = io.Copy(c, c) // a client that went away is no fault
			}
		}()
	}
}

// answerUDP sends every datagram back.
func answerUDP(pc net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(buf[:n], from) // a client that went away is no fault
	}
}

// listen hears every packet that comes over the cable from the machine.
func (in *Internet) listen() error {
	every := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(every))
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 1<<16)
		for {
			n, from, err := unix.Recvfrom(fd, buf, 0)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return
			}
			if ll, ok := from.(*unix.SockaddrLinklayer); !ok || ll.Pkttype == unix.PACKET_OUTGOING ||
				ll.Pkttype == unix.PACKET_LOOPBACK || ll.Hatype == unix.ARPHRD_LOOPBACK {
				continue
			}
			if what := packetSays(buf[:n]); what != "" {
				in.mu.Lock()
				if !slices.Contains(in.seen, what) {
					in.seen = append(in.seen, what)
				}
				in.mu.Unlock()
			}
		}
	}()
	return nil
}

// packetSays is a packet in words: "tcp 192.0.2.2 > 203.0.113.5:80". It is
// "" for what is no packet of IP, and for the neighbour discovery and the
// reports of the listeners, which every network has.
func packetSays(p []byte) string {
	var src, dst netip.Addr
	var protocol byte
	var rest []byte
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		src, dst = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
		protocol, rest = p[9], p[min(int(p[0]&15)*4, len(p)):]
	case len(p) >= 40 && p[0]>>4 == 6:
		src, dst = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
		protocol, rest = p[6], p[40:]
	default:
		return ""
	}
	switch {
	case protocol == 0, protocol == 2: // the options before a report, and IGMP
		return ""
	case protocol == 1 && len(rest) > 0:
		return fmt.Sprintf("icmp %s > %s type %d", src, dst, rest[0])
	case protocol == 58 && len(rest) > 0:
		if rest[0] >= 130 && rest[0] <= 143 {
			return ""
		}
		return fmt.Sprintf("icmp6 %s > %s type %d", src, dst, rest[0])
	case (protocol == 6 || protocol == 17) && len(rest) >= 4:
		name := map[byte]string{6: "tcp", 17: "udp"}[protocol]
		return fmt.Sprintf("%s %s > %s", name, src, netip.AddrPortFrom(dst, binary.BigEndian.Uint16(rest[2:])))
	}
	return fmt.Sprintf("protocol %d %s > %s", protocol, src, dst)
}

// Do does something in the internet: a socket that is opened in it is one of
// the internet.
func (in *Internet) Do(what func()) {
	done := make(chan struct{})
	in.do <- func() { defer close(done); what() }
	<-done
}

// Seen is what came over the cable since Forget, each once.
func (in *Internet) Seen() []string {
	// What was sent just now is heard a moment later.
	time.Sleep(50 * time.Millisecond)
	in.mu.Lock()
	defer in.mu.Unlock()
	return slices.Clone(in.seen)
}

// Forget forgets what came over the cable up to now.
func (in *Internet) Forget() {
	time.Sleep(50 * time.Millisecond)
	in.mu.Lock()
	in.seen = nil
	in.mu.Unlock()
}

// Move takes the machine to another network by the same card, as another
// Wi-Fi does: its address is CardAddress2 after it.
func (in *Internet) Move(t *testing.T) {
	t.Helper()
	for _, args := range []string{"addr flush dev " + Card + " scope global", "addr add 198.51.100.2/24 dev " + Card,
		"route add default via 198.51.100.1"} {
		Tool("/usr/sbin/ip", strings.Fields(args)...).Ran(t, "ip "+args)
	}
}

// AskTCP connects to a machine of the internet, and gives the address that
// it was asked from. What is sent comes back whole, or that is an error.
func AskTCP(to netip.Addr, dial func(network, address string) (net.Conn, error)) (from netip.Addr, err error) {
	c, err := dial("tcp", netip.AddrPortFrom(to, TCPPort).String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return netip.Addr{}, err
	}
	// More than one packet, and more than one of the largest: the adapter
	// takes and gives several at once.
	sent := bytes.Repeat([]byte("0123456789abcdef"), 1<<14)
	go func() { _, _ = c.Write(sent) }() // what does not come back says it
	var line []byte
	for one := make([]byte, 1); ; {
		if _, err := io.ReadFull(c, one); err != nil {
			return netip.Addr{}, err
		}
		if one[0] == '\n' {
			break
		}
		line = append(line, one[0])
	}
	got := make([]byte, len(sent))
	if _, err := io.ReadFull(c, got); err != nil {
		return netip.Addr{}, fmt.Errorf("what was sent did not come back: %w", err)
	}
	if !bytes.Equal(got, sent) {
		return netip.Addr{}, errors.New("what came back is not what was sent")
	}
	ap, err := netip.ParseAddrPort(string(line))
	return ap.Addr().Unmap(), err
}

// AskUDP sends a datagram to a port of the internet, and waits a second for
// it to come back.
func AskUDP(to netip.AddrPort, dial func(network, address string) (net.Conn, error)) error {
	c, err := dial("udp", to.String())
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		return err
	}
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err == nil && string(buf[:n]) != "hello" {
		err = fmt.Errorf("what came back is %q", buf[:n])
	}
	return err
}

// Plain dials as every program of the machine does.
func Plain(network, address string) (net.Conn, error) {
	return net.DialTimeout(network, address, 2*time.Second)
}

// Apart is for a test that needs root and runs beside nothing else of the
// machine: true when it is to go on. On Linux it is in a network and with files
// of its own (InOwnNetwork).
func Apart(t *testing.T) bool {
	t.Helper()
	return InOwnNetwork(t)
}
