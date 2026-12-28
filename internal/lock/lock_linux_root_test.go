//go:build linux && !android

package lock

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What only root can do, for real, in a network of the test's own
// (roottest.InOwnNetwork): the rules are in the nftables of the kernel, and
// what leaves the machine is heard on the cable.

// marked dials from a socket of tuntap.
func marked(network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return netcfg.NewBound(0).Dial(ctx, network, netip.MustParseAddrPort(address))
}

// atOnce says that err came within half a second.
func atOnce(t *testing.T, what string, try func() error) error {
	t.Helper()
	began := time.Now()
	err := try()
	if took := time.Since(began); err == nil || took > 500*time.Millisecond {
		t.Errorf("%s: %v after %v; want an error at once", what, err, took)
	}
	return err
}

func stateFolder(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(state.DefaultDir(), 0o711); err != nil {
		t.Fatal(err)
	}
}

func TestTheLockStopsAllButTuntapAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	stateFolder(t)
	in := roottest.NewInternet(t)
	l := Locker{}

	// A connection from before the lock, which is to be cut.
	old, err := roottest.Plain("tcp", netip.AddrPortFrom(roottest.Far, roottest.TCPPort).String())
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if what, err := l.State(); err != nil || what.On {
		t.Fatalf("before the lock its state is %+v, %v; want off", what, err)
	}
	on, err := l.Enable(Options{})
	if err != nil || !on {
		t.Fatalf("the lock is on: %v, %v; want on, nil", on, err)
	}
	if what, err := l.State(); err != nil || !what.On || !what.AsMade || what.Stays {
		t.Errorf("the state of the lock is %+v, %v; want on, as made, and not staying", what, err)
	}
	in.Forget()

	for _, to := range []netip.Addr{roottest.Far, roottest.Far6, roottest.Gateway} {
		if err := atOnce(t, "tcp to "+to.String(), func() error {
			_, err := roottest.AskTCP(to, roottest.Plain)
			return err
		}); !roottest.Refused(err) {
			t.Errorf("a connection to %s through the lock got %v; want that it is refused", to, err)
		}
		_ = atOnce(t, "udp to "+to.String(), func() error {
			return roottest.AskUDP(netip.AddrPortFrom(to, roottest.UDPPort), roottest.Plain)
		})
	}
	for _, ping := range [][]string{{"-c1", "-W1", "203.0.113.5"}, {"-6", "-c1", "-W1", "2001:db8:1::5"}} {
		if said := roottest.Tool("/usr/bin/ping", ping...); said.Err == nil {
			t.Errorf("ping %v got through the lock: %s", ping, said.Out)
		}
	}
	// By the card itself, past every route.
	past := net.Dialer{Timeout: time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), roottest.Card) }); cerr != nil {
			return cerr
		}
		return err
	}}
	if _, err := roottest.AskTCP(roottest.Far, past.Dial); err == nil {
		t.Error("a program of root that names the card got through the lock")
	}
	_ = old.SetDeadline(time.Now().Add(time.Second)) // the read says it
	_, _ = old.Write([]byte("still here"))
	buf := make([]byte, 64)
	for err = nil; err == nil; { // the first line may be there from before
		var n int
		if n, err = old.Read(buf); strings.Contains(string(buf[:n]), "still here") {
			t.Error("a connection from before the lock goes on")
			break
		}
	}
	if seen := in.Seen(); len(seen) != 0 {
		t.Errorf("with the lock on, these left the machine: %q", seen)
	}

	// The sockets of tuntap go through, by both families and by ping.
	for to, from := range map[netip.Addr]netip.Addr{roottest.Far: roottest.CardAddress,
		roottest.Far6: roottest.CardAddress6} {
		if got, err := roottest.AskTCP(to, marked); err != nil || got != from {
			t.Errorf("a socket of tuntap to %s: from %v, %v; want from %s", to, got, err, from)
		}
		if err := roottest.AskUDP(netip.AddrPortFrom(to, roottest.UDPPort), marked); err != nil {
			t.Errorf("a datagram of tuntap to %s: %v", to, err)
		}
	}
	roottest.Tool("/usr/bin/ping", "-c1", "-W1", "-m", "29813", "203.0.113.5").Ran(t, "a ping of tuntap")
	// The loopback is as it was.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c, err := roottest.Plain("tcp", ln.Addr().String()); err != nil {
		t.Errorf("the loopback under the lock: %v", err)
	} else {
		_ = c.Close()
	}

	if on, err := l.Disable(); err != nil || on {
		t.Fatalf("the lock is off: %v, %v; want off, nil", on, err)
	}
	if got, err := roottest.AskTCP(roottest.Far, roottest.Plain); err != nil || got != roottest.CardAddress {
		t.Errorf("after the lock a connection comes from %v, %v; want %s", got, err, roottest.CardAddress)
	}
	if on, err := l.Disable(); err != nil || on {
		t.Errorf("off a second time: %v, %v; want off, nil", on, err)
	}
}

// asAccount runs do on a thread that is the account uid, and that ends with it.
// Only what do asks of the kernel itself is asked as that account.
func asAccount(uid uintptr, do func() error) error {
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // and it is never unlocked
		if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, uid, uid, uid); errno != 0 {
			done <- errno
			return
		}
		done <- do()
	}()
	return <-done
}

// TestDHCPIsNotForTheCXProcessesAsRoot: where the machine lets every account
// have every port, the account of the CX processes does not get out by those of
// DHCP. The account of another part of the system does, and that of a person does
// not.
func TestDHCPIsNotForTheCXProcessesAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	stateFolder(t)
	in := roottest.NewInternet(t)
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_unprivileged_port_start", []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	const cx, network, person = 990, 991, 1000
	old := lookUpAccount
	t.Cleanup(func() { lookUpAccount = old })
	lookUpAccount = func(string) (*user.User, error) { return &user.User{Uid: strconv.Itoa(cx)}, nil }
	l := Locker{}
	if on, err := l.Enable(Options{}); err != nil || !on {
		t.Fatalf("the lock is on: %v, %v; want on, nil", on, err)
	}
	for _, c := range []struct {
		uid uintptr
		out bool
	}{{cx, false}, {network, true}, {person, false}} {
		in.Forget()
		err := asAccount(c.uid, func() error {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			if err := unix.Bind(fd, &unix.SockaddrInet4{Port: 68}); err != nil {
				return errors.Join(errors.New("the port of DHCP"), err)
			}
			err = unix.Sendto(fd, []byte("x"), 0, &unix.SockaddrInet4{Port: 67, Addr: roottest.Far.As4()})
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EHOSTUNREACH) {
				return nil // the lock said no: the cable tells
			}
			return err
		})
		if err != nil {
			t.Errorf("the account %d: %v", c.uid, err)
		}
		left := slices.ContainsFunc(in.Seen(), func(line string) bool { return strings.HasSuffix(line, ":67") })
		if left != c.out {
			t.Errorf("a datagram of the account %d by the ports of DHCP left the machine: %v; want %v", c.uid, left, c.out)
		}
	}
}

// TestNothingComesInUnderTheLockAsRoot: what asks from outside gets no
// answer, and what passes through the machine is stopped. The answers to
// tuntap itself come in.
func TestNothingComesInUnderTheLockAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	stateFolder(t)
	in := roottest.NewInternet(t)
	// A program of the machine that listens for everybody.
	ln, err := net.Listen("tcp", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// A container behind the machine, which sends on what is for it.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{"link add inner type dummy", "addr add 172.30.0.1/24 dev inner", "link set inner up",
		"neigh add 172.30.0.9 lladdr 02:00:00:00:00:09 dev inner"} {
		roottest.Tool("/usr/sbin/ip", strings.Fields(args)...).Ran(t, args)
	}
	passed := func() string {
		data, err := os.ReadFile("/proc/net/dev")
		if err != nil {
			t.Fatal(err)
		}
		_, line, _ := strings.Cut(string(data), "inner:")
		return strings.Fields(line)[9] // the packets that were sent
	}
	in.Do(func() {
		roottest.Tool("/usr/sbin/ip", "route", "add", "172.30.0.0/24", "via", "192.0.2.2").Ran(t, "the way to the container")
	})
	// ask is what the internet can do to the machine.
	ask := func() (in4, in6 error, through bool) {
		before := passed()
		in.Do(func() {
			for address, err := range map[string]*error{"192.0.2.2:8080": &in4, "[2001:db8::2]:8080": &in6} {
				var c net.Conn
				if c, *err = net.DialTimeout("tcp", address, 700*time.Millisecond); c != nil {
					_ = c.Close() // nothing was sent
				}
			}
			if c, err := net.Dial("udp", "172.30.0.9:7"); err != nil {
				t.Error(err)
			} else {
				_, _ = c.Write([]byte("hello")) // whether it went through is read below
				_ = c.Close()
			}
		})
		time.Sleep(50 * time.Millisecond)
		return in4, in6, passed() != before
	}
	if in4, in6, through := ask(); in4 != nil || in6 != nil || !through {
		t.Fatalf("without the lock the internet gets %v and %v, and through %v; want that all is open", in4, in6, through)
	}
	if on, err := (Locker{}).Enable(Options{}); err != nil || !on {
		t.Fatal(on, err)
	}
	if in4, in6, through := ask(); in4 == nil || in6 == nil || through {
		t.Errorf("under the lock the internet gets %v and %v, and through %v; want that nothing is open", in4, in6, through)
	}
	in.Forget()
	if err := roottest.AskUDP(netip.AddrPortFrom(roottest.Far, roottest.UDPPort), marked); err != nil {
		t.Errorf("the answer to tuntap itself did not come in: %v", err)
	}
	if seen := in.Seen(); !slices.Equal(seen, []string{"udp 192.0.2.2 > 203.0.113.5:7"}) {
		t.Errorf("on the cable were %q; want the datagram of tuntap alone", seen)
	}
}

// TestTheAdapterAndTheStrictWayBackAsRoot: with an adapter, what goes into
// it is not stopped; and where the kernel checks the way back strictly, the
// answers to tuntap still come in.
func TestTheAdapterAndTheStrictWayBackAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	stateFolder(t)
	roottest.NewInternet(t)
	for _, name := range []string{"all", roottest.Card} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("1"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// An adapter that sends every datagram back.
	dev := echoAdapter(t)
	cfg := netcfg.Config{Address: netip.MustParsePrefix("10.10.0.2/32"),
		Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, MTU: 1420}
	id := netcfg.TunnelID(dev)
	if on, err := (Locker{}).Enable(Options{Tunnel: id}); err != nil || !on {
		t.Fatal(on, err)
	}
	if err := (netcfg.Configurer{}).Apply(context.Background(), dev, cfg); err != nil {
		t.Fatal(err)
	}
	if err := roottest.AskUDP(netip.MustParseAddrPort("198.18.0.1:9"), roottest.Plain); err != nil {
		t.Errorf("a datagram of a program did not go into the adapter and back: %v", err)
	}
	if got, err := roottest.AskTCP(roottest.Far, marked); err != nil || got != roottest.CardAddress {
		t.Errorf("with a strict way back, a socket of tuntap: from %v, %v; want from %s", got, err, roottest.CardAddress)
	}
	if err := (netcfg.Configurer{}).Reset(dev, cfg); err != nil {
		t.Error(err)
	}
}

// TestTheKillSwitchStaysAsRoot: its rules are there without a server, and in
// the file for the start of the machine, and that file alone makes the lock.
func TestTheKillSwitchStaysAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	stateFolder(t)
	in := roottest.NewInternet(t)
	l := Locker{}
	if on, err := l.Enable(Options{Tunnel: 1, Stay: true}); err != nil || !on {
		t.Fatal(on, err)
	}
	if what, err := l.State(); err != nil || !what.On || !what.Stays || !what.AsMade {
		t.Errorf("the state of the lock is %+v, %v; want on, staying, as made", what, err)
	}
	if info, err := os.Stat(BootFile()); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file for the start of the machine: %v, %v; want the rights 0600", info, err)
	}
	if err := l.Rest(); err != nil {
		t.Fatalf("rest: %v", err)
	}
	if what, err := l.State(); err != nil || !what.On || !what.Stays {
		t.Errorf("without a server the state of the lock is %+v, %v; want on, staying", what, err)
	}
	// A start of the machine: no table is there, and the unit loads the file.
	roottest.Tool("/usr/sbin/nft", "flush", "ruleset").Ran(t, "no rules, as after a start")
	roottest.Tool("/usr/sbin/nft", "-f", BootFile()).Ran(t, "the rules of the file")
	if what, err := l.State(); err != nil || !what.On || !what.Stays {
		t.Errorf("after a start the state of the lock is %+v, %v; want on, staying", what, err)
	}
	in.Forget()
	if _, err := roottest.AskTCP(roottest.Far, roottest.Plain); !roottest.Refused(err) {
		t.Errorf("after a start a connection got %v; want that it is refused", err)
	}
	if seen := in.Seen(); len(seen) != 0 {
		t.Errorf("after a start these left the machine: %q", seen)
	}
	// Without the kill switch the file goes; and what somebody changed in the
	// table is seen.
	if on, err := l.Enable(Options{}); err != nil || !on {
		t.Fatal(on, err)
	}
	roottest.OfFile(BootFile()).Gone(t, "the file for the start of the machine")
	roottest.Tool("/usr/sbin/nft", "insert", "rule", "inet", "tuntap", "going", "accept").Ran(t, "a hole in the lock")
	if what, err := l.State(); err != nil || !what.On || what.AsMade {
		t.Errorf("with a rule of another in it the state of the lock is %+v, %v; want not as made", what, err)
	}
	if on, err := l.Disable(); err != nil || on {
		t.Errorf("off: %v, %v", on, err)
	}
}
