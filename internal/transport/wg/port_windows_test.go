//go:build windows

package wg

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/skycoin/tuntap/internal/key"
)

// TestAPortThatIsHeldIsNotFree: the port of a hub is asked for before
// WireGuard binds it (see portIsFree). A port that another socket has must
// not be said to be free. Three sockets have it in turn, as programs make
// them: one for IPv4 only, one for IPv4 and IPv6 together, and one that owns
// the port with SO_EXCLUSIVEADDRUSE, as "wg" does.
func TestAPortThatIsHeldIsNotFree(t *testing.T) {
	for _, how := range []string{"IPv4 only", "IPv4 and IPv6", "exclusively"} {
		t.Run(how, func(t *testing.T) {
			var holder net.PacketConn
			var err error
			switch how {
			case "IPv4 only":
				holder, err = net.ListenPacket("udp4", ":0")
			case "IPv4 and IPv6":
				holder, err = net.ListenPacket("udp", ":0")
			case "exclusively":
				holder, err = listenExclusive(0)
			}
			if err != nil {
				t.Skipf("this system gives no such UDP socket: %v", err)
			}
			defer holder.Close()
			port := holder.LocalAddr().(*net.UDPAddr).Port
			if err := portIsFree(uint16(port)); err == nil {
				t.Fatalf("the port %d is held, %s, and portIsFree says it is free",
					port, how)
			}
		})
	}
}

// TestAPortThatIsFreeIsSaidToBeFree: asking must not refuse a port that
// nothing has.
func TestAPortThatIsFreeIsSaidToBeFree(t *testing.T) {
	probe, err := listenExclusive(0)
	if err != nil {
		t.Skipf("this system gives no UDP socket to test with: %v", err)
	}
	port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	if err := portIsFree(port); err != nil {
		t.Fatalf("the port %d is free, and portIsFree gave %v", port, err)
	}
}

// TestAPortThatIsHeldIsSaidByStart: what Start says of a port that another
// program has. WireGuard binds without SO_EXCLUSIVEADDRUSE on Windows, so
// its bind alone does not say it.
func TestAPortThatIsHeldIsSaidByStart(t *testing.T) {
	holder, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Skipf("this system gives no UDP socket to test with: %v", err)
	}
	defer holder.Close()
	port := holder.LocalAddr().(*net.UDPAddr).Port
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := New(Options{PrivateKey: private, Port: uint16(port)})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	err = tr.Start(tuntest.NewChannelTUN().TUN())
	if err == nil || !strings.Contains(err.Error(),
		fmt.Sprintf("UDP port %d", port)) {
		t.Fatalf("Start gave %v; it must say that the UDP port %d is taken",
			err, port)
	}
}
