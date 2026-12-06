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

// TestAPortThatIsHeldExclusivelyIsSaid: Windows lets a second socket share
// a UDP port with the first one, and the bind of WireGuard does not fail
// then (see portIsFree). A program that means to own a port holds it with
// SO_EXCLUSIVEADDRUSE, as "wg" does. A hub must hear that such a program has
// its port.
func TestAPortThatIsHeldExclusivelyIsSaid(t *testing.T) {
	holder, err := listenExclusive("udp4", 0)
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

// TestAPortThatIsFreeIsSaidToBeFree: the socket of WireGuard takes both
// families of IP, so the port is asked for in both.
func TestAPortThatIsFreeIsSaidToBeFree(t *testing.T) {
	probe, err := listenExclusive("udp4", 0)
	if err != nil {
		t.Skipf("this system gives no UDP socket to test with: %v", err)
	}
	port := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	if err := portIsFree(port); err != nil {
		t.Fatalf("port %d is free, and portIsFree gave %v", port, err)
	}
}
