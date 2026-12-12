//go:build windows

package netcfg

import (
	"net"
	"testing"
)

// TestAPortThatIsHeldIsNotFree: the port of a hub is asked for before
// WireGuard binds it (see UDPPortFree). A port that another socket has must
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
			if err := UDPPortFree(uint16(port)); err == nil {
				t.Fatalf("the port %d is held, %s, and UDPPortFree says it is free",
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
	if err := UDPPortFree(port); err != nil {
		t.Fatalf("the port %d is free, and UDPPortFree gave %v", port, err)
	}
}
