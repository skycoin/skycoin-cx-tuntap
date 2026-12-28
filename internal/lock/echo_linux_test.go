//go:build !android

package lock

import (
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// echoAdapter is an adapter that sends every packet of IPv4 back to who sent
// it: the two addresses change places, and so do the ports, and with that
// the checksums stay right.
func echoAdapter(t *testing.T) tun.Device {
	t.Helper()
	dev, err := tun.CreateTUN("tuntap", 1420)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	t.Cleanup(func() {
		if err := dev.Close(); err != nil {
			t.Error(err)
		}
		<-ended
	})
	go func() {
		defer close(ended)
		room := tun.Ahead(dev)
		bufs, sizes := make([][]byte, dev.BatchSize()), make([]int, dev.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, room+1600)
		}
		for {
			n, err := dev.Read(bufs, sizes, room)
			if err != nil {
				return
			}
			for i := range n {
				p := bufs[i][room : room+sizes[i]]
				if len(p) < 28 || p[0] != 0x45 {
					continue
				}
				var src [4]byte
				copy(src[:], p[12:16])
				copy(p[12:16], p[16:20])
				copy(p[16:20], src[:])
				p[20], p[21], p[22], p[23] = p[22], p[23], p[20], p[21]
				if _, err := dev.Write([][]byte{bufs[i][:room+len(p)]}, room); err != nil {
					return
				}
			}
		}
	}()
	return dev
}
