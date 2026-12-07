package wg

import (
	"testing"

	wgdevice "golang.zx2c4.com/wireguard/device"

	"github.com/skycoin/tuntap/internal/state"
)

// TestTheLargestPacketIsWhatConfigAllows: wireguard-go carries IP packets
// of at most MaxContentSize bytes: 1984 on Windows, where a longer one is
// lost without a word, and 65503 on macOS and on Linux. So config.json
// may name no larger MTU, on every system. When a new wireguard-go changes
// the number, MaxMTU in internal/state changes with it. This test says so.
func TestTheLargestPacketIsWhatConfigAllows(t *testing.T) {
	if state.MaxMTU != wgdevice.MaxContentSize {
		t.Errorf("config.json may name an MTU of %d on this system, and the "+
			"transport carries IP packets of at most %d bytes. MaxMTU in "+
			"internal/state must say the same",
			state.MaxMTU, wgdevice.MaxContentSize)
	}
}
