//go:build windows

package device

import (
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// The adapter must have one GUID, always the same: Windows makes a new
// network profile for every GUID. The value was made once with uuidgen,
// and nothing may change it.
func TestTheAdapterHasOneFixedGUID(t *testing.T) {
	const want = "{2e8035a9-6dfd-46c0-9064-d3a656c9f7dd}"
	if requestedGUID != want {
		t.Fatalf("the GUID of the adapter is %q, want %q: it must never "+
			"change", requestedGUID, want)
	}
	// Windows writes a GUID in capitals.
	if got := adapterGUID().String(); !strings.EqualFold(got, requestedGUID) {
		t.Errorf("the GUID reads back as %q, want %q", got, requestedGUID)
	}
}

// internal/tun makes the adapter with the tunnel type and the GUID that
// are set here. Nothing is made: wintun.dll is not next to the test.
func TestTheLibraryIsToldTheTunnelTypeAndTheGUID(t *testing.T) {
	if tunnelType != "Tuntap" {
		t.Fatalf("the tunnel type is %q, want %q", tunnelType, "Tuntap")
	}
	prepareWintun()
	if tun.WintunTunnelType != tunnelType {
		t.Errorf("internal/tun has the tunnel type %q, want %q",
			tun.WintunTunnelType, tunnelType)
	}
	if tun.WintunStaticRequestedGUID == nil ||
		*tun.WintunStaticRequestedGUID != adapterGUID() {
		t.Errorf("internal/tun has the GUID %v, want %v",
			tun.WintunStaticRequestedGUID, adapterGUID())
	}
}
