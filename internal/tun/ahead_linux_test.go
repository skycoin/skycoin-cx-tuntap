//go:build linux

package tun

import "testing"

// TestAheadOfLinux: an adapter with the header of virtio says the room it
// needs, for Write goes back so far from where the packet begins; one
// without it needs none.
func TestAheadOfLinux(t *testing.T) {
	if got := Ahead(&NativeTun{vnetHdr: true}); got != virtioNetHdrLen || got == 0 {
		t.Errorf("an adapter with the header of virtio needs %d bytes; want %d", got, virtioNetHdrLen)
	}
	if got := Ahead(&NativeTun{}); got != 0 {
		t.Errorf("an adapter without the header needs %d bytes; want none", got)
	}
}
