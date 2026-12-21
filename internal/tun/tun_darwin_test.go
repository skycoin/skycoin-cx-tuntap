//go:build darwin

package tun

import "testing"

// TestUTUNKeepsTheFamilyBeforeThePacket: utun keeps the family of the
// packet in the four bytes before it, and says so. No adapter is opened
// here.
func TestUTUNKeepsTheFamilyBeforeThePacket(t *testing.T) {
	if got := (&NativeTun{}).Ahead(); got != 4 {
		t.Errorf("utun keeps %d bytes before the packet; want 4", got)
	}
}
