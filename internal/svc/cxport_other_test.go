//go:build !windows && !darwin

package svc

import (
	"errors"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

func TestLinuxPortOwnerFailsClosed(t *testing.T) {
	var tree cxTree
	if ok, err := tree.OwnsListener("tcp", 7007); ok || !errors.Is(err, cxmgr.ErrPortCheckUnsupported) {
		t.Errorf("OwnsListener returned (%v, %v); want (false, ErrPortCheckUnsupported)", ok, err)
	}
	if ok, err := tree.OwnsTCPPeer(7007, 50000); ok || !errors.Is(err, cxmgr.ErrPortCheckUnsupported) {
		t.Errorf("OwnsTCPPeer returned (%v, %v); want (false, ErrPortCheckUnsupported)", ok, err)
	}
}
