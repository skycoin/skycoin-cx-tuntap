//go:build !windows

package svc

import "github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"

// On non-Windows systems, port ownership checks are not implemented yet
// (M7 for macOS, M9 for Linux). cxTree implements cxmgr.PortOwner and fails
// closed so "process" and "port open" are always refused.
var _ cxmgr.PortOwner = (*cxTree)(nil)

// OwnsListener fails closed on systems where port ownership cannot be asked.
func (t *cxTree) OwnsListener(string, uint16) (bool, error) {
	return false, cxmgr.ErrPortCheckUnsupported
}

// OwnsTCPPeer fails closed on systems where port ownership cannot be asked.
func (t *cxTree) OwnsTCPPeer(uint16, uint16) (bool, error) {
	return false, cxmgr.ErrPortCheckUnsupported
}
