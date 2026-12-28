package svc

import "github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"

// An app of Android may not read the table of the sockets. cxTree implements
// cxmgr.PortOwner and fails closed, so "process" and "port open" are always
// refused.
var _ cxmgr.PortOwner = (*cxTree)(nil)

// OwnsListener fails closed on systems where port ownership cannot be asked.
func (t *cxTree) OwnsListener(string, uint16) (bool, error) {
	return false, cxmgr.ErrPortCheckUnsupported
}

// OwnsTCPPeer fails closed on systems where port ownership cannot be asked.
func (t *cxTree) OwnsTCPPeer(uint16, uint16) (bool, error) {
	return false, cxmgr.ErrPortCheckUnsupported
}
