// Package transport defines the Transport interface: the replaceable part
// that moves packets between the adapter and the peers.
//
// The first implementation is the WireGuard one in package wg. An SSH
// transport would be a second implementation of the same interface.
package transport
