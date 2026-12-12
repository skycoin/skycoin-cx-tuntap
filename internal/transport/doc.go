// Package transport defines the Transport interface: the replaceable part
// that moves packets between the adapter and the peers.
//
// The first implementation is the WireGuard one in package wg. The second
// is the one on SSH in package ssh, which carries the packets over a
// connection of TCP. config.json names the one a machine uses
// ("transport"), and both machines of a pair must name the same.
package transport
