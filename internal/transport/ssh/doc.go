// Package ssh is the transport on SSH: the second implementation of
// transport.Transport, next to the one on WireGuard (package wg). It
// carries the packets of the adapter over an SSH connection, which is a
// TCP connection: it gets through a network that lets no UDP pass. On a
// line that loses packets it stalls, as every tunnel over TCP does, and
// WireGuard does not. Both machines of a pair use the same transport
// (docs/design/SSH-transport.md).
//
// # Who dials
//
// A peer with an endpoint is dialed, at that endpoint. A transport with a
// port listens on it, as TCP, and takes the connection of any of its
// peers. So a client dials its hub, and a hub waits for its clients.
// When a connection ends, the machine that dialed dials again.
//
// # The keys
//
// A peer is its public key, as with WireGuard, and config.json has
// nothing new for SSH. The two machines of a pair can compute one secret
// that nobody else can: X25519 of the private key of the one and the
// public key of the other. From it both make, with HKDF-SHA256, the two
// SSH keys of the pair (Ed25519): the host key, which the machine that
// listens shows, and the user key, which the machine that dials signs
// with. The machine that dials takes that host key and no other, and the
// machine that listens takes that user key and no other. All of it is
// plain SSH: the key exchange, the signatures and the ciphers are those
// of golang.org/x/crypto/ssh, with keys that are fresh for each
// connection.
//
// The machine that listens must know which pair a connection is of
// before it shows a host key. The machine that dials says it in the
// comment of its SSH version line, as a hint: a random number, and a MAC
// of it under a third key of the pair. Only the two machines can make it
// or tell whose it is. A hint of no peer gets a host key that is made for
// the moment, and no key is taken from it.
//
// # The packets
//
// The machine that dials opens one channel. Each packet goes into it with
// its length before it, in two bytes. The server gives a session nothing
// else: no shell, no command, no forwarding.
//
// A packet of the adapter goes to the peer whose allowed networks have its
// destination, the longest network first. A packet of a peer is taken only
// when its source is in the allowed networks of that peer. A packet for a
// peer that is not connected, or whose connection does not take packets
// as fast as they come, is dropped: one slow peer does not hold the
// others.
//
// # Who is there
//
// Each machine asks the other every so often whether it is there, inside
// the connection. "The last handshake" of a peer is the end of the SSH
// handshake, or the last time since that the peer was heard so. A
// connection that does not answer in time is closed.
package ssh
