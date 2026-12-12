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
// public key of the other. From it both make, with HKDF-SHA256
// (key.Derive), the user key of the pair (Ed25519), which the machine
// that dials signs with, and the key of the hint. The machine that
// listens takes that user key and no other.
//
// The host key is of one connection. The machine that dials makes a fresh
// key of X25519 for each connection, and sends its public half. The host
// key (Ed25519) is made of the secret of the pair and of a second one:
// X25519 of that fresh key and the key of the machine that listens. The
// machine that dials computes it with the fresh private key, and the
// machine that listens with its own private key. So only the machine with
// the private key of the hub can show the host key that a client waits
// for: who has the private key of a client is that client, and is not its
// hub. And the host key, which SSH shows in clear, is another one in every
// connection. All the rest is plain SSH: the key exchange, the signatures
// and the cipher are those of golang.org/x/crypto/ssh, with keys that are
// fresh for each connection.
//
// The machine that listens must know which pair a connection is of
// before it shows a host key. The machine that dials says it in the
// comment of its SSH version line, as a hint: the fresh public key, and a
// MAC of it under the key of the hint. Only the two machines can make it
// or tell whose it is.
//
// # A machine that is no peer
//
// A first line with the hint of no peer ends the connection there. The
// hub sends not one byte, makes no key exchange, and gives nothing of the
// SSH library to that machine.
//
// A hint that a machine saw on the way can be sent again by it. It gets a
// key exchange and no further: it has no user key. Such tries are held to
// a number: ten failed handshakes in a minute with the hint of one peer
// from one network, and one more is closed at its first line. While a
// handshake is made, the library reads the connection through a gate,
// which hands it only as many packets as a handshake has (gate). The
// handshakes that wait are 32 at most, and 4 of one network: an address
// of IPv4, a /64 of IPv6. The log has one line a minute of the machines
// that are no peers, one a minute of the failed handshakes with the hint
// of one peer from one network, and 20 a minute of those in all. A line
// is short, and in words of this program, never in those of the other
// machine.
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
// connection that does not answer in time is closed. When a connection
// has ended, the status says so at once (PeerStatus.Ended): the peer is
// not online, whenever it was last heard.
package ssh
