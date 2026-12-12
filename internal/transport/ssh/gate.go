package ssh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
)

// The gate of a connection that came in, while its handshake is made.
//
// The SSH library reads a connection in a goroutine of its own, and puts
// every packet that comes after the key exchange on a queue of 16 for the
// handshake to take. When the handshake gives up, nobody takes from the
// queue any more: a reader that waits there with one more packet waits for
// good, and with it a second goroutine and the memory of the connection.
// Closing the connection does not end it. A machine that ends a key
// exchange and then writes more packets than the queue holds leaves that
// behind with every try, with no key (SSH-01 of the security review of
// 2026-12-13).
//
// So the library does not get the connection itself, but a gate before
// it. Until the handshake has ended, the gate hands on at most afterKeys
// packets that come after the key exchange: fewer than the queue holds, so
// the reader of the library never waits there. A handshake of this program
// has five. With one more the gate ends the connection, and the reader
// ends with it.
//
// The gate counts packets, so it must see where one ends. Before the key
// exchange has ended a packet is not encrypted. After it, the length of a
// packet is in clear with AES-GCM, and that is why the transport takes
// that cipher and no other: ChaCha20-Poly1305 encrypts the length too
// (algorithms).

const (
	// afterKeys is how many packets after the key exchange the library is
	// handed before the handshake has ended. Its queue holds 16.
	afterKeys = 12
	// clearMost and sealedMost are how long a packet may be while the
	// handshake is made: before the key exchange has ended, and after it.
	// The longest of this program are the key of ML-KEM in the exchange
	// (about 1,250 bytes) and the signature of the user key (about 250).
	clearMost  = 16 << 10
	sealedMost = 4 << 10
	// newKeys is the number of the message that ends a key exchange (RFC
	// 4253, 7.3), and tagOfGCM the length of what AES-GCM puts after a
	// packet.
	newKeys  = 21
	tagOfGCM = 16
)

// What ends a connection at the gate.
var (
	errTooMany = fmt.Errorf("it sent more than %d packets after the key exchange, "+
		"before the handshake had ended", afterKeys)
	errTooLong  = errors.New("it sent a packet that is longer than any of a handshake")
	errTooShort = errors.New("it sent a packet that is too short to be one")
)

// gate is the connection as the library gets it, on the machine that
// listens.
type gate struct {
	net.Conn

	mu sync.Mutex
	// first is the version line, which was read already: a read gives it
	// again, and then goes on with the connection.
	first []byte
	// through says that the handshake has ended: nothing is counted any
	// more.
	through bool
	// sealed says that the other machine has ended the key exchange: what
	// it sends from here on is encrypted.
	sealed bool
	// head is the beginning of the packet that is being read, as far as
	// it has come (got bytes), and left how many bytes of that packet are
	// still to come. ends says that it is the packet that ends the key
	// exchange.
	head [6]byte
	got  int
	left int
	ends bool
	// packets counts the packets after the key exchange.
	packets int
	// err is why the gate hands on nothing more.
	err error
}

// newGate is the gate of a connection whose version line was read.
func newGate(c net.Conn, line []byte) *gate {
	return &gate{Conn: c, first: line}
}

// letThrough ends the counting: the handshake has ended.
func (g *gate) letThrough() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.through = true
}

func (g *gate) Read(b []byte) (int, error) {
	g.mu.Lock()
	if len(g.first) > 0 {
		n := copy(b, g.first)
		g.first = g.first[n:]
		g.mu.Unlock()
		return n, nil
	}
	if err := g.err; err != nil && !g.through {
		g.mu.Unlock()
		return 0, err
	}
	g.mu.Unlock()

	n, err := g.Conn.Read(b)
	if n == 0 {
		return 0, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.through {
		return n, err
	}
	ok, stop := g.pass(b[:n])
	if stop == nil {
		return n, err
	}
	// What came before the packet that is one too many is handed on, and
	// nothing after it.
	g.err = stop
	if ok == 0 {
		return 0, stop
	}
	return ok, nil
}

// pass follows the packets in what was read, and says how many of the
// bytes the library may have: all of them, with nil, or those before a
// packet that ends the connection, with why.
//
// It reads a packet as the library does (connectionState.readPacket): four
// bytes of length, and then that many bytes, and after the key exchange
// the tag of AES-GCM besides. Before the key exchange has ended, the
// second of those bytes is the number of the message.
func (g *gate) pass(data []byte) (int, error) {
	for i := 0; i < len(data); {
		if g.left > 0 {
			n := min(g.left, len(data)-i)
			g.left -= n
			i += n
			if g.left == 0 {
				g.finish()
			}
			continue
		}
		// The beginning of a packet.
		if g.got == 0 && g.sealed {
			if g.packets == afterKeys {
				return i, errTooMany
			}
			g.packets++
		}
		need := 6 // the length, the length of the padding, the message
		if g.sealed {
			need = 4 // the length; the rest is encrypted
		}
		g.head[g.got] = data[i]
		g.got++
		i++
		if g.got < need {
			continue
		}
		length := binary.BigEndian.Uint32(g.head[:4])
		// A packet that is no packet of a handshake ends the connection.
		// Its beginning is handed on: the library does nothing with it
		// before the rest, and the rest does not come.
		if g.sealed {
			if length > sealedMost {
				return i, errTooLong
			}
			g.left = int(length) + tagOfGCM
			continue
		}
		// A packet has the length of its padding and a message at least.
		if length < 2 {
			return i, errTooShort
		}
		if length > clearMost {
			return i, errTooLong
		}
		g.ends = g.head[5] == newKeys
		if g.left = int(length) - 2; g.left == 0 {
			g.finish()
		}
	}
	return len(data), nil
}

// finish ends the packet that is being read.
func (g *gate) finish() {
	g.got = 0
	if g.ends {
		g.sealed, g.ends = true, false
	}
}
