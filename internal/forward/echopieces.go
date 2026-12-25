package forward

import (
	"encoding/binary"
	"time"
)

// A ping that is larger than a packet of the adapter comes in fragments of
// IPv4. The relay sends whole echo requests on, so the fragments are put
// together here first. What makes that cheap to misuse is left out: a ping
// is taken only when its fragments come one after the other, as a system
// sends them, and few wait at a time.
const (
	// maxEchoPieces is how many pings wait for the rest of them, and
	// echoPiecesWithin for how long.
	maxEchoPieces    = 16
	echoPiecesWithin = 5 * time.Second
	maxPacket4       = 65535
)

// pieceKey names the packet that a fragment is of (RFC 791).
type pieceKey struct {
	src, dst [4]byte
	id       uint16
}

// piecesOf is what is there of a packet: the header of its first fragment,
// and what the fragments carried up to now.
type piecesOf struct {
	packet []byte
	header int
	began  time.Time
}

// echoPieces are the pings that wait. Only the one that reads the adapter
// has them, so they need no mutex.
type echoPieces map[pieceKey]*piecesOf

// isEchoPiece says whether a fragment of ICMP of IPv4 may be one of an echo
// request. Only the first one says what it is of.
func isEchoPiece(packet []byte) bool {
	return binary.BigEndian.Uint16(packet[6:8])&offsetMask != 0 || isEchoRequest(packet)
}

// add takes a fragment of a packet of ICMP of IPv4, and returns the whole
// packet with the last one. nil is that more is to come, or that the
// fragment is dropped.
func (p echoPieces) add(packet []byte, now time.Time) []byte {
	for key, w := range p {
		if now.Sub(w.began) >= echoPiecesWithin {
			delete(p, key)
		}
	}
	if len(packet) < 20 {
		return nil
	}
	header := int(packet[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(packet[2:4]))
	if header < 20 || total <= header || total > len(packet) {
		return nil
	}
	data := packet[header:total]
	field := binary.BigEndian.Uint16(packet[6:8])
	offset, more := int(field&offsetMask)*8, field&flagMore != 0
	key := pieceKey{src: [4]byte(packet[12:16]), dst: [4]byte(packet[16:20]),
		id: binary.BigEndian.Uint16(packet[4:6])}

	w := p[key]
	if offset == 0 {
		delete(p, key) // a new packet with the number of one before it
		if len(p) >= maxEchoPieces || len(data) < 8 || data[0] != echoRequest {
			return nil
		}
		w = &piecesOf{header: header, began: now, packet: append([]byte(nil), packet[:header]...)}
		p[key] = w
	}
	if w == nil {
		return nil
	}
	if offset != len(w.packet)-w.header || more && len(data)%8 != 0 ||
		len(w.packet)+len(data) > maxPacket4 {
		delete(p, key) // with a hole, or too long: it never gets whole
		return nil
	}
	w.packet = append(w.packet, data...)
	if more {
		return nil
	}
	delete(p, key)
	binary.BigEndian.PutUint16(w.packet[2:4], uint16(len(w.packet)))
	binary.BigEndian.PutUint16(w.packet[6:8], 0)
	binary.BigEndian.PutUint16(w.packet[10:12], 0)
	binary.BigEndian.PutUint16(w.packet[10:12], checksumOf(w.packet[:w.header]))
	return w.packet
}
