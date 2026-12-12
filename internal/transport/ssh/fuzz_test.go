package ssh

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/skycoin/tuntap/internal/key"
)

// The fuzz tests of the four parsers that read what another machine
// sends: the version line with the hint (readHint), a packet of a peer
// (ends, whole), and the packets of a handshake as the gate of a machine
// that listens follows them (gate.pass). Each gives its parser whatever
// the source of fuzzing makes of the seeds: bytes changed, cut off and
// added. None may panic or read outside what came, and what a parser says
// must be what is read here again from the bytes (playbook, 8.2: "The
// parser was fuzzed and never reads outside the packet"; manual of the
// review, P6).
//
//	go test ./internal/transport/ssh -run '^$' -fuzz FuzzReadHint -fuzztime 1h
//	go test ./internal/transport/ssh -run '^$' -fuzz FuzzEnds -fuzztime 1h
//	go test ./internal/transport/ssh -run '^$' -fuzz FuzzWhole -fuzztime 1h
//	go test ./internal/transport/ssh -run '^$' -fuzz FuzzGate -fuzztime 1h
//
// Without -fuzz, as tools/check runs them, the seeds alone are checked.

// seedPackets are a ping of IPv4 and one of IPv6, each whole and cut off
// at every byte, and each with bytes after its end and with a length in
// its header that does not fit what came.
func seedPackets() [][]byte {
	four := ping(hubAddress, firstClient)
	six := make([]byte, 40+8)
	six[0], six[4], six[6], six[7] = 0x60, 8, 58, 64
	one, two := netip.MustParseAddr("fd00::1").As16(), netip.MustParseAddr("fd00::2").As16()
	copy(six[8:24], one[:])
	copy(six[24:40], two[:])

	var seeds [][]byte
	for _, packet := range [][]byte{four, six} {
		seeds = append(seeds, packet)
		for cut := range packet {
			seeds = append(seeds, packet[:cut])
		}
		seeds = append(seeds, append(append([]byte{}, packet...), 1, 2, 3))
	}
	// The length that the header says: too small, and larger than what came.
	for _, length := range []uint16{0, 10, 19, 20, 21, 0xffff} {
		p := append([]byte{}, four...)
		binary.BigEndian.PutUint16(p[2:4], length)
		seeds = append(seeds, p)
	}
	for _, length := range []uint16{0, 1, 7, 0xffff} {
		p := append([]byte{}, six...)
		binary.BigEndian.PutUint16(p[4:6], length)
		seeds = append(seeds, p)
	}
	// Another version, and nothing.
	for _, version := range []byte{0, 5, 7, 15} {
		p := make([]byte, 60)
		p[0] = version << 4
		seeds = append(seeds, p)
	}
	return append(seeds, nil)
}

// FuzzEnds: ends takes an address out of a packet only where the header
// of IPv4 or of IPv6 has it, and takes one wherever that header is whole.
func FuzzEnds(f *testing.F) {
	for _, packet := range seedPackets() {
		f.Add(packet)
	}
	f.Fuzz(func(t *testing.T, packet []byte) {
		from, to, ok := ends(packet)
		// Where the addresses are, read here again.
		var wantFrom, wantTo netip.Addr
		switch {
		case len(packet) >= 20 && packet[0]>>4 == 4:
			if !ok {
				t.Fatalf("a whole header of IPv4 came as no packet:\n%x", packet)
			}
			wantFrom, _ = netip.AddrFromSlice(packet[12:16])
			wantTo, _ = netip.AddrFromSlice(packet[16:20])
		case len(packet) >= 40 && packet[0]>>4 == 6:
			if !ok {
				t.Fatalf("a whole header of IPv6 came as no packet:\n%x", packet)
			}
			wantFrom, _ = netip.AddrFromSlice(packet[8:24])
			wantTo, _ = netip.AddrFromSlice(packet[24:40])
		default:
			if ok {
				t.Fatalf("what is no IPv4 or no IPv6, or a header that is cut, came as a packet:\n%x",
					packet)
			}
			if from.IsValid() || to.IsValid() {
				t.Fatalf("no packet gave the addresses %v and %v:\n%x", from, to, packet)
			}
			return
		}
		if from != wantFrom || to != wantTo {
			t.Fatalf("the addresses %v and %v were read; the header has %v and %v:\n%x",
				from, to, wantFrom, wantTo, packet)
		}
	})
}

// FuzzWhole: whole gives a packet only as long as its own header says it
// is, and gives none when the header says more than what came or less
// than the header itself. What it gives is the start of what came, and
// says where it comes from as ends does.
func FuzzWhole(f *testing.F) {
	for _, packet := range seedPackets() {
		f.Add(packet)
	}
	f.Fuzz(func(t *testing.T, packet []byte) {
		cut, from, ok := whole(packet)
		// What the header says, read here again.
		want, length := false, 0
		if len(packet) >= 20 && packet[0]>>4 == 4 {
			if n := int(binary.BigEndian.Uint16(packet[2:4])); n >= 20 && n <= len(packet) {
				want, length = true, n
			}
		} else if len(packet) >= 40 && packet[0]>>4 == 6 {
			if n := 40 + int(binary.BigEndian.Uint16(packet[4:6])); n <= len(packet) {
				want, length = true, n
			}
		}
		if !want {
			if ok || cut != nil {
				t.Fatalf("a packet whose header does not fit what came was given as %x:\n%x",
					cut, packet)
			}
			return
		}
		if !ok || len(cut) != length {
			t.Fatalf("the packet came as %d bytes, %v; its header says %d:\n%x",
				len(cut), ok, length, packet)
		}
		if !bytes.Equal(cut, packet[:length]) {
			t.Fatalf("the packet is not the start of what came:\n%x\n%x", cut, packet)
		}
		if got, _, _ := ends(cut); got != from {
			t.Fatalf("the packet came from %v; its header says %v:\n%x", from, got, packet)
		}
	})
}

// FuzzReadHint: readHint takes a hint out of a version line that holds
// one, and only out of such a line: this version, a space, the two parts
// of a hint in hex (the fresh key of the connection, and its MAC), and
// nothing but the end of the line after. What it gives is not the line
// itself. And a hint that is made under a key is read again, and is of
// that key alone.
func FuzzReadHint(f *testing.F) {
	const one = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" +
		"0123456789abcdef0123456789abcdef"
	secret := bytes.Repeat([]byte{7}, sha256.Size)
	for _, line := range []string{
		version + " " + one + "\r\n", version + " " + one + "\n", version + " " + one,
		version + " " + one + "\n\n", version + " " + one + "\r\r\n",
		version + " " + strings.ToUpper(one) + "\r\n",
		version + " " + one[:95] + "\r\n", version + " " + one + "0\r\n",
		version + " " + one[:64] + "\r\n", // a hint as they were before
		version + "  " + one + "\r\n", version + " " + strings.Repeat("z", 96) + "\r\n",
		version + "\r\n", "", "SSH-2.0-OpenSSH_9.9\r\n",
		strings.Repeat("a", 255) + "\n", strings.Repeat("a", 300),
	} {
		f.Add([]byte(line), secret)
	}
	f.Fuzz(func(t *testing.T, line, secret []byte) {
		fresh, tag, ok := readHint(line)
		// What the line must be, read here again.
		rest := bytes.TrimRight(line, "\r\n")
		want, raw := false, make([]byte, key.Size+hintTag)
		if after, found := bytes.CutPrefix(rest, []byte(version+" ")); found &&
			len(after) == len(raw)*2 {
			_, err := hex.Decode(raw, after)
			want = err == nil
		}
		if ok != want {
			t.Fatalf("the line %q gave a hint: %v; it holds one: %v", line, ok, want)
		}
		if !ok {
			if !fresh.IsZero() || tag != nil {
				t.Fatalf("no hint gave %x and %x", fresh, tag)
			}
			return
		}
		if !bytes.Equal(fresh[:], raw[:key.Size]) || !bytes.Equal(tag, raw[key.Size:]) {
			t.Fatalf("the line %q gave the hint %x %x; it holds %x", line, fresh, tag, raw)
		}
		// What is given is not the line: the line changes, and no hint.
		number, code := fresh, bytes.Clone(tag)
		clear(line)
		if fresh != number || !bytes.Equal(tag, code) {
			t.Fatal("the hint that was read changed with the line")
		}

		// A hint made under a key for a number, both of the fuzzing, is
		// of that key alone.
		if len(secret) == 0 {
			secret = []byte{1}
		}
		sum := sha256.Sum256(append(append([]byte{}, secret...), number[:]...))
		made := hintMAC(secret, sum[:])
		fresh, tag, ok = readHint([]byte(version + " " +
			hex.EncodeToString(sum[:]) + hex.EncodeToString(made)))
		if !ok || !hintIsOf(secret, fresh, tag) {
			t.Fatalf("a hint made under a key is not read as one of it: %v", ok)
		}
		other := bytes.Clone(secret)
		other[0] ^= 1
		if hintIsOf(other, fresh, tag) {
			t.Fatal("a hint is taken for one of another key")
		}
	})
}

// sealedPacket is a packet as it goes after the key exchange, for the
// gate: its length in clear, and then that many bytes and the tag.
func sealedPacket(length int) []byte {
	p := make([]byte, 4+length+tagOfGCM)
	binary.BigEndian.PutUint32(p, uint32(length))
	return p
}

// clearPacket is a packet as it goes before the key exchange has ended:
// its length, the length of its padding, the number of its message, and
// the rest.
func clearPacket(message byte, rest int) []byte {
	p := make([]byte, 6+rest)
	binary.BigEndian.PutUint32(p, uint32(2+rest))
	p[4], p[5] = 4, message
	return p
}

// FuzzGate: the gate follows the packets of a handshake in what a machine
// sends, whatever it sends and however the bytes come: in one piece, or
// byte by byte. It never hands on more than afterKeys packets after the
// key exchange, nor a byte after it has ended a connection, and it comes
// to the same end for the same bytes.
func FuzzGate(f *testing.F) {
	whole := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	kex := whole(clearPacket(20, 300), clearPacket(30, 1216), clearPacket(newKeys, 0))
	f.Add(whole(kex, sealedPacket(32), sealedPacket(48), sealedPacket(144), sealedPacket(224), sealedPacket(48)), uint8(7))
	f.Add(whole(kex, bytes.Repeat(sealedPacket(16), 40)), uint8(1))
	f.Add(whole(clearPacket(20, 300), clearPacket(newKeys, 0), clearPacket(newKeys, 0)), uint8(3))
	f.Add(whole(clearPacket(20, clearMost-2), clearPacket(newKeys, 0), sealedPacket(sealedMost)), uint8(200))
	f.Add(whole(clearPacket(20, clearMost-1)), uint8(5))
	f.Add(whole(kex, sealedPacket(sealedMost+1)), uint8(9))
	f.Add([]byte{0, 0, 0, 0, 0, 0}, uint8(1))
	f.Add([]byte{0, 0, 0, 1, 4}, uint8(2))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 4, 20}, uint8(0))
	f.Add([]byte{}, uint8(0))
	f.Fuzz(func(t *testing.T, data []byte, piece uint8) {
		// run gives the gate the bytes in pieces of at most size, and
		// returns how many it handed on, and why it stopped.
		run := func(size int) (handed int, g *gate, stop error) {
			g = &gate{}
			for at := 0; at < len(data) && stop == nil; {
				n := min(size, len(data)-at)
				var ok int
				ok, stop = g.pass(data[at : at+n])
				if ok < 0 || ok > n {
					t.Fatalf("of %d bytes the gate hands on %d", n, ok)
				}
				if stop == nil && ok != n {
					t.Fatalf("the gate held %d bytes back and gave no reason", n-ok)
				}
				handed += ok
				at += n
				if g.packets > afterKeys {
					t.Fatalf("the gate counted %d packets after the key exchange", g.packets)
				}
			}
			return handed, g, stop
		}
		all, g, why := run(max(len(data), 1))
		for _, size := range []int{1, int(piece) + 1} {
			got, other, reason := run(size)
			if got != all || !errors.Is(reason, why) || (why == nil) != (reason == nil) {
				t.Fatalf("in pieces of %d the gate handed on %d bytes (%v); in one piece %d (%v)",
					size, got, reason, all, why)
			}
			if other.sealed != g.sealed || other.packets != g.packets || other.left != g.left {
				t.Fatalf("in pieces of %d the gate came to another state", size)
			}
		}
		// What is handed on is the beginning of what came, read here
		// again in another way: packet by packet.
		sealed, packets, at := false, 0, 0
		var want error
		for at < len(data) && want == nil {
			need := 6
			if sealed {
				if packets == afterKeys {
					want = errTooMany
					break
				}
				packets++
				need = 4
			}
			if len(data)-at < need {
				at = len(data)
				break
			}
			length := int(binary.BigEndian.Uint32(data[at:]))
			switch {
			case sealed && length > sealedMost, !sealed && length > clearMost:
				want, at = errTooLong, at+need
			case !sealed && length < 2:
				want, at = errTooShort, at+need
			case sealed:
				at = min(at+4+length+tagOfGCM, len(data))
			default:
				ends := data[at+5] == newKeys
				if at += 4 + length; at > len(data) {
					at = len(data)
				} else if ends {
					sealed = true
				}
			}
		}
		if at != all || !errors.Is(why, want) || (why == nil) != (want == nil) {
			t.Fatalf("the gate handed on %d bytes (%v); read packet by packet it is %d (%v)", all, why, at, want)
		}
	})
}
