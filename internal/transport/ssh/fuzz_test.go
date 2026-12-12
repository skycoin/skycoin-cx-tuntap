package ssh

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

// The fuzz tests of the three parsers that read what another machine
// sends: the version line with the hint (readHint), and a packet of a
// peer (ends, whole). Each gives its parser whatever the source of
// fuzzing makes of the seeds: bytes changed, cut off and added. None may
// panic or read outside what came, and what a parser says must be what is
// read here again from the bytes (playbook, 8.2: "The parser was fuzzed
// and never reads outside the packet"; manual of the review, P6).
//
//	go test ./internal/transport/ssh -run '^$' -fuzz FuzzReadHint -fuzztime 1h
//	go test ./internal/transport/ssh -run '^$' -fuzz FuzzEnds -fuzztime 1h
//	go test ./internal/transport/ssh -run '^$' -fuzz FuzzWhole -fuzztime 1h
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
// of a hint in hex, and nothing but the end of the line after. What it
// gives is not the line itself. And a hint that is made under a key is
// read again, and is of that key alone.
func FuzzReadHint(f *testing.F) {
	const one = "0123456789abcdef0123456789abcdef" +
		"0123456789abcdef0123456789abcdef"
	key := bytes.Repeat([]byte{7}, sha256.Size)
	for _, line := range []string{
		version + " " + one + "\r\n", version + " " + one + "\n", version + " " + one,
		version + " " + one + "\n\n", version + " " + one + "\r\r\n",
		version + " " + strings.ToUpper(one) + "\r\n",
		version + " " + one[:63] + "\r\n", version + " " + one + "0\r\n",
		version + "  " + one + "\r\n", version + " " + strings.Repeat("z", 64) + "\r\n",
		version + "\r\n", "", "SSH-2.0-OpenSSH_9.9\r\n",
		strings.Repeat("a", 255) + "\n", strings.Repeat("a", 300),
	} {
		f.Add([]byte(line), key)
	}
	f.Fuzz(func(t *testing.T, line, key []byte) {
		nonce, tag, ok := readHint(line)
		// What the line must be, read here again.
		rest := bytes.TrimRight(line, "\r\n")
		want, raw := false, make([]byte, hintNonce+hintTag)
		if after, found := bytes.CutPrefix(rest, []byte(version+" ")); found &&
			len(after) == len(raw)*2 {
			_, err := hex.Decode(raw, after)
			want = err == nil
		}
		if ok != want {
			t.Fatalf("the line %q gave a hint: %v; it holds one: %v", line, ok, want)
		}
		if !ok {
			if nonce != nil || tag != nil {
				t.Fatalf("no hint gave %x and %x", nonce, tag)
			}
			return
		}
		if !bytes.Equal(nonce, raw[:hintNonce]) || !bytes.Equal(tag, raw[hintNonce:]) {
			t.Fatalf("the line %q gave the hint %x %x; it holds %x", line, nonce, tag, raw)
		}
		// What is given is not the line: the line changes, and no hint.
		number, code := bytes.Clone(nonce), bytes.Clone(tag)
		clear(line)
		if !bytes.Equal(nonce, number) || !bytes.Equal(tag, code) {
			t.Fatal("the hint that was read changed with the line")
		}

		// A hint made under a key for a number, both of the fuzzing, is
		// of that key alone.
		if len(key) == 0 {
			key = []byte{1}
		}
		sum := sha256.Sum256(append(append([]byte{}, key...), number...))
		made := hintMAC(key, sum[:hintNonce])
		nonce, tag, ok = readHint([]byte(version + " " +
			hex.EncodeToString(sum[:hintNonce]) + hex.EncodeToString(made)))
		if !ok || !hintIsOf(key, nonce, tag) {
			t.Fatalf("a hint made under a key is not read as one of it: %v", ok)
		}
		other := bytes.Clone(key)
		other[0] ^= 1
		if hintIsOf(other, nonce, tag) {
			t.Fatal("a hint is taken for one of another key")
		}
	})
}
