package ssh

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/transport"
)

// The test of SSH-01, from the appendix of the security review of
// 2026-12-12 (docs/reviews/S-SSH.md), where it failed with "20 of 20".
// Two things are other than there. The machine has the hint of a peer in
// its version line: without one the hub closes the connection after the
// line, and nothing of this is reached. And it comes from 20 peers: of
// one peer, eleven failed handshakes in a minute are closed at the line.

// errClosedAtLine is what byHand gives when the hub ends the connection
// after the version line, with not one byte.
var errClosedAtLine = errors.New("the hub closed the connection after the line")

// byHand speaks to the hub by hand, as OpenSSH would, with the version
// line that is given: one key exchange (curve25519-sha256, a host key it
// does not look at, AES-256-GCM), and then, without waiting for an
// answer, a request for the service and after "none" requests of a user
// at once. No key of any pair is needed for it.
func byHand(t *testing.T, at, line string, after int) error {
	t.Helper()
	c, err := net.DialTimeout("tcp", at, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	str := func(b []byte) []byte {
		out := make([]byte, 4+len(b))
		binary.BigEndian.PutUint32(out, uint32(len(b)))
		copy(out[4:], b)
		return out
	}
	take := func(p []byte) (value, rest []byte) {
		n := binary.BigEndian.Uint32(p)
		return p[4 : 4+n], p[4+n:]
	}
	plain := func(payload []byte) []byte { // a packet that is not encrypted
		padding := 8 - (5+len(payload))%8
		if padding < 4 {
			padding += 8
		}
		p := make([]byte, 5+len(payload)+padding)
		binary.BigEndian.PutUint32(p, uint32(1+len(payload)+padding))
		p[4] = byte(padding)
		copy(p[5:], payload)
		return p
	}
	next := func() []byte {
		var head [4]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			t.Fatalf("the hub sent no more packets: %v", err)
		}
		p := make([]byte, binary.BigEndian.Uint32(head[:]))
		if _, err := io.ReadFull(r, p); err != nil {
			t.Fatal(err)
		}
		return p[1 : len(p)-int(p[0])]
	}
	if _, err := io.WriteString(c, line+"\r\n"); err != nil {
		t.Fatal(err)
	}
	theirs, err := r.ReadBytes('\n')
	if err != nil {
		if len(theirs) == 0 {
			return errClosedAtLine
		}
		t.Fatal(err)
	}
	offered := next()
	offer := append([]byte{20}, make([]byte, 16)...)
	for _, list := range []string{"curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com",
		"aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		offer = append(offer, str([]byte(list))...)
	}
	offer = binary.BigEndian.AppendUint32(append(offer, 0), 0)
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mine := eph.PublicKey().Bytes()
	if _, err := c.Write(plain(offer)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(plain(append([]byte{30}, str(mine)...))); err != nil {
		t.Fatal(err)
	}
	hostKey, rest := take(next()[1:])
	their, _ := take(rest)
	theirKey, err := ecdh.X25519().NewPublicKey(their)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := eph.ECDH(theirKey)
	if err != nil {
		t.Fatal(err)
	}
	k := new(big.Int).SetBytes(secret).Bytes()
	if k[0]&0x80 != 0 {
		k = append([]byte{0}, k...)
	}
	k = str(k) // as SSH writes a number
	h := sha256.New()
	for _, part := range [][]byte{[]byte(line), bytes.TrimRight(theirs, "\r\n"), offer, offered,
		hostKey, mine, their} {
		h.Write(str(part))
	}
	h.Write(k)
	session := h.Sum(nil)
	material := func(tag byte, n int) []byte {
		d := sha256.Sum256(append(append(append(append([]byte{}, k...), session...), tag), session...))
		return d[:n]
	}
	block, err := aes.NewCipher(material('C', 32))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	iv := material('A', 12)
	var burst bytes.Buffer
	send := func(payload []byte) {
		padding := 16 - (1+len(payload))%16
		if padding < 4 {
			padding += 16
		}
		length := len(payload) + padding + 1
		p := make([]byte, 4+length)
		binary.BigEndian.PutUint32(p, uint32(length))
		p[4] = byte(padding)
		copy(p[5:], payload)
		burst.Write(p[:4])
		burst.Write(gcm.Seal(nil, iv, p[4:], p[:4]))
		for i := len(iv) - 1; i >= len(iv)-4; i-- {
			if iv[i]++; iv[i] != 0 {
				break
			}
		}
	}
	none := append([]byte{50}, str([]byte(user))...)
	none = append(none, str([]byte("ssh-connection"))...)
	none = append(none, str([]byte("none"))...)
	if next()[0] != 21 { // the NEWKEYS of the hub
		t.Fatal("the hub sent no NEWKEYS")
	}
	if _, err := c.Write(plain([]byte{21})); err != nil { // ours, alone
		t.Fatal(err)
	}
	// Written at once, after the hub has read our NEWKEYS and changed its
	// cipher: a few packets while it still reads without a cipher would
	// be an error of the wire, and end the connection without a trace.
	send(append([]byte{5}, str([]byte("ssh-userauth"))...))
	for range after {
		send(none)
	}
	if _, err := c.Write(burst.Bytes()); err != nil {
		t.Log(err) // the hub may have closed the connection: that is the point
	}
	// Until the hub ends the connection, so that what it does with the
	// burst is done when this returns.
	io.Copy(io.Discard, r)
	return nil
}

// readersLeft counts the readers of the library that are in this process:
// one for each connection whose handshake the library still holds.
func readersLeft() int {
	out := make([]byte, 1<<20)
	for {
		n := runtime.Stack(out, true)
		if n < len(out) {
			return strings.Count(string(out[:n]), "x/crypto/ssh.(*handshakeTransport).readLoop")
		}
		out = make([]byte, 2*len(out))
	}
}

// TestAFailedHandshakeLeavesNothingBehind (SSH-01 of the security review of
// 2026-12-12): a machine with the hint of a peer, and no key, ends the key
// exchange with the hub, fails to show a key three times, and writes more
// packets at once. The library's reader of that connection may not stay in
// the hub for good.
func TestAFailedHandshakeLeavesNothingBehind(t *testing.T) {
	hub := newNode(t, anyPort)
	const tries = 20
	var lines []string
	var clients []transport.Peer
	for n := range tries {
		// Each try has the hint of another peer of the hub, as a machine
		// on the way would have seen it. The peers themselves are not
		// there: their keys are all that is needed.
		client := newKey(t)
		keys, err := derive(client.Bytes(), hub.public(), hub.public(), client.Public())
		if err != nil {
			t.Fatal(err)
		}
		made, err := keys.newOffer()
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, version+" "+made.hint)
		addr := netip.AddrFrom4([4]byte{10, 9, 1, byte(n + 2)})
		clients = append(clients, transport.Peer{PublicKey: client.Public().String(), Address: addr,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr, 32)}})
	}
	hub.set(t, clients...)

	time.Sleep(500 * time.Millisecond)
	before := readersLeft()
	for _, line := range lines {
		if err := byHand(t, hub.endpoint(), line, 40); err != nil {
			t.Fatalf("a machine with the hint of a peer: %v", err)
		}
	}
	// The hub has ended each of the connections (byHand waits for it).
	// A reader that is left then is left for good.
	var after int
	for wait := 0; wait < 30; wait++ {
		if after = readersLeft(); after <= before {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("%d tries: readers of the library in the hub before %d, after %d", tries, before, after)
	if after > before {
		t.Errorf("%d of %d failed handshakes left a reader behind in the hub", after-before, tries)
	}
	if got := hub.log.String(); !strings.Contains(got, "before the handshake had ended") {
		t.Errorf("the log of the hub does not say why the connections were ended:\n%s", got)
	}

	// And a machine without the hint of a peer is closed after its line:
	// no key exchange, and nothing of the library.
	for _, line := range []string{"SSH-2.0-OpenSSH_10.0", version, version + " " + strings.Repeat("0", 96)} {
		if err := byHand(t, hub.endpoint(), line, 40); !errors.Is(err, errClosedAtLine) {
			t.Errorf("with the line %q the machine came further than its line (%v)", line, err)
		}
	}
	if left := readersLeft(); left > before {
		t.Errorf("%d readers of the library are left after the machines without a hint", left-before)
	}
}
