package ssh

import (
	"bytes"
	"strings"
	"testing"

	"github.com/skycoin/tuntap/internal/key"
)

func newKey(t *testing.T) key.Private {
	t.Helper()
	private, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return private
}

// TestBothMachinesMakeTheSameKeysOfTheirPair: each machine has its own
// private key and the public key of the other, and both come to the same
// SSH keys. Another direction, and another pair, have other keys.
func TestBothMachinesMakeTheSameKeysOfTheirPair(t *testing.T) {
	hub, client, other := newKey(t), newKey(t), newKey(t)
	atHub, err := derive(hub.Bytes(), client.Public(), hub.Public(), client.Public())
	if err != nil {
		t.Fatal(err)
	}
	atClient, err := derive(client.Bytes(), hub.Public(), hub.Public(), client.Public())
	if err != nil {
		t.Fatal(err)
	}
	same := func(a, b pairKeys) bool {
		return bytes.Equal(a.host.PublicKey().Marshal(), b.host.PublicKey().Marshal()) &&
			bytes.Equal(a.user.PublicKey().Marshal(), b.user.PublicKey().Marshal()) &&
			bytes.Equal(a.hint, b.hint)
	}
	if !same(atHub, atClient) {
		t.Fatal("the two machines of a pair made other keys")
	}
	if bytes.Equal(atHub.host.PublicKey().Marshal(), atHub.user.PublicKey().Marshal()) {
		t.Error("the host key and the user key of a pair are one key")
	}
	// A signature of the one is good under the key of the other.
	signed, err := atClient.user.Sign(nil, []byte("the session"))
	if err != nil {
		t.Fatal(err)
	}
	if err := atHub.user.PublicKey().Verify([]byte("the session"), signed); err != nil {
		t.Errorf("the hub does not take what the client signed: %v", err)
	}

	differs := func(what string, keys pairKeys) {
		t.Helper()
		for name, pair := range map[string][2][]byte{
			"host key": {keys.host.PublicKey().Marshal(), atHub.host.PublicKey().Marshal()},
			"user key": {keys.user.PublicKey().Marshal(), atHub.user.PublicKey().Marshal()},
			"hint key": {keys.hint, atHub.hint},
		} {
			if bytes.Equal(pair[0], pair[1]) {
				t.Errorf("%s has the %s of the pair of the hub and the client", what, name)
			}
		}
	}
	// The other direction of the same pair: the client listens.
	turned, err := derive(hub.Bytes(), client.Public(), client.Public(), hub.Public())
	if err != nil {
		t.Fatal(err)
	}
	differs("the other direction", turned)
	// Another client of the same hub.
	third, err := derive(hub.Bytes(), other.Public(), hub.Public(), other.Public())
	if err != nil {
		t.Fatal(err)
	}
	differs("another pair", third)
	// A machine that knows both public keys, and neither private key.
	outside, err := derive(other.Bytes(), hub.Public(), hub.Public(), client.Public())
	if err != nil {
		t.Fatal(err)
	}
	differs("a machine outside the pair", outside)
}

// TestAHintIsOfItsPairAlone: a hint is told from its key, and is another
// one every time.
func TestAHintIsOfItsPairAlone(t *testing.T) {
	hub, client, other := newKey(t), newKey(t), newKey(t)
	keys, err := derive(hub.Bytes(), client.Public(), hub.Public(), client.Public())
	if err != nil {
		t.Fatal(err)
	}
	others, err := derive(hub.Bytes(), other.Public(), hub.Public(), other.Public())
	if err != nil {
		t.Fatal(err)
	}
	first, err := newHint(keys.hint)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newHint(keys.hint)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Error("two hints of a pair are the same: a connection could be told from the one before")
	}
	if len(first) != 2*(hintNonce+hintTag) || len(version)+1+len(first) > 255 {
		t.Errorf("a hint is %d characters long", len(first))
	}
	nonce, tag, ok := readHint([]byte(version + " " + first + "\r\n"))
	if !ok {
		t.Fatal("the hint is not read out of a version line")
	}
	if !hintIsOf(keys.hint, nonce, tag) {
		t.Error("the hint is not taken for one of its pair")
	}
	if hintIsOf(others.hint, nonce, tag) {
		t.Error("the hint is taken for one of another pair")
	}
	tag[0] ^= 1
	if hintIsOf(keys.hint, nonce, tag) {
		t.Error("a hint that was changed is taken")
	}
	for _, line := range []string{
		"", "SSH-2.0-OpenSSH_9.9\r\n", version + "\r\n", version + " \r\n",
		version + " " + first[:10] + "\r\n", version + " " + first + "00\r\n",
		version + " " + strings.Repeat("z", len(first)) + "\r\n",
		"SSH-2.0-other " + first + "\r\n", version + "  " + first + "\r\n",
	} {
		if _, _, ok := readHint([]byte(line)); ok {
			t.Errorf("a hint is read out of the line %q", line)
		}
	}
}

// TestAPublicKeyThatGivesEverybodyTheSameSecretIsRefused: with a point of
// low order as the public key of a peer, the secret of the pair would be
// known to everybody.
func TestAPublicKeyThatGivesEverybodyTheSameSecretIsRefused(t *testing.T) {
	own := newKey(t)
	for _, low := range []key.Key{
		{}, // 0
		{1},
		{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
			0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	} {
		if _, err := derive(own.Bytes(), low, own.Public(), low); err == nil {
			t.Errorf("the public key %s was taken", low)
		}
	}
}

// TestWholeGivesAPacketAsLongAsItSaysItIs: what a peer sends is given to
// the system only as a packet whose own header fits what came.
func TestWholeGivesAPacketAsLongAsItSaysItIs(t *testing.T) {
	packet := ping(hubAddress, firstClient)
	got, from, ok := whole(packet)
	if !ok || !bytes.Equal(got, packet) || from.String() != firstClient {
		t.Fatalf("a whole packet came as %x from %v, %v", got, from, ok)
	}
	// With bytes after its end: they are cut off.
	longer := append(append([]byte{}, packet...), 1, 2, 3)
	if got, _, ok := whole(longer); !ok || !bytes.Equal(got, packet) {
		t.Errorf("a packet with bytes after its end came as %x, %v", got, ok)
	}
	// One that says it is longer than what came, and what is no packet.
	for what, bad := range map[string][]byte{
		"a packet that is cut":            packet[:len(packet)-1],
		"nothing":                         {},
		"a header that is cut":            packet[:19],
		"a version that is none":          append([]byte{0x15}, packet[1:]...),
		"a length below its own header":   append([]byte{packet[0], packet[1], 0, 10}, packet[4:]...),
		"a header of IPv6 that is cut":    append([]byte{0x60}, make([]byte, 38)...),
		"a packet of IPv6 that is cut":    append([]byte{0x60, 0, 0, 0, 0, 8}, make([]byte, 34)...),
		"a packet of another version (7)": append([]byte{0x70}, make([]byte, 60)...),
	} {
		if got, _, ok := whole(bad); ok {
			t.Errorf("%s was taken, as %x", what, got)
		}
	}
	six := append([]byte{0x60, 0, 0, 0, 0, 8}, make([]byte, 34+8)...)
	if got, _, ok := whole(six); !ok || len(got) != 48 {
		t.Errorf("a whole packet of IPv6 came as %d bytes, %v", len(got), ok)
	}
}
