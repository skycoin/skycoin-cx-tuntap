package ssh

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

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

// pairOf are the keys of the pair of two machines, at each of them, for
// the direction in which hub listens and client dials.
func pairOf(t *testing.T, hub, client key.Private) (atHub, atClient pairKeys) {
	t.Helper()
	atHub, err := derive(hub.Bytes(), client.Public(), hub.Public(), client.Public())
	if err != nil {
		t.Fatal(err)
	}
	atClient, err = derive(client.Bytes(), hub.Public(), hub.Public(), client.Public())
	if err != nil {
		t.Fatal(err)
	}
	return atHub, atClient
}

func sameKey(a, b gossh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

// TestBothMachinesMakeTheSameKeysOfTheirPair: each machine has its own
// private key and the public key of the other, and both come to the same
// keys. Another direction, and another pair, have other keys.
func TestBothMachinesMakeTheSameKeysOfTheirPair(t *testing.T) {
	hub, client, other := newKey(t), newKey(t), newKey(t)
	atHub, atClient := pairOf(t, hub, client)
	if !sameKey(atHub.user.PublicKey(), atClient.user.PublicKey()) ||
		!bytes.Equal(atHub.hint, atClient.hint) || !bytes.Equal(atHub.host, atClient.host) {
		t.Fatal("the two machines of a pair made other keys")
	}
	if bytes.Equal(atHub.hint, atHub.host) || len(atHub.hint) != 32 || len(atHub.host) != 32 {
		t.Error("the key of the hint and what the host keys are made of are one")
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
			"user key":            {keys.user.PublicKey().Marshal(), atHub.user.PublicKey().Marshal()},
			"hint key":            {keys.hint, atHub.hint},
			"making of host keys": {keys.host, atHub.host},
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

// TestTheHostKeyOfAConnectionIsOfTheMachineThatListens: the machine that
// dials makes a fresh key for a connection, and the host key comes of it.
// The machine that listens makes the same host key with its own private
// key. Another connection has another one. And who has the private key of
// the machine that dials, and not the fresh key of the connection, does
// not come to it: he cannot be the hub of that client (SSH-02).
func TestTheHostKeyOfAConnectionIsOfTheMachineThatListens(t *testing.T) {
	hub, client := newKey(t), newKey(t)
	atHub, atClient := pairOf(t, hub, client)
	first, err := atClient.newOffer()
	if err != nil {
		t.Fatal(err)
	}
	second, err := atClient.newOffer()
	if err != nil {
		t.Fatal(err)
	}
	if first.hint == second.hint || sameKey(first.host, second.host) {
		t.Error("two connections of a pair have one hint or one host key: they could be told as one")
	}
	fresh, tag, ok := readHint([]byte(version + " " + first.hint + "\r\n"))
	if !ok || !hintIsOf(atHub.hint, fresh, tag) {
		t.Fatal("the hub does not take the hint of its client")
	}
	shown, err := atHub.hostFor(hub.Bytes(), fresh)
	if err != nil {
		t.Fatal(err)
	}
	if !sameKey(shown.PublicKey(), first.host) {
		t.Fatal("the hub shows another host key than the one the client waits for")
	}
	if sameKey(shown.PublicKey(), second.host) {
		t.Error("the host key of one connection is the one of another")
	}
	// A signature of the hub is good under the key the client waits for.
	signed, err := shown.Sign(nil, []byte("the exchange"))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.host.Verify([]byte("the exchange"), signed); err != nil {
		t.Errorf("the client does not take what the hub signed: %v", err)
	}

	// The thief has the private key of the client, both public keys, and
	// what went over the line: the hint. So he has every key of the pair
	// (atClient). What he can put in the place of the secret of the
	// connection is not it, whatever he takes.
	thief := atClient
	for what, with := range map[string]key.Key{
		"the private key of the client":    client.Bytes(),
		"the fresh public key as a secret": fresh,
		"a key of his own":                 newKey(t).Bytes(),
	} {
		got, err := thief.hostFor(with, fresh)
		if err != nil {
			continue // no key at all
		}
		if sameKey(got.PublicKey(), first.host) {
			t.Errorf("with %s the thief came to the host key of the connection", what)
		}
	}
	guess, err := thief.hostKey(make([]byte, 32), fresh)
	if err != nil {
		t.Fatal(err)
	}
	if sameKey(guess.PublicKey(), first.host) {
		t.Error("the host key of a connection comes of the keys of the pair alone")
	}
	// The other direction, and another pair, come to another host key for
	// the same fresh key.
	turned, err := derive(hub.Bytes(), client.Public(), client.Public(), hub.Public())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := turned.hostFor(hub.Bytes(), fresh); err != nil || sameKey(got.PublicKey(), first.host) {
		t.Errorf("the other direction has the host key of this one (%v)", err)
	}
}

// TestTheKeysOfAPairAreTheOnesOfTheVectors: the keys of the two machines
// of RFC 7748, 6.1, where Bob listens and Alice dials, and the host key
// and the hint of one connection with a fresh key that is given. The
// vectors were made without Go (see the test of key.Derive).
func TestTheKeysOfAPairAreTheOnesOfTheVectors(t *testing.T) {
	machine := func(private string) key.Private {
		t.Helper()
		k, err := key.Parse(private)
		if err != nil {
			t.Fatal(err)
		}
		p, err := key.NewPrivate(k)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ofSeed := func(seed string) gossh.PublicKey {
		t.Helper()
		raw, err := hex.DecodeString(seed)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := gossh.NewSignerFromKey(ed25519.NewKeyFromSeed(raw))
		if err != nil {
			t.Fatal(err)
		}
		return signer.PublicKey()
	}
	alice := machine("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	bob := machine("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
	atBob, atAlice := pairOf(t, bob, alice)
	for _, keys := range []pairKeys{atBob, atAlice} {
		if !sameKey(keys.user.PublicKey(), ofSeed("6986a09c3239a47ea63f89cc96ca904481abbde1df0a386b3ab273dbc9d75c9b")) {
			t.Error("the user key is not the one of the vector")
		}
		if got := hex.EncodeToString(keys.hint); got != "20d5495f5ebdb8b0512b0e1b9935a820103ef3334f7cc702090f7ff8e420eca1" {
			t.Errorf("the key of the hint is %s", got)
		}
		if got := hex.EncodeToString(keys.host); got != "d572462acfeeb054162814a4517a5fb92a92319dc537ceb17bf7a7b5d1a5ffb5" {
			t.Errorf("what the host keys are made of is %s", got)
		}
	}
	fresh := machine("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d")
	const freshPublic = "ff63fe57bfbf43fa3f563628b149af704d3db625369c49983650347a6a71e00e"
	if got := fresh.Public().String(); got != freshPublic {
		t.Fatalf("the fresh public key is %s", got)
	}
	made, err := atAlice.offerWith(fresh)
	if err != nil {
		t.Fatal(err)
	}
	host := ofSeed("c8c32993afd65e1e07a503d9d34d4207e534bf13951379c6514d60c9ec0c05f8")
	if want := freshPublic + "d0d38a82343666247623fc35137a903b"; made.hint != want {
		t.Errorf("the hint is %s, want %s", made.hint, want)
	}
	if !sameKey(made.host, host) {
		t.Error("the host key that Alice waits for is not the one of the vector")
	}
	shown, err := atBob.hostFor(bob.Bytes(), fresh.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !sameKey(shown.PublicKey(), host) {
		t.Error("the host key that Bob shows is not the one of the vector")
	}
}

// TestAHintIsOfItsPairAlone: a hint is told from its key, and is another
// one every time.
func TestAHintIsOfItsPairAlone(t *testing.T) {
	hub, client, other := newKey(t), newKey(t), newKey(t)
	keys, _ := pairOf(t, hub, client)
	others, _ := pairOf(t, hub, other)
	made, err := keys.newOffer()
	if err != nil {
		t.Fatal(err)
	}
	first := made.hint
	if len(first) != 2*(key.Size+hintTag) || len(version)+1+len(first)+2 > 255 {
		t.Errorf("a hint is %d characters long", len(first))
	}
	fresh, tag, ok := readHint([]byte(version + " " + first + "\r\n"))
	if !ok {
		t.Fatal("the hint is not read out of a version line")
	}
	if !hintIsOf(keys.hint, fresh, tag) {
		t.Error("the hint is not taken for one of its pair")
	}
	if hintIsOf(others.hint, fresh, tag) {
		t.Error("the hint is taken for one of another pair")
	}
	tag[0] ^= 1
	if hintIsOf(keys.hint, fresh, tag) {
		t.Error("a hint whose MAC was changed is taken")
	}
	tag[0] ^= 1
	fresh[0] ^= 1
	if hintIsOf(keys.hint, fresh, tag) {
		t.Error("a hint whose key was changed is taken")
	}
	for _, line := range []string{
		"", "SSH-2.0-OpenSSH_9.9\r\n", version + "\r\n", version + " \r\n",
		version + " " + first[:10] + "\r\n", version + " " + first + "00\r\n",
		version + " " + first[:64] + "\r\n", // a hint as they were before, without a key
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
// known to everybody. And so would the secret of a connection, with such
// a point as the fresh key of a hint.
func TestAPublicKeyThatGivesEverybodyTheSameSecretIsRefused(t *testing.T) {
	own, client := newKey(t), newKey(t)
	keys, _ := pairOf(t, own, client)
	for _, low := range []key.Key{
		{}, // 0
		{1},
		{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
			0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	} {
		if _, err := derive(own.Bytes(), low, own.Public(), low); err == nil {
			t.Errorf("the public key %s was taken", low)
		}
		if _, err := keys.hostFor(own.Bytes(), low); err == nil {
			t.Errorf("the fresh key %s of a hint was taken", low)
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
