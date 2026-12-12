package key

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// The two machines of RFC 7748, 6.1.
const (
	pairAlicePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	pairAlicePublic  = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
	pairBobPrivate   = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
	pairBobPublic    = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
	pairSecret       = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
)

func keyOfHex(t *testing.T, s string) Key {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != Size {
		t.Fatalf("%q is no key", s)
	}
	return Key(raw)
}

// TestTheSecretOfAPairIsTheOneOfTheRFC: both machines come to the secret
// that RFC 7748 gives for their keys.
func TestTheSecretOfAPairIsTheOneOfTheRFC(t *testing.T) {
	atAlice, err := Secret(keyOfHex(t, pairAlicePrivate), keyOfHex(t, pairBobPublic))
	if err != nil {
		t.Fatal(err)
	}
	atBob, err := Secret(keyOfHex(t, pairBobPrivate), keyOfHex(t, pairAlicePublic))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(atAlice); got != pairSecret {
		t.Errorf("the secret is %s, want %s", got, pairSecret)
	}
	if !bytes.Equal(atAlice, atBob) {
		t.Error("the two machines of a pair have other secrets")
	}
}

// TestAPublicKeyOfLowOrderGivesNoSecret: with such a key every machine
// would have the same secret, which everybody knows.
func TestAPublicKeyOfLowOrderGivesNoSecret(t *testing.T) {
	own := keyOfHex(t, pairAlicePrivate)
	for _, low := range []Key{
		{}, // 0
		{1},
		{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
			0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
		{0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
			0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
	} {
		if secret, err := Secret(own, low); !errors.Is(err, ErrSameForAll) {
			t.Errorf("the public key %s gave the secret %x and %v", low, secret, err)
		}
	}
}

// TestAKeyOfASecretIsTheOneOfTheVectors: the keys that HKDF-SHA256 gives
// for the secret of the two machines of the RFC, the salt of this program
// and the info "use, a zero byte, context". The vectors were made without
// Go: X25519 as RFC 7748 writes it and HKDF as RFC 5869 writes it, from
// the HMAC and the SHA-256 of Python alone.
func TestAKeyOfASecretIsTheOneOfTheVectors(t *testing.T) {
	secret, err := hex.DecodeString(pairSecret)
	if err != nil {
		t.Fatal(err)
	}
	a, b := keyOfHex(t, pairAlicePublic), keyOfHex(t, pairBobPublic)
	both := func(first, second Key) []byte { return append(first[:], second[:]...) }
	for _, c := range []struct {
		use     string
		context []byte
		size    int
		want    string
	}{
		{"a use", both(a, b), 32, "80f2ec4670667e4d227cea41da796e2aafc92e9ee60692c76c2a67007e54f060"},
		// The other direction, and another use, have another key.
		{"a use", both(b, a), 32, "ede9bff9f8beb2b33e229923b94553459e73bc2c96c99a1f6ceab6f3c77306cb"},
		{"another use", both(a, b), 32, "a4e8e7c3e99290a4d97cb390faaa80411fcbbc835df2c1ae4274c022d9d21c36"},
		{"a use", nil, 16, "037e6e3bdfa27ab5f1bdb814c234b652"},
	} {
		got, err := Derive(secret, c.use, c.context, c.size)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != c.want {
			t.Errorf("the key for %q is %x, want %s", c.use, got, c.want)
		}
	}
}

// TestAKeyIsMadeForAUseAlone: without a secret or without a use there is
// no key, and a use cannot run into the context.
func TestAKeyIsMadeForAUseAlone(t *testing.T) {
	secret := []byte{1, 2, 3}
	if _, err := Derive(nil, "a use", nil, 32); err == nil {
		t.Error("a key was made of no secret")
	}
	if _, err := Derive(secret, "", nil, 32); err == nil {
		t.Error("a key was made for no use")
	}
	if _, err := Derive(secret, "a use\x00more", nil, 32); err == nil {
		t.Error("a key was made for a use with a zero byte in its name")
	}
	// The use "ab" with the context "c", and the use "a" with the context
	// "bc", would be one info without the zero byte between the two.
	one, err := Derive(secret, "ab", []byte("c"), 32)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Derive(secret, "a", []byte("bc"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(one, two) {
		t.Error("two uses came to one key")
	}
}
