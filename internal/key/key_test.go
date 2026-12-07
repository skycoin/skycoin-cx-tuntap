package key

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// alicePrivate and alicePublic are the keys of Alice in RFC 7748, section
// 5.2. WireGuard uses the same function.
const (
	alicePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	alicePublic  = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
)

// TestThePublicKeyIsTheOneOfRFC7748: the public key is the X25519 of the
// private key and the base point, which is what WireGuard has for the same
// private key.
func TestThePublicKeyIsTheOneOfRFC7748(t *testing.T) {
	private, err := Parse(alicePrivate)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := NewPrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	if got := pair.Public().String(); got != alicePublic {
		t.Errorf("the public key is %s, want %s", got, alicePublic)
	}
	k := pair.Bytes()
	if got := hex.EncodeToString(k[:]); got != alicePrivate {
		t.Errorf("Bytes gave back another private key: %s", got)
	}
}

// TestTheClampedKeyHasTheSamePublicKey: Generate keeps the key in its
// clamped form. That must not change what the other machine sees.
func TestTheClampedKeyHasTheSamePublicKey(t *testing.T) {
	private, err := Parse(alicePrivate)
	if err != nil {
		t.Fatal(err)
	}
	clamped := private
	clamp(&clamped)
	if clamped == private {
		t.Fatal("the key of RFC 7748 is clamped already; the test proves nothing")
	}
	a, err := NewPrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPrivate(clamped)
	if err != nil {
		t.Fatal(err)
	}
	if a.Public() != b.Public() {
		t.Errorf("the clamped key has the public key %s, and the other %s",
			b.Public(), a.Public())
	}
}

func TestGenerateMakesANewClampedKeyEveryTime(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		private, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		k := private.Bytes()
		if len(k) != Size || private.IsZero() {
			t.Fatalf("Generate gave %d bytes, or zero", len(k))
		}
		if k[0]&7 != 0 || k[31]&128 != 0 || k[31]&64 == 0 {
			t.Errorf("the key is not in its clamped form: %x", k[:])
		}
		// What crypto/ecdh has for the same private key.
		dh, err := ecdh.X25519().NewPrivateKey(k[:])
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(dh.PublicKey().Bytes()); got != private.Public().String() {
			t.Errorf("the public key is not the one of crypto/ecdh: %s", got)
		}
		if seen[hex.EncodeToString(k[:])] {
			t.Fatal("Generate gave the same key twice")
		}
		seen[hex.EncodeToString(k[:])] = true
	}
}

func TestParseReadsBothCases(t *testing.T) {
	for _, s := range []string{alicePrivate, strings.ToUpper(alicePrivate)} {
		k, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%s) gave %v", s, err)
		}
		if k.String() != alicePrivate {
			t.Errorf("the key is %s, want it in lower case", k)
		}
	}
}

func TestParseRefusesWhatIsNoPublicKey(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"too short", alicePrivate[:63]},
		{"too long", alicePrivate + "0"},
		{"not hex", strings.Repeat("zz", Size)},
		{"with a prefix", "0x" + alicePrivate[2:]},
		{"base64", "QFBJZFZXNytoMzVFAktCMzVtS2hHdEhFUGxmWkEzUVE9"},
		{"zero", strings.Repeat("0", 64)},
		{"empty", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := Parse(tt.in)
			if err == nil {
				t.Fatalf("Parse took %q as the public key %s", tt.in, k)
			}
			if !k.IsZero() {
				t.Errorf("Parse left part of the key in what it gave: %s", k)
			}
		})
	}
}

// TestParseDoesNotRepeatWhatItWasGiven: a key that is given wrongly may
// be a private key that somebody gave by mistake. The error must not put
// it on the screen or in a log.
func TestParseDoesNotRepeatWhatItWasGiven(t *testing.T) {
	for _, s := range []string{alicePrivate, alicePrivate[:63], alicePrivate + "0", "QFBJZFZXNytoMzVFAktCMzVtS2hHdEhFUGxmWkEzUVE9"} {
		_, err := ParseAny(s)
		if err != nil && strings.Contains(err.Error(), s) {
			t.Errorf("the error repeats what was given: %v", err)
		}
	}
}

// TestParseAnyReadsWhatTheToolsOfWireGuardWrite: a key from "wg pubkey"
// is the same key as the API takes in hex.
func TestParseAnyReadsWhatTheToolsOfWireGuardWrite(t *testing.T) {
	want, err := Parse(alicePublic)
	if err != nil {
		t.Fatal(err)
	}
	b64 := want.Base64()
	if len(b64) != 44 || !strings.HasSuffix(b64, "=") {
		t.Fatalf("the key in base64 is %q", b64)
	}
	for _, s := range []string{alicePublic, b64, strings.TrimSuffix(b64, "=")} {
		got, err := ParseAny(s)
		if err != nil || got != want {
			t.Errorf("ParseAny(%s) gave %s, %v; want %s", s, got, err, want)
		}
	}
	for _, tt := range []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"too short for base64", "QM="},
		{"zero in base64", strings.Repeat("A", 44)},
		{"not the padding it must have", strings.TrimSuffix(b64, "=") + "B"},
		{"the alphabet of URLs", "QFBJZFZXNytoMzVFAktCMzVtS2hHdEhFUGxmWkEzUUE-"},
		{"hex, too short", alicePublic[:63]},
		{"hex, too long", alicePublic + "x"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if k, err := ParseAny(tt.in); err == nil {
				t.Errorf("ParseAny(%q) took it as the public key %s", tt.in, k)
			}
		})
	}
}

func TestTheZeroKeyIsNoPrivateKey(t *testing.T) {
	if _, err := NewPrivate(Key{}); err == nil {
		t.Error("NewPrivate took the zero key")
	}
	var zero Private
	if !zero.IsZero() || zero.Public() != (Key{}) {
		t.Error("a Private that was not made is not zero")
	}
}

func TestClearMakesThisCopyZero(t *testing.T) {
	private, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	copyOf := private
	private.Clear()
	if !private.IsZero() {
		t.Error("the key is not zero after Clear")
	}
	if copyOf.IsZero() {
		t.Error("Clear changed another copy of the key")
	}
}

// TestAPrivateKeyPrintsAsNothing: no verb gets a byte of the key out, also
// not through the pointers, lists and structs around it (rule C5).
func TestAPrivateKeyPrintsAsNothing(t *testing.T) {
	private, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	k := private.Bytes()
	secret := []string{hex.EncodeToString(k[:]),
		strings.ToUpper(hex.EncodeToString(k[:])), k.Base64()}
	said := "private key (not shown)"

	// The key itself says only what it is.
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		if got := fmt.Sprintf(verb, private); got != said {
			t.Errorf("Sprintf(%s, the key) gave %q, want %q", verb, got, said)
		}
	}

	// And nothing around it gets a byte out.
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%#x"}
	for _, verb := range verbs {
		for name, value := range map[string]any{
			"a pointer": &private,
			"a list":    []Private{private},
			"a struct":  struct{ K Private }{private},
			"a map":     map[string]Private{"k": private},
			"an error":  fmt.Errorf("the key %v is broken", private),
		} {
			got := fmt.Sprintf(verb, value)
			for _, form := range secret {
				if strings.Contains(got, form) {
					t.Errorf("Sprintf(%s, %s) printed the private key: %q",
						verb, name, got)
				}
			}
		}
	}

	var b bytes.Buffer
	fmt.Fprint(&b, private)
	if b.String() != said {
		t.Errorf("Fprint gave %q", b.String())
	}
}
