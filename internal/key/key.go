// Package key holds the keys of the tunnel (playbook, M2): the key pair
// of this machine, and how a public key is written.
//
// A key is what WireGuard uses: 32 bytes. The private key is made with
// crypto/ecdh of the standard library, and no cryptography is done here
// (playbook, section 8.2). WireGuard has the same public key for a private
// key as crypto/ecdh has: TestThePublicKeyIsTheOneOfRFC7748 says so.
//
// A private key prints as nothing. Whatever prints one, and with whatever
// verb, says only that it is a private key (rule C5).
package key

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Size is the size of a key, in bytes. A private key and a public key have
// the same size.
const Size = 32

const (
	hexSize    = 2 * Size // 64 hex characters
	base64Size = 44       // base64 of 32 bytes, as "wg" writes it
)

// ErrZero marks an error that says that a key is zero, which is no key.
var ErrZero = errors.New("the zero key is no key")

// Key is a public key: Size bytes.
type Key [Size]byte

// IsZero says whether the key has no bit set. WireGuard takes that for no
// key at all.
func (k Key) IsZero() bool { return k == Key{} }

// String returns the key as 64 hex characters in lower case. That is how
// the configuration protocol of WireGuard writes a key, and how the API
// and config.json do.
func (k Key) String() string { return hex.EncodeToString(k[:]) }

// Base64 returns the key as the tools of WireGuard write it, for example
// "wg pubkey": 44 characters of base64.
func (k Key) Base64() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// Parse reads a public key from 64 hex characters, in either case.
//
// The error does not repeat what was given: a key that is not a public
// key may be a private key that somebody gave by mistake.
func Parse(s string) (Key, error) {
	if len(s) != hexSize {
		return Key{}, fmt.Errorf("a public key has %d hex characters, "+
			"and this has %d", hexSize, len(s))
	}
	data, err := hex.DecodeString(s)
	if err != nil {
		return Key{}, errors.New("a public key is 64 hex characters, " +
			"and this is not")
	}
	var k Key
	copy(k[:], data)
	if k.IsZero() {
		return Key{}, ErrZero
	}
	return k, nil
}

// ParseAny reads a public key from the two forms in which a key of
// WireGuard is written: 64 hex characters (the API and config.json), or
// 44 characters of base64 with the standard alphabet ("wg" and its apps).
// The two cannot be mistaken for each other, by their length. The CLI
// takes both, so that a key goes from one WireGuard program to the other
// without being converted by hand.
func ParseAny(s string) (Key, error) {
	switch {
	case len(s) == hexSize:
		return Parse(s)
	case len(s) == base64Size || len(s) == base64Size-1:
		data, err := decodeBase64(s)
		if err != nil {
			return Key{}, errors.New("a public key is 64 hex characters " +
				"or 44 of base64, and this is neither")
		}
		var k Key
		copy(k[:], data)
		if k.IsZero() {
			return Key{}, ErrZero
		}
		return k, nil
	}
	return Key{}, fmt.Errorf("a public key has %d hex characters or %d of "+
		"base64, and this has %d", hexSize, base64Size, len(s))
}

// decodeBase64 reads a key that "wg" writes: base64 of 32 bytes, with or
// without its ending "=".
func decodeBase64(s string) ([]byte, error) {
	encoding := base64.StdEncoding.Strict()
	if !strings.HasSuffix(s, "=") {
		encoding = base64.RawStdEncoding.Strict()
	}
	data, err := encoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(data) != Size {
		return nil, errors.New("not the size of a key")
	}
	return data, nil
}

// Private is a private key, with its public key.
//
// It prints as nothing (see the package).
type Private struct {
	k      Key
	public Key
}

// NewPrivate returns the private key k with its public key. k must not be
// zero.
func NewPrivate(k Key) (Private, error) {
	if k.IsZero() {
		return Private{}, ErrZero
	}
	dh, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		return Private{}, fmt.Errorf("a private key for X25519: %w", err)
	}
	p := Private{k: k}
	copy(p.public[:], dh.PublicKey().Bytes())
	return p, nil
}

// Generate makes a private key with the random source of the system
// (crypto/rand, through crypto/ecdh). The key is in its clamped form,
// which every use of it has anyway, so that the file holds the same bytes
// as WireGuard holds.
func Generate() (Private, error) {
	dh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Private{}, fmt.Errorf("making a private key: %w", err)
	}
	var k Key
	copy(k[:], dh.Bytes())
	clamp(&k)
	return NewPrivate(k)
}

// clamp brings a private key into the form in which every X25519
// computation uses it (RFC 7748, section 5): three bits of the first byte
// off, the top bit of the last byte off, and the one below it on. The
// public key is the same for both forms.
func clamp(k *Key) {
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
}

// Bytes returns the key.
func (p Private) Bytes() Key { return p.k }

// Public returns the public key of the private key.
func (p Private) Public() Key { return p.public }

// IsZero says whether there is no key.
func (p Private) IsZero() bool { return p.k.IsZero() }

// Clear makes this copy of the key zero. Other copies are not changed.
func (p *Private) Clear() {
	p.k, p.public = Key{}, Key{}
}

// String says what it is and no more.
func (p Private) String() string { return "private key (not shown)" }

// GoString says what String says, also for %#v.
func (p Private) GoString() string { return p.String() }

// Format says what String says for every verb, so that no verb can print
// the bytes: not %v, not %x, not %d.
func (p Private) Format(f fmt.State, _ rune) { io.WriteString(f, p.String()) }
