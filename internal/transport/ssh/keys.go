package ssh

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	gossh "golang.org/x/crypto/ssh"

	"github.com/skycoin/tuntap/internal/key"
)

// The keys of a pair (see the package).

// salt keeps what is made here apart from every other use of the keys of
// the machines: WireGuard uses the same secret of a pair, in its own
// way, with another hash.
const salt = "tuntap ssh transport v1"

const (
	// version is the SSH version line of both machines. The machine that
	// dials has the hint after it, as the comment of the line.
	version = "SSH-2.0-tuntap"
	// hintNonce and hintTag are how long the two parts of a hint are, in
	// bytes. In the line they are in hex, one after the other.
	hintNonce = 16
	hintTag   = 16
)

// pairKeys are the keys of a pair for one direction: one machine listens,
// the other dials.
type pairKeys struct {
	// host is the host key of the pair, which the machine that listens
	// shows, and user the key of the machine that dials.
	host, user gossh.Signer
	// hint is the key of the hint.
	hint []byte
}

// derive makes the keys of the pair of this machine (private) and peer,
// for the direction in which listener listens and dialer dials: the two
// are the public keys of the two machines.
func derive(private, peer, listener, dialer key.Key) (pairKeys, error) {
	curve := ecdh.X25519()
	own, err := curve.NewPrivateKey(private[:])
	if err != nil {
		return pairKeys{}, errors.New("the private key of this machine is not a key of X25519")
	}
	other, err := curve.NewPublicKey(peer[:])
	if err != nil {
		return pairKeys{}, fmt.Errorf("the public key %s is not a key of X25519", peer)
	}
	// The secret of the pair. X25519 refuses a public key that gives the
	// same secret to everybody (a point of low order).
	secret, err := own.ECDH(other)
	if err != nil {
		return pairKeys{}, fmt.Errorf("the public key %s cannot be used: with it "+
			"every machine would have the same secret", peer)
	}
	defer clear(secret)
	part := func(what string, size int) ([]byte, error) {
		info := what + "\x00" + string(listener[:]) + string(dialer[:])
		return hkdf.Key(sha256.New, secret, []byte(salt), info, size)
	}
	signer := func(what string) (gossh.Signer, error) {
		seed, err := part(what, ed25519.SeedSize)
		if err != nil {
			return nil, err
		}
		defer clear(seed)
		return gossh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	}
	var keys pairKeys
	if keys.host, err = signer("host key"); err != nil {
		return pairKeys{}, err
	}
	if keys.user, err = signer("user key"); err != nil {
		return pairKeys{}, err
	}
	if keys.hint, err = part("hint", sha256.Size); err != nil {
		return pairKeys{}, err
	}
	return keys, nil
}

// newHint makes a hint under the key of a pair, as it stands in the
// version line: a random number and its MAC, in hex.
func newHint(hintKey []byte) (string, error) {
	nonce := make([]byte, hintNonce)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce) + hex.EncodeToString(hintMAC(hintKey, nonce)), nil
}

// hintMAC is the MAC of a hint's number under the key of a pair.
func hintMAC(hintKey, nonce []byte) []byte {
	mac := hmac.New(sha256.New, hintKey)
	mac.Write(nonce)
	return mac.Sum(nil)[:hintTag]
}

// readHint takes the hint out of the version line of a machine that
// dials. ok is false for a line that has none: it is the line of another
// program.
func readHint(line []byte) (nonce, tag []byte, ok bool) {
	line = bytes.TrimRight(line, "\r\n")
	rest, found := bytes.CutPrefix(line, []byte(version+" "))
	if !found || len(rest) != 2*(hintNonce+hintTag) {
		return nil, nil, false
	}
	raw := make([]byte, hintNonce+hintTag)
	if _, err := hex.Decode(raw, rest); err != nil {
		return nil, nil, false
	}
	return raw[:hintNonce], raw[hintNonce:], true
}

// hintIsOf says whether a hint was made under the key of a pair.
func hintIsOf(hintKey, nonce, tag []byte) bool {
	return hmac.Equal(hintMAC(hintKey, nonce), tag)
}

// decoyHost is the host key that a connection with the hint of no peer is
// shown: made for the moment, and of no pair. So a machine that is no
// peer does not learn from the answer whether a hint is of one.
func decoyHost() (gossh.Signer, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return gossh.NewSignerFromKey(private)
}
