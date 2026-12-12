package ssh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	gossh "golang.org/x/crypto/ssh"

	"github.com/skycoin/tuntap/internal/key"
)

// The keys of a pair, and of one connection of it (see the package).

// What the keys are made for: the names of the uses, for key.Derive. The
// number is of how the keys of the transport are made. It was 1 until the
// security review of 2026-12-13: then the host key was one key of the
// pair, made of the secret of the pair alone (SSH-02, SSH-04).
const (
	useUser    = "ssh transport 2: user key"
	useHint    = "ssh transport 2: hint"
	useHost    = "ssh transport 2: host key"
	useHostOne = "ssh transport 2: host key of a connection"
)

const (
	// version is the SSH version line of both machines. The machine that
	// dials has the hint after it, as the comment of the line.
	version = "SSH-2.0-tuntap"
	// hintTag is how long the MAC of a hint is, in bytes. Before it the
	// hint has the fresh public key of the connection (key.Size bytes).
	// In the line both are in hex, one after the other.
	hintTag = 16
)

// pairKeys are the keys of a pair for one direction: one machine listens,
// the other dials.
type pairKeys struct {
	// listener and dialer are the public keys of the two machines.
	listener, dialer key.Key
	// user is the key that the machine that dials signs with, and that
	// the machine that listens takes, and no other.
	user gossh.Signer
	// hint is the key of the hint.
	hint []byte
	// host is what the host key of every connection of the pair is made
	// of, together with the fresh secret of that connection (hostKey). By
	// itself it is no key, and it shows nothing.
	host []byte
}

// derive makes the keys of the pair of this machine (private) and peer,
// for the direction in which listener listens and dialer dials: the two
// are the public keys of the two machines.
func derive(private, peer, listener, dialer key.Key) (pairKeys, error) {
	// The secret of the pair. X25519 refuses a public key that gives the
	// same secret to everybody (a point of low order).
	secret, err := key.Secret(private, peer)
	if errors.Is(err, key.ErrSameForAll) {
		return pairKeys{}, fmt.Errorf("the public key %s cannot be used: with it "+
			"every machine would have the same secret", peer)
	}
	if err != nil {
		return pairKeys{}, fmt.Errorf("the public key %s: %w", peer, err)
	}
	defer clear(secret)
	keys := pairKeys{listener: listener, dialer: dialer}
	both := append(listener[:], dialer[:]...)
	seed, err := key.Derive(secret, useUser, both, ed25519.SeedSize)
	if err != nil {
		return pairKeys{}, err
	}
	defer clear(seed)
	if keys.user, err = gossh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed)); err != nil {
		return pairKeys{}, err
	}
	if keys.hint, err = key.Derive(secret, useHint, both, sha256.Size); err != nil {
		return pairKeys{}, err
	}
	if keys.host, err = key.Derive(secret, useHost, both, sha256.Size); err != nil {
		return pairKeys{}, err
	}
	return keys, nil
}

// offer is what the machine that dials makes for one connection.
type offer struct {
	// hint is the hint as it stands in the version line: the fresh public
	// key of the connection and its MAC, in hex.
	hint string
	// host is the host key that the machine that listens shows in this
	// connection, and no other machine can.
	host gossh.PublicKey
}

// newOffer makes the offer of a new connection: a fresh key of X25519, the
// hint that carries its public half, and the host key that comes of it.
func (k pairKeys) newOffer() (offer, error) {
	fresh, err := key.Generate()
	if err != nil {
		return offer{}, err
	}
	defer fresh.Clear()
	return k.offerWith(fresh)
}

// offerWith is newOffer with the fresh key given: a test gives one.
func (k pairKeys) offerWith(fresh key.Private) (offer, error) {
	private, public := fresh.Bytes(), fresh.Public()
	defer clear(private[:])
	// What only this connection and the machine that listens can compute:
	// X25519 of the fresh private key and the public key of that machine.
	shared, err := key.Secret(private, k.listener)
	if err != nil {
		return offer{}, err
	}
	defer clear(shared)
	host, err := k.hostKey(shared, public)
	if err != nil {
		return offer{}, err
	}
	return offer{
		hint: hex.EncodeToString(public[:]) + hex.EncodeToString(hintMAC(k.hint, public[:])),
		host: host.PublicKey(),
	}, nil
}

// hostFor is the host key of one connection, on the machine that listens:
// private is the private key of that machine, and fresh the public key
// that the hint of the connection carries.
func (k pairKeys) hostFor(private, fresh key.Key) (gossh.Signer, error) {
	shared, err := key.Secret(private, fresh)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	return k.hostKey(shared, fresh)
}

// hostKey makes the host key of one connection (Ed25519).
//
// It is made of two secrets. shared is X25519 between the fresh key of the
// connection and the key of the machine that listens: the machine that
// dials computes it with the fresh private key, which it made a moment
// ago and keeps to itself, and the machine that listens with its own
// private key. Nobody else can, also not who holds the private key of the
// machine that dials: a stolen key of a client does not make its holder
// the hub of that client (SSH-02). The other secret is of the pair (host),
// so that only a peer comes to the key at all.
//
// The key is another one in every connection, so the host key that SSH
// shows in clear does not tell two connections of a pair as one (SSH-04).
func (k pairKeys) hostKey(shared []byte, fresh key.Key) (gossh.Signer, error) {
	secret := make([]byte, 0, len(shared)+len(k.host))
	secret = append(append(secret, shared...), k.host...)
	defer clear(secret)
	context := make([]byte, 0, 3*key.Size)
	context = append(append(append(context, k.listener[:]...), k.dialer[:]...), fresh[:]...)
	seed, err := key.Derive(secret, useHostOne, context, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return gossh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

// hintMAC is the MAC of the fresh public key of a hint under the key of a
// pair.
func hintMAC(hintKey, fresh []byte) []byte {
	mac := hmac.New(sha256.New, hintKey)
	mac.Write(fresh)
	return mac.Sum(nil)[:hintTag]
}

// readHint takes the hint out of the version line of a machine that
// dials: the fresh public key of the connection, and its MAC. ok is false
// for a line that has none: it is the line of another program.
func readHint(line []byte) (fresh key.Key, tag []byte, ok bool) {
	line = bytes.TrimRight(line, "\r\n")
	rest, found := bytes.CutPrefix(line, []byte(version+" "))
	if !found || len(rest) != 2*(key.Size+hintTag) {
		return fresh, nil, false
	}
	raw := make([]byte, key.Size+hintTag)
	if _, err := hex.Decode(raw, rest); err != nil {
		return fresh, nil, false
	}
	return key.Key(raw[:key.Size]), raw[key.Size:], true
}

// hintIsOf says whether a hint was made under the key of a pair.
func hintIsOf(hintKey []byte, fresh key.Key, tag []byte) bool {
	return hmac.Equal(hintMAC(hintKey, fresh[:]), tag)
}
