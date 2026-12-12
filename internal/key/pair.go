package key

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"strings"
)

// The secret of a pair, and the keys that are made of it.
//
// Two machines can compute one secret that nobody else can: X25519 of the
// private key of the one and the public key of the other. WireGuard uses
// it in its own way, with another hash. This program makes keys of it for
// uses of its own: the transport on SSH, and the proof of a start of a CX
// instance from another machine. Every such key is made here, in one way:
// HKDF-SHA256 with one salt, and the use in the info. So no two uses come
// to the same key, and none comes to a key of WireGuard (CXT-05 of the
// security review of 2026-12-13).

// pairSalt is the salt of every key that is made here. It ends in a
// number: a change of how the keys are made has another one.
const pairSalt = "tuntap pair secret 1"

// ErrSameForAll is what Secret gives for a public key with which every
// machine would have the same secret: a point of low order.
var ErrSameForAll = errors.New("with this public key every machine would have the same secret")

// Secret is the secret that the machine with the private key and the
// machine with the public key share: X25519 of the two. The caller clears
// it when it has made its keys.
//
// A public key of low order gives a secret that everybody knows: it is
// refused, with ErrSameForAll.
func Secret(private, public Key) ([]byte, error) {
	own, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return nil, errors.New("the private key is not a key of X25519")
	}
	other, err := ecdh.X25519().NewPublicKey(public[:])
	if err != nil {
		return nil, errors.New("the public key is not a key of X25519")
	}
	secret, err := own.ECDH(other)
	if err != nil {
		return nil, ErrSameForAll
	}
	return secret, nil
}

// Derive makes a key of size bytes of a secret, for one use: HKDF-SHA256
// with the salt of this program, and the use and the context in the info.
//
// use names what the key is for, as "cx remote 2: proof"; two uses never
// have the same name. context is what the key is bound to besides: the
// public keys of the two machines, each in its place by what the machine
// does, so that the key of one direction is not the key of the other.
func Derive(secret []byte, use string, context []byte, size int) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("a key is made of a secret, and there is none")
	}
	if use == "" || strings.ContainsRune(use, 0) {
		return nil, errors.New("a key is made for a use, which has a name without a zero byte")
	}
	info := make([]byte, 0, len(use)+1+len(context))
	info = append(info, use...)
	info = append(info, 0)
	info = append(info, context...)
	return hkdf.Key(sha256.New, secret, []byte(pairSalt), string(info), size)
}
