package remote

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/skycoin/tuntap/internal/key"
)

// label is what the key of the proofs is made for. A key that is made
// from the same two keys of WireGuard for another use has another label.
const label = "tuntap cx remote 1"

// numberSize is the size of a number that is used once, and proofSize
// that of a proof.
const (
	numberSize = 32
	proofSize  = sha256.Size
)

// proofKey is the key of the proofs between the machine that asks and
// the machine that is asked. own is the private key of the machine that
// computes it, and other the public key of the other machine; asker and
// asked are the two public keys, by what the machines do. Both machines
// compute the same key, and nobody else can.
//
// A public key of low order gives the secret zero, which everybody
// knows: crypto/ecdh refuses it, and so does this.
func proofKey(own key.Private, other, asker, asked key.Key) ([]byte, error) {
	private := own.Bytes()
	mine, err := ecdh.X25519().NewPrivateKey(private[:])
	private = key.Key{}
	if err != nil {
		return nil, fmt.Errorf("the private key of this machine: %w", err)
	}
	theirs, err := ecdh.X25519().NewPublicKey(other[:])
	if err != nil {
		return nil, fmt.Errorf("the public key of the other machine: %w", err)
	}
	secret, err := mine.ECDH(theirs)
	if err != nil {
		return nil, fmt.Errorf("the public key of the other machine is no key to share a secret with: %w", err)
	}
	info := make([]byte, 0, len(label)+1+2*key.Size)
	info = append(info, label...)
	info = append(info, 0)
	info = append(info, asker[:]...)
	info = append(info, asked[:]...)
	made, err := hkdf.Key(sha256.New, secret, nil, string(info), sha256.Size)
	clear(secret)
	if err != nil {
		return nil, fmt.Errorf("making the key of the proof: %w", err)
	}
	return made, nil
}

// proveRequest is the proof of a request: over the two numbers and every
// field of the request. Each field has its length in front, so that two
// requests with other fields never give the same bytes.
func proveRequest(k []byte, askerNumber, askedNumber []byte, req Request) []byte {
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte("request\x00"))
	mac.Write(askerNumber)
	mac.Write(askedNumber)
	field(mac, []byte(req.Command))
	field(mac, []byte(req.Name))
	var lines [4]byte
	binary.BigEndian.PutUint32(lines[:], uint32(req.Lines))
	mac.Write(lines[:])
	return mac.Sum(nil)
}

// proveAnswer is the proof of an answer: over the two numbers and the
// line of the answer, byte for byte as it was sent.
func proveAnswer(k []byte, askerNumber, askedNumber []byte, line []byte) []byte {
	mac := hmac.New(sha256.New, k)
	mac.Write([]byte("answer\x00"))
	mac.Write(askerNumber)
	mac.Write(askedNumber)
	sum := sha256.Sum256(line)
	mac.Write(sum[:])
	return mac.Sum(nil)
}

// field writes a field with its length in front.
func field(w interface{ Write([]byte) (int, error) }, data []byte) {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	w.Write(size[:]) // a hash takes every byte, and gives no error
	w.Write(data)
}
