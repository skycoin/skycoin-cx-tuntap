package state

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/skycoin/tuntap/internal/key"
)

// Private returns the private key of this machine (playbook, M2). When
// there is none, it makes one and saves it in private.key: that is the
// first start of the server.
//
// A key that is there and cannot be read is never replaced. It is the
// identity of this machine, and every peer has its public key: a new one
// would end every tunnel without a word. The error says so, and an
// administrator decides (docs/BUILD.md).
//
// Like every file of the folder, private.key is made so that only
// administrators or root can read it, and written under a temporary name
// and then renamed.
func (s *Store) Private() (key.Private, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.private()
}

func (s *Store) private() (key.Private, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, PrivateKeyFile))
	if errors.Is(err, fs.ErrNotExist) {
		private, err := key.Generate()
		if err != nil {
			return key.Private{}, err
		}
		k := private.Bytes()
		text := append([]byte(hex.EncodeToString(k[:])), '\n')
		if err := s.writeFile(PrivateKeyFile, text); err != nil {
			return key.Private{}, fmt.Errorf("making %s: %w", PrivateKeyFile,
				err)
		}
		return private, nil
	}
	if err != nil {
		return key.Private{}, fmt.Errorf("reading %s: %w", PrivateKeyFile, err)
	}
	private, err := parsePrivateKey(data)
	if err != nil {
		return key.Private{}, fmt.Errorf("%s: %w. The key is not replaced: "+
			"delete the file to make a new one, and give every peer its "+
			"public key", PrivateKeyFile, err)
	}
	return private, nil
}

// parsePrivateKey reads a private key from the content of private.key: the
// key as 64 hex characters, with the byte order mark of UTF-8 in front when
// an editor put one there (R2-01). The error says what is wrong with the
// file, and no word of what is in it.
func parsePrivateKey(data []byte) (key.Private, error) {
	data, err := withoutBOM(data)
	if err != nil {
		return key.Private{}, err
	}
	text := strings.TrimRight(string(data), "\r\n")
	k, err := key.Parse(text)
	if err != nil {
		return key.Private{}, errors.New("it does not hold a private key " +
			"as 64 hex characters")
	}
	private, err := key.NewPrivate(k)
	if err != nil {
		return key.Private{}, fmt.Errorf("it holds no key that can be used: %w",
			err)
	}
	return private, nil
}
