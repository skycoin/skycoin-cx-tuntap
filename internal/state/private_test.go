package state

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skycoin/tuntap/internal/key"
)

// hexOf is a key as the file has it.
func hexOf(k key.Key) string { return hex.EncodeToString(k[:]) }

func privateKeyFile(t *testing.T, s *Store) string {
	t.Helper()
	return readFile(t, filepath.Join(s.Dir(), PrivateKeyFile))
}

func TestPrivateMakesAKeyAtTheFirstStartAndKeepsIt(t *testing.T) {
	s := testStore(t)

	private, err := s.Private()
	if err != nil {
		t.Fatal(err)
	}
	if private.IsZero() || private.Public().IsZero() {
		t.Fatal("Private made no key")
	}
	k := private.Bytes()
	// The file has the key as 64 hex characters, and nothing more.
	if got, want := privateKeyFile(t, s), hex.EncodeToString(k[:])+"\n"; got != want {
		t.Fatalf("private.key is %q, want %q", got, want)
	}

	// The next start reads the same key, and writes nothing.
	before, err := os.Stat(filepath.Join(s.Dir(), PrivateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.Private()
	if err != nil {
		t.Fatal(err)
	}
	if again.Bytes() != k || again.Public() != private.Public() {
		t.Error("the second start has another key than the first")
	}
	after, err := os.Stat(filepath.Join(s.Dir(), PrivateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("the second start wrote private.key again")
	}

	// Two installations have two keys.
	other, err := testStore(t).Private()
	if err != nil {
		t.Fatal(err)
	}
	if other.Bytes() == k {
		t.Error("two installations have the same private key")
	}
}

func TestPrivateWritesUnderATemporaryName(t *testing.T) {
	s := testStore(t)
	var made []string
	create := s.create
	s.create = func(path string) (*os.File, error) {
		made = append(made, filepath.Base(path))
		return create(path)
	}
	if _, err := s.Private(); err != nil {
		t.Fatal(err)
	}
	if len(made) != 1 || made[0] != PrivateKeyFile+tempSuffix {
		t.Fatalf("Private made these files: %v", made)
	}
	if names := listDir(t, s.Dir()); len(names) != 1 || names[0] != PrivateKeyFile {
		t.Fatalf("after Private the folder has %v", names)
	}
}

func TestFailedPrivateLeavesNothingBehind(t *testing.T) {
	s := testStore(t)
	failure := errors.New("the disk is full")
	s.create = func(string) (*os.File, error) { return nil, failure }
	_, err := s.Private()
	if !errors.Is(err, failure) {
		t.Fatalf("Private gave %v", err)
	}
	if names := listDir(t, s.Dir()); len(names) != 0 {
		t.Fatalf("the failed Private left files behind: %v", names)
	}
	// And the next try makes the key.
	s2 := testStore(t)
	if _, err := s2.Private(); err != nil {
		t.Errorf("after a failed Private, the next gave %v", err)
	}
}

// TestPrivateNeverReplacesAKeyThatIsThere: a new key would end every
// tunnel without a word. Whatever is in the file stays, and the error says
// what an administrator can do.
func TestPrivateNeverReplacesAKeyThatIsThere(t *testing.T) {
	// Part of a key: what a crash could leave in a file that was written
	// by a program that does not rename.
	part := strings.Repeat("ab", 20)
	tests := []struct {
		name string
		file string
	}{
		{"empty", ""},
		{"text", "this is not a key"},
		{"part of a key", part},
		{"the zero key", strings.Repeat("0", 64) + "\n"},
		{"base64", "QFBJZFZXNytoMzVFAktCMzVtS2hHdEhFUGxmWkEzUUE9\n"},
		{"two keys", keyOne + "\n" + keyTwo + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := testStore(t)
			path := filepath.Join(s.Dir(), PrivateKeyFile)
			if err := os.WriteFile(path, []byte(tt.file), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := s.Private()
			if err == nil {
				t.Fatalf("Private took %q for a key", tt.file)
			}
			for _, want := range []string{PrivateKeyFile, "not replaced", "delete the file"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error does not say %q: %v", want, err)
				}
			}
			// What is in the file stays, and nothing is left next to it.
			if got := privateKeyFile(t, s); got != tt.file {
				t.Fatalf("Private changed the file to %q", got)
			}
			if names := listDir(t, s.Dir()); len(names) != 1 || names[0] != PrivateKeyFile {
				t.Fatalf("the folder has %v", names)
			}
		})
	}

	// A private key that somebody gave where a public key belongs is not
	// repeated in the error.
	s := testStore(t)
	path := filepath.Join(s.Dir(), PrivateKeyFile)
	if err := os.WriteFile(path, []byte(part), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := s.Private()
	if err != nil && strings.Contains(err.Error(), part) {
		t.Errorf("the error repeats what is in the file: %v", err)
	}
}

func TestPrivateReadsWhatAnAdministratorPutsThere(t *testing.T) {
	// The private key of Alice in RFC 7748, in upper case and with the
	// line ends of Windows. The public key is the one of the RFC.
	s := testStore(t)
	path := filepath.Join(s.Dir(), PrivateKeyFile)
	if err := os.WriteFile(path, []byte(strings.ToUpper(alicePrivate)+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	private, err := s.Private()
	if err != nil {
		t.Fatal(err)
	}
	if got := hexOf(private.Bytes()); got != alicePrivate {
		t.Errorf("the key is %s, want %s", got, alicePrivate)
	}
	if got := private.Public().String(); got != alicePublic {
		t.Errorf("the public key of the key is %s, want %s", got, alicePublic)
	}
}

// TestPrivateReadsAFileWithAByteOrderMark proves that an editor which puts
// the byte order mark of UTF-8 in front of private.key does not make the key
// unreadable (R2-01).
func TestPrivateReadsAFileWithAByteOrderMark(t *testing.T) {
	s := testStore(t)
	path := filepath.Join(s.Dir(), PrivateKeyFile)
	if err := os.WriteFile(path, []byte("\xef\xbb\xbf"+alicePrivate+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	private, err := s.Private()
	if err != nil {
		t.Fatalf("Private gave %v for a file with the byte order mark", err)
	}
	if got := hexOf(private.Bytes()); got != alicePrivate {
		t.Errorf("the key is %s, want %s", got, alicePrivate)
	}
}

// TestPrivateSaysWhenTheFileIsNotUTF8 proves that a private.key in UTF-16, as
// a redirection of Windows PowerShell 5.1 writes it, is refused with what to
// do, and without a word of what is in the file.
func TestPrivateSaysWhenTheFileIsNotUTF8(t *testing.T) {
	s := testStore(t)
	text := []byte{0xff, 0xfe}
	for _, r := range alicePrivate + "\r\n" {
		text = append(text, byte(r), 0)
	}
	if err := os.WriteFile(filepath.Join(s.Dir(), PrivateKeyFile), text, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := s.Private()
	if err == nil || !strings.Contains(err.Error(), "save it as UTF-8") {
		t.Fatalf("Private gave %v; it must say to save the file as UTF-8", err)
	}
	if strings.Contains(err.Error(), alicePrivate[:16]) {
		t.Errorf("the error repeats what is in the file: %v", err)
	}
}

func TestPrivateSaysWhenTheFileCannotBeRead(t *testing.T) {
	// A folder in the place of the file cannot be read as one.
	s := testStore(t)
	if err := os.Mkdir(filepath.Join(s.Dir(), PrivateKeyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := s.Private()
	if err == nil || !strings.Contains(err.Error(), "reading "+PrivateKeyFile) {
		t.Fatalf("Private gave %v; it must say that %s cannot be read", err,
			PrivateKeyFile)
	}
	if names := listDir(t, s.Dir()); len(names) != 1 {
		t.Fatalf("Private left files behind: %v", names)
	}
}
