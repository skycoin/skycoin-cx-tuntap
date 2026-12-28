//go:build darwin || (linux && !android)

package state

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of this file need no rights: the folder is given to the
// account of the test, as it is given to root in the program. What only
// root can do is in root_test.go.

// treeForTest returns the path of a state folder that is not made yet.
func treeForTest(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "tuntap")
}

// makeFile makes path with the rights mode, holding what.
func makeFile(t *testing.T, path string, mode fs.FileMode, what string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(what), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// rights returns what path has, as the rights of macOS.
func rights(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return info.Mode().Perm()
}

// leaveInstances is what the server passes to secureTree: the folders of
// the CX instances below dir are not touched.
func leaveInstances(dir string) func(string) bool {
	return func(path string) bool { return filepath.Dir(path) == filepath.Join(dir, CXFolder) }
}

// wantRights fails when path has other rights than want.
func wantRights(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	if got := rights(t, path); got != want {
		t.Errorf("%s has the rights %o, want %o", path, got, want)
	}
}

func TestPrivateFolderIsMadeForItsAccountAlone(t *testing.T) {
	dir := treeForTest(t)
	if err := secureTree(dir, os.Getuid(), privateRights, privateDirMode, nil,
		leaveInstances(dir)); err != nil {
		t.Fatalf("secureTree: %v", err)
	}
	// Only root reads the folder, and another account may only pass
	// through it, to the folder of its CX instance (0711).
	wantRights(t, dir, privateDirMode)

	// A server from before gave the folder 0700, and a file in it lets a
	// group read it.
	makeFile(t, filepath.Join(dir, CXFolder, "one.log"), 0o640, "the log\n")
	makeFile(t, filepath.Join(dir, "config.json"), 0o600, "{}")
	if err := os.Chmod(filepath.Join(dir, CXFolder), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The folder of an instance is its process's, with what is in it.
	instance := filepath.Join(dir, CXFolder, "one")
	makeFile(t, filepath.Join(instance, "a file"), 0o666, "the instance's")
	if err := os.Chmod(instance, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := secureTree(dir, os.Getuid(), privateRights, privateDirMode, nil,
		leaveInstances(dir)); err != nil {
		t.Fatalf("secureTree again: %v", err)
	}
	wantRights(t, dir, privateDirMode)
	wantRights(t, filepath.Join(dir, CXFolder), privateDirMode)
	wantRights(t, filepath.Join(dir, CXFolder, "one.log"), privateFileMode)
	wantRights(t, filepath.Join(dir, "config.json"), privateFileMode)
	// Not the server's: it is not touched, and neither is what is in it.
	wantRights(t, instance, 0o700)
	wantRights(t, filepath.Join(instance, "a file"), 0o666)
}

func TestWhatIsBelowTheStateFolderIsGivenTheRightsAtEveryStart(t *testing.T) {
	dir := treeForTest(t)
	if err := secureTree(dir, os.Getuid(), privateRights, privateDirMode, nil, nil); err != nil {
		t.Fatalf("secureTree: %v", err)
	}
	// A file with the rights of a umask, and a folder another account may
	// write in, as a program of before left.
	makeFile(t, filepath.Join(dir, "config.json"), 0o644, "{}")
	logs := filepath.Join(dir, "logs")
	if err := os.Mkdir(logs, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(logs, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := secureTree(dir, os.Getuid(), privateRights, privateDirMode, nil, nil); err != nil {
		t.Fatalf("secureTree again: %v", err)
	}
	wantRights(t, filepath.Join(dir, "config.json"), privateFileMode)
	wantRights(t, filepath.Join(dir, "logs"), privateDirMode)
}

func TestAPrivateFileIsMadeAndAppendedTo(t *testing.T) {
	dir := treeForTest(t)
	if err := secureTree(dir, os.Getuid(), privateRights, privateDirMode, nil, nil); err != nil {
		t.Fatalf("secureTree: %v", err)
	}
	path := filepath.Join(dir, ConfigFile)
	f, err := createPrivateFile(path)
	if err != nil {
		t.Fatalf("createPrivateFile: %v", err)
	}
	if _, err := f.WriteString("{}"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	wantRights(t, path, privateFileMode)
	if _, err := createPrivateFile(path); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Errorf("a file that exists was made again: %v, want the error that says it is there", err)
	}

	// Appending opens the file at its end, and says its size.
	f, size, err := appendPrivateFile(path)
	if err != nil {
		t.Fatalf("appendPrivateFile: %v", err)
	}
	if size != 2 {
		t.Errorf("the size is %d, want 2", size)
	}
	if _, err := f.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	// A file with other rights, as one made before this day, is made
	// private as it is opened.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	f, size, err = appendPrivateFile(path)
	if err != nil {
		t.Fatalf("appendPrivateFile again: %v", err)
	}
	f.Close()
	if size != 3 {
		t.Errorf("the size is %d, want 3", size)
	}
	wantRights(t, path, privateFileMode)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "{}\n" {
		t.Errorf("the file holds %q (%v), want \"{}\\n\"", data, err)
	}
}

func TestAFolderOfAnotherAccountIsRefused(t *testing.T) {
	dir := treeForTest(t)
	if err := secureTree(dir, os.Getuid(), privateRights, privateDirMode, nil, nil); err != nil {
		t.Fatalf("secureTree: %v", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The folder is the test's: it is refused as the state folder of
	// another account.
	err = checkPrivate(info, dir, os.Getuid()+1, privateDirMode)
	if err == nil || !strings.Contains(err.Error(), "belongs to the account") {
		t.Errorf("a folder of another account: %v, want the error that says whose it is", err)
	}
	if err := checkPrivate(info, dir, os.Getuid(), privateDirMode); err != nil {
		t.Errorf("the folder of the account itself is refused: %v", err)
	}
	// A folder that lets a group read it, or another account write in it,
	// is refused.
	for _, mode := range []fs.FileMode{0o751, 0o773} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		info, _ = os.Lstat(dir)
		if err := checkPrivate(info, dir, os.Getuid(), privateDirMode); err == nil ||
			!strings.Contains(err.Error(), "lets other accounts in") {
			t.Errorf("a folder with the rights %o: %v, want the error that says it lets "+
				"other accounts in", mode, err)
		}
	}
	// A folder more closed than the server's is taken: it gets the rights
	// of the server, and no other account had a way in.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Lstat(dir)
	if err := checkPrivate(info, dir, os.Getuid(), privateDirMode); err != nil {
		t.Errorf("a folder of 0700 is refused: %v", err)
	}
}

func TestALinkInTheStateFolderIsRefused(t *testing.T) {
	dir := treeForTest(t)
	if err := secureTree(dir, os.Getuid(), privateRights, privateDirMode, nil, nil); err != nil {
		t.Fatalf("secureTree: %v", err)
	}
	outside := filepath.Join(filepath.Dir(dir), "outside")
	makeFile(t, outside, 0o644, "another account's")
	if err := os.Symlink(outside, filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	err := secureTree(dir, os.Getuid(), privateRights, privateDirMode, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("a link in the state folder: %v, want the error that refuses it", err)
	}
	// What it points to is not touched.
	wantRights(t, outside, 0o644)

	// A link where the state folder is to be is refused too.
	linked := filepath.Join(filepath.Dir(dir), "linked")
	if err := os.Symlink(dir, linked); err != nil {
		t.Fatal(err)
	}
	err = secureTree(linked, os.Getuid(), privateRights, privateDirMode,
		func() error { return checkStateDir(linked) }, nil)
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("a link where the state folder is: %v, want the error that refuses it", err)
	}
	wantRights(t, dir, privateDirMode)
}

func TestProgramFolderIsForRootToChangeAndOthersToRun(t *testing.T) {
	// The rights, as the program gives them to root; what only root can
	// do (giving the files to root) is in root_test.go.
	dir := filepath.Join(t.TempDir(), "tuntap")
	programs := filepath.Join(dir, "cx-files")
	makeFile(t, filepath.Join(dir, "tuntap"), 0o755, "a program")
	makeFile(t, filepath.Join(dir, "cx"), 0o700, "the CX program")
	makeFile(t, filepath.Join(dir, "LICENSE-cx.txt"), 0o640, "a licence")
	makeFile(t, filepath.Join(programs, "hello.cx"), 0o600, "a program of CX")
	if err := os.Chmod(programs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := secureTree(dir, os.Getuid(), programRights, programDirMode, nil, nil); err != nil {
		t.Fatalf("secureTree: %v", err)
	}
	wantRights(t, dir, programDirMode)
	wantRights(t, filepath.Join(dir, "tuntap"), programDirMode)
	wantRights(t, filepath.Join(dir, "cx"), programDirMode)
	wantRights(t, filepath.Join(dir, "LICENSE-cx.txt"), programFileMode)
	wantRights(t, programs, programDirMode)
	wantRights(t, filepath.Join(programs, "hello.cx"), programFileMode)
}

func TestSecureProgramTreeNeedsNoOtherAccount(t *testing.T) {
	// SecureProgramTree gives everything to root. Run by another account,
	// it says so, and changes no rights: nothing is made to look protected
	// that another account can change.
	dir := filepath.Join(t.TempDir(), "tuntap")
	makeFile(t, filepath.Join(dir, "tuntap"), 0o644, "a program")
	err := SecureProgramTree(dir)
	if os.Getuid() == privateUID {
		if err != nil {
			t.Fatalf("SecureProgramTree as root: %v", err)
		}
		wantRights(t, filepath.Join(dir, "tuntap"), programDirMode)
		return
	}
	if err == nil || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("SecureProgramTree by another account than root: %v, want the error that "+
			"the files cannot be given to root", err)
	}
}
