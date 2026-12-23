//go:build darwin

package state

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The folder of a CX instance (GiveCXFolder): it is given to the account of
// the process of the instance, which is not root, and the rest of the state
// folder stays closed. Giving needs root; the account of the test stands in
// for it (giveCXFolder), and gives to itself.

// standingOf is the rights and the owner of path.
func standingOf(t *testing.T, path string) (mode fs.FileMode, uid, gid int) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("%s is not a file of this system", path)
	}
	return info.Mode(), int(st.Uid), int(st.Gid)
}

// isGiven says whether path is the account's with the rights want.
func isGiven(t *testing.T, path string, want fs.FileMode, uid, gid int) bool {
	t.Helper()
	mode, owner, group := standingOf(t, path)
	if owner != uid || group != gid || mode.Perm() != want.Perm() {
		t.Errorf("%s is %o of %d:%d; want %o of %d:%d", path, mode.Perm(), owner, group,
			want.Perm(), uid, gid)
		return false
	}
	return true
}

// makeInstance makes the folder of an instance as the manager makes it
// before a start, with what root could have put in it: a file, a folder
// with a file, a program, a link to a file elsewhere, and a pipe. It
// returns the folder, and the file the link points to.
func makeInstance(t *testing.T) (inst, outside string) {
	t.Helper()
	instances := t.TempDir()
	outside = filepath.Join(instances, "outside.txt")
	if err := os.WriteFile(outside, []byte("of another place"), 0o640); err != nil {
		t.Fatal(err)
	}
	inst = filepath.Join(instances, "one")
	for _, dir := range []string{inst, filepath.Join(inst, "sub")} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range map[string]string{
		"data.txt":     "a file of the instance",
		"sub/more.txt": "a file below",
		"run.sh":       "#!/bin/sh\n",
	} {
		mode := fs.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(inst, name), []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(inst, "link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(inst, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	return inst, outside
}

// TestTheFolderOfACXInstanceIsGivenToItsAccount: the folder is the
// account's with the rights 0700, and so is what was in it: a file with
// 0600, a program with 0700. A link is left as it is, and what it points
// to is not touched; nor is a pipe.
func TestTheFolderOfACXInstanceIsGivenToItsAccount(t *testing.T) {
	inst, outside := makeInstance(t)
	uid, gid := os.Getuid(), os.Getgid()
	if err := giveCXFolder(inst, uid, gid, uid); err != nil {
		t.Fatalf("giving the folder of the instance: %v", err)
	}
	for name, mode := range map[string]fs.FileMode{
		"":             cxFolderMode,
		"sub":          cxFolderMode,
		"data.txt":     cxFileMode,
		"sub/more.txt": cxFileMode,
		"run.sh":       0o700,
	} {
		isGiven(t, filepath.Join(inst, name), mode, uid, gid)
	}
	// The link is a link still, and the file it points to is as it was.
	if mode, _, _ := standingOf(t, filepath.Join(inst, "link")); mode.Type() != fs.ModeSymlink {
		t.Errorf("the link in the folder is a %v now; a link is left as it is", mode.Type())
	}
	if mode, _, _ := standingOf(t, outside); mode.Perm() != 0o640 {
		t.Errorf("the file the link points to has the rights %o; it is not to be changed", mode.Perm())
	}
	if mode, _, _ := standingOf(t, filepath.Join(inst, "pipe")); mode.Type() != fs.ModeNamedPipe {
		t.Errorf("the pipe is a %v now", mode.Type())
	}

	// Again, when the folder is the account's already: a program could have
	// changed what is in it, and a link it left is its own. Nothing of it
	// is walked again. (The account of the test stands in for root by
	// another number, as the folder is not root's.)
	made := filepath.Join(inst, "later.txt")
	if err := os.WriteFile(made, []byte("made by the program"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(inst, "its-link")); err != nil {
		t.Fatal(err)
	}
	if err := giveCXFolder(inst, uid, gid, uid+9); err != nil {
		t.Fatalf("giving the folder of the instance again: %v", err)
	}
	if mode, _, _ := standingOf(t, made); mode.Perm() != 0o644 {
		t.Errorf("a file of the program has the rights %o; it was not to be changed", mode.Perm())
	}
	isGiven(t, inst, cxFolderMode, uid, gid)
}

// TestAFolderThatIsNotClosedIsGivenAndNotWalked: another account could
// have put something in a folder that lets it in; nothing in it is given.
func TestAFolderThatIsNotClosedIsGivenAndNotWalked(t *testing.T) {
	inst, _ := makeInstance(t)
	if err := os.Chmod(inst, 0o755); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if err := giveCXFolder(inst, uid, gid, uid); err != nil {
		t.Fatalf("giving the folder of the instance: %v", err)
	}
	isGiven(t, inst, cxFolderMode, uid, gid)
	if mode, _, _ := standingOf(t, filepath.Join(inst, "data.txt")); mode.Perm() != 0o644 {
		t.Errorf("the file in a folder that was not closed has the rights %o; it was not to be changed", mode.Perm())
	}
	// The same below: a folder that lets others in is left as it is.
	inst2, _ := makeInstance(t)
	if err := os.Chmod(filepath.Join(inst2, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := giveCXFolder(inst2, uid, gid, uid); err != nil {
		t.Fatalf("giving the folder of the instance: %v", err)
	}
	if mode, _, _ := standingOf(t, filepath.Join(inst2, "sub")); mode.Perm() != 0o755 {
		t.Errorf("the folder that lets others in has the rights %o; it was not to be changed", mode.Perm())
	}
	if mode, _, _ := standingOf(t, filepath.Join(inst2, "sub", "more.txt")); mode.Perm() != 0o644 {
		t.Errorf("the file in the folder that lets others in has the rights %o; it was not to be changed", mode.Perm())
	}
	isGiven(t, filepath.Join(inst2, "data.txt"), cxFileMode, uid, gid)
}

func TestALinkInItsPlaceIsRefused(t *testing.T) {
	there, _ := makeInstance(t) // a folder with a file of 0644 in it
	before, _, _ := standingOf(t, filepath.Join(there, "data.txt"))
	link := filepath.Join(t.TempDir(), "inst")
	if err := os.Symlink(there, link); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	err := giveCXFolder(link, uid, gid, uid)
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("the error is %v, want that it is a link", err)
	}
	if mode, _, _ := standingOf(t, filepath.Join(there, "data.txt")); mode.Perm() != before.Perm() {
		t.Errorf("a file in the folder the link points to has the rights %o, and had %o: it was "+
			"not to be given", mode.Perm(), before.Perm())
	}
	// A file in its place is no folder of an instance.
	file := filepath.Join(t.TempDir(), "inst")
	if err := os.WriteFile(file, []byte("a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := giveCXFolder(file, uid, gid, uid); err == nil || !strings.Contains(err.Error(), "opening") {
		t.Errorf("the error is %v, want that it could not be opened as a folder", err)
	}
}

func TestTheFolderOfACXInstanceIsNotGivenToRoot(t *testing.T) {
	inst, _ := makeInstance(t)
	uid := os.Getuid()
	for _, to := range [][2]int{{0, os.Getgid()}, {uid, 0}, {-1, os.Getgid()}} {
		err := giveCXFolder(inst, to[0], to[1], uid)
		if err == nil || !strings.Contains(err.Error(), "is not given") {
			t.Errorf("giving the folder to %d:%d: the error is %v, want that it is not given", to[0], to[1], err)
		}
	}
	if err := GiveCXFolder(inst, uid+1, os.Getgid()); !errors.Is(err, ErrNotAdmin) {
		t.Errorf("without root the error is %v; want %v", err, ErrNotAdmin)
	}
}

// TestAFolderOfAnotherAccountIsNotGivenToACXProcess: the folder is
// root's, or the account's that it is given to; any other account's is
// refused.
func TestAFolderOfAnotherAccountIsNotGivenToACXProcess(t *testing.T) {
	inst, _ := makeInstance(t)
	info, err := os.Stat(inst)
	if err != nil {
		t.Fatal(err)
	}
	uid := os.Getuid()
	if owner, err := accountOf(info, inst, uid, uid+5); err != nil || !owner {
		t.Errorf("the folder of the account whose things are given: (%v, %v); want (true, nil)", owner, err)
	}
	if owner, err := accountOf(info, inst, uid+5, uid); err != nil || owner {
		t.Errorf("the folder of the account that it is given to: (%v, %v); want (false, nil)", owner, err)
	}
	if _, err := accountOf(info, inst, uid+5, uid+6); err == nil ||
		!strings.Contains(err.Error(), "belongs to the account with the ID") {
		t.Errorf("the folder of another account: %v, want that it is refused, and said whose it is", err)
	}
	if !closedToOthers(info, cxFolderMode) || closedToOthers(ofMode{0o750}, cxFolderMode) ||
		closedToOthers(ofMode{0o777}, cxFolderMode) {
		t.Error("the rights are not read as those of a folder closed to others")
	}
	if !closedToOthers(ofMode{0o600}, cxFolderMode) {
		t.Error("a file with the rights 0600 is said to let others in")
	}
}

// TestTheFolderOfAllTheInstancesLetsTheAccountPass: the folder that the
// manager made for root alone gets the rights 0711, as the state folder:
// every account may pass through it, and only its owner reads it. A folder
// of another account, and a link, are refused; and it needs root.
func TestTheFolderOfAllTheInstancesLetsTheAccountPass(t *testing.T) {
	uid := os.Getuid()
	instances := filepath.Join(t.TempDir(), "cx")
	if err := os.Mkdir(instances, 0o700); err != nil { // as the manager makes it
		t.Fatal(err)
	}
	// On macOS a new folder gets the group of the folder it is in, which is
	// not always one of the user. The group stays as it is.
	_, _, gid := standingOf(t, instances)
	if err := passCXFolder(instances, uid); err != nil {
		t.Fatalf("making the folder of all the instances one to pass through: %v", err)
	}
	isGiven(t, instances, privateDirMode, uid, gid)
	// One that lets others read is closed to them again.
	if err := os.Chmod(instances, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := passCXFolder(instances, uid); err != nil {
		t.Fatalf("asking again: %v", err)
	}
	isGiven(t, instances, privateDirMode, uid, gid)
	// What is in the folder is not touched.
	file := filepath.Join(instances, "one.txt")
	if err := os.WriteFile(file, []byte("of an instance"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := passCXFolder(instances, uid); err != nil {
		t.Fatal(err)
	}
	if mode, _, _ := standingOf(t, file); mode.Perm() != 0o640 {
		t.Errorf("the file in the folder has the rights %o; it was not to be changed", mode.Perm())
	}
	// Of another accounts it is refused, and said whose it is.
	if err := passCXFolder(instances, uid+5); err == nil ||
		!strings.Contains(err.Error(), "belongs to the account with the ID "+fmt.Sprint(uid)) {
		t.Errorf("the folder of another account: %v, want that it is refused, and said whose it is", err)
	}
	// A link is refused, and what it points to is left as it is.
	link := filepath.Join(t.TempDir(), "cx")
	if err := os.Symlink(instances, link); err != nil {
		t.Fatal(err)
	}
	if err := passCXFolder(link, uid); err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("a link: %v, want that it is refused as a link", err)
	}
	isGiven(t, instances, privateDirMode, uid, gid)
	// What is not there cannot be passed through.
	if err := passCXFolder(filepath.Join(t.TempDir(), "none"), uid); err == nil ||
		!strings.Contains(err.Error(), "opening the folder of the instances") {
		t.Errorf("a folder that is not there: %v, want an error that says it could not be opened", err)
	}
	// Without root it is not done.
	if err := PassCXFolder(instances); !errors.Is(err, ErrNotAdmin) {
		t.Errorf("without root the error is %v; want %v", err, ErrNotAdmin)
	}
}

// ofMode is the information of a file that has the rights mode alone.
type ofMode struct{ fs.FileMode }

func (ofMode) Name() string        { return "a" }
func (o ofMode) Mode() fs.FileMode { return o.FileMode }
func (ofMode) Size() int64         { return 0 }
func (ofMode) ModTime() time.Time  { return time.Time{} }
func (ofMode) Sys() any            { return nil }
