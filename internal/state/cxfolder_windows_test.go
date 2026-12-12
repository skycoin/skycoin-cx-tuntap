package state

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The folder of a CX instance (S4-01): it is given to the process of the
// instance, which is not an administrator, and the rest of the state
// folder stays closed.

// Two SIDs as a CX process has them: LOCAL SERVICE, and one of an instance.
const (
	cxTestAccount  = "S-1-5-19"
	cxTestInstance = "S-1-5-80-1-2-3-4-5"
)

// protectionOf reads the access list and the mark of path.
func protectionOf(t *testing.T, path string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("reading the protection of %s: %v", path, err)
	}
	return sd
}

// isGiven says whether path has the access list of a CX instance, itself
// and not from the folder above, and the low mark.
func isGiven(t *testing.T, path string, want *windows.SECURITY_DESCRIPTOR) bool {
	t.Helper()
	found := protectionOf(t, path)
	control, _, err := found.Control()
	if err != nil {
		t.Fatal(err)
	}
	return control&windows.SE_DACL_PROTECTED != 0 && sameACEs(t, found, want) &&
		strings.Contains(found.String(), ";;;LW)")
}

// junction makes a junction at link to target, as a program without a
// privilege can.
func junction(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Skipf("this system does not let the test make a junction: %v: %s", err, out)
	}
}

// TestTheFolderOfACXInstanceIsGivenToItsProcess: the folder gets the
// access list that names the SIDs of the process, and the low mark; so
// does what was in it, when only administrators could reach it before.
func TestTheFolderOfACXInstanceIsGivenToItsProcess(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "one")
	// As a server from before S4-01 left it: closed, with what its CX
	// process, which was SYSTEM, wrote there.
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	files := []string{filepath.Join(dir, "kept.txt"), filepath.Join(sub, "deep.txt")}
	for _, file := range files {
		if err := os.WriteFile(file, []byte("of a run before"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := SecureTree(dir, dirSDDL, fileSDDL); err != nil {
		t.Fatal(err)
	}

	sids := []string{cxTestAccount, cxTestInstance}
	if err := GiveCXFolder(dir, sids); err != nil {
		t.Fatalf("GiveCXFolder gave %v", err)
	}
	dirSD, fileSD, err := cxDescriptors(sids)
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{dir, sub} {
		if !isGiven(t, folder, dirSD) {
			t.Errorf("%s has the protection %s; want the one of a CX instance, %s",
				folder, protectionOf(t, folder), dirSD)
		}
	}
	for _, file := range files {
		if !isGiven(t, file, fileSD) {
			t.Errorf("%s has the protection %s; want the one of a file of a CX instance, %s",
				file, protectionOf(t, file), fileSD)
		}
	}
	// The list says who, and how much: both SIDs may change what is in the
	// folder, and may not change its protection or take it over.
	text := protectionOf(t, dir).String()
	for _, sid := range []string{"LS", cxTestInstance} {
		if !strings.Contains(text, "(A;OICI;0x1301bf;;;"+sid+")") {
			t.Errorf("the folder has %s; want %s to have 0x1301bf, for what is made in it too", text, sid)
		}
	}
	if strings.Contains(text, ";;;WD)") || strings.Contains(text, ";;;BU)") || strings.Contains(text, ";;;AU)") {
		t.Errorf("the folder has %s: it is given to everybody", text)
	}

	// A file that is made in it gets the same by itself.
	made := filepath.Join(dir, "made-later.txt")
	if err := os.WriteFile(made, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !sameACEs(t, protectionOf(t, made), fileSD) {
		t.Errorf("a file made in the folder has %s; want the entries of %s", protectionOf(t, made), fileSD)
	}
}

// TestAFolderThatIsTheInstancesIsNotWalked: once the folder is given, what
// is in it is of the CX process, and the server follows no path in it. A
// link there, which the process can make, is not an error: only the folder
// itself is given again.
func TestAFolderThatIsTheInstancesIsNotWalked(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "one")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SecureTree(dir, dirSDDL, fileSDDL); err != nil {
		t.Fatal(err)
	}
	sids := []string{cxTestAccount, cxTestInstance}
	if err := GiveCXFolder(dir, sids); err != nil {
		t.Fatal(err)
	}
	// What a CX process could leave: a junction to a folder outside, and a
	// file whose protection it changed.
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := protectionOf(t, secret).String()
	junction(t, filepath.Join(dir, "way-out"), outside)

	if err := GiveCXFolder(dir, sids); err != nil {
		t.Fatalf("GiveCXFolder of a folder that is the instance's, with a junction in it, gave %v", err)
	}
	if after := protectionOf(t, secret).String(); after != before {
		t.Errorf("the file behind the junction had %s and has %s: the junction was followed", before, after)
	}
	dirSD, _, err := cxDescriptors(sids)
	if err != nil {
		t.Fatal(err)
	}
	if !isGiven(t, dir, dirSD) {
		t.Errorf("the folder has %s after the second time; want %s", protectionOf(t, dir), dirSD)
	}
}

// TestALinkInAFolderThatWasClosedIsRefused: a folder that only
// administrators could reach is walked, and a link in it is refused, as
// everywhere in the state folder: what is behind it is not given away.
func TestALinkInAFolderThatWasClosedIsRefused(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "one")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SecureTree(dir, dirSDDL, fileSDDL); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := protectionOf(t, secret).String()
	junction(t, filepath.Join(dir, "way-out"), outside)

	err := GiveCXFolder(dir, []string{cxTestAccount, cxTestInstance})
	if err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("GiveCXFolder of a closed folder with a junction in it gave %v; want that a link is refused", err)
	}
	if after := protectionOf(t, secret).String(); after != before {
		t.Errorf("the file behind the junction had %s and has %s", before, after)
	}

	// And a junction in the place of the folder itself.
	link := filepath.Join(t.TempDir(), "two")
	junction(t, link, outside)
	err = GiveCXFolder(link, []string{cxTestAccount, cxTestInstance})
	if err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("GiveCXFolder of a junction gave %v; want that a link is refused", err)
	}
	if after := protectionOf(t, outside).String(); strings.Contains(after, cxTestInstance) {
		t.Errorf("the folder behind the junction was given to the instance: %s", after)
	}
}

// TestTheFolderOfACXInstanceIsNotGivenToAnAdministrator: the SIDs are those
// of a process that is not SYSTEM and not an administrator.
func TestTheFolderOfACXInstanceIsNotGivenToAnAdministrator(t *testing.T) {
	dir := t.TempDir()
	for _, sids := range [][]string{
		nil, {}, {"S-1-5-18"}, {cxTestAccount, "S-1-5-32-544"}, {"not a SID"}, {cxTestAccount, ""},
	} {
		if err := GiveCXFolder(dir, sids); err == nil {
			t.Errorf("GiveCXFolder with the SIDs %q gave no error", sids)
		}
	}
}

// TestTheStateFolderLeavesTheFoldersOfTheInstances: at every start the
// server gives the state folder its protection again, and everything in
// it. The folders of the CX instances are left: they are of processes that
// are not administrators, and a link that such a process left there must
// not stop the server from starting. Everything else is closed as before:
// the folder of the instances itself, and the logs in it.
func TestTheStateFolderLeavesTheFoldersOfTheInstances(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	log, err := s.OpenCXLog("one")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Write([]byte("a line\n")); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	one := filepath.Join(s.CXDir(), "one")
	if err := os.MkdirAll(filepath.Join(one, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	sids := []string{cxTestAccount, cxTestInstance}
	if err := GiveCXFolder(one, sids); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	junction(t, filepath.Join(one, "sub", "way-out"), outside)
	outsideBefore := protectionOf(t, outside).String()

	// The next start.
	if _, err := Open(dir); err != nil {
		t.Fatalf("the state folder with a junction in the folder of a CX instance was refused: %v", err)
	}
	dirSD, _, err := cxDescriptors(sids)
	if err != nil {
		t.Fatal(err)
	}
	if !isGiven(t, one, dirSD) {
		t.Errorf("after the start the folder of the instance has %s; want it left as it was, %s",
			protectionOf(t, one), dirSD)
	}
	if after := protectionOf(t, outside).String(); after != outsideBefore {
		t.Errorf("the folder behind the junction had %s and has %s", outsideBefore, after)
	}
	// The rest is closed: nothing of the instance is on it.
	closed := descriptor(dirSDDL)()
	for _, path := range []string{dir, s.CXDir()} {
		found := protectionOf(t, path)
		if !sameACEs(t, found, closed) {
			t.Errorf("%s has %s; want only SYSTEM and Administrators", path, found)
		}
	}
	for _, path := range []string{filepath.Join(dir, ConfigFile), cxLogPath(s.CXDir(), "one")} {
		found := protectionOf(t, path)
		if !sameACEs(t, found, privateFileSD()) {
			t.Errorf("%s has %s; want only SYSTEM and Administrators", path, found)
		}
	}

	// A folder in the folder of the instances that nothing was given: it
	// is left too, as it is, and is closed by the folder above it.
	// A link in the place of the folder of the instances itself is still
	// refused.
	if err := os.RemoveAll(s.CXDir()); err != nil {
		t.Fatal(err)
	}
	junction(t, s.CXDir(), outside)
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("the state folder with a junction for the folder of the instances gave %v; want that a link is refused", err)
	}
}
