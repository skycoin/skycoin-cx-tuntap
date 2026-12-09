//go:build windows

package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The tests of this file need administrator rights: only an administrator
// can make a folder that only SYSTEM and Administrators can reach, and
// only they can read it afterwards.

// fileAllAccess is what "FA" means in SDDL: every right on a file.
const fileAllAccess = 0x001F01FF

func requireAdminForTest(t *testing.T) {
	t.Helper()
	if !IsAdmin() {
		t.Skip("this test needs administrator rights")
	}
}

func TestDescriptorStringsAreValid(t *testing.T) {
	// This needs no rights.
	for _, sddl := range []string{dirSDDL, fileSDDL} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatalf("%s: %v", sddl, err)
		}
		owner, _, err := sd.Owner()
		if err != nil || !owner.Equals(adminsSID()) {
			t.Errorf("%s: the owner is %v (%v), want the Administrators group", sddl, owner, err)
		}
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("%s: the access list is not protected (%v)", sddl, err)
		}
		// Two entries: SYSTEM and Administrators.
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil || dacl.AceCount != 2 {
			t.Errorf("%s: the access list has %d entries (%v), want 2", sddl, dacl.AceCount, err)
		}
		for i := uint32(0); dacl != nil && i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatal(err)
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || uint32(ace.Mask) != fileAllAccess {
				t.Errorf("%s: entry %d is type %d with mask %#x, want full access", sddl, i, ace.Header.AceType, ace.Mask)
			}
			if !sid.Equals(systemSID()) && !sid.Equals(adminsSID()) {
				t.Errorf("%s: entry %d gives access to %s", sddl, i, sid.String())
			}
		}
	}
}

func TestDefaultDirIsUnderProgramData(t *testing.T) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(programData, "tuntap")
	if got := DefaultDir(); !strings.EqualFold(got, want) {
		t.Fatalf("the state folder is %q, want %q", got, want)
	}
}

func TestPrivateFolderIsMadeAndKept(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "state")

	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Everything that the server makes is protected: the folder, the
	// config, the private key and the log.
	c := DefaultConfig()
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	// The private key (M2) has the strictest protection there is: the
	// same as the config, SYSTEM and Administrators and nobody else.
	if _, err := s.Private(); err != nil {
		t.Fatal(err)
	}
	lg, err := s.OpenLog()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lg.Write([]byte("a line\n")); err != nil {
		t.Fatal(err)
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}

	for path, sddl := range map[string]string{
		dir:                                dirSDDL,
		filepath.Join(dir, ConfigFile):     fileSDDL,
		filepath.Join(dir, PrivateKeyFile): fileSDDL,
		filepath.Join(dir, LogFile):        fileSDDL,
	} {
		h, err := openItem(path, strings.EqualFold(path, dir))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		want, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		found, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		windows.CloseHandle(h)
		if err != nil {
			t.Fatal(err)
		}
		owner, _, err := found.Owner()
		if err != nil || !isTrusted(owner) {
			t.Errorf("%s: the owner is %v (%v)", path, owner, err)
		}
		other, err := hasOtherAccess(found, want)
		if err != nil {
			t.Fatal(err)
		}
		if other {
			t.Errorf("%s: its protection is not %s but %s", path, sddl, found.String())
		}
	}

	// Opening again changes nothing and fails for nothing.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("the second Open gave %v", err)
	}
	if _, err := s2.Load(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRefusesAFolderThatIsNotAbsolute(t *testing.T) {
	requireAdminForTest(t)
	if _, err := Open("relative\\state"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("Open with a relative path gave %v", err)
	}
}

func TestOpenRefusesALink(t *testing.T) {
	requireAdminForTest(t)
	// A link in the folder would give the protection to the link and not
	// to the file it points to.
	dir := filepath.Join(t.TempDir(), "state")
	if err := SecureTree(dir, dirSDDL, fileSDDL); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target.txt")
	if err := os.WriteFile(target, []byte("elsewhere"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, ConfigFile)); err != nil {
		t.Skipf("this system does not let the test make a link: %v", err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("Open with a link in the folder gave %v", err)
	}
}

// TestOpenRefusesAFolderThatInstallDidNotMake: a folder made by hand has
// the protection of its parent, and another account could have put a
// config.json in it. The server does not take it over: it would apply the
// routes of that file as SYSTEM.
func TestOpenRefusesAFolderThatInstallDidNotMake(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ConfigFile),
		[]byte(`{"version": 1, "address": "10.10.0.7", "mtu": 1420}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "state folder") {
		t.Fatalf("Open with a folder that install did not make gave %v; "+
			"want the server to refuse it", err)
	}
}

// TestOpenRefusesAFolderAnotherAccountOwns: even with the access list of
// the server, a folder that another account owns is refused. That account
// could still have put a config.json in it before the owner was changed.
func TestOpenRefusesAFolderAnotherAccountOwns(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := SecureTree(dir, dirSDDL, fileSDDL); err != nil {
		t.Fatal(err)
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, users, nil, nil, nil); err != nil {
		t.Skipf("this system does not let the test give the folder "+
			"another owner: %v", err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "owned by") {
		t.Fatalf("Open with a folder that another account owns gave %v; "+
			"want an error that says who owns it", err)
	}
}

// TestOpenAcceptsTheFolderThatInstallMade: the folder is created with the
// protection of install, as install does it. An administrator can put a
// config.json in it, and Open keeps that config.
func TestOpenAcceptsTheFolderThatInstallMade(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := SecureTree(dir, dirSDDL, fileSDDL); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ConfigFile),
		[]byte(`{"version": 1, "address": "10.10.0.7", "mtu": 1420}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Address.String() != "10.10.0.7" {
		t.Fatalf("the config of the administrator was lost: %+v", c)
	}
}

// TestCheckStateSecurity: checkStateSecurity is what decides whether the
// state folder is the one that install made. Made-up security descriptors
// cover the answers without a folder: the two owners that install can
// give, SYSTEM and Administrators, are accepted with the access list of
// install; another owner is refused, and so is another access list.
func TestCheckStateSecurity(t *testing.T) {
	const dir = "C:\\ProgramData\\tuntap"
	for _, tt := range []struct {
		name string
		sddl string
		want string // "" for no error
	}{
		{name: "the protection of install", sddl: dirSDDL},
		{name: "SYSTEM owns it",
			sddl: `O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`},
		{name: "another account owns it",
			// BU is BUILTIN\Users, as in TestOpenRefusesAFolderAnotherAccountOwns.
			sddl: `O:BUG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`,
			want: "owned by"},
		{name: "another access list",
			sddl: `O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)`,
			want: "protection"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			found, err := windows.SecurityDescriptorFromString(tt.sddl)
			if err != nil {
				t.Fatal(err)
			}
			err = checkStateSecurity(found, dir)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("checkStateSecurity gave %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("checkStateSecurity gave %v, want an error with %q", err, tt.want)
			}
		})
	}
}

// TestMakePrivateDir: the folder is made with the protection of the state
// folder, and taken as it is the next time. One that another account made
// is refused, and one that another account owns, as the state folder is.
// What is below it is left to what keeps its files there.
func TestMakePrivateDir(t *testing.T) {
	requireAdminForTest(t)
	dir := filepath.Join(t.TempDir(), "gui")
	if err := MakePrivateDir(dir); err != nil {
		t.Fatalf("the first MakePrivateDir gave %v", err)
	}
	if err := checkDir(dir, checkPrivateSecurity); err != nil {
		t.Errorf("the folder that was made is not accepted: %v", err)
	}
	// What is made below it gets the protection of the folder: it takes
	// its access list from the folder, and that is the one of the state
	// folder. (hasOtherAccess says no only of a folder that is protected
	// itself: MakePrivateDir protects the folder, and not what is below
	// it.)
	inside := filepath.Join(dir, "webview")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MakePrivateDir(dir); err != nil {
		t.Fatalf("the second MakePrivateDir gave %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(inside, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if !sameACEs(t, sd, descriptor(dirSDDL)()) {
		t.Errorf("the folder below does not take its protection from the folder")
	}

	if err := MakePrivateDir("relative\\gui"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("a relative path gave %v", err)
	}

	made := filepath.Join(t.TempDir(), "gui")
	if err := os.Mkdir(made, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MakePrivateDir(made); err == nil ||
		!strings.Contains(err.Error(), "protection of the state folder") {
		t.Errorf("a folder made by hand gave %v; want it refused", err)
	}

	owned := filepath.Join(t.TempDir(), "gui")
	if err := MakePrivateDir(owned); err != nil {
		t.Fatal(err)
	}
	// The owner is set to the account of this process, which is neither
	// SYSTEM nor Administrators. That needs no right: a process may make
	// its own account the owner of its folder. (Another account, as
	// Builtin\Users, would need SeRestorePrivilege, which is off in the
	// token of an administrator.)
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if isTrusted(user.User.Sid) {
		t.Skip("this process runs as SYSTEM or as Administrators: its own folder is one that tuntap made")
	}
	if err := windows.SetNamedSecurityInfo(owned, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION, user.User.Sid, nil, nil, nil); err != nil {
		t.Skipf("this system does not let the test give the folder another owner: %v", err)
	}
	if err := MakePrivateDir(owned); err == nil || !strings.Contains(err.Error(), "owned by") {
		t.Errorf("a folder that another account owns gave %v; want it refused", err)
	}
}

// sameACEs says whether the access entries of found are those of want, one
// by one: the kind, the access and the account. It does not count whether
// the list is protected itself or comes from the folder above, nor where
// an entry goes to: hasOtherAccess counts that, for a folder that is
// protected itself.
func sameACEs(t *testing.T, found, want *windows.SECURITY_DESCRIPTOR) bool {
	t.Helper()
	foundACL, _, err := found.DACL()
	if err != nil {
		t.Fatal(err)
	}
	wantACL, _, err := want.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if foundACL == nil || wantACL == nil || foundACL.AceCount != wantACL.AceCount {
		return false
	}
	for i := uint32(0); i < uint32(foundACL.AceCount); i++ {
		foundACE, err := aceAt(foundACL, i)
		if err != nil {
			t.Fatal(err)
		}
		wantACE, err := aceAt(wantACL, i)
		if err != nil {
			t.Fatal(err)
		}
		if foundACE.kind != wantACE.kind || foundACE.mask != wantACE.mask ||
			!foundACE.sid.Equals(wantACE.sid) {
			return false
		}
	}
	return true
}

// TestCheckPrivateSecurity covers the answers without a folder, as
// TestCheckStateSecurity does for the state folder.
func TestCheckPrivateSecurity(t *testing.T) {
	const dir = "C:\\ProgramData\\tuntap-gui"
	for _, tt := range []struct {
		name string
		sddl string
		want string // "" for no error
	}{
		{name: "the protection of the state folder", sddl: dirSDDL},
		{name: "SYSTEM owns it",
			sddl: `O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`},
		{name: "another account owns it",
			sddl: `O:BUG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`,
			want: "owned by"},
		{name: "another access list",
			sddl: `O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)`,
			want: "protection"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			found, err := windows.SecurityDescriptorFromString(tt.sddl)
			if err != nil {
				t.Fatal(err)
			}
			err = checkPrivateSecurity(found, dir)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("checkPrivateSecurity gave %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("checkPrivateSecurity gave %v, want an error with %q", err, tt.want)
			}
		})
	}
}

// TestAFolderThatAppearsDuringTheStartIsRefused (S5): a normal user can
// make a folder in %ProgramData%. If one appears between the check and the
// creation, the folder is not taken over: it is checked again, and the
// folder of that account is refused.
func TestAFolderThatAppearsDuringTheStartIsRefused(t *testing.T) {
	requireAdminForTest(t)
	previous := beforeMakeDir
	t.Cleanup(func() { beforeMakeDir = previous })

	gui := filepath.Join(t.TempDir(), "gui")
	beforeMakeDir = func(dir string) {
		if !strings.EqualFold(dir, gui) {
			return
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatalf("making the folder in between: %v", err)
		}
	}
	if err := MakePrivateDir(gui); err == nil {
		t.Error("a folder that appeared between the check and the creation was taken over")
	}

	stateDir := filepath.Join(t.TempDir(), "state")
	beforeMakeDir = func(dir string) {
		if !strings.EqualFold(dir, stateDir) {
			return
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatalf("making the folder in between: %v", err)
		}
	}
	if _, err := Open(stateDir); err == nil {
		t.Error("a state folder that appeared between the check and the creation was taken over")
	}
}
