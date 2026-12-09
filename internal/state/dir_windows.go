//go:build windows

package state

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The protection of the state folder, as SDDL:
//
//	O:BA            the owner is the Administrators group
//	G:BA            the primary group is the Administrators group
//	D:P             the access list takes nothing from the folder above
//	A;OICI;FA;;;SY  SYSTEM has full access, and files and folders made
//	                in this folder get the same access (OICI)
//	A;OICI;FA;;;BA  Administrators have full access, the same way
//
// So no other account can read or change anything in the folder (playbook,
// section 5.5).
const (
	dirSDDL  = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	fileSDDL = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
)

// MaxMTU is the largest MTU of the adapter that config.json may name on
// Windows. The transport here (wireguard-go) carries IP packets of at most
// 1984 bytes: a longer one does not fit its buffers for Windows, and is
// lost without a word. A test in internal/transport/wg compares this with
// what wireguard-go says.
const MaxMTU = 1984

var (
	privateFileSD = descriptor(fileSDDL)

	systemSID = wellKnownSID(windows.WinLocalSystemSid)
	adminsSID = wellKnownSID(windows.WinBuiltinAdministratorsSid)
)

// descriptor returns the security descriptor that sddl describes. The
// strings of this file are checked by a test.
func descriptor(sddl string) func() *windows.SECURITY_DESCRIPTOR {
	return sync.OnceValue(func() *windows.SECURITY_DESCRIPTOR {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			panic("state: invalid SDDL " + sddl + ": " + err.Error())
		}
		return sd
	})
}

func wellKnownSID(kind windows.WELL_KNOWN_SID_TYPE) func() *windows.SID {
	return sync.OnceValue(func() *windows.SID {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			panic("state: cannot make a well known SID: " + err.Error())
		}
		return sid
	})
}

// DefaultDir returns the state folder of Windows (playbook, section 5.5):
// %ProgramData%\tuntap.
func DefaultDir() string {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData,
		windows.KF_FLAG_DEFAULT)
	if err != nil || dir == "" {
		dir = os.Getenv("ProgramData")
	}
	return filepath.Join(dir, "tuntap")
}

// ensurePrivateDir makes dir when there is none. It also makes sure that
// dir, and everything in it, belongs to SYSTEM or Administrators and can be
// used by no one else.
//
// It does not take over a folder that install did not make. Another account
// could have made the folder and put a config.json in it, with routes of its
// choosing, and the server runs as SYSTEM and would apply them. So a folder
// that exists with another owner or another access list is refused: an
// administrator must remove it, or give it the protection of the server, and
// run install again (docs/BUILD.md).
func ensurePrivateDir(dir string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s is not an absolute path", dir)
	}
	if err := checkStateDir(dir); err != nil {
		return fmt.Errorf("the state folder: %w", err)
	}
	if err := secureTree(dir, dirSDDL, fileSDDL, func() error { return checkStateDir(dir) }); err != nil {
		return fmt.Errorf("the state folder: %w", err)
	}
	return nil
}

// checkStateDir makes sure that dir is either not there yet, or is already
// the protected folder that install made. The server does not take over a
// folder that another account made: that account could have put a
// config.json in it, and the server runs as SYSTEM and would apply it.
func checkStateDir(dir string) error {
	return checkDir(dir, checkStateSecurity)
}

// checkDir makes sure that dir is either not there yet, or is a folder
// that check accepts: it says what is wrong with the protection of one
// that another account made.
func checkDir(dir string, check func(*windows.SECURITY_DESCRIPTOR, string) error) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil // makeDir makes it with dirSDDL
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	h, err := openItem(dir, true)
	if err != nil {
		return err
	}
	err = refuseLink(h, dir)
	if err == nil {
		var found *windows.SECURITY_DESCRIPTOR
		found, err = windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err == nil {
			err = check(found, dir)
		}
	}
	if cerr := windows.CloseHandle(h); err == nil {
		err = cerr
	}
	return err
}

// checkStateSecurity checks the owner and the access list of the state
// folder. It needs no handle and no rights, so a test gives it made-up
// security descriptors.
func checkStateSecurity(found *windows.SECURITY_DESCRIPTOR, dir string) error {
	owner, _, err := found.Owner()
	if err != nil {
		return fmt.Errorf("reading the owner of %s: %w", dir, err)
	}
	if owner == nil || !isTrusted(owner) {
		who := "an account that Windows does not name"
		if owner != nil {
			who = owner.String()
		}
		return fmt.Errorf("%s is owned by %s, and not by SYSTEM or "+
			"Administrators. The server uses only a state folder that "+
			"install made: another account could have put a config.json "+
			"in it. An administrator must remove the folder, or give it "+
			"the protection of the server, and run install again", dir, who)
	}
	want, err := windows.SecurityDescriptorFromString(dirSDDL)
	if err != nil {
		return fmt.Errorf("%s is not a security descriptor: %w", dirSDDL, err)
	}
	other, err := hasOtherAccess(found, want)
	if err != nil {
		return fmt.Errorf("reading the protection of %s: %w", dir, err)
	}
	if other {
		return fmt.Errorf("%s does not have the protection that install "+
			"gives the state folder. The server does not take over a folder "+
			"that another account could have filled. An administrator must "+
			"remove the folder, or give it the protection of the server, and "+
			"run install again", dir)
	}
	return nil
}

// SecureTree makes dir when there is none. It gives dir the protection of
// dirSDDL and every file in it, also below it, the protection of fileSDDL.
// What already has its protection is not changed. What belongs to another
// account than SYSTEM or Administrators becomes theirs, because an owner
// can always change the protection of his file.
//
// The server uses it for the state folder only after checkStateDir has
// said that the folder is absent or already has the protection of install.
// "install" uses it for the program folder (playbook, section 8.2:
// "Program files are in a folder only administrators can write"), which is
// in Program Files, where a normal user cannot make a folder.
func SecureTree(dir, dirSDDL, fileSDDL string) error {
	return secureTree(dir, dirSDDL, fileSDDL, nil)
}

// secureTree is SecureTree, with a check that is made again when the
// folder was made before this call although the caller first saw it
// absent. A normal user can make a folder in %ProgramData%: if the folder
// appears between the caller's check and this call, the check is made
// again, and the folder that another account made is refused instead of
// taken over (S5). existing is nil where no account but an administrator
// can make the folder (Program Files).
func secureTree(dir, dirSDDL, fileSDDL string, existing func() error) error {
	dirSD, err := windows.SecurityDescriptorFromString(dirSDDL)
	if err != nil {
		return fmt.Errorf("%s is not a security descriptor: %w", dirSDDL, err)
	}
	fileSD, err := windows.SecurityDescriptorFromString(fileSDDL)
	if err != nil {
		return fmt.Errorf("%s is not a security descriptor: %w", fileSDDL, err)
	}
	created, err := makeDir(dir, dirSD)
	if err != nil {
		return err
	}
	if !created && existing != nil {
		if err := existing(); err != nil {
			return err
		}
	}
	return secureDir(dir, dirSD, fileSD)
}

// MakePrivateDir makes dir when there is none, and makes sure that only
// SYSTEM and Administrators can reach it: it gets the protection of the
// state folder. A folder that another account made is refused, as the
// state folder is: that account could have put a file in it, and whatever
// uses the folder would use it as administrator.
//
// Only the folder itself is protected, not what is below it. It is for a
// program of tuntap that keeps files of its own there: they get the
// protection of the folder as they are made. It needs administrator rights.
func MakePrivateDir(dir string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s is not an absolute path", dir)
	}
	if err := checkDir(dir, checkPrivateSecurity); err != nil {
		return err
	}
	dirSD := descriptor(dirSDDL)()
	created, err := makeDir(dir, dirSD)
	if err != nil {
		return err
	}
	if !created {
		// The folder was there, and the check above accepted it, or it
		// appeared between the check and here. A normal user can make a
		// folder in %ProgramData%: it is checked again, so that a folder
		// of another account is refused instead of taken over (S5).
		if err := checkDir(dir, checkPrivateSecurity); err != nil {
			return err
		}
	}
	return secureDirTop(dir, dirSD)
}

// beforeMakeDir is called in makeDir, after the caller's check and before
// the folder is made. A test uses it to put a folder there in between, as
// another account could (S5). It does nothing in the program.
var beforeMakeDir = func(string) {}

// makeDir makes dir with the protection of dirSD, which is set at
// creation: there is no moment at which the folder can be reached by a
// normal user. It says whether it made the folder: a folder that is there
// is kept, and the caller checks it again when it was not the one that
// made it.
func makeDir(dir string, dirSD *windows.SECURITY_DESCRIPTOR) (created bool, err error) {
	beforeMakeDir(dir)
	path16, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false, err
	}
	err = windows.CreateDirectory(path16, &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: dirSD,
	})
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return false, nil
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return false, fmt.Errorf("%s cannot be made, or reached: %w", dir, err)
	}
	return false, err
}

// secureDirTop gives dir itself, and not what is below it, the protection
// of dirSD, when it does not have it. A link is refused.
func secureDirTop(dir string, dirSD *windows.SECURITY_DESCRIPTOR) error {
	h, err := openItem(dir, true)
	if err != nil {
		return err
	}
	err = refuseLink(h, dir)
	if err == nil {
		err = secureItem(h, dir, dirSD)
	}
	if cerr := windows.CloseHandle(h); err == nil {
		err = cerr
	}
	return err
}

// checkPrivateSecurity checks the owner and the access list of a folder
// that MakePrivateDir uses, as checkStateSecurity does for the state
// folder. It needs no handle and no rights, so a test gives it made-up
// security descriptors.
func checkPrivateSecurity(found *windows.SECURITY_DESCRIPTOR, dir string) error {
	owner, _, err := found.Owner()
	if err != nil {
		return fmt.Errorf("reading the owner of %s: %w", dir, err)
	}
	if owner == nil || !isTrusted(owner) {
		who := "an account that Windows does not name"
		if owner != nil {
			who = owner.String()
		}
		return fmt.Errorf("%s is owned by %s, and not by SYSTEM or "+
			"Administrators. Only a folder that a program of tuntap made is "+
			"used: another account could have put a file in it. An "+
			"administrator must remove the folder, or give it the "+
			"protection of the state folder", dir, who)
	}
	want := descriptor(dirSDDL)()
	other, err := hasOtherAccess(found, want)
	if err != nil {
		return fmt.Errorf("reading the protection of %s: %w", dir, err)
	}
	if other {
		return fmt.Errorf("%s does not have the protection of the state "+
			"folder, so another account could have filled it. An administrator "+
			"must remove the folder, or give it the protection of the state "+
			"folder", dir)
	}
	return nil
}

// secureDir gives path and everything in it its protection.
func secureDir(path string, dirSD,
	fileSD *windows.SECURITY_DESCRIPTOR) error {
	h, err := openItem(path, true)
	if err != nil {
		return err
	}
	err = refuseLink(h, path)
	if err == nil {
		err = secureItem(h, path, dirSD)
	}
	if cerr := windows.CloseHandle(h); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := filepath.Join(path, entry.Name())
		if entry.IsDir() {
			err = secureDir(name, dirSD, fileSD)
		} else {
			err = secureFile(name, fileSD)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// secureFile gives the file path its protection. A link is refused: it
// would give the protection to the link and not to its target.
func secureFile(path string, fileSD *windows.SECURITY_DESCRIPTOR) error {
	h, err := openItem(path, false)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err := refuseLink(h, path); err != nil {
		return err
	}
	return secureItem(h, path, fileSD)
}

// openItem opens the file or folder path to read and change its protection.
// A link is opened as itself and not followed.
func openItem(path string, dir bool) (windows.Handle, error) {
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	access := uint32(windows.READ_CONTROL | windows.WRITE_DAC |
		windows.WRITE_OWNER)
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE |
		windows.FILE_SHARE_DELETE)
	attrs := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if dir {
		attrs |= windows.FILE_FLAG_BACKUP_SEMANTICS |
			windows.FILE_ATTRIBUTE_DIRECTORY
	}
	h, err := windows.CreateFile(path16, access, share, nil,
		windows.OPEN_EXISTING, attrs, 0)
	if err != nil {
		switch {
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			return 0, fmt.Errorf("%s: %w. Its owner has to give "+
				"Administrators full access to it, or remove it", path, err)
		case errors.Is(err, windows.ERROR_DIRECTORY):
			return 0, fmt.Errorf("%s is a file and not a folder", path)
		}
		return 0, fmt.Errorf("opening %s: %w", path, err)
	}
	return h, nil
}

// refuseLink returns an error when h is a link or a junction.
func refuseLink(h windows.Handle, path string) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("reading the attributes of %s: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf(
			"%s is a link, which is not allowed in a protected folder", path)
	}
	return nil
}

// secureItem gives the item of handle h the protection of want, when it
// does not have it.
func secureItem(h windows.Handle, path string,
	want *windows.SECURITY_DESCRIPTOR) error {
	found, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading the protection of %s: %w", path, err)
	}
	owner, _, err := found.Owner()
	if err != nil {
		return fmt.Errorf("reading the owner of %s: %w", path, err)
	}
	needOwner := !isTrusted(owner)
	needDACL, err := hasOtherAccess(found, want)
	if err != nil {
		return fmt.Errorf("reading the protection of %s: %w", path, err)
	}
	if !needOwner && !needDACL {
		return nil
	}
	info := windows.SECURITY_INFORMATION(
		windows.DACL_SECURITY_INFORMATION |
			windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if needOwner {
		info |= windows.OWNER_SECURITY_INFORMATION |
			windows.GROUP_SECURITY_INFORMATION
	}
	if err := windows.SetKernelObjectSecurity(h, info, want); err != nil {
		return fmt.Errorf("setting the protection of %s: %w", path, err)
	}
	return nil
}

// isTrusted reports whether SID is SYSTEM or Administrators: the two
// accounts whose files need no change.
func isTrusted(sid *windows.SID) bool {
	return sid.Equals(systemSID()) || sid.Equals(adminsSID())
}

// hasOtherAccess reports whether the access list of found is not the one of
// want: when found takes its access from the folder above (it is not
// protected), or when an entry gives another account another access.
// The flags of an entry that say where it comes from and where it goes to
// (inherited, inherit only) do not count.
func hasOtherAccess(found, want *windows.SECURITY_DESCRIPTOR) (bool, error) {
	control, _, err := found.Control()
	if err != nil {
		return false, err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return true, nil
	}
	foundACL, _, err := found.DACL()
	if err != nil {
		return false, err
	}
	wantACL, _, err := want.DACL()
	if err != nil {
		return false, err
	}
	if foundACL == nil || wantACL == nil ||
		foundACL.AceCount != wantACL.AceCount {
		return true, nil
	}
	for i := uint32(0); i < uint32(foundACL.AceCount); i++ {
		foundACE, err := aceAt(foundACL, i)
		if err != nil {
			return false, err
		}
		wantACE, err := aceAt(wantACL, i)
		if err != nil {
			return false, err
		}
		if foundACE.kind != wantACE.kind ||
			foundACE.mask != wantACE.mask ||
			!foundACE.sid.Equals(wantACE.sid) {
			return true, nil
		}
	}
	return false, nil
}

// oneACE is what of an access entry is compared.
type oneACE struct {
	kind uint8
	mask uint32
	sid  *windows.SID
}

// aceAt returns the entry i of acl.
func aceAt(acl *windows.ACL, i uint32) (oneACE, error) {
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, i, &ace); err != nil {
		return oneACE{}, err
	}
	return oneACE{
		kind: ace.Header.AceType,
		mask: uint32(ace.Mask),
		sid:  (*windows.SID)(unsafe.Pointer(&ace.SidStart)),
	}, nil
}

// requireAdmin returns an error when this process cannot do what only an
// administrator may. The Administrators group is enabled in the token of an
// elevated process and in that of SYSTEM, and it is "deny only" in the
// token of a normal user.
func requireAdmin() error {
	member, err := windows.GetCurrentProcessToken().IsMember(adminsSID())
	if err != nil {
		return fmt.Errorf("checking the rights of this process: %w", err)
	}
	if !member {
		return ErrNotAdmin
	}
	return nil
}

// IsAdmin reports whether this process has administrator rights.
func IsAdmin() bool { return requireAdmin() == nil }

// createPrivateFile makes a new file that only SYSTEM and Administrators
// can read and write. The file must not exist.
func createPrivateFile(path string) (*os.File, error) {
	h, err := makeFile(path, privateFileSD(), windows.CREATE_NEW)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// appendPrivateFile opens the file path at its end for writing and makes it
// when there is none, with the protection of createPrivateFile. It returns
// the size of the file.
func appendPrivateFile(path string) (*os.File, int64, error) {
	h, err := makeFile(path, privateFileSD(), windows.OPEN_ALWAYS)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(h), path)
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		if cerr := f.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		return nil, 0, err
	}
	return f, size, nil
}

// makeFile makes or opens the file path with the protection of sd. Other
// programs may read, change and rename the file while it is open, as the
// log needs when it rotates.
func makeFile(path string, sd *windows.SECURITY_DESCRIPTOR,
	mode uint32) (windows.Handle, error) {
	path16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(path16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		&windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		},
		mode, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return 0, fmt.Errorf("%s already exists", path)
		}
		return 0, fmt.Errorf("making %s: %w", path, err)
	}
	return h, nil
}
