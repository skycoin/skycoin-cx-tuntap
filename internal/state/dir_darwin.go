//go:build darwin

package state

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// The state folder of macOS (playbook, section 5.5), and its protection.
//
//	DefaultDir   /Library/Application Support/tuntap
//
// The protection, as macOS keeps it:
//
//	owner root, group admin   only root may change the protection
//	a folder      0711         only root reads and writes it. Another
//	                            account can do nothing in it but pass
//	                            through: a CX process comes by this path to
//	                            the folder of its instance, which is below
//	                            cx and is its own (package svc). It reads
//	                            nothing there.
//	a file        0600         only root reads and writes it
//
// So no other account can read or change anything in the folder.
const (
	privateDirMode  fs.FileMode = 0o711
	privateFileMode fs.FileMode = 0o600
	// privateUID is root: the account that everything in the state folder
	// belongs to.
	privateUID = 0
)

// DefaultDir returns the state folder of macOS (playbook, section 5.5).
func DefaultDir() string { return "/Library/Application Support/tuntap" }

// MaxMTU is the largest MTU of the adapter that config.json may name
// here: 65503 bytes, as it was the limit of the transport of the tunnel
// between machines, which went with M-Fixing, part 6. It stays, so that a
// config.json that was right before is right still. The adapter of macOS
// takes up to 65535 (utun sets what it is given, under IF_MAXMTU), so
// nothing of the file is refused for the sake of the adapter.
const MaxMTU = 65503

// ErrNotAdmin says that this process does not have administrator rights.
var ErrNotAdmin = errors.New(
	`this needs the rights of an administrator, which is root on macOS: ` +
		`run the command with "sudo"`)

// requireAdmin returns an error when this process is not root.
func requireAdmin() error {
	if os.Geteuid() != privateUID {
		return ErrNotAdmin
	}
	return nil
}

// IsAdmin reports whether this process has administrator rights: on macOS,
// whether it is root.
func IsAdmin() bool { return os.Geteuid() == privateUID }

// ensurePrivateDir makes dir when there is none. It also makes sure that
// dir, and everything in it, belongs to root and can be used by no other
// account.
//
// It does not take over a folder that install did not make. Another account
// could have made the folder and put a config.json in it, with routes of its
// choosing, and the server runs as root and would apply them. So a folder
// that exists with another owner, or that lets another account read or
// write in it, is refused: an administrator must remove it, or give it the
// protection of the server, and run install again (docs/BUILD.md).
func ensurePrivateDir(dir string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("%s is not an absolute path", dir)
	}
	instances := filepath.Join(dir, CXFolder)
	// The folders of the CX instances are left as they are: each is given
	// to the process of its instance (package svc), which is not root, and
	// what is in it is of that process. Were they walked, a link that a CX
	// program left in its folder would stop the server from starting.
	leave := func(path string) bool { return filepath.Dir(path) == instances }
	if err := secureTree(dir, privateUID, privateRights, privateDirMode,
		func() error { return checkStateDir(dir) }, leave); err != nil {
		return fmt.Errorf("the state folder: %w", err)
	}
	return nil
}

// privateRights is the rights that path is to have in the state folder:
// those of a folder for a folder, and those of a private file for the rest.
func privateRights(path string, info fs.FileInfo) fs.FileMode {
	if info.IsDir() {
		return privateDirMode
	}
	return privateFileMode
}

// checkStateDir makes sure that dir is either not there yet, or is already
// the protected folder that install made. The server does not take over a
// folder that another account made: that account could have put a
// config.json in it, and the server runs as root and would apply it.
// A link in its place is refused.
func checkStateDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // secureTree makes it
	}
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a link, and must be the folder itself: "+
			"remove the link and run install again", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	return checkPrivate(info, dir, privateUID, privateDirMode)
}

// checkPrivate checks the owner and the rights of a folder, as a test gives
// them without the system: it is to belong to the account uid, and to let
// nobody else do anything that mode does not say. A folder that lets
// another account read or write is refused: that account could have put a
// config.json in it.
func checkPrivate(info fs.FileInfo, dir string, uid int, mode fs.FileMode) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("reading the owner of %s: it is not a file of this system", dir)
	}
	if int(st.Uid) != uid {
		return fmt.Errorf("%s belongs to the account with the ID %d, and must belong "+
			"to the account with the ID %d. Remove the folder, or give it to that "+
			"account, and run install again", dir, st.Uid, uid)
	}
	if extra := info.Mode().Perm() &^ mode.Perm(); extra != 0 {
		return fmt.Errorf("%s lets other accounts in (it has the rights %v): only "+
			"root may read it, and other accounts may do nothing in it but pass "+
			"through. As root, run \"chmod %o '%s'\" and run install again",
			dir, info.Mode().Perm(), mode.Perm(), dir)
	}
	return nil
}

// The protection of the folder of the programs (playbook, section 8.2:
// "Program files are in a folder only administrators can write"):
// everything belongs to root, a folder is 0755, a program 0755 and another
// file 0644. Another account can read and run what is in it, and change
// nothing.
const (
	programDirMode  fs.FileMode = 0o755
	programFileMode fs.FileMode = 0o644
)

// programRights is the rights that path is to have in the folder of the
// programs. What runs keeps the right to run: a program or a script that
// has it gets 0755, and the rest 0644.
func programRights(_ string, info fs.FileInfo) fs.FileMode {
	if info.IsDir() || info.Mode()&0o111 != 0 {
		return programDirMode
	}
	return programFileMode
}

// SecureProgramTree makes dir when there is none, and gives dir and every
// file in it, also below it, the protection of the folder of the programs.
// What already has the protection is not changed; what belongs to another
// account becomes root's, as an owner can always change the rights of his
// file. A link in the tree is refused: the service runs no path that
// another account can change.
//
// "install" uses it for the folder of the programs (package svc), which
// only root can make a folder in, so no other account can have put a file
// there first.
func SecureProgramTree(dir string) error {
	return secureTree(dir, privateUID, programRights, programDirMode, nil, nil)
}

// MakePrivateDir makes dir when there is none, and makes sure that only
// root reaches it: it gets the protection of the state folder. A folder
// that another account made is refused, as the state folder is: that
// account could have put a file in it, and whatever uses the folder would
// use it as root.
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
	created, err := makeDir(dir, privateDirMode)
	if err != nil {
		return err
	}
	if !created {
		// The folder was there, or it appeared between the look of the
		// caller and the making: it is checked, so that a folder of another
		// account is refused instead of being taken over (S5).
		return checkStateDir(dir)
	}
	return nil
}

// rightsOf says the rights that a path is to have, by what it is.
type rightsOf func(path string, info fs.FileInfo) fs.FileMode

// secureTree makes dir when there is none, owned by uid and with the rights
// dirMode, and gives everything in it, also below it, to uid with the
// rights that rightsOf names for it. What already has them is not changed.
// What belongs to another account becomes uid's, as an owner can always
// change the rights of his file. A link in the tree is refused: the server
// follows no path that another account can change. A folder that leave says
// yes to is not touched, and neither is what is in it; nil leaves none.
//
// existing is checked when the folder was there before this call, although
// the caller saw it absent: nil where no account but root can make it.
func secureTree(dir string, uid int, rights rightsOf, dirMode fs.FileMode,
	existing func() error, leave func(string) bool) error {
	created, err := makeDir(dir, dirMode)
	if err != nil {
		return err
	}
	if !created {
		if existing != nil {
			if err := existing(); err != nil {
				return err
			}
		}
		// What is below may change, and the folder with it; what has the
		// rights already is not changed (secureItem).
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if err := secureItem(dir, info, uid, rights); err != nil {
			return err
		}
	}
	return secureDir(dir, uid, rights, leave)
}

// makeDir makes dir with the rights mode when there is none, and says
// whether it made it. The rights are set again after the making: macOS
// takes from them what the umask of the process names, and the folder is
// to have them as they are.
func makeDir(dir string, mode fs.FileMode) (created bool, err error) {
	err = os.Mkdir(dir, mode)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrExist):
		return false, nil
	default:
		return false, fmt.Errorf("making the folder %s: %w", dir, err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		return false, fmt.Errorf("giving %s the rights %o: %w", dir, mode.Perm(), err)
	}
	return true, nil
}

// secureDir gives what is below dir to uid, with the rights that rightsOf
// names. leave is as of secureTree.
func secureDir(dir string, uid int, rights rightsOf, leave func(string) bool) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		if leave != nil && leave(path) && d.IsDir() {
			return fs.SkipDir
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a link. Nothing below %s may be one, for "+
				"tuntap would follow it: remove it and run install again", path, dir)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return secureItem(path, info, uid, rights)
	})
}

// secureItem gives path to uid with the rights that rightsOf names for it.
// What has them already is not changed.
func secureItem(path string, info fs.FileInfo, uid int, rights rightsOf) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != uid {
		if err := os.Chown(path, uid, -1); err != nil {
			return fmt.Errorf("giving %s to the account with the ID %d: %w",
				path, uid, err)
		}
	}
	if want := rights(path, info).Perm(); info.Mode().Perm() != want {
		if err := os.Chmod(path, want); err != nil {
			return fmt.Errorf("giving %s the rights %o: %w", path, want, err)
		}
	}
	return nil
}

// The folder of a CX instance, below cx in the state folder. A process of
// the instance is not root, and the state folder is closed to it. Its own
// folder in there is given to it (package svc): the account of the process
// owns it, and what root made in it is the account's too. The folder above
// (cx) lets every account pass through (PassCXFolder), so the process comes
// to its folder by the full path.
const (
	// cxFolderMode is the rights of a folder of an instance: the account of
	// its process reads, writes and passes through it, and nobody else.
	cxFolderMode fs.FileMode = 0o700
	// cxFileMode is the rights of a file in it: the account reads and
	// writes it.
	cxFileMode fs.FileMode = 0o600
)

// GiveCXFolder gives the folder dir of a CX instance to the account with
// the number uid, whose group is gid: the account the process of the
// instance runs as. The folder is there, and a link in its place is
// refused. It needs the rights of root.
//
// What root made in the folder is given too, before the folder is, when up
// to now only root could reach the folder: it is new (the manager makes it
// before a start, as root, and takes the one of the run before away), and
// nothing in it can change while it is walked, for no other account has a
// right in it. Once the folder is the account's, what is in it is not
// walked again: a CX program can change it, and a link it left is its own.
//
// A folder of root becomes the account's with the rights 0700, and a file
// with 0600, keeping the right to run when it had it. What belongs to
// another account is left as it is, and so is a link: it is never followed.
func GiveCXFolder(dir string, uid, gid int) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	return giveCXFolder(dir, uid, gid, privateUID)
}

// giveCXFolder is GiveCXFolder for the account uid and the group gid, where
// from is the account whose things are given: root, and the account of a
// test that has no root.
func giveCXFolder(dir string, uid, gid, from int) (err error) {
	if uid <= 0 || gid <= 0 {
		return fmt.Errorf("the folder of a CX instance is not given to the account with "+
			"the ID %d and the group with the ID %d: a CX process is not root", uid, gid)
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|
		syscall.O_DIRECTORY, 0)
	if err != nil {
		// macOS says of a link "not a folder" here, and not that it is a
		// link: it is looked at, without being followed.
		if info, lerr := os.Lstat(dir); lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a link, and must be the folder itself: remove the "+
				"link and start the instance again", dir)
		}
		return fmt.Errorf("opening the folder of the instance %s: %w", dir, err)
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	owner, err := accountOf(info, dir, from, uid)
	if err != nil {
		return err
	}
	// What is below is given first, while the folder is the account's from
	// alone and nothing in it can change (giveCXBelow).
	if owner && closedToOthers(info, cxFolderMode) {
		if err := giveCXTree(f, dir, uid, gid, from); err != nil {
			return err
		}
	}
	return giveCXItem(f, dir, uid, gid, cxFolderMode)
}

// accountOf says whether the folder info, read from an open descriptor, is
// of the account from, whose things are given. A folder of the account the
// folder is given to is as it should be. Any other account's is refused:
// its files are not the instance's to get.
func accountOf(info fs.FileInfo, dir string, from, to int) (bool, error) {
	uid, ok := ownerNumber(info)
	if !ok {
		return false, fmt.Errorf("reading the owner of %s: it is not a file of this system", dir)
	}
	switch uid {
	case from:
		return true, nil
	case to:
		return false, nil
	}
	return false, fmt.Errorf("%s belongs to the account with the ID %d. The folder of a CX "+
		"instance belongs to root, or to the account of the CX processes: remove it, or "+
		"give it to root, and start the instance again", dir, uid)
}

// ownerNumber is the number of the account that info says owns the item.
func ownerNumber(info fs.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// closedToOthers says whether info lets the account that owns it, and
// nobody else, do anything: its rights are none but those of mode.
func closedToOthers(info fs.FileInfo, mode fs.FileMode) bool {
	return info.Mode().Perm()&^mode.Perm() == 0
}

// PassCXFolder makes dir, the folder of all the instances, one that every
// account may pass through and only root may read or write: the rights
// 0711, as the state folder has. A process of an instance is not root, and
// comes to its own folder in dir by its full path: macOS refuses it its own
// folder when it may not pass through the one above. The manager makes the
// folders closed, for root alone; so this is asked before every start of
// an instance (package svc). On the first start of an instance after an
// install it was refused with "permission denied" (the root test of
// 21 December 2026).
//
// A folder of another account is refused, as GiveCXFolder refuses one, and
// a link in its place too. It needs the rights of root.
func PassCXFolder(dir string) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	return passCXFolder(dir, privateUID)
}

// passCXFolder is PassCXFolder where from is the account whose folder dir
// is to be: root, or the account of a test that has no root.
func passCXFolder(dir string, from int) (err error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|
		syscall.O_DIRECTORY, 0)
	if err != nil {
		if info, lerr := os.Lstat(dir); lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a link, and must be the folder itself: remove the "+
				"link and start the instance again", dir)
		}
		return fmt.Errorf("opening the folder of the instances %s: %w", dir, err)
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	uid, ok := ownerNumber(info)
	if !ok {
		return fmt.Errorf("reading the owner of %s: it is not a file of this system", dir)
	}
	if uid != from {
		return fmt.Errorf("%s belongs to the account with the ID %d, and must be root's: "+
			"remove it, and start the instance again", dir, uid)
	}
	if info.Mode().Perm() != privateDirMode.Perm() {
		if err := f.Chmod(privateDirMode); err != nil {
			return fmt.Errorf("giving %s the rights %o: %w", dir, privateDirMode.Perm(), err)
		}
	}
	return nil
}

// giveCXTree gives what the account from made below the open folder f to
// the account uid, path being the name of f in what is said. Only a file
// and a folder are opened, each by the folder it is in: a link is never
// followed, and it and every other thing that is neither are left as
// they are. The error of one item does not keep the others from being
// given; they are all returned (rule C4).
func giveCXTree(f *os.File, path string, uid, gid, from int) error {
	entries, err := f.ReadDir(-1)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	var errs []error
	for _, entry := range entries {
		// A link, a pipe, a socket or a device is not a thing of the
		// instance: it is not opened, and is left as it is.
		if t := entry.Type(); t&fs.ModeSymlink != 0 || t&fs.ModeType&(fs.ModeNamedPipe|
			fs.ModeSocket|fs.ModeDevice|fs.ModeIrregular) != 0 {
			continue
		}
		name := filepath.Join(path, entry.Name())
		item, err := openBelow(f, name)
		if errors.Is(err, syscall.ELOOP) {
			continue // a link that appeared: it is left as it is
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		err = giveCXBelow(item, name, uid, gid, from)
		if cerr := item.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// openBelow opens the item name that is in the open folder f.
func openBelow(f *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(f.Fd()), filepath.Base(name),
		unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

// giveCXBelow gives the open item path, which is in a folder that only the
// account from could change, to the account uid. What is not from's is
// left as it is. A folder that lets another account in is left as it is,
// with all that is in it: another account could have put it there.
func giveCXBelow(item *os.File, path string, uid, gid, from int) error {
	info, err := item.Stat()
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if number, _ := ownerNumber(info); number != from {
		return nil
	}
	switch {
	case info.IsDir():
		if !closedToOthers(info, cxFolderMode) {
			return nil
		}
		if err := giveCXTree(item, path, uid, gid, from); err != nil {
			return err
		}
		return giveCXItem(item, path, uid, gid, cxFolderMode)
	case info.Mode().IsRegular():
		mode := cxFileMode
		if info.Mode().Perm()&0o111 != 0 {
			mode |= 0o100 // what could be run can be run still
		}
		return giveCXItem(item, path, uid, gid, mode)
	}
	return nil // a pipe, a device or a socket: not a thing of the instance
}

// giveCXItem makes the open item path the account's, with the rights mode.
// The rights are set after the giving, so that nothing stays with the item
// that only root should have, as the bits that make it run as root.
func giveCXItem(item *os.File, path string, uid, gid int, mode fs.FileMode) error {
	if err := item.Chown(uid, gid); err != nil {
		return fmt.Errorf("giving %s to the account with the ID %d: %w", path, uid, err)
	}
	if err := item.Chmod(mode); err != nil {
		return fmt.Errorf("giving %s the rights %o: %w", path, mode.Perm(), err)
	}
	return nil
}

// createPrivateFile makes a new file that only root can read and write.
// The file must not exist.
func createPrivateFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, privateFileMode)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%s already exists", path)
		}
		return nil, fmt.Errorf("making %s: %w", path, err)
	}
	return privateFile(f, path)
}

// appendPrivateFile opens the file path at its end for writing, makes it
// when there is none, and sees that only root can read and write it, as
// createPrivateFile does. It returns the size of the file.
//
// Other programs may read, change and rename the file while it is open, as
// the log needs when it rotates.
func appendPrivateFile(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, privateFileMode)
	if err != nil {
		return nil, 0, fmt.Errorf("making %s: %w", path, err)
	}
	if _, err := privateFile(f, path); err != nil {
		return nil, 0, err
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		err = fmt.Errorf("finding the end of %s: %w", path, err)
		if cerr := f.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		return nil, 0, err
	}
	return f, size, nil
}

// privateFile gives the open file f the rights of a private file, and f
// itself: macOS took from them what the umask of the process named when
// the file was made, and a file that was there may have had others. When
// they cannot be given, the file is closed and not given back.
func privateFile(f *os.File, path string) (*os.File, error) {
	if err := f.Chmod(privateFileMode); err != nil {
		err = fmt.Errorf("giving %s the rights %o: %w", path, privateFileMode.Perm(), err)
		if cerr := f.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		return nil, err
	}
	return f, nil
}
