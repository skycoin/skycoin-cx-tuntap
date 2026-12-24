package state

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// The state folder of Android, and its protection. It is in the private
// folder of the app, which says where (package mobile): no other app
// reaches it. The folder has the rights 0700 and a file 0600, and both
// belong to the account of the app, which is the one this program has.
const (
	privateDirMode  fs.FileMode = 0o700
	privateFileMode fs.FileMode = 0o600
)

// DefaultDir is empty: the app says where its folder is.
func DefaultDir() string { return "" }

// MaxMTU is the largest MTU of the adapter that config.json may name here,
// as on the other systems.
const MaxMTU = 65503

// ErrNotAdmin says that this process does not have the account of the app.
var ErrNotAdmin = errors.New("this needs the account of the app")

// ensurePrivateDir makes dir when there is none, and refuses one that is a
// link or belongs to another account.
func ensurePrivateDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("the state folder: %q is not an absolute path", dir)
	}
	if err := os.Mkdir(dir, privateDirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("making the state folder: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("the state folder: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.IsDir():
		return fmt.Errorf("the state folder: %s is not a folder", dir)
	case !ok || int(st.Uid) != os.Getuid():
		return fmt.Errorf("the state folder: %s: %w", dir, ErrNotAdmin)
	}
	return os.Chmod(dir, privateDirMode)
}

func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, privateFileMode)
}

func appendPrivateFile(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path,
		os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, privateFileMode)
	if err != nil {
		return nil, 0, err
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, 0, errors.Join(err, f.Close())
	}
	return f, size, nil
}
