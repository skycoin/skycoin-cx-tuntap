//go:build darwin || (linux && !android)

package svc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The account of the CX processes on macOS and on Linux: how a process gets
// it. How it is made is of each system (cxaccount_*.go).

// cxUser is the account of the CX processes: its number and that of its group.
type cxUser struct {
	uid, gid uint32
}

// cxNoRootNote is what a process says of itself when the server that started
// it is not root (cxCredential).
const cxNoRootNote = "the process runs as the account of the server, which is not " +
	"root and cannot give it one of its own"

// The account, found once by a process: the server asks the system for it at
// the first CX process, and what went wrong is not kept, so that a later
// process finds it when it is there.
var (
	cxUserOnce sync.Mutex
	cxUserHave *cxUser
)

// cxCredential is what a CX process runs as: the credential of the
// account of the CX processes. note says what is not as it should be.
//
// A server that is not root cannot change the account of a process: the
// process runs as the server then, and the note says so. That is not the
// service, which runs as root. A server that is root and cannot get the
// account starts no process: none runs as root (S4-01).
func cxCredential() (cred *syscall.Credential, note string, err error) {
	if euid() != 0 {
		return nil, cxNoRootNote, nil
	}
	cxUserOnce.Lock()
	defer cxUserOnce.Unlock()
	if cxUserHave == nil {
		user, err := ensureCXUser()
		if err != nil {
			return nil, "", fmt.Errorf("the account of the CX processes is not there, and could not be made: %w", err)
		}
		cxUserHave = &user
	}
	// The groups of the process are the account's group alone: a process
	// must not keep the groups of root.
	return &syscall.Credential{Uid: cxUserHave.uid, Gid: cxUserHave.gid,
		Groups: []uint32{cxUserHave.gid}}, "", nil
}

// euid is os.Geteuid. A test stands in for it.
var euid = os.Geteuid

// giveCXFolder gives the folder of an instance to the account of its
// process. A test stands in for it.
var giveCXFolder = state.GiveCXFolder

// passCXFolder makes the folder of all the instances one that the account
// may pass through. A test stands in for it.
var passCXFolder = state.PassCXFolder

// endLeftCX ends the processes of the CX account. It is asked when no
// server runs: then they are what a server that was killed left, and one of
// them may hold the port of the instance that is started next.
func endLeftCX() error {
	user, there, err := findCXUser()
	if err != nil || !there || user.uid == 0 {
		return err
	}
	pids, err := processesOf(user.uid)
	if err != nil {
		return fmt.Errorf("reading the processes of %s: %w", cxUserName, err)
	}
	var errs []error
	for _, pid := range pids {
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			errs = append(errs, fmt.Errorf("ending the process %d of %s: %w", pid, cxUserName, err))
		}
	}
	return errors.Join(errs...)
}

// readyCXFolder is what a process of an instance runs as (cxCredential), after
// the folder of the instance, dir, was given to that account.
func readyCXFolder(dir string) (cred *syscall.Credential, note string, err error) {
	cred, note, err = cxCredential()
	if err != nil || cred == nil {
		return nil, note, err
	}
	// The process comes to its own folder by its full path, and the manager
	// made the folders for root alone: the folder of all the instances lets
	// the account pass through it, and nothing more (S4-01). Without that,
	// the first start of an instance after an install was refused with
	// "permission denied" (the root test of 21 December 2026).
	above := filepath.Dir(filepath.Clean(dir))
	if err := passCXFolder(above); err != nil {
		return nil, "", fmt.Errorf("the folder of all the instances, %s: %w", above, err)
	}
	if err := giveCXFolder(dir, int(cred.Uid), int(cred.Gid)); err != nil {
		return nil, "", fmt.Errorf("giving the folder of the instance to its process: %w", err)
	}
	return cred, note, nil
}
