//go:build darwin || (linux && !android)

package svc

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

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

// The process groups of the CX processes that run, by their leaders. A stop and
// the limit of the memory go by the group. What a CX program starts is in it,
// unless it takes a group or a session of its own (setsid): neither would reach
// it then, for as long as the server lives (S4-13, S7-14). So a process of the
// account of the CX processes that is in none of these groups is ended.
var (
	cxGroupsMu sync.Mutex
	cxGroups   = map[int]bool{}
)

// strayRounds is how often endCXStrays looks again: a process that it ends may
// have started another one meanwhile.
const strayRounds = 10

// startCX starts cmd, the leader of a group of its own, and knows the group from
// then on. Nobody looks for strays between the two.
func startCX(cmd *exec.Cmd) error {
	cxGroupsMu.Lock()
	defer cxGroupsMu.Unlock()
	if err := cmd.Start(); err != nil {
		return err
	}
	cxGroups[cmd.Process.Pid] = true
	return nil
}

// cxGroupEnded says that the group of the leader pid was ended, and ends what had
// left it.
func cxGroupEnded(pid int) error {
	cxGroupsMu.Lock()
	delete(cxGroups, pid)
	cxGroupsMu.Unlock()
	return endCXStrays()
}

// endCXStrays ends the processes of the CX account that are in no group of a
// process that runs. There are none that can be told apart when the server is not
// root: its CX processes run as its own account then.
func endCXStrays() error {
	cxUserOnce.Lock()
	user := cxUserHave
	cxUserOnce.Unlock()
	if user == nil {
		return nil // no process was started as the account
	}
	cxGroupsMu.Lock()
	defer cxGroupsMu.Unlock()
	ended := map[int]bool{}
	defer func() {
		if len(ended) > 0 {
			log.Printf("cx: ended %d process(es) that a CX program had started outside its process group", len(ended))
		}
	}()
	for range strayRounds {
		pids, err := processesOf(user.uid)
		if err != nil {
			return fmt.Errorf("reading the processes of %s: %w", cxUserName, err)
		}
		strays := straysOf(pids, cxGroups, syscall.Getpgid)
		if len(strays) == 0 {
			return nil
		}
		for _, pid := range strays {
			if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
				return fmt.Errorf("ending the process %d of %s, which left its group: %w", pid, cxUserName, err)
			}
			ended[pid] = true
		}
		time.Sleep(time.Millisecond) // a process is there for a moment after it was ended
	}
	return fmt.Errorf("processes of %s outside every group of a CX process are there still", cxUserName)
}

// straysOf are the processes of pids that are in none of the groups. groupOf is
// getpgid(2): of a process that ended meanwhile it gives an error.
func straysOf(pids []int, groups map[int]bool, groupOf func(pid int) (int, error)) []int {
	var strays []int
	for _, pid := range pids {
		if group, err := groupOf(pid); err == nil && !groups[group] {
			strays = append(strays, pid)
		}
	}
	return strays
}

// takeCXFoldersBack gives the folder of each instance to root, before the account
// goes: the system gives its number to an account made later, and that one would
// have the folders. What is in them stays as it is, for only root comes to it
// then; the next start of the instance makes its folder anew.
var takeCXFoldersBack = func() error { return takeFoldersBack(filepath.Join(state.DefaultDir(), state.CXFolder), 0, 0) }

// takeFoldersBack gives each folder in folder to the account uid and the group
// gid, and to nobody else.
func takeFoldersBack(folder string, uid, gid int) error {
	entries, err := os.ReadDir(folder)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		// The rights are set after that: a CX program may have opened its
		// folder to everybody.
		name := filepath.Join(folder, entry.Name())
		if err := os.Lchown(name, uid, gid); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, os.Chmod(name, 0o700))
	}
	return errors.Join(errs...)
}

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
