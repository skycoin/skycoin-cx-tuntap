//go:build darwin

package svc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The account of the CX processes on macOS (S4-01). The service runs as
// root, and no CX process does: each runs as an account of its own,
// _tuntap-cx, which "tuntap install" makes, and the service makes when
// it is not there. It is an account of a service, as Apple's own are: its
// name begins with an underscore, it is hidden, it has no password (so
// nobody can sign in with it), no shell, and no home.
//
// Every instance runs as that one account. Windows gives each instance a
// token of its own, so that one CX program cannot reach the folder of
// another; on macOS it can. The owner accepted that for M7 (S7-03); an
// account for each instance would close it, and cxCredential is its place.
//
// The number of the account is chosen when it is made: the highest below
// cxUserTop that neither an account nor a group has. The accounts of
// Apple are below too, and those of people begin at 501.

const (
	// cxUserName is the name of the account, and of its group.
	cxUserName = "_tuntap-cx"
	// cxUserReal is the name people read.
	cxUserReal = "tuntap CX"
	// cxUserTop is above the highest number the account may have. 500 is
	// left free below the first account of a person.
	cxUserTop = 499

	// cxNoRootNote is what a process says of itself when the server that
	// started it is not root (cxCredential).
	cxNoRootNote = "the process runs as the account of the server, which is not " +
		"root and cannot give it one of its own"
)

// cxUser is the account: its number and that of its group.
type cxUser struct {
	uid, gid uint32
}

// dsclTool is the command line of the directory service, by its full path.
const dsclTool = "/usr/bin/dscl"

// dscl runs dscl with args and returns what it printed. A test stands in
// for it.
var dscl = runDscl

func runDscl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, dsclTool, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("dscl %s: %w: %s",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// noRecord says that the directory service has no such record.
func noRecord(out string, err error) bool {
	return err != nil && strings.Contains(out, "eDSRecordNotFound")
}

// findCXUser says which account the CX processes run as, and whether it
// is there.
func findCXUser() (cxUser, bool, error) {
	out, err := dscl(".", "-read", "/Users/"+cxUserName, "UniqueID", "PrimaryGroupID")
	if noRecord(out, err) {
		return cxUser{}, false, nil
	}
	if err != nil {
		return cxUser{}, false, err
	}
	return userOf(out), true, nil
}

// userOf reads what "dscl . -read /Users/<name> UniqueID PrimaryGroupID"
// printed.
func userOf(out string) cxUser {
	var u cxUser
	for line := range strings.Lines(out) {
		key, value, ok := strings.Cut(line, ":")
		switch ok {
		case false:
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(key) {
		case "UniqueID":
			u.uid = uint32(n)
		case "PrimaryGroupID":
			u.gid = uint32(n)
		}
	}
	return u
}

// ensureCXUser is the account of the CX processes, making it when it is
// not there. One that is there is taken only when it is as makeCXUser makes
// it. It needs the rights of root.
func ensureCXUser() (cxUser, error) {
	user, there, err := findCXUser()
	if err != nil {
		return cxUser{}, err
	}
	if there {
		if err := asMadeCXUser(user); err != nil {
			return cxUser{}, fmt.Errorf("the account %s is there, and is not as tuntap makes it: %w. "+
				"Take it away with \"sudo dscl . -delete /Users/%s\", or put it right", cxUserName, err, cxUserName)
		}
		return user, nil
	}
	if err := makeCXUser(); err != nil {
		return cxUser{}, err
	}
	user, there, err = findCXUser()
	if err != nil {
		return cxUser{}, err
	}
	if !there || user.uid == 0 {
		return cxUser{}, fmt.Errorf("the account %s was made, and the directory service does not know it",
			cxUserName)
	}
	return user, nil
}

// asMadeCXUser says what of an account that is there is not as makeCXUser
// makes it (S7-12): with a shell, a password, the number of root or of a
// person, or the rights of another group, a CX process would get more than
// it is to have.
func asMadeCXUser(user cxUser) error {
	if user.uid == 0 || user.uid >= cxUserTop {
		return fmt.Errorf("its number is %d", user.uid)
	}
	out, err := dscl(".", "-read", "/Users/"+cxUserName, "UserShell", "Password")
	if err != nil {
		return err
	}
	if shell := valueOf(out, "UserShell"); shell != "/usr/bin/false" {
		return fmt.Errorf("its shell is %q", shell)
	}
	if valueOf(out, "Password") != "*" {
		return errors.New("it has a password") // which is not said
	}
	out, err = dscl(".", "-read", "/Groups/"+cxUserName, "PrimaryGroupID")
	if err != nil {
		return err
	}
	if gid := userOf(out).gid; gid == 0 || gid != user.gid {
		return fmt.Errorf("its group is the number %d, and that of %s is %d", user.gid, cxUserName, gid)
	}
	out, err = dscl(".", "-search", "/Groups", "GroupMembership", cxUserName)
	if err != nil {
		return err
	}
	if group, _, _ := strings.Cut(strings.TrimSpace(out), "\t"); group != "" {
		return fmt.Errorf("it is a member of the group %s", group)
	}
	return nil
}

// valueOf is the value of key in what "dscl . -read" printed. dscl puts a
// value with a blank in it on the line after.
func valueOf(out, key string) string {
	_, rest, ok := strings.Cut("\n"+out, "\n"+key+":")
	if !ok {
		return ""
	}
	value, more, _ := strings.Cut(rest, "\n")
	if value = strings.TrimSpace(value); value == "" && strings.HasPrefix(more, " ") {
		value, _, _ = strings.Cut(more, "\n")
	}
	return strings.TrimSpace(value)
}

// makeCXUser makes the account and its group. When the account cannot be
// made whole, what was made of it goes again.
func makeCXUser() (err error) {
	number, err := freeCXNumber()
	if err != nil {
		return err
	}
	n := strconv.FormatUint(uint64(number), 10)
	account := "/Users/" + cxUserName
	group := "/Groups/" + cxUserName
	for _, args := range [][]string{
		{".", "-create", group, "PrimaryGroupID", n},
		{".", "-create", group, "RealName", cxUserReal},
		{".", "-create", account, "UniqueID", n},
		{".", "-create", account, "PrimaryGroupID", n},
		{".", "-create", account, "RealName", cxUserReal},
		// No password: "*" is what an account has that nobody can sign
		// in with, as the accounts of Apple's services do.
		{".", "-create", account, "Password", "*"},
		{".", "-create", account, "UserShell", "/usr/bin/false"},
		{".", "-create", account, "NFSHomeDirectory", "/var/empty"},
		{".", "-create", account, "IsHidden", "yes"},
	} {
		if _, err := dscl(args...); err != nil {
			err = fmt.Errorf("making the account of the CX processes: %w", err)
			return errors.Join(err, deleteCXUser())
		}
	}
	return nil
}

// deleteCXUser takes the account and its group away. Ones that are not
// there are no error: that is asked of the directory service first. Of a
// record that is not there "dscl -delete" does not say eDSRecordNotFound,
// as "-read" does, but eDSUnknownNodeName and "Invalid Path" (macOS 27.2,
// 21 December 2026): the error of a delete is not read as "not there".
func deleteCXUser() error {
	return deleteRecords("/Users/"+cxUserName, "/Groups/"+cxUserName)
}

func deleteRecords(records ...string) error {
	var errs []error
	for _, record := range records {
		if out, err := dscl(".", "-read", record); noRecord(out, err) {
			continue
		} else if err != nil {
			errs = append(errs, fmt.Errorf("asking whether %s is there: %w", record, err))
			continue
		}
		if _, err := dscl(".", "-delete", record); err != nil {
			errs = append(errs, fmt.Errorf("taking %s away: %w", record, err))
		}
	}
	return errors.Join(errs...)
}

// freeCXNumber is the number the account gets: the highest below
// cxUserTop that neither an account nor a group has.
func freeCXNumber() (uint32, error) {
	taken := map[uint32]bool{}
	for _, list := range []struct{ path, by string }{
		{"/Users", "UniqueID"}, {"/Groups", "PrimaryGroupID"},
	} {
		out, err := dscl(".", "-list", list.path, list.by)
		if err != nil {
			return 0, fmt.Errorf("reading the numbers of %s: %w", list.path, err)
		}
		numbersOf(out, taken)
	}
	return highestFree(taken, cxUserTop)
}

// numbersOf reads what "dscl . -list <path> <by>" printed: a name, and
// its number, on every line.
func numbersOf(out string, taken map[uint32]bool) {
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if n, err := strconv.ParseUint(fields[len(fields)-1], 10, 32); err == nil {
			taken[uint32(n)] = true
		}
	}
}

// highestFree is the highest number below top that taken has not.
func highestFree(taken map[uint32]bool, top uint32) (uint32, error) {
	for n := top - 1; n > 0; n-- {
		if !taken[n] {
			return n, nil
		}
	}
	return 0, errors.New("no number is free for the account below " + strconv.FormatUint(uint64(top), 10))
}

// The account, found once by a process: the server asks the directory
// service for it at the first CX process, and what went wrong is not
// kept, so that a later process finds it when it is there.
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

// ownGroupName is the group of the service. Nobody is a member of it: the
// service puts itself in it, which only root can. The network lock lets
// through what a process of root in this group sends, and so not every
// program of root (package lock).
const ownGroupName = "_tuntap"

// ensureOwnGroup is the number of the group of the service, making it when
// it is not there. One that is there is taken only when nobody is a member
// of it: what a member sends as root would pass the network lock (S7-12).
func ensureOwnGroup() (uint32, error) {
	record := "/Groups/" + ownGroupName
	find := func() (uint32, error) {
		out, err := dscl(".", "-read", record, "PrimaryGroupID", "GroupMembership", "NestedGroups")
		if noRecord(out, err) {
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		if valueOf(out, "GroupMembership") != "" || valueOf(out, "NestedGroups") != "" {
			return 0, fmt.Errorf("the group %s has members, and is to have none", ownGroupName)
		}
		if gid := userOf(out).gid; gid >= cxUserTop {
			return 0, fmt.Errorf("the group %s has the number %d, and is to have one below %d",
				ownGroupName, gid, cxUserTop)
		} else if gid != 0 {
			return gid, nil
		}
		return 0, fmt.Errorf("the group %s has no number", ownGroupName)
	}
	if gid, err := find(); err != nil || gid != 0 {
		return gid, err
	}
	number, err := freeCXNumber()
	if err != nil {
		return 0, err
	}
	for _, args := range [][]string{
		{".", "-create", record, "PrimaryGroupID", strconv.FormatUint(uint64(number), 10)},
		{".", "-create", record, "RealName", "tuntap service"},
	} {
		if _, err := dscl(args...); err != nil {
			return 0, errors.Join(fmt.Errorf("making the group of the service: %w", err), deleteOwnGroup())
		}
	}
	gid, err := find()
	if err == nil && gid == 0 {
		err = fmt.Errorf("the group %s was made, and the directory service does not know it", ownGroupName)
	}
	return gid, err
}

// deleteOwnGroup takes the group of the service away.
func deleteOwnGroup() error { return deleteRecords("/Groups/" + ownGroupName) }

// joinOwnGroup puts this process in the group of the service, and tells the
// network lock. It is asked before the first socket is made: a socket keeps
// the group of the moment it was made in.
func joinOwnGroup() error {
	gid, err := ensureOwnGroup()
	if err != nil {
		return err
	}
	if err := syscall.Setgid(int(gid)); err != nil {
		return fmt.Errorf("taking the group %s: %w", ownGroupName, err)
	}
	lock.OnlyGroup(int(gid))
	return nil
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

// processesOf are the processes that run as the account uid.
func processesOf(uid uint32) ([]int, error) {
	table, err := unix.SysctlKinfoProcSlice("kern.proc.uid", int(uid))
	if err != nil {
		return nil, err
	}
	var pids []int
	for i := range table {
		if table[i].Eproc.Ucred.Uid == uid && table[i].Proc.P_pid > 1 {
			pids = append(pids, int(table[i].Proc.P_pid))
		}
	}
	return pids, nil
}
