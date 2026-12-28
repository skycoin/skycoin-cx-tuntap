//go:build !android

package svc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The account of the CX processes on Linux (S4-01). The service runs as root,
// and no CX process does: each runs as an account of its own, tuntap-cx, which
// "tuntap install" makes, and the service makes when it is not there. It is a
// system account, made with useradd: it has no password (so nobody can sign in
// with it), no shell and no home.
//
// Every instance runs as that one account, as on macOS (S7-03,
// cxaccount_darwin.go).

const (
	// cxUserName is the name of the account, and of its group.
	cxUserName = "tuntap-cx"
	// cxUserReal is the name people read.
	cxUserReal = "tuntap CX"
	// cxUserTop is above the highest number the account may have: people begin
	// at 1000 (login.defs(5)).
	cxUserTop = 1000
)

// accountFolder has the files of the accounts of the machine. A test points it
// at a folder of its own.
var accountFolder = "/etc"

// noShells are the programs that say no to who signs in. The first that is
// there is the shell of the account.
var noShells = []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false"}

// accountTool runs a tool of the accounts (useradd, userdel or groupdel). A
// test stands in for it.
var accountTool = runAccountTool

func runAccountTool(name string, args ...string) error {
	tool := ""
	for _, folder := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/"} {
		if _, err := os.Stat(folder + name); err == nil {
			tool = folder + name
			break
		}
	}
	if tool == "" {
		return fmt.Errorf("the program %s is not on this machine", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// linesOf are the lines of a file of the accounts (passwd, shadow or group),
// as their fields.
func linesOf(file string) ([][]string, error) {
	data, err := os.ReadFile(filepath.Join(accountFolder, file))
	if err != nil {
		return nil, err
	}
	var lines [][]string
	for line := range strings.Lines(string(data)) {
		lines = append(lines, strings.Split(strings.TrimRight(line, "\r\n"), ":"))
	}
	return lines, nil
}

// recordOf is the line of name in a file, with at least that many fields. nil
// when it has none.
func recordOf(file, name string, fields int) ([]string, error) {
	lines, err := linesOf(file)
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		if line[0] != name {
			continue
		}
		if len(line) < fields {
			return nil, fmt.Errorf("the line of %s in %s cannot be read", name, filepath.Join(accountFolder, file))
		}
		return line, nil
	}
	return nil, nil
}

// findCXUser says which account the CX processes run as, and whether it is
// there.
func findCXUser() (cxUser, bool, error) {
	line, err := recordOf("passwd", cxUserName, 7)
	if err != nil || line == nil {
		return cxUser{}, false, err
	}
	uid, uerr := strconv.ParseUint(line[2], 10, 32)
	gid, gerr := strconv.ParseUint(line[3], 10, 32)
	if err := errors.Join(uerr, gerr); err != nil {
		return cxUser{}, false, fmt.Errorf("reading the numbers of the account %s: %w", cxUserName, err)
	}
	return cxUser{uid: uint32(uid), gid: uint32(gid)}, true, nil
}

// ensureCXUser is the account of the CX processes, making it when it is not
// there. One that is there is taken only when it is as makeCXUser makes it. It
// needs the rights of root.
func ensureCXUser() (cxUser, error) {
	user, there, err := findCXUser()
	if err != nil {
		return cxUser{}, err
	}
	if !there {
		if err := makeCXUser(); err != nil {
			return cxUser{}, err
		}
		if user, there, err = findCXUser(); err != nil {
			return cxUser{}, err
		}
		if !there {
			return cxUser{}, fmt.Errorf("the account %s was made, and is not in %s", cxUserName,
				filepath.Join(accountFolder, "passwd"))
		}
	}
	if err := asMadeCXUser(user); err != nil {
		return cxUser{}, fmt.Errorf("the account %s is there, and is not as tuntap makes it: %w. "+
			"Take it away with \"sudo userdel %s\", or put it right", cxUserName, err, cxUserName)
	}
	return user, nil
}

// asMadeCXUser says what of an account that is there is not as makeCXUser makes
// it (S7-12): with a shell, a password, the number of root or of a person, or
// the rights of another group, a CX process would get more than it is to have.
func asMadeCXUser(user cxUser) error {
	if user.uid == 0 || user.uid >= cxUserTop {
		return fmt.Errorf("its number is %d", user.uid)
	}
	line, err := recordOf("passwd", cxUserName, 7)
	if err != nil || line == nil {
		return errors.Join(err, errors.New("it went away"))
	}
	if shell := line[6]; !slices.Contains(noShells, shell) {
		return fmt.Errorf("its shell is %q", shell)
	}
	// "x" says that the password is in shadow. One that is locked begins with
	// "!" or "*", which no password does.
	password := line[1]
	if password == "x" {
		shadow, err := recordOf("shadow", cxUserName, 2)
		if err != nil {
			return err
		}
		password = "!" // with no line there, nobody can sign in
		if shadow != nil {
			password = shadow[1]
		}
	}
	if !strings.HasPrefix(password, "!") && !strings.HasPrefix(password, "*") {
		return errors.New("it has a password, or needs none") // which is not said
	}
	groups, err := linesOf("group")
	if err != nil {
		return err
	}
	own := false
	for _, group := range groups {
		if len(group) < 4 {
			continue
		}
		if group[0] == cxUserName {
			own = group[2] == strconv.FormatUint(uint64(user.gid), 10) && user.gid != 0
		} else if slices.Contains(strings.Split(group[3], ","), cxUserName) {
			return fmt.Errorf("it is a member of the group %s", group[0])
		}
	}
	if !own {
		return fmt.Errorf("its group is the number %d, and not the group %s", user.gid, cxUserName)
	}
	return nil
}

// makeCXUser makes the account and its group.
func makeCXUser() error {
	shell := noShells[len(noShells)-1]
	for _, one := range noShells {
		if _, err := os.Stat(one); err == nil {
			shell = one
			break
		}
	}
	if err := accountTool("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
		"--shell", shell, "--comment", cxUserReal, cxUserName); err != nil {
		return fmt.Errorf("making the account of the CX processes: %w", err)
	}
	return nil
}

// cxGoneWait is how long deleteCXUser waits for the processes of the account
// that were ended (endLeftCX): userdel takes no account away that has one.
const cxGoneWait = 5 * time.Second

// takeCXFoldersBack gives the folder of each instance to root, before the account
// goes: Linux gives its number to an account made later, and that one would have
// the folders. What is in them stays as it is, for only root comes to it then;
// the next start of the instance makes its folder anew.
var takeCXFoldersBack = func() error {
	folder := filepath.Join(state.DefaultDir(), state.CXFolder)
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
		if err := os.Lchown(name, 0, 0); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, os.Chmod(name, 0o700))
	}
	return errors.Join(errs...)
}

// deleteCXUser takes the account and its group away. Ones that are not there are
// no error.
func deleteCXUser() error {
	user, there, err := findCXUser()
	if err != nil {
		return err
	}
	if there {
		for deadline := time.Now().Add(cxGoneWait); user.uid != 0 && time.Now().Before(deadline); {
			if left, err := processesOf(user.uid); err != nil || len(left) == 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := accountTool("userdel", cxUserName); err != nil {
			return err
		}
	}
	// userdel takes the group of the account with it, unless login.defs says
	// otherwise.
	group, err := recordOf("group", cxUserName, 1)
	if err != nil || group == nil {
		return err
	}
	return accountTool("groupdel", cxUserName)
}

// processesOf are the processes that run as the account uid. One that ended,
// and that nobody took note of yet, is none.
func processesOf(uid uint32) ([]int, error) {
	entries, err := os.ReadDir(procFolder)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 {
			continue
		}
		is, err := runsAs(pid, uid)
		if err != nil {
			return nil, err
		}
		if is {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// runsAs says whether the process pid runs as the account uid, by any of its
// four numbers.
func runsAs(pid int, uid uint32) (bool, error) {
	data, err := os.ReadFile(filepath.Join(procFolder, strconv.Itoa(pid), "status"))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
		return false, nil // it ended meanwhile
	}
	if err != nil {
		return false, err
	}
	is := false
	for line := range strings.Lines(string(data)) {
		switch key, value, _ := strings.Cut(line, ":"); key {
		case "State":
			if state := strings.TrimSpace(value); strings.HasPrefix(state, "Z") || strings.HasPrefix(state, "X") {
				return false, nil
			}
		case "Uid":
			is = slices.Contains(strings.Fields(value), strconv.FormatUint(uint64(uid), 10))
		}
	}
	return is, nil
}
