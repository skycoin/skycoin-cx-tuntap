//go:build darwin || (linux && !android)

package svc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The processes of an account on macOS and Linux; and account.cx, the stand-in
// that says which account it runs as.

// accountNote is what a process says of its account while the server is
// not root, as the tests are: that it runs as the account of the server.
func accountNote() string {
	if os.Geteuid() != 0 {
		return cxNoRootNote
	}
	return ""
}

// standInAccount is account.cx: the process says which account it
// runs as, and tries what its arguments name, as on Windows. Each argument
// is "what=where":
//
//	read=<file>      read the file
//	write=<file>     make the file, and write in it
//	list=<folder>    read the names in the folder
//	socket=<path>    open the Unix socket
//	process=<pid>    look into the memory of the process (lookInto), and
//	                 send it a signal
//	dial=<address>   make a connection of TCP
//	run=<shell>      start the shell with a command, and wait for it
//	leave=<program>  start the program for a minute, in a session of its
//	                 own, and say its number
//	stay=<why>       wait until the process is ended
//
// It prints a line for each: "<what> <where>: let" or "<what> <where>:
// refused: <why>". The test reads the lines from the log of the instance.
func standInAccount(tries []string) int {
	fmt.Printf("user %d %d\n", os.Getuid(), os.Getgid())
	groups, _ := os.Getgroups()
	fmt.Println("groups " + strings.Trim(strings.Join(strings.Fields(fmt.Sprint(groups)), ","), "[]"))
	say := func(what, where string, err error) {
		if err != nil {
			fmt.Printf("%s %s: refused: %v\n", what, where, err)
			return
		}
		fmt.Printf("%s %s: let\n", what, where)
	}
	for _, try := range tries {
		what, where, _ := strings.Cut(try, "=")
		var err error
		switch what {
		case "read":
			_, err = os.ReadFile(where)
		case "write":
			err = os.WriteFile(where, []byte("written by a CX process"), 0o600)
		case "list":
			_, err = os.ReadDir(where)
		case "socket":
			var conn net.Conn
			if conn, err = net.Dial("unix", where); err == nil {
				_ = conn.Close()
			}
		case "process":
			pid, perr := strconv.Atoi(where)
			if perr != nil {
				say(what, where, perr)
				break
			}
			say(what, where+" to read its memory", lookInto(pid))
			err = syscall.Kill(pid, 0)
			say(what, where+" to signal it", err)
			continue
		case "dial":
			var conn net.Conn
			if conn, err = net.DialTimeout("tcp", where, 5*time.Second); err == nil {
				_ = conn.Close()
			}
		case "run":
			var out []byte
			if out, err = exec.Command(where, "-c", "echo ran").CombinedOutput(); err == nil &&
				!strings.Contains(string(out), "ran") {
				err = fmt.Errorf("it printed %q", out)
			}
		case "leave":
			cmd := exec.Command(where, "60")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			if err = cmd.Start(); err == nil {
				fmt.Println("left", cmd.Process.Pid)
			}
		case "stay":
			time.Sleep(time.Minute)
		default:
			fmt.Println("account.cx knows no " + what)
			return 6
		}
		say(what, where, err)
	}
	fmt.Println("account done")
	return 0
}

// TestWhatIsInNoGroupOfACXProcessIsAStray: and what ended meanwhile is none.
func TestWhatIsInNoGroupOfACXProcessIsAStray(t *testing.T) {
	groupOf := func(pid int) (int, error) {
		group, there := map[int]int{10: 10, 11: 10, 12: 12, 20: 20, 21: 1}[pid]
		if !there {
			return 0, syscall.ESRCH
		}
		return group, nil
	}
	got := straysOf([]int{10, 11, 12, 13, 20, 21}, map[int]bool{10: true, 20: true}, groupOf)
	if !slices.Equal(got, []int{12, 21}) {
		t.Errorf("the strays are %v; want 12 and 21", got)
	}
}

// TestTheGroupOfACXProcessIsKnownWhileItRuns, and no longer: its number may be
// another's then.
func TestTheGroupOfACXProcessIsKnownWhileItRuns(t *testing.T) {
	known := func(pid int) bool {
		cxGroupsMu.Lock()
		defer cxGroupsMu.Unlock()
		return cxGroups[pid]
	}
	child := startMemoryProgram(t, 0, systemTool(t, "sleep"), "60")
	pid := child.tree.PID()
	if !known(pid) {
		t.Error("the group of a process that runs is not known: it would be ended as a stray")
	}
	child.stopIt()
	if known(pid) {
		t.Error("the group of a process that ended is known still")
	}
	if err := startCX(exec.Command(t.TempDir() + "/none")); err == nil {
		t.Error("a program that is not there was started")
	}
}

// TestTheFoldersOfTheInstancesAreTakenBack: each folder is closed to all but its
// new owner. A link in the place of one is not followed, and what is in a folder
// stays as it is.
func TestTheFoldersOfTheInstancesAreTakenBack(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "cx")
	uid, gid := os.Getuid(), os.Getgid()
	if err := takeFoldersBack(folder, uid, gid); err != nil {
		t.Errorf("there is none yet: %v", err)
	}
	one, elsewhere := filepath.Join(folder, "one"), t.TempDir()
	if err := errors.Join(os.MkdirAll(one, 0o755), os.Chmod(one, 0o777), os.Chmod(elsewhere, 0o755),
		os.WriteFile(filepath.Join(one, "data"), nil, 0o644), os.Symlink(elsewhere, filepath.Join(folder, "two")),
		os.WriteFile(filepath.Join(folder, "one.log"), nil, 0o644)); err != nil {
		t.Fatal(err)
	}
	if err := takeFoldersBack(folder, uid, gid); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{one: 0o700, filepath.Join(one, "data"): 0o644,
		elsewhere: 0o755, filepath.Join(folder, "one.log"): 0o644} {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v; want the rights %o", name, info, err, want)
		}
	}
}

// TestTheProcessesOfAnAccountAreFound: this process is one of its account,
// and no process of root is.
func TestTheProcessesOfAnAccountAreFound(t *testing.T) {
	pids, err := processesOf(uint32(os.Geteuid()))
	if err != nil || !slices.Contains(pids, os.Getpid()) || slices.Contains(pids, 1) {
		t.Errorf("the processes of this account: %d of them, %v; want this one in it, and not the first of the system", len(pids), err)
	}
	if pids, err := processesOf(3999999999); err != nil || len(pids) != 0 {
		t.Errorf("the processes of an account that is not there: %v, %v; want none", pids, err)
	}
}
