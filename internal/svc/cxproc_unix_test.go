//go:build darwin || (linux && !android)

package svc

import (
	"fmt"
	"net"
	"os"
	"os/exec"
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
		default:
			fmt.Println("account.cx knows no " + what)
			return 6
		}
		say(what, where, err)
	}
	fmt.Println("account done")
	return 0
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
