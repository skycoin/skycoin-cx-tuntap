//go:build darwin || (linux && !android)

package svc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The tests of the account of the CX processes that need root, as the service
// has it (roottest): the account is made for real, and a process is started
// under it.
//
// They change nothing that stays: an account that was not there is taken away
// at the end, and one that was there (a machine with the service on it) is left
// as it is, and not made anew.

// theAccount is the account of the CX processes, made when it is not
// there. One that the test made is taken away at its end.
func theAccount(t *testing.T) cxUser {
	t.Helper()
	_, there, err := findCXUser()
	if err != nil {
		t.Fatal(err)
	}
	if !there {
		t.Cleanup(func() {
			cxUserHave = nil
			if err := deleteCXUser(); err != nil {
				t.Error(err)
			}
		})
	}
	user, err := ensureCXUser()
	if err != nil {
		t.Fatalf("the account of the CX processes: %v", err)
	}
	return user
}

// standInCopy is a copy of the test binary, which stands in for cx, in the
// folder root that every account may read.
func standInCopy(t *testing.T, root string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "cx-stand-in")
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// uidOf and gidOf are the numbers of the owner of info.
func uidOf(info os.FileInfo) int {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

func gidOf(info os.FileInfo) int {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}

// withoutTheAccount skips when the account is on the machine already, and
// takes away what the test made at its end.
func withoutTheAccount(t *testing.T) {
	t.Helper()
	_, there, err := findCXUser()
	if err != nil {
		t.Fatal(err)
	}
	if there {
		t.Skipf("the account %s is on this machine already", cxUserName)
	}
	t.Cleanup(func() {
		cxUserHave = nil
		if err := deleteCXUser(); err != nil {
			t.Error(err)
		}
	})
}

// TestACXProcessIsNotTheServerAsRoot is the test of S4-01. The
// server is root here, as the service is. Its CX process is not: it does
// not read the config, does not open the socket of the API, does not write
// the folder of the programs, and does not reach the server process.
func TestACXProcessIsNotTheServerAsRoot(t *testing.T) {
	if !roottest.Apart(t) {
		return
	}
	user := theAccount(t)
	// The folders of the server, under a folder that every account may
	// pass through, as the folders of the system are: the account must
	// come to its program and to its folder.
	root := roottest.OpenToAll(t)
	// The state folder as the server makes it, with the config.
	dir := filepath.Join(root, "state")
	s, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(state.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, state.ConfigFile)
	// The folder of the programs as install makes it.
	programs := filepath.Join(root, "cx")
	if err := os.MkdirAll(programs, 0o700); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(programs, "account.cx")
	if err := os.WriteFile(program, []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := state.SecureProgramTree(programs); err != nil {
		t.Fatal(err)
	}
	// A socket as the one of the API: only root may open it.
	socket := filepath.Join(root, "tuntap.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := os.Chmod(socket, 0o600); err != nil {
		t.Fatal(err)
	}
	server := strconv.Itoa(os.Getpid())

	// The folders of the instances are in the state folder, as on a server.
	// The test binary is copied to where the account may run it.
	ct := newCXTestIn(t, standInCopy(t, root), programs, s.CXDir())
	planted := []string{
		filepath.Join(dir, "planted.txt"),
		filepath.Join(s.CXDir(), "planted.log"),
		filepath.Join(programs, "planted.cx"),
	}
	r := runAccountCX(t, ct, "one",
		"read="+config, "list="+dir, "write="+planted[0],
		"list="+s.CXDir(), "write="+planted[1],
		"socket="+socket,
		"read="+program, "write="+program, "write="+planted[2],
		"process="+server,
		"write=own.txt", "read=own.txt")

	// The account.
	if got := r.said("user"); got != fmt.Sprintf("%d %d", user.uid, user.gid) {
		t.Errorf("the CX process runs as %q; want the account of the CX processes, %d %d",
			got, user.uid, user.gid)
	}
	if got := r.said("groups"); got != fmt.Sprint(user.gid) {
		t.Errorf("the groups of the CX process are %q; want its group alone, %d", got, user.gid)
	}
	// What the finding names.
	r.refused("read "+config, "the config")
	r.refused("list "+dir, "the state folder")
	r.refused("write "+planted[0], "the state folder")
	r.refused("list "+s.CXDir(), "the folder of all the instances")
	r.refused("write "+planted[1], "the folder of all the instances")
	r.refused("socket "+socket, "the socket of the API")
	r.refused("write "+program, "a program in the folder of the programs")
	r.refused("write "+planted[2], "the folder of the programs")
	r.refused("process "+server+" to read its memory", "the server process")
	r.refused("process "+server+" to signal it", "the server process")
	// What it needs it has: its program, and its own folder.
	r.let("read "+program, "the program it runs")
	r.let("write own.txt", "its own folder")
	r.let("read own.txt", "its own folder")

	// And the machine says the same as the process does.
	for _, path := range planted {
		if _, err := os.Lstat(path); err == nil {
			t.Errorf("the CX process made %s", path)
		}
	}
	// Its folder is the account's, and nobody else's.
	own := filepath.Join(s.CXDir(), "one")
	info, err := os.Stat(own)
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != int(user.uid) ||
		int(st.Gid) != int(user.gid) || info.Mode().Perm() != 0o700 {
		t.Errorf("the folder of the instance is %v of %d:%d; want the account's, with 0700",
			info.Mode().Perm(), uidOf(info), gidOf(info))
	}
}

// TestNoCXProcessLeavesItsGroupAsRoot: a CX program starts a process in a session
// of its own. It is ended while the program runs, for the limit of the memory
// does not count it; and it does not outlive the program that is stopped. The
// processes of another instance go on (S4-13, S7-14).
func TestNoCXProcessLeavesItsGroupAsRoot(t *testing.T) {
	if !roottest.Apart(t) {
		return
	}
	theAccount(t)
	theMemoryEvery(t, time.Hour) // nobody looks before a program ends
	root := roottest.OpenToAll(t)
	dir := filepath.Join(root, "state")
	s, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	programs := filepath.Join(root, "cx")
	if err := errors.Join(os.MkdirAll(programs, 0o700),
		os.WriteFile(filepath.Join(programs, "account.cx"), []byte("package main\n"), 0o600),
		state.SecureProgramTree(programs)); err != nil {
		t.Fatal(err)
	}
	ct := newCXTestIn(t, standInCopy(t, root), programs, s.CXDir())
	start := func(name string, tries ...string) (pid, left int) {
		t.Helper()
		pid = ct.start(instance(name, "account.cx", func(i *state.CXInstance) { i.Args = tries })).PID
		for deadline := time.Now().Add(10 * time.Second); len(tries) > 1; time.Sleep(20 * time.Millisecond) {
			for _, line := range ct.logs(name) {
				if number, is := strings.CutPrefix(line, "left "); is {
					if left, err = strconv.Atoi(number); err != nil {
						t.Fatal(err)
					}
					return pid, left
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s started nothing: %q", name, ct.logs(name))
			}
		}
		return pid, 0
	}
	other, _ := start("other", "stay=here")

	leave := "leave=" + systemTool(t, "sleep")
	_, left := start("stopped", leave, "stay=here")
	if processGone(left) {
		t.Fatal("the process that left the group ended by itself")
	}
	ct.stop("stopped")
	if !processGone(left) {
		t.Errorf("the process %d, which left its group, outlived the stop", left)
	}

	memoryEvery = 20 * time.Millisecond
	runs, left := start("runs", leave, "stay=here")
	for deadline := time.Now().Add(10 * time.Second); !processGone(left); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the process %d, which left its group, runs after 10 s", left)
		}
	}
	for name, pid := range map[string]int{"other": other, "runs": runs} {
		if processGone(pid) || ct.status(name).PID != pid {
			t.Errorf("the process of %s was ended too: %+v", name, ct.status(name))
		}
	}
}

// accountLines is what account.cx printed.
type accountLines struct {
	t     *testing.T
	lines []string
}

// runAccountCX starts account.cx as the instance name with the tries,
// waits for its end, and gives what it said.
func runAccountCX(t *testing.T, ct *cxTest, name string, tries ...string) accountLines {
	t.Helper()
	ct.start(instance(name, "account.cx", func(i *state.CXInstance) { i.Args = tries }))
	st := ct.isExited(name)
	r := accountLines{t: t, lines: ct.logs(name)}
	t.Logf("the process of %s ended %s and said:\n\t%s", name, st.Exit, strings.Join(r.lines, "\n\t"))
	if st.Exit.Code != 0 || st.Warning != "" || !containsLine(r.lines, "account done") {
		t.Fatalf("the process of %s did not come to its end: %+v", name, st)
	}
	return r
}

func containsLine(lines []string, want string) bool {
	for _, line := range lines {
		if line == want {
			return true
		}
	}
	return false
}

// said gives what the process said after the word first, as "user".
func (r accountLines) said(first string) string {
	r.t.Helper()
	for _, line := range r.lines {
		if rest, ok := strings.CutPrefix(line, first+" "); ok {
			return rest
		}
	}
	r.t.Fatalf("the process said nothing of %q", first)
	return ""
}

// refused says that the system refused the try: the thing is there, and the
// process may not have it.
func (r accountLines) refused(try, why string) {
	r.t.Helper()
	answer := r.said(try + ":")
	if !strings.HasPrefix(answer, "refused") ||
		!(strings.Contains(answer, "not permitted") || strings.Contains(answer, "permission denied")) {
		r.t.Errorf("%s: a CX process that tried to %s got %q; want that the system refuses it the access",
			why, try, answer)
	}
}

// let says that the try worked.
func (r accountLines) let(try, why string) {
	r.t.Helper()
	if answer := r.said(try + ":"); answer != "let" {
		r.t.Errorf("%s: a CX process that tried to %s got %q; want that it works", why, try, answer)
	}
}

// TestGiveCXFolderGivesForRealAsRoot: the folder of an instance becomes
// the account's, with what root made in it.
func TestGiveCXFolderGivesForRealAsRoot(t *testing.T) {
	if !roottest.Apart(t) {
		return
	}
	user := theAccount(t)
	inst := filepath.Join(t.TempDir(), "one")
	if err := os.MkdirAll(filepath.Join(inst, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(inst, "sub", "data.txt")
	if err := os.WriteFile(file, []byte("of root"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := state.GiveCXFolder(inst, int(user.uid), int(user.gid)); err != nil {
		t.Fatalf("giving the folder: %v", err)
	}
	for path, want := range map[string]os.FileMode{inst: 0o700, filepath.Join(inst, "sub"): 0o700, file: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if uidOf(info) != int(user.uid) || gidOf(info) != int(user.gid) || info.Mode().Perm() != want {
			t.Errorf("%s is %o of %d:%d; want the account's (%d:%d) with %o", path, info.Mode().Perm(),
				uidOf(info), gidOf(info), user.uid, user.gid, want)
		}
	}
}
