//go:build darwin

package svc

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The tests of the account of the CX processes that need root, as the
// service has it: the account is made for real, and a process is started
// under it. They run when TUNTAP_SERVICE_TEST is set and the test is root:
//
//	export TUNTAP_SERVICE_TEST=1
//	sudo -E go test ./internal/svc/ -run AsRoot -v
//
// They change nothing that stays: an account that was not there is taken
// away at the end, and one that was there (a machine with the service on
// it) is left as it is, and not made anew.

// onlyAsRoot skips the test unless it is asked for and runs as root.
func onlyAsRoot(t *testing.T) {
	t.Helper()
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it changes what " +
			"is on this machine while it runs")
	}
	if os.Geteuid() != 0 {
		t.Skip("it needs root")
	}
}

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

// openToAll makes a folder of the test that every account may pass
// through and read, as the folders of the system are: under /private/tmp,
// by root, and no other account can put anything in it. It goes when the
// test ends.
func openToAll(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("/private/tmp", "tuntap-as-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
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

// TestTheAccountIsMadeAndTakenAwayAsRoot: what the directory service says
// of the account is as it is made.
func TestTheAccountIsMadeAndTakenAwayAsRoot(t *testing.T) {
	onlyAsRoot(t)
	withoutTheAccount(t)
	user, err := ensureCXUser()
	if err != nil {
		t.Fatalf("making the account: %v", err)
	}
	if user.uid == 0 || user.gid == 0 || user.uid >= cxUserTop || user.gid >= cxUserTop {
		t.Errorf("the account is %+v; want a number below %d, and not root", user, cxUserTop)
	}
	account := "/Users/" + cxUserName
	for _, read := range []struct{ key, want string }{
		{"UserShell", "/usr/bin/false"},
		{"NFSHomeDirectory", "/var/empty"},
		{"RealName", cxUserReal},
		{"UniqueID", strconv.FormatUint(uint64(user.uid), 10)},
		{"PrimaryGroupID", strconv.FormatUint(uint64(user.gid), 10)},
	} {
		out, err := runDscl(".", "-read", account, read.key)
		if err != nil {
			t.Errorf("reading %s of the account: %v: %s", read.key, err, out)
			continue
		}
		if !strings.Contains(out, read.want) {
			t.Errorf("the account has %q; want %q", strings.TrimSpace(out), read.want)
		}
	}
	// Hidden, and nobody can sign in with it: it has no password.
	out, err := runDscl(".", "-read", account, "IsHidden")
	if err != nil || !strings.Contains(out, "Yes") {
		t.Errorf("of whether the account is hidden the directory service says %q, %v; want Yes", out, err)
	}
	out, err = runDscl(".", "-read", account, "Password")
	if err != nil || !strings.Contains(out, "*") {
		t.Errorf("the password of the account is %q, %v; want * (none)", strings.TrimSpace(out), err)
	}

	// Asked again, it is found and nothing more is made.
	again, err := ensureCXUser()
	if err != nil || again != user {
		t.Errorf("the account is %+v, %v; want %+v", again, err, user)
	}
	// And taken away.
	if err := deleteCXUser(); err != nil {
		t.Errorf("taking the account away: %v", err)
	}
	if _, there, err := findCXUser(); err != nil || there {
		t.Errorf("the account is still there (%v, %v)", there, err)
	}
}

// TestACXProcessIsNotTheServerAsRoot is the test of S4-01 on macOS. The
// server is root here, as the service is. Its CX process is not: it does
// not read the config, does not open the socket of the API, does not write
// the folder of the programs, and does not reach the server process.
func TestACXProcessIsNotTheServerAsRoot(t *testing.T) {
	onlyAsRoot(t)
	user := theAccount(t)
	// The folders of the server, under a folder that every account may
	// pass through, as the folders of the system are: the account must
	// come to its program and to its folder.
	root := openToAll(t)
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

// refused says that macOS refused the try: the thing is there, and the
// process may not have it.
func (r accountLines) refused(try, why string) {
	r.t.Helper()
	answer := r.said(try + ":")
	if !strings.HasPrefix(answer, "refused") ||
		!(strings.Contains(answer, "not permitted") || strings.Contains(answer, "permission denied")) {
		r.t.Errorf("%s: a CX process that tried to %s got %q; want that macOS refuses it the access",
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
	onlyAsRoot(t)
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
