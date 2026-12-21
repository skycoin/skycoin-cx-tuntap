package svc

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What a process is on Windows, for the tests of the processes.

var procIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")

// accountNote is what a process says of its account while the server is
// not root, as the tests are: nothing on Windows, where every server makes
// a token for its processes.
func accountNote() string { return "" }

// currentProcessInJob reports whether the current process is already in a
// Windows job object.
func currentProcessInJob() bool {
	var inJob int32
	r1, _, _ := procIsProcessInJob.Call(uintptr(windows.CurrentProcess()), 0,
		uintptr(unsafe.Pointer(&inJob)))
	return r1 != 0 && inJob != 0
}

// killFromOutside ends the process as another program could.
func killFromOutside(t testing.TB, pid int) {
	t.Helper()
	process, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		t.Fatalf("opening process %d from outside: %v", pid, err)
	}
	defer windows.CloseHandle(process)
	if err := windows.TerminateProcess(process, 1); err != nil {
		t.Fatalf("ending process %d from outside: %v", pid, err)
	}
}

// processAlive says whether there is a process with the pid that did not
// end.
func processAlive(pid int) bool {
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(process)
	return !ended(process)
}

// processGone says whether no process with the pid is there any more, or
// it ended.
func processGone(pid int) bool {
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return true // there is no such process
	}
	defer windows.CloseHandle(process)
	return ended(process)
}

// ended says whether the process ended, from its handle.
func ended(process windows.Handle) bool {
	state, err := windows.WaitForSingleObject(process, 0)
	return err == nil && state == windows.WAIT_OBJECT_0
}

// TestProcessIsInItsJobAtItsFirstInstructionAndStartsAGrandchild verifies
// R4-01 / S4-02: the server job is established before launch, the child is
// already inside its per-instance job at its first instruction, and both
// child and grandchild die when the instance stops.
func TestProcessIsInItsJobAtItsFirstInstructionAndStartsAGrandchild(t *testing.T) {
	ct := newStandIn(t)
	st := ct.start(instance("jobcheck", "jobcheck.cx"))
	pid := st.PID
	if st.Warning != "" {
		t.Fatalf("the instance reported a warning: %q", st.Warning)
	}
	if line := ct.logHas("jobcheck", "injob "); line != "injob true" {
		t.Errorf("the child reported %q, want %q", line, "injob true")
	}
	child := thePIDOf(t, ct.logHas("jobcheck", "child "))
	if child == pid || !processAlive(child) {
		t.Fatalf("the grandchild %d is not alive (parent %d)", child, pid)
	}
	ct.stop("jobcheck")
	noProcessLeft(t, pid, child)
}

// TestFailedJobAssignmentLeavesNoProcess verifies R4-01 / S4-02: when
// assigning the suspended child to its per-instance job fails, Start
// returns an error, terminates the suspended child so no process runs
// outside a job, and leaves no output from it.
func TestFailedJobAssignmentLeavesNoProcess(t *testing.T) {
	ct := newStandIn(t)
	// Ensure server job is already set up so only the per-instance
	// assignment fails below.
	if err := ensureServerJob(); err != nil {
		t.Fatalf("ensureServerJob: %v", err)
	}

	injected := errors.New("injected job assignment failure")
	var capturedPID int
	orig := assignProcessToJob
	assignProcessToJob = func(job windows.Handle, process windows.Handle) error {
		if id, err := windows.GetProcessId(process); err == nil {
			capturedPID = int(id)
		}
		return injected
	}
	t.Cleanup(func() { assignProcessToJob = orig })

	if err := ct.m.Add(instance("nojob", "hello.cx")); err != nil {
		t.Fatal(err)
	}
	_, err := ct.m.Start("nojob")
	if !errors.Is(err, injected) {
		t.Fatalf("Start gave %v, want %v", err, injected)
	}
	if capturedPID == 0 {
		t.Fatal("expected a suspended child PID to be handed to assignProcessToJob")
	}
	noProcessLeft(t, capturedPID)
	if st := ct.status("nojob"); st.State != cxmgr.StateStopped || st.PID != 0 {
		t.Errorf("instance status is %+v, want stopped with no PID", st)
	}
	if log := ct.logs("nojob"); len(log) != 0 {
		t.Errorf("the suspended child wrote to the log before failing: %q", log)
	}
}

// TestFailedServerJobIsNotCachedAndStartsNoChild verifies R4-01 / S4-02:
// if establishing the server-wide job fails, Start fails before launching
// any child and does not cache the failure.
func TestFailedServerJobIsNotCachedAndStartsNoChild(t *testing.T) {
	ct := newStandIn(t)

	serverJobMu.Lock()
	wasReady := serverJobReady
	serverJobReady = false
	serverJobMu.Unlock()
	t.Cleanup(func() {
		serverJobMu.Lock()
		serverJobReady = wasReady
		serverJobMu.Unlock()
	})

	injected := errors.New("injected server job failure")
	orig := assignProcessToJob
	assignProcessToJob = func(job windows.Handle, process windows.Handle) error {
		if process == windows.CurrentProcess() {
			return injected
		}
		return orig(job, process)
	}
	t.Cleanup(func() { assignProcessToJob = orig })

	if err := ct.m.Add(instance("srvjob", "hello.cx")); err != nil {
		t.Fatal(err)
	}
	_, err := ct.m.Start("srvjob")
	if err == nil || !strings.Contains(err.Error(), injected.Error()) {
		t.Fatalf("Start gave %v, want %v", err, injected)
	}

	// Restore assignment and verify the previous failure was not cached.
	assignProcessToJob = orig
	st := ct.start(instance("srvjob", "hello.cx"))
	if st.State != cxmgr.StateRunning || st.PID == 0 {
		t.Fatalf("Start after recovery gave %+v, want running", st)
	}
	ct.isExited("srvjob")
}

// standInAccount is account.cx: the process says what its token is, and
// tries what its arguments name. Each argument is "what=where":
//
//	read=<file>      read the file
//	write=<file>     make the file, and write in it
//	list=<folder>    read the names in the folder
//	pipe=<name>      open the named pipe
//	process=<pid>    open the process, to read its memory, to end it, to
//	                 take a handle of it, and to ask what it is
//	dial=<address>   make a connection of TCP
//	run=<program>    start the program, and wait for it
//
// It prints a line for each: "<what> <where>: let" or "<what> <where>:
// refused: <why>". The test reads the lines from the log of the instance.
func standInAccount(tries []string) int {
	token := windows.GetCurrentProcessToken()
	if user, err := token.GetTokenUser(); err != nil {
		fmt.Println("user: " + err.Error())
	} else {
		fmt.Println("user " + user.User.Sid.String())
	}
	if level, err := tokenIntegrity(token); err != nil {
		fmt.Println("integrity: " + err.Error())
	} else {
		fmt.Printf("integrity %#x\n", level)
	}
	restricted, err := token.IsRestricted()
	fmt.Printf("restricted %v %v\n", restricted, err)
	fmt.Println("privileges " + strings.Join(tokenPrivileges(token), ","))
	fmt.Println("groups " + strings.Join(enabledGroups(token), ","))
	say := func(what, where string, err error) {
		if err != nil {
			fmt.Printf("%s %s: refused: %v\n", what, where, err)
			return
		}
		fmt.Printf("%s %s: let\n", what, where)
	}
	for _, try := range tries {
		what, where, _ := strings.Cut(try, "=")
		switch what {
		case "read":
			_, err := os.ReadFile(where)
			say(what, where, err)
		case "write":
			say(what, where, os.WriteFile(where, []byte("written by a CX process"), 0o600))
		case "list":
			_, err := os.ReadDir(where)
			say(what, where, err)
		case "pipe":
			name, err := windows.UTF16PtrFromString(where)
			if err == nil {
				var h windows.Handle
				h, err = windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
					0, nil, windows.OPEN_EXISTING, 0, 0)
				if err == nil {
					windows.CloseHandle(h)
				}
			}
			say(what, where, err)
		case "process":
			pid, err := strconv.Atoi(where)
			if err != nil {
				say(what, where, err)
				break
			}
			for _, access := range []struct {
				name string
				mask uint32
			}{
				{"read its memory", windows.PROCESS_VM_READ},
				{"end it", windows.PROCESS_TERMINATE},
				{"take a handle of it", windows.PROCESS_DUP_HANDLE},
				{"ask what it is", windows.PROCESS_QUERY_LIMITED_INFORMATION},
			} {
				h, err := windows.OpenProcess(access.mask, false, uint32(pid))
				if err == nil {
					windows.CloseHandle(h)
				}
				say(what, where+" to "+access.name, err)
			}
		case "dial":
			conn, err := net.DialTimeout("tcp", where, 5*time.Second)
			if err == nil {
				conn.Close()
			}
			say(what, where, err)
		case "run":
			out, err := exec.Command(where, "/c", "echo", "ran").CombinedOutput()
			if err == nil && !strings.Contains(string(out), "ran") {
				err = fmt.Errorf("it printed %q", out)
			}
			say(what, where, err)
		default:
			fmt.Println("account.cx knows no " + what)
			return 6
		}
	}
	fmt.Println("account done")
	return 0
}

// tokenPrivileges is the names of the privileges that token has, enabled
// or not.
func tokenPrivileges(token windows.Token) []string {
	var n uint32
	windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &n)
	if n == 0 {
		return []string{"(not read)"}
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return []string{"(not read: " + err.Error() + ")"}
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	names := []string{}
	for _, p := range privileges.AllPrivileges() {
		name := make([]uint16, 128)
		size := uint32(len(name))
		luid := p.Luid
		if err := lookupPrivilegeName(&luid, &name[0], &size); err != nil {
			names = append(names, fmt.Sprintf("(%d)", p.Luid.LowPart))
			continue
		}
		names = append(names, windows.UTF16ToString(name[:size]))
	}
	return names
}

var procLookupPrivilegeNameW = windows.NewLazySystemDLL("advapi32.dll").NewProc("LookupPrivilegeNameW")

func lookupPrivilegeName(luid *windows.LUID, name *uint16, size *uint32) error {
	r, _, e := procLookupPrivilegeNameW.Call(0, uintptr(unsafe.Pointer(luid)),
		uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(size)))
	if r == 0 {
		return e
	}
	return nil
}

// enabledGroups is the SIDs of the groups of token that give an access:
// not those that are there to refuse one only.
func enabledGroups(token windows.Token) []string {
	groups, err := token.GetTokenGroups()
	if err != nil {
		return []string{"(not read: " + err.Error() + ")"}
	}
	sids := []string{}
	for _, g := range groups.AllGroups() {
		if g.Attributes&windows.SE_GROUP_ENABLED != 0 && g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			sids = append(sids, g.Sid.String())
		}
	}
	return sids
}

// The test binary where a CX process can start it.
//
// A CX process is not the account of the test (S4-01): what only that
// account reaches, as the folder where "go test" builds the binary, it
// does not reach. The server starts the binary from anywhere, since
// Windows opens the file of a new process as the one that starts it. A
// stand-in that starts the binary again itself (tree.cx, spawner.cx,
// jobcheck.cx) does it as the CX process. So the binary is copied once to
// a folder that Users may read and run, as the folder of the programs of
// an installation is, and that copy stands in for cx.
var standInCopy = sync.OnceValues(func() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "tuntap-cx-stand-in-")
	if err != nil {
		return "", err
	}
	standInDir = dir
	if err := letUsersRead(dir); err != nil {
		return "", err
	}
	from, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer from.Close()
	// The file gets the access of the folder when it is made in it.
	path := filepath.Join(dir, filepath.Base(exe))
	to, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(to, from); err != nil {
		return "", errors.Join(err, to.Close())
	}
	return path, to.Close()
})

// standInDir is the folder of the copy, when one was made.
var standInDir string

// standInProgram is the copy of the test binary that stands in for cx.
func standInProgram(t testing.TB) string {
	t.Helper()
	path, err := standInCopy()
	if err != nil {
		t.Fatalf("copying the test binary to where a CX process can start it: %v", err)
	}
	return path
}

// removeStandIn removes the copy of the test binary, after the tests.
func removeStandIn() error {
	if standInDir == "" {
		return nil
	}
	return os.RemoveAll(standInDir)
}

// letUsersRead adds to the access list of the folder dir that Users may
// read and run what is in it, and what is made in it later.
func letUsersRead(dir string) error {
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	found, _, err := sd.DACL()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ | windows.GENERIC_EXECUTE,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(users),
		},
	}}, found)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// programsFor is a folder with the programs of the folder programs that cx
// can read as a CX process: one that Users may read, as the folder of the
// programs of an installation is. The folder of the repository may be one
// that only the account of the test reaches.
func programsFor(t testing.TB, programs string) string {
	t.Helper()
	dir := t.TempDir()
	if err := letUsersRead(dir); err != nil {
		t.Fatalf("letting Users read the folder of the programs: %v", err)
	}
	entries, err := os.ReadDir(programs)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		text, err := os.ReadFile(filepath.Join(programs, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, entry.Name()), text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// closedAsOnAServer gives the folder and what is in it the protection that
// everything in the state folder of a server has: SYSTEM and
// Administrators, and nobody else. It is what a folder of an instance is
// before the first start, and what one from before S4-01 is. Only an
// administrator can make it so.
func closedAsOnAServer(t testing.TB, folder string) {
	t.Helper()
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights: it closes a folder as the state folder is closed")
	}
	const (
		dir  = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
		file = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
	)
	if err := state.SecureTree(folder, dir, file); err != nil {
		t.Fatalf("closing %s: %v", folder, err)
	}
}
