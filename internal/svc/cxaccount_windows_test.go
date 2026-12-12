package svc

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/skycoin/tuntap/internal/ipc"
	"github.com/skycoin/tuntap/internal/state"
)

// The account of a CX process (S4-01): the tests that it is not the one of
// the server. A process of an instance is the stand-in account.cx, which
// says what its token is, tries what the test names, and says of each try
// whether Windows let it (standInAccount).

// thePipe is the pipe of the API (package ipc).
const thePipe = `\\.\pipe\ProtectedPrefix\Administrators\tuntap`

// The SIDs of SYSTEM, LOCAL SERVICE and the Administrators group.
const (
	sidSystem       = "S-1-5-18"
	sidLocalService = "S-1-5-19"
	sidAdmins       = "S-1-5-32-544"
)

// accountReport is what account.cx printed.
type accountReport struct {
	t     *testing.T
	lines []string
}

// runAccount starts account.cx as the instance name with the tries, waits
// for its end, and gives what it said.
func runAccount(t *testing.T, ct *cxTest, name string, tries ...string) accountReport {
	t.Helper()
	ct.start(instance(name, "account.cx", func(i *state.CXInstance) { i.Args = tries }))
	st := ct.isExited(name)
	r := accountReport{t: t, lines: ct.logs(name)}
	t.Logf("the process of %s ended %s and said:\n\t%s", name, st.Exit, strings.Join(r.lines, "\n\t"))
	if st.Exit.Code != 0 || !slices.Contains(r.lines, "account done") {
		t.Fatalf("the process of %s did not come to its end: %s", name, st.Exit)
	}
	return r
}

// said gives what the process said after the word first, as "user".
func (r accountReport) said(first string) string {
	r.t.Helper()
	for _, line := range r.lines {
		if rest, ok := strings.CutPrefix(line, first+" "); ok {
			return rest
		}
	}
	r.t.Fatalf("the process said nothing of %q", first)
	return ""
}

// refused says that Windows refused the try, with "Access is denied": the
// thing is there, and the process may not have it.
func (r accountReport) refused(try, why string) {
	r.t.Helper()
	answer := r.said(try + ":")
	if !strings.HasPrefix(answer, "refused") || !strings.Contains(answer, "Access is denied") {
		r.t.Errorf("%s: a CX process that tried to %s got %q; want that Windows refuses it the access",
			why, try, answer)
	}
}

// let says that the try worked.
func (r accountReport) let(try, why string) {
	r.t.Helper()
	if answer := r.said(try + ":"); answer != "let" {
		r.t.Errorf("%s: a CX process that tried to %s got %q; want that it works", why, try, answer)
	}
}

// ownAccount is the SID of the account of the test.
func ownAccount(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

// TestACXProcessIsNotTheServer is the test of S4-01. The server is an
// administrator here, or SYSTEM, as the service is. Its CX process is
// neither: it does not read the private key or the config, does not open
// the pipe of the API, does not write the folder of the programs, and does
// not open the server process. Its token is not one of SYSTEM, and has the
// low integrity level.
func TestACXProcessIsNotTheServer(t *testing.T) {
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights: it makes a state folder")
	}
	// The state folder as the server makes it, with the key and the config.
	dir := filepath.Join(t.TempDir(), "state")
	s, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(state.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Private(); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, state.PrivateKeyFile)
	config := filepath.Join(dir, state.ConfigFile)
	// The folder of the programs as install makes it.
	programs := filepath.Join(t.TempDir(), "cx")
	if err := os.MkdirAll(programs, 0o700); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(programs, "account.cx")
	if err := os.WriteFile(program, []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := state.SecureTree(programs, programDirSDDL, programFileSDDL); err != nil {
		t.Fatal(err)
	}
	// The pipe of the API. When a server runs on this machine, its pipe is
	// there already, and is the one the process tries.
	if listener, err := ipc.Listen(); err == nil {
		t.Cleanup(func() { listener.Close() })
	} else {
		t.Logf("the test listens on no pipe of its own (%v): the one that is there is tried", err)
	}
	server := strconv.Itoa(os.Getpid())

	// The folders of the instances are in the state folder, as on a server.
	ct := newCXTestIn(t, standInProgram(t), programs, s.CXDir())
	planted := []string{
		filepath.Join(dir, "planted.txt"),
		filepath.Join(s.CXDir(), "planted.log"),
		filepath.Join(programs, "planted.cx"),
	}
	r := runAccount(t, ct, "one",
		"read="+key, "read="+config, "list="+dir, "write="+planted[0],
		"list="+s.CXDir(), "write="+planted[1],
		"pipe="+thePipe,
		"read="+program, "write="+program, "write="+planted[2],
		"process="+server,
		"write=own.txt", "read=own.txt")

	// The token.
	user := r.said("user")
	if user == sidSystem {
		t.Errorf("the CX process runs as SYSTEM")
	}
	if own := ownAccount(t); own == sidSystem && user != sidLocalService {
		t.Errorf("under SYSTEM the CX process runs as %s; want LOCAL SERVICE, %s", user, sidLocalService)
	} else if own != sidSystem && user != own {
		t.Errorf("the CX process runs as %s; want the account of the server, %s, with less", user, own)
	}
	if got := r.said("integrity"); got != "0x1000" {
		t.Errorf("the CX process has the integrity level %s; want the low one, 0x1000", got)
	}
	if got := r.said("restricted"); got != "true <nil>" {
		t.Errorf("of whether its token is restricted the CX process says %q; want that it is", got)
	}
	// The one privilege that is left lets a process pass through a folder
	// to one it may open, and nothing more.
	if got := r.said("privileges"); got != "SeChangeNotifyPrivilege" {
		t.Errorf("the CX process has the privileges %q; want SeChangeNotifyPrivilege only", got)
	}
	groups := strings.Split(r.said("groups"), ",")
	for _, sid := range []string{sidSystem, sidAdmins} {
		if slices.Contains(groups, sid) || user == sid {
			t.Errorf("the token of the CX process gives the access of %s: %q", sid, groups)
		}
	}

	// What the finding names.
	r.refused("read "+key, "the private key")
	r.refused("read "+config, "the config")
	r.refused("list "+dir, "the state folder")
	r.refused("write "+planted[0], "the state folder")
	r.refused("list "+s.CXDir(), "the folder of all the instances")
	r.refused("write "+planted[1], "the folder of all the instances")
	r.refused("pipe "+thePipe, "the pipe of the API")
	r.refused("write "+program, "a program in the folder of the programs")
	r.refused("write "+planted[2], "the folder of the programs")
	for _, how := range []string{"read its memory", "end it", "take a handle of it", "ask what it is"} {
		r.refused("process "+server+" to "+how, "the server process")
	}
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
	if text, err := os.ReadFile(program); err != nil || string(text) != "package main\n" {
		t.Errorf("the program is %q after the run (%v): the CX process changed it", text, err)
	}
	own := filepath.Join(s.CXDir(), "one", "own.txt")
	if text, err := os.ReadFile(own); err != nil || string(text) != "written by a CX process" {
		t.Errorf("the file of the CX process in its folder is %q (%v)", text, err)
	}
}

// TestOneCXInstanceDoesNotReachAnother: every instance has a SID of its
// own in its token, and its folder and its processes name that SID. So a
// program of one instance does not read or change the files of another,
// and does not open its process.
func TestOneCXInstanceDoesNotReachAnother(t *testing.T) {
	ct := newStandIn(t)
	ct.start(instance("held", "holder.cx"))
	pid := strings.TrimPrefix(ct.logHas("held", "holding "), "holding ")
	folder := filepath.Join(ct.files.dir, "held")
	file := filepath.Join(folder, "held.txt")
	planted := filepath.Join(folder, "planted.txt")

	r := runAccount(t, ct, "other",
		"read="+file, "write="+file, "write="+planted, "list="+folder, "process="+pid)
	r.refused("read "+file, "a file of another instance")
	r.refused("write "+file, "a file of another instance")
	r.refused("write "+planted, "the folder of another instance")
	r.refused("list "+folder, "the folder of another instance")
	for _, how := range []string{"read its memory", "end it", "take a handle of it", "ask what it is"} {
		r.refused("process "+pid+" to "+how, "the process of another instance")
	}
	if text, err := os.ReadFile(file); err != nil || string(text) != "of the holder" {
		t.Errorf("the file of the other instance is %q (%v)", text, err)
	}
	if _, err := os.Lstat(planted); err == nil {
		t.Errorf("a file was made in the folder of another instance")
	}
	if st := ct.status("held"); st.PID == 0 || strconv.Itoa(st.PID) != pid {
		t.Errorf("the instance that was tried is %+v; want it running as before, process %s", st, pid)
	}
}

// TestAnInstanceReachesAtAStartWhatItWroteAtTheOneBefore: the token is
// made anew at every start, and the SID of the instance is the same. What
// a run left in the folder, the next run of the same instance has.
func TestAnInstanceReachesAtAStartWhatItWroteAtTheOneBefore(t *testing.T) {
	ct := newStandIn(t)
	if err := ct.m.Add(instance("one", "account.cx", func(i *state.CXInstance) {
		i.Args = []string{"read=own.txt", "write=own.txt"}
	})); err != nil {
		t.Fatal(err)
	}
	for run := 1; run <= 2; run++ {
		if _, err := ct.m.Start("one"); err != nil {
			t.Fatalf("start %d: %v", run, err)
		}
		ct.isExited("one")
		waitFor(t, "the lines of the run", func() bool {
			return strings.Count(strings.Join(ct.logs("one"), "\n"), "account done") == run
		})
	}
	lines := ct.logs("one")
	var reads []string
	for _, line := range lines {
		if rest, ok := strings.CutPrefix(line, "read own.txt: "); ok {
			reads = append(reads, rest)
		}
	}
	if len(reads) != 2 || !strings.HasPrefix(reads[0], "refused") || reads[1] != "let" {
		t.Errorf("the two runs said of reading the file %q; want that the first finds none and "+
			"the second reads what the first wrote\n%s", reads, strings.Join(lines, "\n"))
	}
}

// TestTheSIDOfACXInstanceIsTheOneWindowsGivesItsName: the SID of an
// instance is not made up. It is the one that Windows gives a service of
// the name "tuntap-cx-<name>", which "sc showsid" prints.
func TestTheSIDOfACXInstanceIsTheOneWindowsGivesItsName(t *testing.T) {
	sidOf := regexp.MustCompile(`S-1-5-80(-[0-9]+){5}`)
	seen := map[string]string{}
	for _, name := range []string{"one", "two", "a_long-name_with-0123456789", "x"} {
		sid, err := cxInstanceSID(name)
		if err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sc.exe", "showsid", cxSIDName+name).CombinedOutput()
		if err != nil {
			t.Fatalf("sc showsid %s: %v: %s", cxSIDName+name, err, out)
		}
		if want := sidOf.FindString(string(out)); want == "" || sid.String() != want {
			t.Errorf("the instance %s has the SID %s; Windows gives the name %s: %q",
				name, sid, cxSIDName+name, strings.TrimSpace(string(out)))
		}
		if other, ok := seen[sid.String()]; ok {
			t.Errorf("the instances %s and %s have one SID, %s", other, name, sid)
		}
		seen[sid.String()] = name
	}
}

// TestATokenThatIsNotOneOfACXProcessIsNotUsed: before a process gets the
// token, the server looks at it. The token of the server itself is what a
// CX process had before S4-01, and it is refused. And an instance without
// a name gets no account: it would share a SID.
func TestATokenThatIsNotOneOfACXProcessIsNotUsed(t *testing.T) {
	var own windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &own)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if err := checkCXToken(own); err == nil {
		t.Errorf("the token of the server passed for one of a CX process")
	}
	if _, err := newCXAccount(""); err == nil {
		t.Errorf("an instance without a name got an account")
	}

	account, err := newCXAccount("one")
	if err != nil {
		t.Fatalf("making the account of an instance: %v", err)
	}
	defer account.Close()
	if err := checkCXToken(account.token); err != nil {
		t.Errorf("the token that was made is refused: %v", err)
	}
	instance, err := cxInstanceSID("one")
	if err != nil {
		t.Fatal(err)
	}
	sids := account.sids()
	if len(sids) != 2 || sids[0] == sidSystem || sids[0] == sidAdmins || sids[1] != instance.String() {
		t.Errorf("the folder of the instance is given to %q; want its account and its SID, %s",
			sids, instance)
	}
}
