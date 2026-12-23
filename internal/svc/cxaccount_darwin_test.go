//go:build darwin

package svc

import (
	"errors"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The account of the CX processes (cxaccount_darwin.go), as far as it can
// be tried without root: what dscl prints is read, the number is chosen,
// and what the directory service says of the account of this machine is
// as the code reads it. Making the account is tried with root alone
// (TestTheAccountIsMadeAndTakenAwayAsRoot).

// accountNote is what a process says of its account while the server is
// not root, as the tests are: that it runs as the account of the server.
func accountNote() string {
	if os.Geteuid() != 0 {
		return cxNoRootNote
	}
	return ""
}

// dsclFake stands in for the directory service: it knows the records that
// a test gives, as dscl prints them, and keeps what it was asked.
type dsclFake struct {
	users, groups string // what "-list" prints
	records       map[string]string
	numbers       map[string]string // what "-create ... UniqueID" and "PrimaryGroupID" gave
	asked         []string
	member        string // what "-search" prints
	failAt        string // a record whose making fails
	fails         int
}

func newDsclFake() *dsclFake {
	return &dsclFake{records: map[string]string{}, numbers: map[string]string{}}
}

func (d *dsclFake) run(args ...string) (string, error) {
	d.asked = append(d.asked, strings.Join(args, " "))
	switch args[1] {
	case "-list":
		if args[2] == "/Users" {
			return d.users, nil
		}
		return d.groups, nil
	case "-read":
		if out, ok := d.records[args[2]]; ok {
			return out, nil
		}
		if n, ok := d.numbers[args[2]]; ok {
			return "PrimaryGroupID: " + n + "\nUniqueID: " + n + "\n", nil
		}
		return "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)  DS Error: -14136 (eDSRecordNotFound)\n",
			endedWith(56)
	case "-search":
		return d.member, nil
	case "-create":
		if d.failAt != "" && strings.Contains(args[2], d.failAt) {
			d.fails++
			return "", errors.New("dscl failed")
		}
		if args[3] == "UniqueID" || args[3] == "PrimaryGroupID" {
			d.numbers[args[2]] = args[4]
		}
		return "", nil
	case "-delete":
		// As dscl says it of a record that is not there (macOS 27.2,
		// 21 December 2026): not eDSRecordNotFound, as "-read" says it.
		if _, there := d.records[args[2]]; !there {
			if _, there = d.numbers[args[2]]; !there {
				return "<dscl_cmd> DS Error: -14009 (eDSUnknownNodeName)\ndelete: Invalid Path\n",
					endedWith(185)
			}
		}
		delete(d.records, args[2])
		delete(d.numbers, args[2])
		return "", nil
	}
	return "", errors.New("not asked for")
}

// theDscl makes dscl the fake, until the test ends.
func theDscl(t *testing.T, d *dsclFake) {
	t.Helper()
	old := dscl
	dscl = d.run
	t.Cleanup(func() { dscl = old })
}

// What dscl prints of the records of a machine, as it printed it on a Mac
// with the accounts of Apple's services and one of a person.
var (
	dsclUsers = "_bundled            441\n" +
		"_spotlight           400\n" +
		"mohammed             501\n" +
		"_www                 70\n" +
		"_taskgated           -2\n"
	dsclGroups = "_bundled            441\n" +
		"mohammed             501\n" +
		"staff                20\n" +
		"everyone             -2\n" +
		"_tuntap-cx           498\n"
	dsclRead = "PrimaryGroupID: 498\nUniqueID: 498\n"
)

func TestWhatDsclPrintsOfAnAccountIsRead(t *testing.T) {
	user := userOf(dsclRead)
	if user != (cxUser{uid: 498, gid: 498}) {
		t.Errorf("read %+v, want the number 498 and the group 498", user)
	}
	// In the other order, and with a line that says nothing.
	user = userOf("dscl: reading\nUniqueID:  445 \nRealName: tuntap CX\nPrimaryGroupID: 20\n")
	if user != (cxUser{uid: 445, gid: 20}) {
		t.Errorf("read %+v, want the number 445 and the group 20", user)
	}
	if user := userOf("UniqueID: nobody"); user.uid != 0 {
		t.Errorf("read %+v of what has no number", user)
	}
}

func TestTheAccountHasTheHighestFreeNumber(t *testing.T) {
	taken := map[uint32]bool{}
	numbersOf(dsclUsers, taken)
	numbersOf(dsclGroups, taken)
	for _, n := range []uint32{441, 400, 501, 70, 498, 20} {
		if !taken[n] {
			t.Errorf("%d is not read as taken", n)
		}
	}
	if taken[0] {
		t.Error("-2 was read as a number that is taken")
	}
	// 499 is taken by a group, as it is here: so 497.
	taken[499] = true
	n, err := highestFree(taken, cxUserTop)
	if err != nil || n != 497 {
		t.Errorf("the highest free number is %d, %v; want 497, nil", n, err)
	}
	taken[497] = true
	if n, _ := highestFree(taken, cxUserTop); n != 496 {
		t.Errorf("the highest free number is %d, want 496", n)
	}
	if _, err := highestFree(map[uint32]bool{}, 1); err == nil {
		t.Error("a number was found below 1")
	}
}

func TestTheAccountIsSearchedInTheDirectoryService(t *testing.T) {
	d := newDsclFake()
	d.records["/Users/"+cxUserName] = dsclRead
	theDscl(t, d)
	user, there, err := findCXUser()
	if err != nil || !there || user != (cxUser{uid: 498, gid: 498}) {
		t.Errorf("found (%+v, %v, %v), want (the account, true, nil)", user, there, err)
	}
	if want := ". -read /Users/" + cxUserName + " UniqueID PrimaryGroupID"; !slices.Equal(d.asked, []string{want}) {
		t.Errorf("asked %q, want %q", d.asked, want)
	}

	// Not there: the directory service says so, and that is no error.
	d = newDsclFake()
	theDscl(t, d)
	if _, there, err := findCXUser(); there || err != nil {
		t.Errorf("found (%v, %v), want (false, nil)", there, err)
	}
	// Any other word of the directory service is an error.
	old := dscl
	dscl = func(...string) (string, error) { return "something else went wrong", errors.New("it did") }
	t.Cleanup(func() { dscl = old })
	if _, there, err := findCXUser(); there || err == nil {
		t.Errorf("found (%v, %v), want (false, an error)", there, err)
	}
}

func TestTheAccountIsMadeWhenItIsNotThere(t *testing.T) {
	d := newDsclFake()
	d.users, d.groups = dsclUsers, dsclGroups
	delete(d.records, "/Users/"+cxUserName)
	theDscl(t, d)
	// The group of 498 is there, and 499: so the account gets 497.
	var asked []string
	old := dscl
	dscl = func(args ...string) (string, error) {
		out, err := d.run(args...)
		asked = append(asked, strings.Join(args, " "))
		if args[1] == "-create" && args[2] == "/Users/"+cxUserName && args[3] == "IsHidden" {
			d.records["/Users/"+cxUserName] = "PrimaryGroupID: 497\nUniqueID: 497\nPassword: *\nUserShell: /usr/bin/false\n"
		}
		return out, err
	}
	t.Cleanup(func() { dscl = old })
	user, err := ensureCXUser()
	if err != nil || user != (cxUser{uid: 497, gid: 497}) {
		t.Fatalf("the account is (%+v, %v), want the number 497, nil", user, err)
	}
	for _, want := range []string{
		". -create /Groups/" + cxUserName + " PrimaryGroupID 497",
		". -create /Users/" + cxUserName + " UniqueID 497",
		". -create /Users/" + cxUserName + " Password *",
		". -create /Users/" + cxUserName + " UserShell /usr/bin/false",
		". -create /Users/" + cxUserName + " NFSHomeDirectory /var/empty",
		". -create /Users/" + cxUserName + " IsHidden yes",
	} {
		if !slices.Contains(asked, want) {
			t.Errorf("not asked: %q\nasked: %q", want, asked)
		}
	}
	// The group is made before the account, which names it.
	group := slices.Index(asked, ". -create /Groups/"+cxUserName+" PrimaryGroupID 497")
	account := slices.Index(asked, ". -create /Users/"+cxUserName+" UniqueID 497")
	if group < 0 || account < 0 || group > account {
		t.Errorf("the group is asked at %d and the account at %d; the group comes first", group, account)
	}
	// A record that ends with a shell nobody can use.
	for _, asked := range asked {
		if strings.Contains(asked, "UserShell") && !strings.HasSuffix(asked, "/usr/bin/false") {
			t.Errorf("asked %q", asked)
		}
	}

	// Found now: nothing more is made.
	asked = nil
	if user, err := ensureCXUser(); err != nil || user.uid != 497 ||
		slices.ContainsFunc(asked, func(ask string) bool { return strings.Contains(ask, "-create") }) {
		t.Errorf("the account is (%+v, %v), and asked was %q; want nothing made", user, err, asked)
	}
}

// TestAnAccountThatIsNotAsMadeIsNotTaken: it would give a CX process more
// than it is to have (S7-12).
func TestAnAccountThatIsNotAsMadeIsNotTaken(t *testing.T) {
	const good = "Password: *\nPrimaryGroupID: 498\nUniqueID: 498\nUserShell: /usr/bin/false\n"
	for _, c := range []struct {
		name, account, group, member, says string
	}{
		{name: "as made", account: good},
		{name: "a shell", account: strings.Replace(good, "/usr/bin/false", "/bin/zsh", 1), says: "/bin/zsh"},
		{name: "a password", account: strings.Replace(good, "*", "********", 1), says: "password"},
		{name: "root", account: strings.Replace(good, "UniqueID: 498", "UniqueID: 0", 1), says: "number is 0"},
		{name: "a person", account: strings.Replace(good, "UniqueID: 498", "UniqueID: 501", 1), says: "501"},
		{name: "another group", account: strings.Replace(good, "GroupID: 498", "GroupID: 80", 1), says: "number 80"},
		{name: "an administrator", account: good,
			member: "admin\t\tGroupMembership = (\n    \"" + cxUserName + "\"\n)\n", says: "group admin"},
	} {
		d := newDsclFake()
		d.records["/Users/"+cxUserName] = c.account
		d.records["/Groups/"+cxUserName] = "PrimaryGroupID: 498\n"
		d.member = c.member
		theDscl(t, d)
		_, err := ensureCXUser()
		if c.says == "" && err != nil || c.says != "" && (err == nil || !strings.Contains(err.Error(), c.says)) {
			t.Errorf("%s: %v; want an error that says %q", c.name, err, c.says)
		}
	}
	// A value with a blank is on the line after its key.
	if got := valueOf("RealName:\n tuntap CX\nUserShell: /bin/sh\n", "RealName"); got != "tuntap CX" {
		t.Errorf("read %q; want the value of the line after", got)
	}
}

func TestWhatWasMadeOfTheAccountGoesWhenItCannotBeMade(t *testing.T) {
	d := newDsclFake()
	d.users, d.groups = dsclUsers, dsclGroups
	d.failAt = "/Users/" + cxUserName // the account fails; the group was made
	theDscl(t, d)
	err := makeCXUser()
	if err == nil || !strings.Contains(err.Error(), "making the account of the CX processes") {
		t.Errorf("the error is %v, want one that says what could not be made", err)
	}
	// What was made goes again: the group. Of both it is asked first
	// whether they are there, and what was not made is not asked to go.
	for _, ask := range []string{
		". -read /Users/" + cxUserName, ". -read /Groups/" + cxUserName,
		". -delete /Groups/" + cxUserName,
	} {
		if !slices.Contains(d.asked, ask) {
			t.Errorf("not asked %q; asked %q", ask, d.asked)
		}
	}
	if slices.Contains(d.asked, ". -delete /Users/"+cxUserName) {
		t.Errorf("asked to take away the account that was not made; asked %q", d.asked)
	}
	// Taking away what is not there is no error: dscl says "Invalid
	// Path" of a delete, and it is not come to.
	d = newDsclFake()
	theDscl(t, d)
	if err := deleteCXUser(); err != nil {
		t.Errorf("taking away what is not there: %v", err)
	}
	for _, ask := range d.asked {
		if strings.Contains(ask, "-delete") {
			t.Errorf("asked %q of records that are not there", ask)
		}
	}
	// What is there is taken away, and the error of a delete is said.
	d = newDsclFake()
	d.numbers["/Users/"+cxUserName] = "498"
	theDscl(t, d)
	if err := deleteCXUser(); err != nil {
		t.Errorf("taking the account away: %v", err)
	}
	if !slices.Contains(d.asked, ". -delete /Users/"+cxUserName) {
		t.Errorf("not asked to take the account away; asked %q", d.asked)
	}
	d = newDsclFake()
	d.records["/Groups/"+cxUserName] = "PrimaryGroupID: 498\n"
	theDscl(t, d)
	oldRun := dscl
	dscl = func(args ...string) (string, error) {
		if len(args) > 1 && args[1] == "-delete" {
			return "", errors.New("dscl did not take it away")
		}
		return oldRun(args...)
	}
	if err := deleteCXUser(); err == nil || !strings.Contains(err.Error(), "taking /Groups/"+cxUserName+" away") {
		t.Errorf("the error is %v, want that taking the group away went wrong", err)
	}
}

func TestNoProcessRunsAsRootWhenTheAccountCannotBeHad(t *testing.T) {
	oldEuid, oldHave := euid, cxUserHave
	t.Cleanup(func() { euid, cxUserHave = oldEuid, oldHave })
	cxUserHave = nil
	euid = func() int { return 0 } // the service
	d := newDsclFake()
	d.failAt = cxUserName
	theDscl(t, d)
	cred, note, err := cxCredential()
	if cred != nil || err == nil || note != "" {
		t.Errorf("got (%v, %q, %v), want no credential and an error", cred, note, err)
	}

	// Not root: the process runs as the server, and the note says so.
	euid = func() int { return 501 }
	cred, note, err = cxCredential()
	if cred != nil || err != nil || note != cxNoRootNote {
		t.Errorf("got (%v, %q, %v), want (nil, the note, nil)", cred, note, err)
	}
}

func TestTheCredentialHasTheAccountAlone(t *testing.T) {
	oldEuid, oldHave := euid, cxUserHave
	t.Cleanup(func() { euid, cxUserHave = oldEuid, oldHave })
	euid = func() int { return 0 }
	cxUserHave = nil
	d := newDsclFake()
	d.users, d.groups = dsclUsers, dsclGroups
	theDscl(t, d)
	cred, note, err := cxCredential()
	if err != nil || note != "" || cred == nil {
		t.Fatalf("got (%v, %q, %v), want a credential", cred, note, err)
	}
	// The group has 498 in the lists, as a run before left it: so 497.
	want := syscall.Credential{Uid: 497, Gid: 497, Groups: []uint32{497}}
	if cred.Uid != want.Uid || cred.Gid != want.Gid || !slices.Equal(cred.Groups, want.Groups) {
		t.Errorf("the credential is %+v, want %+v: the account and its group alone, and no group of root",
			*cred, want)
	}
	// The second time nothing is asked: the account is had.
	asked := len(d.asked)
	if _, _, err := cxCredential(); err != nil || len(d.asked) != asked {
		t.Errorf("asked %q (%d times, were %d), %v; want nothing more", d.asked, len(d.asked), asked, err)
	}
}

// TestWhatTheDirectoryServiceSaysOfThisMachineIsAsTheCodeReadsIt reads
// the real dscl, as any account may: the list of the numbers, and an
// account that is not there.
func TestWhatTheDirectoryServiceSaysOfThisMachineIsAsTheCodeReadsIt(t *testing.T) {
	if _, err := os.Stat(dsclTool); err != nil {
		t.Skip("this machine has no dscl")
	}
	out, err := runDscl(".", "-list", "/Users", "UniqueID")
	if err != nil {
		t.Fatal(err)
	}
	taken := map[uint32]bool{}
	numbersOf(out, taken)
	if len(taken) < 5 || !taken[0] {
		t.Errorf("read %d numbers of %d lines; want those of the machine, root among them", len(taken),
			strings.Count(out, "\n"))
	}
	for line := range strings.Lines(out) {
		if strings.Contains(line, cxUserName) && !taken[cxUserTop] {
			t.Logf("the account of the CX processes is on this machine: %q", line)
		}
	}
	// The account of the CX processes is not there, or it is as install
	// made it: a number below cxUserTop.
	user, there, err := findCXUser()
	if err != nil {
		t.Fatalf("asking for the account of the CX processes: %v", err)
	}
	if there && (user.uid == 0 || user.uid >= cxUserTop || user.gid == 0) {
		t.Errorf("the account on this machine is %+v; want a number below %d, and not root", user, cxUserTop)
	}
}
