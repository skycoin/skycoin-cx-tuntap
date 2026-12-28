//go:build !android

package svc

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The account of the CX processes on Linux, as far as it can be tried without
// root: the files of the accounts are in a folder of the test, and the tools
// that change them are stood in for.

// What useradd of Ubuntu 26.04 makes of the account.
const (
	madePasswd = "tuntap-cx:x:997:996:tuntap CX:/nonexistent:/usr/sbin/nologin\n"
	madeShadow = "tuntap-cx:!:20450::::::\n"
	madeGroup  = "tuntap-cx:x:996:\n"
)

// accountsOf makes the files of the accounts hold what is given, beside what a
// machine has.
func accountsOf(t *testing.T, passwd, shadow, group string) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"passwd": "root:x:0:0:root:/root:/bin/bash\n" + passwd + "somebody:x:1000:1000::/home/somebody:/bin/bash\n",
		"shadow": "root:*:20450:0:99999:7:::\n" + shadow,
		"group":  "root:x:0:\nadm:x:4:syslog,somebody\n" + group,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldFolder, oldTool, oldHave := accountFolder, accountTool, cxUserHave
	accountFolder, cxUserHave = dir, nil
	accountTool = func(name string, _ ...string) error { return errors.New(name + " was asked") }
	t.Cleanup(func() { accountFolder, accountTool, cxUserHave = oldFolder, oldTool, oldHave })
}

func TestTheAccountIsTakenOnlyAsItIsMade(t *testing.T) {
	accountsOf(t, madePasswd, madeShadow, madeGroup)
	if user, err := ensureCXUser(); err != nil || user != (cxUser{uid: 997, gid: 996}) {
		t.Errorf("the account as it is made: %+v, %v; want 997 and 996", user, err)
	}
	for name, c := range map[string]struct{ passwd, shadow, group, says string }{
		"root":                  {passwd: strings.Replace(madePasswd, "997", "0", 1), says: "number is 0"},
		"a person":              {passwd: strings.Replace(madePasswd, "997", "1001", 1), says: "number is 1001"},
		"a shell":               {passwd: strings.Replace(madePasswd, "/usr/sbin/nologin", "/bin/bash", 1), says: "shell"},
		"no shell named":        {passwd: strings.Replace(madePasswd, "/usr/sbin/nologin", "", 1), says: "shell"},
		"a password":            {shadow: "tuntap-cx:$y$j9T$abc:20450::::::\n", says: "password"},
		"no password needed":    {shadow: "tuntap-cx::20450::::::\n", says: "password"},
		"another group":         {group: madeGroup + "sudo:x:27:somebody,tuntap-cx\n", says: "group sudo"},
		"not its own group":     {passwd: strings.Replace(madePasswd, ":996:", ":0:", 1), says: "group is the number 0"},
		"no group":              {group: "\n", says: "group"},
		"a number that is none": {passwd: strings.Replace(madePasswd, "997", "x", 1), says: "numbers"},
		"a line cut off":        {passwd: "tuntap-cx:x:997\n", says: "cannot be read"},
	} {
		pick := func(given, made string) string {
			if given == "" {
				return made
			}
			return given
		}
		accountsOf(t, pick(c.passwd, madePasswd), pick(c.shadow, madeShadow), pick(c.group, madeGroup))
		if user, err := ensureCXUser(); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %+v, %v; want an error with %q", name, user, err, c.says)
		}
	}
}

func TestTheAccountIsMadeAndTakenAway(t *testing.T) {
	accountsOf(t, "", "", "")
	var asked []string
	add := func(name, text string) {
		f, err := os.OpenFile(filepath.Join(accountFolder, name), os.O_APPEND|os.O_WRONLY, 0)
		if err == nil {
			_, err = f.WriteString(text)
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			t.Error(err)
		}
	}
	accountTool = func(name string, args ...string) error {
		asked = append(asked, name)
		if name == "useradd" {
			if args[len(args)-1] != cxUserName || !slices.Contains(args, "--system") || !slices.Contains(args, "--no-create-home") {
				t.Errorf("useradd was asked with %q", args)
			}
			add("passwd", madePasswd)
			add("shadow", madeShadow)
			add("group", madeGroup)
		}
		return nil
	}
	if user, err := ensureCXUser(); err != nil || user.uid != 997 || !slices.Equal(asked, []string{"useradd"}) {
		t.Errorf("making the account: %+v, %v, asked %q", user, err, asked)
	}
	// userdel left the group: it goes too. (The file here is not changed, so
	// both are there.)
	asked = nil
	if err := deleteCXUser(); err != nil || !slices.Equal(asked, []string{"userdel", "groupdel"}) {
		t.Errorf("taking the account away: %v, asked %q", err, asked)
	}
	accountsOf(t, "", "", "")
	if err := deleteCXUser(); err != nil {
		t.Errorf("taking an account away that is not there: %v", err)
	}
	// What the tool says is said, and no process is started then.
	oldEuid := euid
	euid = func() int { return 0 }
	t.Cleanup(func() { euid = oldEuid })
	if cred, _, err := cxCredential(); cred != nil || err == nil || !strings.Contains(err.Error(), "useradd was asked") {
		t.Errorf("with no account: %v, %v; want no credential, and why", cred, err)
	}
	// With it, the process has the account and its group alone.
	accountsOf(t, madePasswd, madeShadow, madeGroup)
	cred, note, err := cxCredential()
	if err != nil || note != "" || cred.Uid != 997 || cred.Gid != 996 || !slices.Equal(cred.Groups, []uint32{996}) {
		t.Errorf("the credential is %+v, %q, %v; want the account and its group alone", cred, note, err)
	}
}
