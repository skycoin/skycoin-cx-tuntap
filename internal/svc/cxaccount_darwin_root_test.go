//go:build darwin

package svc

import (
	"strconv"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
)

// The tests of the account of the CX processes that need root, as the
// service has it (roottest): the account is made for real, and a process
// is started under it.
//
// They change nothing that stays: an account that was not there is taken
// away at the end, and one that was there (a machine with the service on
// it) is left as it is, and not made anew.

// TestTheAccountIsMadeAndTakenAwayAsRoot: what the directory service says
// of the account is as it is made.
func TestTheAccountIsMadeAndTakenAwayAsRoot(t *testing.T) {
	roottest.Asked(t)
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
	// Hidden, and nobody can sign in with it: it has no password. Of
	// IsHidden dscl says "yes" as it was given, and names the attribute as
	// one native to the system: "dsAttrTypeNative:IsHidden: yes" (macOS
	// 27.2, 21 December 2026).
	out, err := runDscl(".", "-read", account, "IsHidden")
	if hidden := strings.Contains(strings.ToLower(out), "ishidden: yes"); err != nil || !hidden {
		t.Errorf("of whether the account is hidden the directory service says %q, %v; want yes", out, err)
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
