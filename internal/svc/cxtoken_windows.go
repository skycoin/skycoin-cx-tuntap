//go:build windows

package svc

import (
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The account of a CX process (S4-01).
//
// A CX program is code from others (playbook, section 8.2), and the server
// is SYSTEM. So a process of an instance does not get the token of the
// server. It gets one that is made for it, in four steps:
//
//  1. The account. Under the service it is LOCAL SERVICE, the account of
//     Windows for a service that needs nothing: the server asks Windows
//     for a logon of it, which SYSTEM may do without a password. So the
//     token has no SID of SYSTEM and none of Administrators. No account is
//     made on the machine, and there is no password to keep.
//  2. No privileges. Every privilege is taken out but the one to pass
//     through a folder (DISABLE_MAX_PRIVILEGE). LOCAL SERVICE has the
//     privilege to impersonate, with which a process becomes SYSTEM again;
//     it is gone.
//  3. Restricted to the instance. The token is a restricted one: Windows
//     gives it an access only when its account has it and, asked a second
//     time, one of four SIDs has it too: the SID of the instance, Everyone,
//     Users, and RESTRICTED. So what LOCAL SERVICE alone may reach, as the
//     files of other services of Windows, the process does not reach. And
//     what one instance may reach, its folder and its processes, another
//     does not: each has a SID of its own.
//  4. Low integrity. The process cannot write to what is not marked for
//     it, whatever the access list says, and cannot read or change a
//     process above it. It is also what makes Windows refuse it a junction
//     to a place it cannot write.
//
// A server that is not SYSTEM, as one of a test or one started by hand,
// cannot ask for LOCAL SERVICE. Its CX processes get its own token with
// steps 2 to 4, and with Administrators switched to "deny only".
//
// What the process may reach is then: what Users and Everyone may read,
// which takes in the folder of the programs; and its own folder, which
// names the account and the SID of the instance and is marked low
// (state.GiveCXFolder). The state folder, the pipe of the API, the folder
// of the programs for writing, and the server process stay closed.

var (
	procLogonUserW            = windows.NewLazySystemDLL("advapi32.dll").NewProc("LogonUserW")
	procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")
)

const (
	// logonService and logonProviderDefault are LOGON32_LOGON_SERVICE and
	// LOGON32_PROVIDER_DEFAULT of winbase.h.
	logonService         = 5
	logonProviderDefault = 0
	// disableMaxPrivilege is DISABLE_MAX_PRIVILEGE of winnt.h: every
	// privilege is taken out of the new token but SeChangeNotifyPrivilege.
	disableMaxPrivilege = 0x1
	// lowIntegrity is the low integrity level (SECURITY_MANDATORY_LOW_RID).
	lowIntegrity = 0x1000
	// cxTokenAccess is what the server needs of the token of a CX process:
	// to read it, to change its default access list and its integrity, and
	// to give it to a process.
	cxTokenAccess = windows.TOKEN_QUERY | windows.TOKEN_DUPLICATE |
		windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_ADJUST_DEFAULT |
		windows.TOKEN_ADJUST_SESSIONID
)

// cxSIDName is the name whose SID an instance gets, before the name of the
// instance. "sc showsid tuntap-cx-<name>" prints the SID.
const cxSIDName = "tuntap-cx-"

// cxAccount is what a process of a CX instance runs as.
type cxAccount struct {
	// token is the primary token of the process.
	token windows.Token
	// user is the account of the token: LOCAL SERVICE under the service.
	user *windows.SID
	// instance is the SID of the instance. No other process has it.
	instance *windows.SID
}

// sids is who the folder of the instance is given to, as text: the
// account, which Windows asks first, and the SID of the instance, which it
// asks second.
func (a *cxAccount) sids() []string {
	return []string{a.user.String(), a.instance.String()}
}

// Close closes the token. The process that got it keeps its own.
func (a *cxAccount) Close() error {
	if a.token == 0 {
		return nil
	}
	err := a.token.Close()
	a.token = 0
	return err
}

// newCXAccount makes the token of a process of the instance name.
func newCXAccount(name string) (_ *cxAccount, err error) {
	if name == "" {
		// Without its name the process would have the SID of every other
		// that has none, and reach what is theirs.
		return nil, errors.New("a CX process without the name of its instance gets no account")
	}
	instance, err := cxInstanceSID(name)
	if err != nil {
		return nil, err
	}
	base, err := cxBaseToken()
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, base.Close()) }()

	token, err := restrictToken(base, instance)
	if err != nil {
		return nil, err
	}
	a := &cxAccount{token: token, instance: instance}
	defer func() {
		if err != nil {
			err = errors.Join(err, a.Close())
		}
	}()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("reading the account of the token of the CX process: %w", err)
	}
	if a.user, err = user.User.Sid.Copy(); err != nil {
		return nil, fmt.Errorf("copying the account of the token of the CX process: %w", err)
	}
	if err := setLowIntegrity(token); err != nil {
		return nil, err
	}
	if err := setDefaultAccess(token, a.user, instance); err != nil {
		return nil, err
	}
	if err := checkCXToken(token); err != nil {
		return nil, err
	}
	return a, nil
}

// cxInstanceSID is the SID of the instance name: the one that Windows
// gives a service of the name "tuntap-cx-<name>" (S-1-5-80 and the SHA-1
// of the name in upper case, as five numbers). There is no such service.
// The SID is only a name that Windows knows how to make, that no account
// has, and that is the same at every start: what the instance wrote in its
// folder at one start it reaches at the next.
func cxInstanceSID(name string) (*windows.SID, error) {
	units := utf16.Encode([]rune(strings.ToUpper(cxSIDName + name)))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], u)
	}
	sum := sha1.Sum(raw)
	text := "S-1-5-80"
	for i := 0; i < 5; i++ {
		text += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(sum[4*i:]))
	}
	sid, err := windows.StringToSid(text)
	if err != nil {
		return nil, fmt.Errorf("making the SID %s of the CX instance %s: %w", text, name, err)
	}
	return sid, nil
}

// isSystem says whether the server runs as SYSTEM, as the service does.
func isSystem() (bool, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, fmt.Errorf("reading the account of the server: %w", err)
	}
	return user.User.Sid.IsWellKnown(windows.WinLocalSystemSid), nil
}

// cxBaseToken is the token that the token of a CX process is made from:
// one of LOCAL SERVICE when the server is SYSTEM, and else the token of the
// server. SYSTEM never gives its own: when Windows gives no logon of LOCAL
// SERVICE, no CX process is started.
func cxBaseToken() (windows.Token, error) {
	system, err := isSystem()
	if err != nil {
		return 0, err
	}
	if system {
		base, err := logonLocalService()
		if err != nil {
			return 0, fmt.Errorf("a CX process does not run as SYSTEM, and Windows gave no "+
				"logon of LOCAL SERVICE to run it as: %w", err)
		}
		return base, nil
	}
	// The token of the server itself, and not a copy of it: Windows lets a
	// process start another with a token that was made from its own
	// without a privilege, and asks for one when it was made from a copy.
	var base windows.Token
	err = windows.OpenProcessToken(windows.CurrentProcess(), cxTokenAccess, &base)
	if err != nil {
		return 0, fmt.Errorf("opening the token of the server: %w", err)
	}
	return base, nil
}

// logonLocalService asks Windows for a logon of LOCAL SERVICE. The account
// has no password, and SYSTEM may log it on as a service.
func logonLocalService() (windows.Token, error) {
	user, err := windows.UTF16PtrFromString("LocalService")
	if err != nil {
		return 0, err
	}
	domain, err := windows.UTF16PtrFromString("NT AUTHORITY")
	if err != nil {
		return 0, err
	}
	var token windows.Token
	r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(user)),
		uintptr(unsafe.Pointer(domain)), 0, logonService, logonProviderDefault,
		uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return 0, fmt.Errorf("LogonUser: %w", e)
	}
	return token, nil
}

// restrictToken makes of base the token of a CX process: without
// privileges, with SYSTEM and Administrators for refusing only, and
// restricted to the SID of the instance and to what everybody may reach.
func restrictToken(base windows.Token, instance *windows.SID) (windows.Token, error) {
	var sids [5]*windows.SID
	for i, kind := range []windows.WELL_KNOWN_SID_TYPE{
		windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid,
		windows.WinWorldSid, windows.WinBuiltinUsersSid, windows.WinRestrictedCodeSid,
	} {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			return 0, fmt.Errorf("making a well known SID: %w", err)
		}
		sids[i] = sid
	}
	// A SID that the token does not have is passed over by Windows.
	disable := []windows.SIDAndAttributes{{Sid: sids[0]}, {Sid: sids[1]}}
	restrict := []windows.SIDAndAttributes{{Sid: instance}, {Sid: sids[2]},
		{Sid: sids[3]}, {Sid: sids[4]}}
	var token windows.Token
	r, _, e := procCreateRestrictedToken.Call(uintptr(base), disableMaxPrivilege,
		uintptr(len(disable)), uintptr(unsafe.Pointer(&disable[0])),
		0, 0,
		uintptr(len(restrict)), uintptr(unsafe.Pointer(&restrict[0])),
		uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return 0, fmt.Errorf("making the restricted token of a CX process: %w", e)
	}
	return token, nil
}

// setLowIntegrity gives token the low integrity level.
func setLowIntegrity(token windows.Token) error {
	low, err := windows.CreateWellKnownSid(windows.WinLowLabelSid)
	if err != nil {
		return fmt.Errorf("making the SID of the low integrity level: %w", err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{
		Sid: low, Attributes: windows.SE_GROUP_INTEGRITY}}
	err = windows.SetTokenInformation(token, windows.TokenIntegrityLevel,
		(*byte)(unsafe.Pointer(&label)), label.Size())
	if err != nil {
		return fmt.Errorf("giving the token of a CX process the low integrity level: %w", err)
	}
	return nil
}

// setDefaultAccess says who reaches what the process makes without saying
// who may: SYSTEM and Administrators, and the process itself. Itself is
// its account and the SID of its instance, since Windows asks both. So a
// process of another instance, which has the account and not the SID, does
// not reach it.
func setDefaultAccess(token windows.Token, user, instance *windows.SID) error {
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf(
		"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)(A;;GA;;;%s)", user, instance))
	if err != nil {
		return fmt.Errorf("making the default access list of a CX process: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("reading the default access list of a CX process: %w", err)
	}
	info := struct{ acl *windows.ACL }{dacl}
	err = windows.SetTokenInformation(token, windows.TokenDefaultDacl,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err != nil {
		return fmt.Errorf("giving the token of a CX process its default access list: %w", err)
	}
	return nil
}

// checkCXToken looks at the token before a process gets it. What was asked
// of Windows above is asked back: a token that is the one of SYSTEM, that
// is not restricted, or that is above the low level is given to nothing.
func checkCXToken(token windows.Token) error {
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("reading the account of the token of a CX process: %w", err)
	}
	if user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("the token of a CX process is one of SYSTEM: it is not used")
	}
	restricted, err := token.IsRestricted()
	if err != nil {
		return fmt.Errorf("reading whether the token of a CX process is restricted: %w", err)
	}
	if !restricted {
		return errors.New("the token of a CX process is not restricted: it is not used")
	}
	level, err := tokenIntegrity(token)
	if err != nil {
		return fmt.Errorf("reading the integrity level of the token of a CX process: %w", err)
	}
	if level > lowIntegrity {
		return fmt.Errorf("the token of a CX process has the integrity level %#x, above "+
			"the low level: it is not used", level)
	}
	return nil
}
