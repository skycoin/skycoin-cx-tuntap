//go:build windows

package svc

import (
	"errors"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// tuntap-gui runs as administrator. A program that it starts gets the
// administrator's token, and the desktop's file manager is the user's to
// change: it loads what the user put in the folder of the shell extensions,
// as any program of the user could. Any program of the user could so run as
// administrator (S5-05).
//
// So a process that runs as administrator never starts the file manager
// itself. It takes a copy of the token of the desktop's shell (Explorer),
// which is the user's token without the administrator rights, and starts
// Explorer with it (openFolder). This is the way of Aaron Margosis's "How do
// I start a program as the desktop user from an elevated app?" (MSDN),
// which Chromium follows (base/win/elevation_util.cc).
//
// When that cannot be done, openFolder fails, and tuntap-gui says so. It
// never falls back to a start of its own. It cannot be done when there is
// no shell, when the shell runs as administrator too (UAC off) or above
// medium integrity, when the shell belongs to another account than
// tuntap-gui (an administrator who typed a password on another user's
// desktop: that user's programs would get the session), or when the
// Secondary Logon service is off.

// CreateProcessWithTokenW is not in golang.org/x/sys. advapi32.dll is a
// system DLL and is loaded from System32 only.
var procCreateProcessWithTokenW = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithTokenW")

// mediumIntegrity is SECURITY_MANDATORY_MEDIUM_RID: the integrity level of
// the user's programs. An elevated program has 0x3000.
const mediumIntegrity = 0x2000

// The steps of openFolder. Tests replace them.
var (
	processElevated = func() (bool, error) { return tokenElevated(windows.GetCurrentProcessToken()) }
	startOwn        = startWithOwnToken
	openAsShellUser = openAsShellUserProgram
)

// openFolder opens folder in the desktop's file manager, Explorer. From a
// process without administrator rights Explorer is started as it is; from
// one with them, only with the rights of the desktop's user.
func openFolder(folder string) (err error) {
	explorer, err := windowsProgram("explorer.exe")
	if err != nil {
		return err
	}
	elevated, err := processElevated()
	if err == nil && !elevated {
		// A process without administrator rights has none to pass on.
		return startOwn(explorer, folder)
	}
	// Elevated, or not known: Explorer gets the rights of the desktop's
	// user, or does not open.
	if uerr := openAsShellUser(explorer, folder); uerr != nil {
		if err != nil {
			uerr = errors.Join(fmt.Errorf("reading the elevation of tuntap-gui: %w", err), uerr)
		}
		return fmt.Errorf("opening the folder without administrator rights: %w", uerr)
	}
	return nil
}

// windowsProgram is name in the folder of Windows itself, where Explorer
// is, and nowhere else.
func windowsProgram(name string) (string, error) {
	winDir, err := windows.GetWindowsDirectory()
	if err != nil || winDir == "" {
		if err == nil {
			err = errors.New("the path is empty")
		}
		return "", fmt.Errorf("finding the folder of Windows: %w", err)
	}
	return filepath.Join(winDir, name), nil
}

// startWithOwnToken starts app with args, with the rights of this process.
// Nothing waits for the program: it is the user's to end. A goroutine waits
// for it only to let go of what Start kept; it ends with the program, or
// with tuntap-gui (rule C3).
func startWithOwnToken(app string, args ...string) error {
	cmd := exec.Command(app, args...)
	cmd.Dir = filepath.Dir(app)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting %s: %w", app, err)
	}
	go func() {
		err := cmd.Wait()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			log.Printf("waiting for %s, which was started: %v", app, err)
		}
	}()
	return nil
}

// openAsShellUserProgram starts app with args as the desktop's user, with a
// copy of the token of the desktop's shell.
func openAsShellUserProgram(app string, args ...string) (err error) {
	token, err := shellUserToken()
	if err != nil {
		return err
	}
	defer func() { err = closeError(err, "the token of the desktop's user", token.Close()) }()

	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return fmt.Errorf("finding the system folder: %w", err)
	}
	line := windows.EscapeArg(app)
	for _, arg := range args {
		line += " " + windows.EscapeArg(arg)
	}
	return startWithToken(token, app, line, dir)
}

// shellUserToken returns a primary token copied from the process of the
// desktop's shell, after checkShellToken has accepted it.
func shellUserToken() (token windows.Token, err error) {
	// Runs last: a token that is not returned is closed.
	defer func() {
		if err != nil && token != 0 {
			err = closeError(err, "the token of the desktop's user", token.Close())
			token = 0
		}
	}()

	shell := windows.GetShellWindow()
	if shell == 0 {
		return 0, errors.New("there is no desktop shell (Explorer) in this session")
	}
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(shell, &pid); err != nil {
		return 0, fmt.Errorf("finding the process of the desktop shell: %w", err)
	}
	if pid == 0 {
		return 0, errors.New("finding the process of the desktop shell: Windows gave no process")
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, fmt.Errorf("opening the process of the desktop shell: %w", err)
	}
	defer func() { err = closeError(err, "the process of the desktop shell", windows.CloseHandle(proc)) }()

	var shellToken windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_DUPLICATE, &shellToken); err != nil {
		return 0, fmt.Errorf("opening the token of the desktop shell: %w", err)
	}
	defer func() { err = closeError(err, "the token of the desktop shell", shellToken.Close()) }()

	const access = windows.TOKEN_QUERY | windows.TOKEN_DUPLICATE |
		windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_ADJUST_DEFAULT |
		windows.TOKEN_ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(shellToken, access, nil,
		windows.SecurityImpersonation, windows.TokenPrimary, &token); err != nil {
		return 0, fmt.Errorf("copying the token of the desktop shell: %w", err)
	}
	facts, err := readShellFacts(token)
	if err != nil {
		return token, err
	}
	return token, checkShellToken(facts)
}

// shellFacts is what checkShellToken needs to know of the shell's token.
type shellFacts struct {
	elevated  bool
	integrity uint32
	sameUser  bool // the shell runs as the account of this process
}

// readShellFacts reads the shell facts of token. An error means that the
// token is not used: the checks fail closed.
func readShellFacts(token windows.Token) (shellFacts, error) {
	var f shellFacts
	var err error
	if f.elevated, err = tokenElevated(token); err != nil {
		return f, fmt.Errorf("reading the elevation of the desktop shell: %w", err)
	}
	if f.integrity, err = tokenIntegrity(token); err != nil {
		return f, fmt.Errorf("reading the integrity level of the desktop shell: %w", err)
	}
	shellUser, err := token.GetTokenUser()
	if err != nil {
		return f, fmt.Errorf("reading the account of the desktop shell: %w", err)
	}
	ownUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return f, fmt.Errorf("reading the account of tuntap-gui: %w", err)
	}
	f.sameUser = windows.EqualSid(shellUser.User.Sid, ownUser.User.Sid)
	return f, nil
}

// checkShellToken says whether the browser may get the shell's token: not
// elevated, at most medium integrity, and of the same account as
// tuntap-gui.
func checkShellToken(f shellFacts) error {
	switch {
	case f.elevated || f.integrity > mediumIntegrity:
		return fmt.Errorf("the desktop shell runs as administrator too "+
			"(integrity 0x%x; is UAC off?)", f.integrity)
	case !f.sameUser:
		return errors.New("the desktop belongs to another account than " +
			"tuntap-gui; that account's programs would get the session")
	}
	return nil
}

// tokenElevated reports whether token is elevated, or the error of asking.
// golang.org/x/sys's Token.IsElevated says false when it cannot ask.
func tokenElevated(token windows.Token) (bool, error) {
	var elevation uint32
	var n uint32
	if err := windows.GetTokenInformation(token, windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevation)), uint32(unsafe.Sizeof(elevation)), &n); err != nil {
		return false, err
	}
	return elevation != 0, nil
}

// tokenIntegrity is the integrity level of token: 0x2000 is medium,
// 0x3000 high (elevated).
func tokenIntegrity(token windows.Token) (uint32, error) {
	var n uint32
	err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &n)
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		if err == nil {
			err = errors.New("no size was given for the integrity label")
		}
		return 0, err
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], n, &n); err != nil {
		return 0, err
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	sid := label.Label.Sid
	count := uint32(sid.SubAuthorityCount())
	if count == 0 {
		return 0, errors.New("the integrity label has no level")
	}
	return sid.SubAuthority(count - 1), nil
}

// startWithToken starts app with cmdLine as the user of token, in dir, with
// that user's environment, and does not wait for it. Once the process has
// started, an error of closing its handles is logged, not returned: the
// browser opens all the same.
func startWithToken(token windows.Token, app, cmdLine, dir string) error {
	if err := procCreateProcessWithTokenW.Find(); err != nil {
		return fmt.Errorf("finding CreateProcessWithTokenW: %w", err)
	}
	appPtr, err := windows.UTF16PtrFromString(app)
	if err != nil {
		return fmt.Errorf("starting %s: %w", app, err)
	}
	// The command line must be writable memory.
	cmd, err := windows.UTF16FromString(cmdLine)
	if err != nil {
		return fmt.Errorf("starting %s: %w", app, err)
	}
	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("starting %s: %w", app, err)
	}
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	ok, _, callErr := procCreateProcessWithTokenW.Call(
		uintptr(token),
		0, // no logon flags: the user is logged on, with the profile loaded
		uintptr(unsafe.Pointer(appPtr)),
		uintptr(unsafe.Pointer(&cmd[0])),
		0, // no creation flags
		0, // the environment of the token's user, not this process's
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if ok == 0 {
		return fmt.Errorf("starting %s as the desktop's user (CreateProcessWithTokenW, "+
			"which needs the Secondary Logon service): %w", app, callErr)
	}
	if err := windows.CloseHandle(pi.Thread); err != nil {
		log.Printf("closing the thread of %s: %v", app, err)
	}
	if err := windows.CloseHandle(pi.Process); err != nil {
		log.Printf("closing the process of %s: %v", app, err)
	}
	return nil
}
