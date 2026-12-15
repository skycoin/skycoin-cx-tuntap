//go:build windows

package svc

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/skycoin/skycoin-cx-tuntap/internal/device"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/wintuntest"
)

// writeMask has every bit with which a file or a folder can be changed,
// replaced or removed.
const writeMask = uint32(0x2|0x4|0x10000|0x40000|0x80000) | windows.GENERIC_WRITE | windows.GENERIC_ALL

// TestProgramSDDLGivesUsersNoWrite checks the protection of the program
// folder: normal users can read and run, and nothing more. This needs no
// rights.
func TestProgramSDDLGivesUsersNoWrite(t *testing.T) {
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, sddl := range []string{programDirSDDL, programFileSDDL} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatalf("%s: %v", sddl, err)
		}
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil || dacl.AceCount != 3 {
			t.Fatalf("%s: the access list has %v entries (%v), want 3", sddl, dacl, err)
		}
		foundUsers := false
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatal(err)
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.Equals(users) {
				continue
			}
			foundUsers = true
			if uint32(ace.Mask)&writeMask != 0 {
				t.Errorf("%s: normal users get %#x, which lets them change the program files", sddl, ace.Mask)
			}
			if uint32(ace.Mask)&windows.GENERIC_READ == 0 || uint32(ace.Mask)&windows.GENERIC_EXECUTE == 0 {
				t.Errorf("%s: normal users get %#x; they must be able to read and run the CLI", sddl, ace.Mask)
			}
		}
		if !foundUsers {
			t.Errorf("%s: there is no entry for normal users", sddl)
		}
	}
}

// TestProtectProgramFolderRefusesWhatOthersCanChange: a program that lies
// where a normal user can change it must not run as SYSTEM. This needs no
// rights: the folder is refused before anything is changed.
func TestProtectProgramFolderRefusesWhatOthersCanChange(t *testing.T) {
	for _, exe := range []string{
		filepath.Join(os.TempDir(), "tuntap", "tuntap.exe"),
		filepath.Join(os.Getenv("USERPROFILE"), "Downloads", "tuntap", "tuntap.exe"),
	} {
		err := protectProgramFolder(exe)
		if !errors.Is(err, ErrNotInProgramFolder) {
			t.Errorf("%s: got %v, want %v", exe, err, ErrNotInProgramFolder)
		}
		if err != nil && !strings.Contains(err.Error(), ProgramFolder) {
			t.Errorf("%s: the error does not say where the files must be: %v", exe, err)
		}
	}
}

func TestExitCode(t *testing.T) {
	if code := exitCode(nil); code != 0 {
		t.Errorf("without an error the exit code is %d", code)
	}
	if code := exitCode(errors.New("failed")); code != 1 {
		t.Errorf("with an error the exit code is %d", code)
	}
}

// TestEventSourceKnown: a source that nothing registered is not known.
// This needs no rights: it only reads the registry.
func TestEventSourceKnown(t *testing.T) {
	name := "tuntap-" + filepath.Base(t.TempDir()) // a name nothing has
	known, err := eventSourceKnown(name)
	if err != nil {
		t.Fatal(err)
	}
	if known {
		t.Errorf("the event log says it knows the source %q", name)
	}
}

// TestReportWithoutTheEventLog: a message that the event log cannot
// take is not lost. It goes to the standard logger (rule C4).
func TestReportWithoutTheEventLog(t *testing.T) {
	var buf bytes.Buffer
	oldWriter := log.Default().Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(oldWriter)

	(&handler{}).report(eventlog.Error, eventError, "the message")
	if !strings.Contains(buf.String(), "the message") {
		t.Errorf("the message was dropped; the logger got %q", buf.String())
	}
}

// TestCloseErrorAddsTheErrorOfTheClose: a deferred close must not drop
// its error, and must not hide the error of the function (rule C4).
func TestCloseErrorAddsTheErrorOfTheClose(t *testing.T) {
	cerr := errors.New("the close failed")
	ferr := errors.New("the function failed")
	if err := closeError(nil, "the service", nil); err != nil {
		t.Errorf("without errors closeError gives %v", err)
	}
	if err := closeError(ferr, "the service", nil); !errors.Is(err, ferr) {
		t.Errorf("closeError gives %v, want the error of the function", err)
	}
	err := closeError(ferr, "the service", cerr)
	if !errors.Is(err, ferr) || !errors.Is(err, cerr) ||
		!strings.Contains(err.Error(), "closing the service") {
		t.Errorf("closeError gives %v; it must name both errors", err)
	}
	if err := closeError(nil, "the service", cerr); !errors.Is(err, cerr) {
		t.Errorf("closeError gives %v, want the error of the close", err)
	}
}

// TestStateName says a state in words for every state that exists.
func TestStateName(t *testing.T) {
	for _, st := range []svc.State{svc.Stopped, svc.StartPending, svc.StopPending, svc.Running, svc.ContinuePending, svc.PausePending, svc.Paused} {
		if strings.HasPrefix(stateName(st), "in state") {
			t.Errorf("state %d has no name", st)
		}
	}
}

// TestInstallAndUninstall installs the real service and removes it again.
// It changes the machine, so it runs only when TUNTAP_SERVICE_TEST is set:
//
//	set TUNTAP_SERVICE_TEST=1
//	go test -run TestInstallAndUninstall -v ./internal/svc
//
// The program files must be in the folder "tuntap" in Program Files.
//
// It also shows what R1-04 asks of install: installed again over a
// service, it brings the settings of the service up to date. So the
// service gets another command, another account and another start type,
// and is stopped. Installed again, it runs with the settings of install.
//
// And it looks at an update that fails: a service that is marked for
// deletion refuses any change. install says that. It closes what it opened,
// too: the service is gone once this test closes its own handle of it. A
// handle that stayed open would keep it there.
//
// And it shows what S4-12 asks of the two ways to fail. An install that
// fails leaves the rules of the firewall while a server of tuntap runs, and
// takes them off when none does: both with the real service, running and
// stopped. An uninstall that cannot take the adapter away has taken the
// rules off first.
func TestInstallAndUninstall(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it installs the service")
	}
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights")
	}
	wintuntest.BringDLL(t)
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(programFiles, ProgramFolder, "tuntap.exe")
	if _, err := os.Stat(exe); err != nil {
		t.Skipf("the program is not installed as a program: %v", err)
	}
	install := func(what string) {
		t.Helper()
		if err := Install(InstallOptions{ExePath: exe}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}

	// The PATH of the machine and the task of the sign-in are settings of the
	// machine (M6): this test stands in for both, so that it changes neither.
	// What they do is in path_test.go, path_windows_test.go and
	// TestInstallPutsTheProgramFolderInThePath.
	nothingToDo := func(string) (bool, error) { return true, nil }
	addToPath, removeFromPath = nothingToDo, nothingToDo
	bringSignInTo = func(string) error { return nil }
	// What stands in for taking the adapter away is put back at the end
	// too (S4-12). Whether a server of tuntap runs is asked of Windows, as
	// install asks it: nothing stands in for that.
	t.Cleanup(func() {
		addToPath, removeFromPath = AddProgramFolderToPath, RemoveProgramFolderFromPath
		bringSignInTo = moveSignInTaskTo
		removeTheDevice = device.Remove
	})

	install("install")
	installed := true
	defer func() {
		if installed {
			if err := Uninstall(); err != nil {
				t.Errorf("removing the service after the test: %v", err)
			}
		}
	}()

	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		t.Fatalf("the service is not there after install: %v", err)
	}
	// Not deferred: the handle has to be closed before the service can go
	// away, or Windows keeps it as "marked for deletion".
	checkSettings(t, s, exe)

	// M6. Installed again while the service runs: another process runs
	// after it, of the program of the install. What ran before, of a
	// version before the one program, is not left to answer.
	before := mustState(t, s).ProcessId
	install("install again, while the service runs")
	after := mustState(t, s).ProcessId
	if after == 0 || after == before {
		t.Errorf("the process of the service is %d after the install again, and was %d before; "+
			"want another one", after, before)
	}
	checkSettings(t, s, exe)

	// R1-04. The service gets other settings than those of install, and is
	// stopped. A service that was installed by an older version can have
	// them.
	stale := mgr.Config{
		ServiceType:    windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:      mgr.StartManual,
		ErrorControl:   mgr.ErrorNormal,
		DisplayName:    "stale",
		Description:    "stale",
		BinaryPathName: `"C:\stale\other.exe" stale`,
		// With its authority in front: Windows did not take the name
		// without it (seen on the runner of GitHub).
		ServiceStartName: `NT AUTHORITY\LocalService`,
	}
	stopTheService(t, s)
	if err := s.UpdateConfig(stale); err != nil {
		t.Fatalf("giving the service other settings: %v", err)
	}
	cfg, err := s.Config()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BinaryPathName != stale.BinaryPathName || cfg.StartType != mgr.StartManual ||
		isLocalSystem(cfg.ServiceStartName) {
		t.Fatalf("the other settings did not take: Windows has the command %q, "+
			"start type %d and the account %q", cfg.BinaryPathName,
			cfg.StartType, cfg.ServiceStartName)
	}
	t.Logf("RESULT R1-04: with other settings, the service has the command %q "+
		"and the account %q", cfg.BinaryPathName, cfg.ServiceStartName)

	install("install again, over a service with other settings")
	checkSettings(t, s, exe)
	if cfg, err = s.Config(); err != nil {
		t.Fatal(err)
	}
	t.Logf("RESULT R1-04: installed again, the service has the command %q "+
		"and the account %q, and is %s", cfg.BinaryPathName,
		cfg.ServiceStartName, stateName(mustState(t, s).State))

	// An update that fails. A service that is marked for deletion refuses
	// any change, as long as a handle of it is open: this one.
	if err := s.Delete(); err != nil {
		t.Fatalf("marking the service for deletion: %v", err)
	}
	// S4-12. The rules of the firewall are made before the service is, and
	// an install that fails after that asks whether a server of tuntap
	// runs. Here one does: the service that the install above started, which
	// the failed update left running. It listens behind its rules, so they
	// stay.
	addRuleByHand(t, tunnelRuleName, anyProtocol)
	err = Install(InstallOptions{ExePath: exe})
	if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) ||
		!strings.Contains(err.Error(), "updating the service") {
		t.Fatalf("install over a service that is marked for deletion gives %v; "+
			"want the error of the update", err)
	}
	t.Logf("RESULT R1-04: over a service that is marked for deletion, "+
		"install says: %v", err)
	if st := mustState(t, s); st.State != svc.Running {
		t.Errorf("the service is %s after an install that failed at its update; "+
			"want it left running", stateName(st.State))
	}
	if _, found := theRuleNamed(t, tunnelRuleName, true); !found {
		t.Errorf("with a server of tuntap running, an install that failed took the rule %q "+
			"away; want it left: the server listens behind it", tunnelRuleName)
	} else {
		t.Logf("RESULT S4-12: with the service running, an install that failed left the rule %q",
			tunnelRuleName)
	}
	// With no server of tuntap running, the rules go: nothing listens
	// behind them. The service is stopped for it, and is still there, marked
	// for deletion, as long as the handle of this test is open. (The server
	// takes its rule of the tunnel off when it stops: the one made by hand
	// after that is what the install finds.)
	stopTheService(t, s)
	addRuleByHand(t, tunnelRuleName, anyProtocol)
	err = Install(InstallOptions{ExePath: exe})
	if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		t.Fatalf("install over a stopped service that is marked for deletion gives %v; "+
			"want the error of the update", err)
	}
	if _, found := theRuleNamed(t, tunnelRuleName, true); found {
		t.Errorf("after an install that failed with no server of tuntap running, "+
			"the rule %q is still there; want it taken off again", tunnelRuleName)
		if err := (Firewall{}).RemoveTunnelRule(); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Logf("RESULT S4-12: with the service stopped, an install that failed took the rule %q off again",
			tunnelRuleName)
	}
	// install said so and returned, twice. It must have closed its handles:
	// the service is gone once the one of this test is closed, and only
	// then. Windows takes it away a moment after that, when the process of
	// the service has ended too (37 ms on a machine of the review): so it
	// is waited for. A handle that stayed open would keep it there for as
	// long as this test runs.
	s.Close()
	if after, gone := serviceGoneWithin(m, 10*time.Second); !gone {
		t.Fatalf("the service is still there %v after the last handle of it was "+
			"closed: a handle of it was left open", after)
	} else {
		t.Logf("RESULT R1-04: the service was gone %v after its last handle was closed",
			after.Round(time.Millisecond))
	}
	installed = false

	// Once more from the start, to take the service away while it runs.
	install("install, after the service was gone")
	installed = true
	if s, err = m.OpenService(Name); err != nil {
		t.Fatalf("the service is not there after the second install: %v", err)
	}
	checkSettings(t, s, exe)
	s.Close()
	if err := Uninstall(); err != nil {
		t.Fatal(err)
	}
	installed = false

	if _, err := m.OpenService(Name); !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		t.Fatalf("the service is still there after uninstall (error: %v)", err)
	}
	// Uninstalling again is no error.
	if err := Uninstall(); err != nil {
		t.Fatalf("the second uninstall gave %v", err)
	}

	// S4-12. An uninstall that cannot take the adapter away has taken the
	// rules off first: nothing of the firewall stays for a program that is
	// gone, whatever is left of the adapter.
	install("install, for an uninstall that fails at the adapter")
	installed = true
	addRuleByHand(t, tunnelRuleName, anyProtocol)
	removeTheDevice = func(string) error { return errors.New("the adapter is in use") }
	err = Uninstall()
	removeTheDevice = device.Remove
	if err == nil || !strings.Contains(err.Error(), "the adapter is in use") {
		t.Fatalf("an uninstall that cannot take the adapter away gives %v; want that error", err)
	}
	installed = false // the service is gone, as far as uninstall went
	if _, found := theRuleNamed(t, tunnelRuleName, true); found {
		t.Errorf("the rule %q is still there after an uninstall that could not take the adapter away; "+
			"want the rules off first", tunnelRuleName)
	}
	if left, err := m.OpenService(Name); !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		left.Close()
		t.Errorf("after that uninstall the service is still there (%v)", err)
	}
	t.Logf("RESULT S4-12: an uninstall that could not take the adapter away took the rule %q off, and the service",
		tunnelRuleName)
	// And once more, it ends well.
	if err := Uninstall(); err != nil {
		t.Fatal(err)
	}
}

// checkSettings says whether the service is as install makes it: running,
// starting by itself after a reboot, with the quoted path of the program
// and the argument of the service, as LocalSystem, and with what Windows
// does when it fails.
func checkSettings(t *testing.T, s *mgr.Service, exe string) {
	t.Helper()
	st := mustState(t, s)
	if st.State != svc.Running {
		t.Errorf("the service is %s after install, want running", stateName(st.State))
	}
	cfg, err := s.Config()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StartType != mgr.StartAutomatic {
		t.Errorf("the service starts %d; it must start by itself after a reboot", cfg.StartType)
	}
	if want := syscall.EscapeArg(exe) + " " + ServiceCommand; cfg.BinaryPathName != want {
		t.Errorf("the path of the service is %q; it must be the quoted path of "+
			"the program followed by %q: %q", cfg.BinaryPathName, ServiceCommand, want)
	}
	// R1-04: also over a service that had another account.
	if !isLocalSystem(cfg.ServiceStartName) {
		t.Errorf("the service runs as %q; install makes it run as LocalSystem",
			cfg.ServiceStartName)
	}
	// Windows must start the service again after an error, not only
	// after a crash.
	if on, err := s.RecoveryActionsOnNonCrashFailures(); err != nil || !on {
		t.Errorf("recovery after an orderly end with an error is %v (%v); it must be on", on, err)
	}
	if actions, err := s.RecoveryActions(); err != nil || len(actions) != len(recoveryActions) {
		t.Errorf("Windows has %d recovery actions (%v), want %d", len(actions), err, len(recoveryActions))
	}
}

// serviceGoneWithin waits until Windows has the service no more, at most
// limit, and says how long that took. It closes every handle that it
// opens: one left open would keep the service there.
func serviceGoneWithin(m *mgr.Mgr, limit time.Duration) (time.Duration, bool) {
	began := time.Now()
	for {
		s, err := m.OpenService(Name)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return time.Since(began), true
		}
		if err == nil {
			s.Close()
		}
		if time.Since(began) > limit {
			return time.Since(began), false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// isLocalSystem says whether the account of the service is LocalSystem.
// Windows can name an account with its authority in front of it.
func isLocalSystem(account string) bool {
	account = strings.ToLower(account)
	return account == "localsystem" || strings.HasSuffix(account, `\localsystem`)
}

// mustState returns what Windows says of the state of the service.
func mustState(t *testing.T, s *mgr.Service) svc.Status {
	t.Helper()
	st, err := s.Query()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// stopTheService asks the service to stop, and waits until it has.
func stopTheService(t *testing.T, s *mgr.Service) {
	t.Helper()
	if err := stopService(s, stopTimeout); err != nil {
		t.Fatalf("stopping the service: %v", err)
	}
}

// TestServiceRuns: only a service with a process runs; one that is
// stopping has given it up.
func TestServiceRuns(t *testing.T) {
	for _, c := range []struct {
		state svc.State
		runs  bool
	}{
		{svc.Stopped, false}, {svc.StopPending, false}, {svc.StartPending, true},
		{svc.Running, true}, {svc.ContinuePending, true}, {svc.PausePending, true},
		{svc.Paused, true},
	} {
		if got := serviceRuns(svc.Status{State: c.state}); got != c.runs {
			t.Errorf("state %d: serviceRuns says %v; want %v", c.state, got, c.runs)
		}
	}
}

// TestExecuteTellsWindowsOnlyWhatIsTrue goes through the adapter to the
// types of the real service control manager: "starting", and that the
// service can be stopped from then on; "running" only once the server
// called ready; a stop ends the service with exit code 0. This needs no
// rights: the manager is faked with the two channels that svc gives the
// handler.
func TestExecuteTellsWindowsOnlyWhatIsTrue(t *testing.T) {
	allowReady := make(chan struct{})
	h := &handler{noEventLog: true,
		run: func(ctx context.Context, ready func()) error {
			<-allowReady
			ready()
			<-ctx.Done()
			return nil
		}}
	r := make(chan svc.ChangeRequest)
	s := make(chan svc.Status, 8)
	done := make(chan uint32, 1)
	go func() {
		_, code := h.Execute(nil, r, s)
		done <- code
	}()

	first := <-s
	if first.State != svc.StartPending || first.Accepts&svc.AcceptStop == 0 {
		t.Errorf("first the manager is told %+v; want starting, and that the service can be stopped", first)
	}
	// The server has not called ready: the service is not running.
	select {
	case st := <-s:
		t.Fatalf("the manager was told %s before the server was ready", stateName(st.State))
	case <-time.After(50 * time.Millisecond):
	}

	// A question about the state is answered with what was asked.
	asked := svc.Status{State: svc.StartPending, CheckPoint: 1}
	r <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: asked}
	if st := <-s; st != asked {
		t.Errorf("the question about the state was answered with %+v, want %+v", st, asked)
	}

	close(allowReady)
	st := <-s
	if st.State != svc.Running || st.Accepts&svc.AcceptStop == 0 {
		t.Errorf("after ready the manager is told %+v; want running", st)
	}

	// A stop that was asked for ends the service with exit code 0.
	r <- svc.ChangeRequest{Cmd: svc.Stop}
	if st := <-s; st.State != svc.StopPending {
		t.Errorf("after the stop the manager is told %s, want stopping", stateName(st.State))
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("the exit code is %d, want 0", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the service did not end when the manager asked it to stop")
	}
}

// TestExecuteDoesNotRunAServiceThatFailsBeforeItIsReady: the manager never
// hears "running", and the exit code is 1.
func TestExecuteDoesNotRunAServiceThatFailsBeforeItIsReady(t *testing.T) {
	// Not the real event log: that would put a false error in the event
	// log of the machine that runs the tests.
	h := &handler{noEventLog: true,
		run: func(context.Context, func()) error {
			return errors.New("the state folder belongs to another account")
		}}
	r := make(chan svc.ChangeRequest)
	s := make(chan svc.Status, 8)
	done := make(chan uint32, 1)
	go func() {
		_, code := h.Execute(nil, r, s)
		done <- code
	}()
	if st := <-s; st.State != svc.StartPending {
		t.Errorf("first the manager is told %s, want starting", stateName(st.State))
	}
	select {
	case st := <-s:
		t.Fatalf("the manager was told %s although the server failed before it was ready", stateName(st.State))
	case code := <-done:
		if code != 1 {
			t.Errorf("the exit code is %d, want 1", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the service did not end although the server failed")
	}
}
