//go:build windows

package svc

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/skycoin/tuntap/internal/state"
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
		filepath.Join(os.TempDir(), "tuntap", "tuntap-server.exe"),
		filepath.Join(os.Getenv("USERPROFILE"), "Downloads", "tuntap", "tuntap-server.exe"),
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
func TestInstallAndUninstall(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it installs the service")
	}
	if !state.IsAdmin() {
		t.Skip("this test needs administrator rights")
	}
	bringWintunDLL(t)
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(programFiles, ProgramFolder, "tuntap-server.exe")
	if _, err := os.Stat(exe); err != nil {
		t.Skipf("the program is not installed as a program: %v", err)
	}

	if err := Install(InstallOptions{ExePath: exe}); err != nil {
		t.Fatal(err)
	}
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
	// Not deferred: the handle has to be closed before uninstall, or
	// Windows keeps the service as "marked for deletion".

	st, err := s.Query()
	if err != nil {
		t.Fatal(err)
	}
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
	if !strings.HasPrefix(cfg.BinaryPathName, `"`) || !strings.HasSuffix(cfg.BinaryPathName, `" `+ServiceCommand) {
		t.Errorf("the path of the service is %q; it must be the quoted path of the program followed by \"%s\"", cfg.BinaryPathName, ServiceCommand)
	}
	// Windows must start the service again after an error, not only
	// after a crash.
	if on, err := s.RecoveryActionsOnNonCrashFailures(); err != nil || !on {
		t.Errorf("recovery after an orderly end with an error is %v (%v); it must be on", on, err)
	}
	if actions, err := s.RecoveryActions(); err != nil || len(actions) != len(recoveryActions) {
		t.Errorf("Windows has %d recovery actions (%v), want %d", len(actions), err, len(recoveryActions))
	}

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

// bringWintunDLL puts wintun.dll next to the test program. The test
// removes the adapter itself at the end, and the Go binding loads
// wintun.dll only from the folder of the program, or System32: in
// production that is the folder of tuntap-server.exe. The copy is in the
// temporary folder of the test, which Go removes.
func bringWintunDLL(t *testing.T) {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(filepath.Dir(program), "wintun.dll")
	if _, err := os.Stat(target); err == nil {
		return
	}
	// The names of the folders in third_party/wintun.
	folder := runtime.GOARCH
	if folder == "386" {
		folder = "x86"
	}
	sources, err := filepath.Glob(filepath.Join("..", "..", "third_party",
		"wintun", "*", folder, "wintun.dll"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) == 0 {
		t.Fatalf("there is no wintun.dll for %s in third_party/wintun", runtime.GOARCH)
	}
	data, err := os.ReadFile(sources[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0o755); err != nil {
		t.Fatal(err)
	}
}
