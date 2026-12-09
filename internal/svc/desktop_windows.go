//go:build windows

package svc

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/skycoin/tuntap/internal/state"
)

// startTheService is StartService on Windows.
func startTheService() (err error) {
	if err := requireAdmin(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("reaching the service control manager: %w", err)
	}
	defer func() {
		err = closeError(err, "the connection to the service control manager",
			m.Disconnect())
	}()

	s, err := m.OpenService(Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ErrNotInstalled
	}
	if err != nil {
		return fmt.Errorf("opening the service: %w", err)
	}
	defer func() { err = closeError(err, "the service", s.Close()) }()

	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("asking whether the service runs: %w", err)
	}
	switch st.State {
	case svc.Running:
		return nil
	case svc.StartPending, svc.ContinuePending:
		// Somebody started it already: it is only waited for.
	case svc.StopPending, svc.Paused, svc.PausePending:
		return fmt.Errorf("the service is %s, and cannot be started now. "+
			"Wait until it stopped, or run \"net start %s\"", stateName(st.State), Name)
	default:
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return fmt.Errorf("starting the service: %w", err)
		}
	}
	if err := waitService(s, svc.Running, startTimeout); err != nil {
		return fmt.Errorf("the service did not come up: %w", err)
	}
	return nil
}

// guiFolder is GUIFolder on Windows: the folder is made when there is
// none, with the protection of the state folder.
func guiFolder() (string, error) {
	dir := guiFolderPlace()
	if err := state.MakePrivateDir(dir); err != nil {
		return "", fmt.Errorf("the folder of tuntap-gui: %w", err)
	}
	return dir, nil
}

// programFolder is the one folder where the program files may be
// (protectProgramFolder).
func programFolder() (string, error) {
	programFiles, err := windows.KnownFolderPath(
		windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT)
	if err != nil || programFiles == "" {
		if err == nil {
			err = errors.New("the path is empty")
		}
		return "", fmt.Errorf("finding where Program Files is: %w", err)
	}
	return filepath.Join(programFiles, ProgramFolder), nil
}

// systemProgram is name in the folder of Windows where the programs of the
// system are (System32), and nowhere else.
func systemProgram(name string) (string, error) {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil || sysDir == "" {
		if err == nil {
			err = errors.New("the path is empty")
		}
		return "", fmt.Errorf("finding the system folder: %w", err)
	}
	return filepath.Join(sysDir, name), nil
}

// startProgram starts a program with the rights of this process. A test
// replaces it, so that nothing is started in a test.
var startProgram = startWithOwnToken

// configFile is config.json as OpenConfig opens it. A test replaces it.
var configFile = ConfigFile

// openConfig is OpenConfig on Windows: config.json in Notepad. Notepad is
// the editor of Windows, from System32 and nowhere else. It runs with the
// rights of tuntap-gui: it has to save the file, and only an administrator
// can write it.
func openConfig() error {
	file := configFile()
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s is not there. install makes it: run "+
			"\"tuntap-server install\" as administrator", file)
	} else if err != nil {
		return fmt.Errorf("%s cannot be opened: %w", file, err)
	}
	notepad, err := systemProgram("notepad.exe")
	if err != nil {
		return err
	}
	return startProgram(notepad, file)
}

// runCommand runs the program of the system with args, and returns what it
// printed. It is schtasks, as the sign-in task asks it (signin_windows.go).
// The error says how it ended when it did not end well.
// The program gets no window: it is a program of the console, and started
// the plain way from a program without a console its box shows on the
// desktop for as long as it runs.
func runCommand(program string, args ...string) ([]byte, error) {
	cmd := exec.Command(program, args...)
	cmd.Dir = filepath.Dir(program) // the folder of the system, not one of the user
	cmd.SysProcAttr = consoleWithoutWindow()
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return out, fmt.Errorf("it ended with %w", err)
		}
		return out, fmt.Errorf("it could not be started: %w", err)
	}
	return out, nil
}

// consoleWithoutWindow is how a program of the console is started when its
// window must not be on the desktop: it gets a console, and no window.
func consoleWithoutWindow() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

// logPrintf says what went wrong and is not returned (rule C4).
var logPrintf = log.Printf
