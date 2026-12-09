package svc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/skycoin/tuntap/internal/state"
)

// What tuntap-gui needs of the system (docs/design/M5-desktop-gui.md): it
// starts the service, opens the folder of the CX programs and config.json,
// says whether it starts at sign-in, and has a folder of its own.
//
// On Windows the code is in desktop_windows.go, signin_windows.go and
// shelltoken_windows.go. On macOS and on Linux every part fails with
// ErrUnsupported until the GUI comes there (M7 and M9).

// ErrNotInstalled says that the service is not installed on this machine.
var ErrNotInstalled = errors.New("the tuntap service is not installed")

// StartService starts the service, as "net start tuntap" does, and returns
// when it runs: at once when it runs already. The error is
// state.ErrNotAdmin without administrator rights, ErrNotInstalled when
// tuntap-server was not installed on this machine, and one that says why
// when the service did not come up.
func StartService() error { return startTheService() }

// openFolderFn opens a folder in the desktop's file manager. A test
// replaces it, so that no window opens in a test.
var openFolderFn = openFolder

// OpenFolder opens folder in the desktop's file manager. From a process
// that runs as administrator, the file manager gets the rights of the
// desktop's user, and not those of the administrator (S5-05).
func OpenFolder(folder string) error {
	if err := checkFolder(folder); err != nil {
		return err
	}
	return openFolderFn(folder)
}

// checkFolder says what is wrong with folder as a folder to open: it must
// be there, by its absolute path.
func checkFolder(folder string) error {
	if folder == "" || !filepath.IsAbs(folder) {
		return fmt.Errorf("%q is not the absolute path of a folder", folder)
	}
	info, err := os.Stat(folder)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s is not there", folder)
	case err != nil:
		return fmt.Errorf("%s cannot be opened: %w", folder, err)
	case !info.IsDir():
		return fmt.Errorf("%s is a file and not a folder", folder)
	}
	return nil
}

// openConfigFn opens config.json in an editor. A test replaces it.
var openConfigFn = openConfig

// OpenConfig opens config.json in the editor of the system, in a process
// with the rights of this one: the file is saved by it, and only an
// administrator can write it.
func OpenConfig() error { return openConfigFn() }

// ConfigFile is config.json, in the state folder.
func ConfigFile() string {
	return filepath.Join(state.DefaultDir(), state.ConfigFile)
}

// SignInTask is the task of the Task Scheduler of Windows that starts
// tuntap-gui when the user signs in.
const SignInTask = `\tuntap sign-in`

// SignInInstalled says whether tuntap-gui starts when the user signs in.
// A task with the name of tuntap-gui that starts another program is an
// error: it is not ours to change.
func SignInInstalled() (bool, error) { return signInInstalled() }

// SetSignIn makes tuntap-gui start when the user signs in (on), or ends
// that (off). It needs administrator rights, and it changes a setting of
// the machine: the Task Scheduler of Windows. Uninstall takes the task
// away with the service.
//
// The task starts tuntap-gui with the rights of an administrator, without
// asking. So it is made only when tuntap-gui is in the folder of the
// programs, which only administrators can change: the error is
// ErrNotInProgramFolder anywhere else.
func SetSignIn(on bool) error { return setSignIn(on) }

// GUIFolder is the folder where tuntap-gui keeps what is its own, next to
// the state folder. Only SYSTEM and Administrators can reach it. In it are
// the log of the program and, for a moment, the file of the sign-in task.
// The files of the web engine are not there: the engine runs below the
// administrator and cannot write in it, so they are in the local data of
// the user (S5-07, internal/desktop/webview_windows.go).
func GUIFolder() (string, error) { return guiFolder() }

// guiFolderName is the folder of tuntap-gui, next to the state folder:
// %ProgramData%\tuntap-gui. It is not below the state folder: the server
// gives everything below that the protection of its files at every start,
// and what the program keeps there would be in its way.
const guiFolderName = "tuntap-gui"

// guiFolderPlace is where GUIFolder is, made or not.
func guiFolderPlace() string {
	return filepath.Join(filepath.Dir(state.DefaultDir()), guiFolderName)
}

// SignInTaskXML is the task that starts exe when the user sid signs in, in
// the form in which the Task Scheduler keeps a task.
//
// It runs with the highest rights of the user (HighestAvailable), so that
// no prompt comes at sign-in; only while the user is signed in
// (InteractiveToken), so that nothing of it is kept to sign the user on;
// with no limit in time (PT0S): a program of the tray runs until the user
// signs out, where the defaults of schtasks would end it after three days;
// and with the argument hidden, so that it starts in the tray and does not
// open its window at every sign-in.
func SignInTaskXML(exe, sid string) string {
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>tuntap: start tuntap-gui, the program of the tray, when the user signs in.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>` + xmlText(sid) + `</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="tuntap">
      <UserId>` + xmlText(sid) + `</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="tuntap">
    <Exec>
      <Command>"` + xmlText(exe) + `"</Command>
      <Arguments>hidden</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

// xmlText is s as the text of an XML element: what XML gives a meaning is
// written as what it is.
func xmlText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '"':
			b.WriteString("&quot;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// utf16File is s as the file that schtasks reads: UTF-16 of Windows, least
// significant byte first, with the mark that says so. schtasks takes no
// other form of a task.
func utf16File(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2+2*len(units))
	out = append(out, 0xff, 0xfe)
	for _, unit := range units {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}

// taskListHas says whether the list that "schtasks /Query /FO CSV /NH"
// printed has the task name. A task is one line in that list, and its
// name is the first field, in quotes.
func taskListHas(list, name string) bool {
	return strings.Contains("\n"+list, "\n"+`"`+name+`"`)
}

// taskStarts says whether the task that "schtasks /Query /XML" printed
// starts with the path, in the quotes of the command of a task. What is
// looked for is ASCII, so it is found whatever code page schtasks printed
// the rest in.
//
// path is the program, for the task that is ours: then the command is
// that and nothing more. Or it is a folder that ends with its separator,
// for a task that starts any program of that folder: then the command
// begins with it.
func taskStarts(task, path string) bool {
	quoted := `"` + xmlText(path)
	if !strings.HasSuffix(path, `\`) {
		quoted += `"`
	}
	return strings.Contains(strings.ToLower(task), strings.ToLower(quoted))
}
