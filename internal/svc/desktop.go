package svc

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What the window of tuntap needs of the system (docs/design/M5-desktop-gui.md):
// it starts the service, opens the folder of the CX programs and config.json,
// says whether it starts at sign-in, and has a folder of its own.
//
// On Windows the code is in desktop_windows.go, signin_windows.go and
// shelltoken_windows.go. On macOS it is in desktop_darwin.go: the window
// runs there as root, started with sudo (internal/desktop, app_darwin.go),
// and it does not start at sign-in. On Linux there is no window yet.

// ErrNotInstalled says that the service is not installed on this machine.
var ErrNotInstalled = errors.New("the tuntap service is not installed")

// StartService starts the service, as "net start tuntap" does, and returns
// when it runs: at once when it runs already. The error is
// state.ErrNotAdmin without administrator rights, ErrNotInstalled when
// "tuntap install" did not run on this machine, and one that says why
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
// tuntap when the user signs in.
const SignInTask = `\tuntap sign-in`

// SignInInstalled says whether tuntap starts when the user signs in.
// A task with the name of tuntap that starts another program is an
// error: it is not ours to change.
func SignInInstalled() (bool, error) { return signInInstalled() }

// SetSignIn makes tuntap start when the user signs in (on), or ends
// that (off). It needs administrator rights, and it changes a setting of
// the machine: the Task Scheduler of Windows. Uninstall takes the task
// away with the service.
//
// The task starts tuntap with the rights of an administrator, without
// asking. So it is made only when tuntap is in the folder of the
// programs, which only administrators can change: the error is
// ErrNotInProgramFolder anywhere else.
//
// On Linux it is a setting of the user, and is refused to root. What it
// starts is the tuntap of the folder of the programs there too.
func SetSignIn(on bool) error { return setSignIn(on) }

// GUIFolder is the folder where tuntap keeps what is its own, next to
// the state folder. Only SYSTEM and Administrators can reach it. In it are
// the log of the program and, for a moment, the file of the sign-in task.
// The files of the web engine are not there: the engine runs below the
// administrator and cannot write in it, so they are in the local data of
// the user (S5-07, internal/desktop/webview_windows.go).
func GUIFolder() (string, error) { return guiFolder() }

// guiFolderName is the folder of tuntap, next to the state folder:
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
    <Description>tuntap: start tuntap, the program of the tray, when the user signs in.</Description>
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

// taskCommand is what the task that "schtasks /Query /XML" printed
// starts, as the task writes it: the command of its one action. It says
// no for a task that does anything else: more than one action, an action
// that is not a program, or a text that is no task at all.
//
// The task is read as the XML it is. What it says anywhere else, in its
// description or in the arguments of its command, is not what it starts
// (S5-14).
func taskCommand(task string) (string, bool) {
	var doc struct {
		XMLName xml.Name
		Actions []struct {
			// Each is every action of the task, of whatever kind.
			Each []struct {
				XMLName xml.Name
				Command []string `xml:"Command"`
			} `xml:",any"`
		} `xml:"Actions"`
	}
	d := xml.NewDecoder(strings.NewReader(readableTask(task)))
	// The task says UTF-16, as its file is. Here it is text already.
	d.CharsetReader = func(_ string, text io.Reader) (io.Reader, error) { return text, nil }
	if err := d.Decode(&doc); err != nil {
		return "", false
	}
	if doc.XMLName.Local != "Task" || len(doc.Actions) != 1 || len(doc.Actions[0].Each) != 1 {
		return "", false
	}
	action := doc.Actions[0].Each[0]
	if action.XMLName.Local != "Exec" || len(action.Command) != 1 {
		return "", false
	}
	return action.Command[0], true
}

// readableTask is what schtasks printed, as text that can be read as XML.
// schtasks prints in the code page of the machine, so a byte that is not
// ASCII may be no UTF-8: it becomes "?". Nothing that XML gives a meaning,
// and nothing of a path of ours, is such a byte. Printed as UTF-16, with
// the mark that says so, it is read as that.
func readableTask(task string) string {
	if strings.HasPrefix(task, "\xff\xfe") {
		units := make([]uint16, 0, len(task)/2)
		for n := 2; n+1 < len(task); n += 2 {
			units = append(units, uint16(task[n])|uint16(task[n+1])<<8)
		}
		task = string(utf16.Decode(units))
	}
	task = strings.TrimPrefix(task, "\xef\xbb\xbf")
	return strings.TrimSpace(strings.ToValidUTF8(task, "?"))
}

// taskStarts says whether the task that "schtasks /Query /XML" printed
// starts the path, and nothing else (taskCommand). The path is in quotes
// in the command of a task of ours, and Windows takes no notice of the
// case of its letters.
//
// path is the program, for the task that is ours: then the command is
// that and nothing more. Or it is a folder that ends with its separator,
// for a task that starts any program of that folder: then the command is
// a file of that folder, and of no folder below or above it.
func taskStarts(task, path string) bool {
	command, ok := taskCommand(task)
	if !ok {
		return false
	}
	if !strings.HasSuffix(path, `\`) {
		return strings.EqualFold(command, `"`+path+`"`)
	}
	begin := `"` + path
	if len(command) <= len(begin) || !strings.EqualFold(command[:len(begin)], begin) {
		return false
	}
	name, end := command[len(begin):len(command)-1], command[len(command)-1:]
	return end == `"` && name != "" && name != "." && name != ".." &&
		!strings.ContainsAny(name, `\/:"`)
}
